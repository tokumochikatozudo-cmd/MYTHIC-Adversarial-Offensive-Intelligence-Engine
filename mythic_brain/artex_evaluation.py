from __future__ import annotations

import hashlib
import json
import math
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from statistics import median
from typing import Any

from .artex_evidence import ArtexEvidenceError, EvidenceLedger


TERMINAL_TASK_STATES = {"done", "failed", "timeout"}
REPORT_METRICS = (
    "done_rate",
    "median_wall_seconds",
    "median_input_tokens",
    "median_output_tokens",
    "median_tool_calls",
    "median_skill_misses",
    "median_confirmed_findings",
    "median_open_findings",
    "median_false_positives",
    "median_duplicates",
    "retest_fixed_rate",
)


def _parse_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(UTC)


def _sha256(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _positive_int(value: Any) -> int | None:
    return value if type(value) is int and value > 0 else None


def _nonnegative_int(value: Any) -> int | None:
    return value if type(value) is int and value >= 0 else None


def _task_cohort(task_context: dict[str, Any], outcome: dict[str, Any]) -> tuple[tuple[int, int, str, str, str, str], str] | None:
    if task_context.get("profile_context_complete") is not True:
        return None
    profile_chain = task_context.get("profile_chain")
    if not isinstance(profile_chain, list) or not profile_chain:
        return None
    if any(
        not isinstance(profile, dict) or profile.get("profile_context_complete") is not True
        for profile in profile_chain
    ):
        return None
    company_id = _nonnegative_int(outcome.get("company_id"))
    category_id = _nonnegative_int(outcome.get("category_id"))
    if company_id is None or category_id is None:
        return None
    company_ids = task_context.get("company_ids")
    if not isinstance(company_ids, list) or any(type(item) is not int or item <= 0 for item in company_ids):
        return None
    if len(company_ids) != len(set(company_ids)):
        return None
    if company_id == 0:
        if company_ids:
            return None
    elif sorted(set(company_ids)) != [company_id]:
        # Multi-company tasks do not have one unambiguous comparison scope.
        return None
    task_category = task_context.get("category_id")
    if type(task_category) is not int or task_category < 0 or task_category != category_id:
        return None
    model_profile_hash = task_context.get("model_profile_sha256")
    task_context_hash = task_context.get("task_context_sha256")
    objective_hash = task_context.get("task_objective_sha256")
    scope_shape_hash = task_context.get("task_scope_shape_sha256")
    hashes = (model_profile_hash, task_context_hash, objective_hash, scope_shape_hash)
    if any(
        not isinstance(value, str)
        or len(value) != 64
        or any(char not in "0123456789abcdef" for char in value)
        for value in hashes
    ):
        return None
    return (
        company_id, category_id, model_profile_hash, task_context_hash,
        objective_hash, scope_shape_hash,
    ), model_profile_hash


def _task_metrics(outcome: dict[str, Any]) -> dict[str, int] | None:
    findings = outcome.get("findings")
    retests = outcome.get("retests")
    tokens = outcome.get("tokens")
    if not all(isinstance(item, dict) for item in (findings, retests, tokens)):
        return None
    names = {
        "wall_seconds": outcome.get("wall_seconds"),
        "tool_calls": outcome.get("tool_calls"),
        "skill_misses": outcome.get("skill_misses"),
        "input_tokens": tokens.get("input_tokens"),
        "output_tokens": tokens.get("output_tokens"),
        "confirmed_findings": findings.get("confirmed"),
        "open_findings": findings.get("open"),
        "false_positives": findings.get("false_positive"),
        "duplicates": findings.get("duplicate"),
        "reproduced_retests": retests.get("reproduced"),
        "fixed_retests": retests.get("fixed"),
        "inconclusive_retests": retests.get("inconclusive"),
    }
    normalized: dict[str, int] = {}
    for key, value in names.items():
        parsed = _nonnegative_int(value)
        if parsed is None:
            return None
        normalized[key] = parsed
    return normalized


def _wilson_interval(successes: int, total: int, *, z: float = 1.959963984540054) -> dict[str, float]:
    """Wilson score interval for a binomial proportion; descriptive uncertainty only."""
    if total <= 0 or successes < 0 or successes > total:
        raise ValueError("Wilson interval requires 0 <= successes <= total and total > 0")
    proportion = successes / total
    z2 = z * z
    denominator = 1.0 + z2 / total
    center = (proportion + z2 / (2.0 * total)) / denominator
    margin = (
        z * math.sqrt((proportion * (1.0 - proportion) / total) + (z2 / (4.0 * total * total)))
        / denominator
    )
    return {
        "lower": round(max(0.0, center - margin), 4),
        "upper": round(min(1.0, center + margin), 4),
    }


def _summarize(records: list[dict[str, Any]]) -> dict[str, Any]:
    if not records:
        return {"n": 0, "metrics": {}}
    done_count = sum(row["status"] == "done" for row in records)
    metrics: dict[str, Any] = {
        "done_rate": round(done_count / len(records), 4),
        "done_rate_wilson_95": _wilson_interval(done_count, len(records)),
    }
    medians = {
        "median_wall_seconds": "wall_seconds",
        "median_input_tokens": "input_tokens",
        "median_output_tokens": "output_tokens",
        "median_tool_calls": "tool_calls",
        "median_skill_misses": "skill_misses",
        "median_confirmed_findings": "confirmed_findings",
        "median_open_findings": "open_findings",
        "median_false_positives": "false_positives",
        "median_duplicates": "duplicates",
    }
    for metric, source in medians.items():
        metrics[metric] = median(row[source] for row in records)
    retest_denominators = [row["fixed_retests"] + row["reproduced_retests"] for row in records]
    total_retests = sum(retest_denominators)
    metrics["retest_fixed_rate"] = (
        round(sum(row["fixed_retests"] for row in records) / total_retests, 4)
        if total_retests > 0 else None
    )
    metrics["retest_denominator"] = total_retests
    metrics["inconclusive_retests"] = sum(row["inconclusive_retests"] for row in records)
    return {"n": len(records), "metrics": metrics}


def build_lesson_evaluation_report(
    ledger: EvidenceLedger,
    *,
    min_per_group: int = 10,
    max_age_hours: int = 24,
    max_tasks: int = 2000,
    max_usage_events: int = 100_000,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Compare matched task outcomes around actual ARTEX prompt inclusion.

    All deltas are descriptive associations. The report does not infer that a
    lesson caused an outcome change or that model agents semantically followed it.
    """
    if type(min_per_group) is not int or not 1 <= min_per_group <= 100:
        raise ValueError("minimum sample size must be between 1 and 100")
    if type(max_age_hours) is not int or not 1 <= max_age_hours <= 720:
        raise ValueError("current-state maximum age must be between 1 and 720 hours")
    reference_time = now or datetime.now(UTC)
    if reference_time.tzinfo is None:
        raise ValueError("evaluation timestamp must include a timezone")
    reference_time = reference_time.astimezone(UTC)

    inputs = ledger.lesson_evaluation_inputs(max_tasks=max_tasks, max_usage_events=max_usage_events)
    tasks: dict[str, dict[str, Any]] = inputs["tasks"]
    usage_events: list[dict[str, Any]] = inputs["usage_events"]
    task_infos: dict[str, dict[str, Any]] = {}
    exclusions: Counter[str] = Counter()

    for task_id, record in tasks.items():
        outcome = record.get("outcome")
        task_snapshot = record.get("task")
        completeness = record.get("completeness")
        if not isinstance(outcome, dict) or not isinstance(task_snapshot, dict):
            exclusions["missing_task_or_outcome_snapshot"] += 1
            continue
        status = outcome.get("status")
        if status not in TERMINAL_TASK_STATES or task_snapshot.get("status") not in TERMINAL_TASK_STATES:
            exclusions["non_terminal_or_inconsistent_task"] += 1
            continue
        if task_snapshot.get("status") != status:
            exclusions["non_terminal_or_inconsistent_task"] += 1
            continue
        lesson_completeness = completeness.get("lesson_usage") if isinstance(completeness, dict) else None
        if (
            not isinstance(lesson_completeness, dict)
            or lesson_completeness.get("may_have_more") is not False
            or type(lesson_completeness.get("cursor")) is not int
            or lesson_completeness["cursor"] != record.get("usage_cursor")
        ):
            exclusions["incomplete_lesson_usage_stream"] += 1
            continue
        refreshed_at = _parse_timestamp(record.get("usage_state_refreshed_at"))
        if refreshed_at is None or refreshed_at > reference_time + timedelta(minutes=5):
            exclusions["missing_or_invalid_current_state_timestamp"] += 1
            continue
        state_age = reference_time - refreshed_at
        if state_age > timedelta(hours=max_age_hours):
            exclusions["stale_current_adoption_state"] += 1
            continue
        metrics = _task_metrics(outcome)
        if metrics is None:
            exclusions["incomplete_task_outcome_metrics"] += 1
            continue
        usage_state_snapshot = record.get("usage_state_snapshot")
        if not isinstance(usage_state_snapshot, dict) or not isinstance(usage_state_snapshot.get("states"), list):
            exclusions["missing_current_adoption_state_snapshot"] += 1
            continue
        task_infos[task_id] = {
            "status": status,
            "metrics": metrics,
            "outcome": outcome,
            "states": {state.get("adoption_id"): state for state in usage_state_snapshot["states"]
                       if isinstance(state, dict) and type(state.get("adoption_id")) is int},
            "states_truncated": usage_state_snapshot.get("states_truncated") is True,
            "scope_snapshot": task_snapshot,
        }

    selected_by_task: dict[tuple[str, int], dict[str, Any]] = {}
    prompt_links: dict[tuple[str, int], set[str]] = defaultdict(set)
    selection_lookup: dict[tuple[str, int], dict[str, Any]] = {}

    for event in usage_events:
        task_id = event.get("_ledger_task_id")
        if not isinstance(task_id, str):
            exclusions["malformed_usage_event_identity"] += 1
            continue
        if event.get("event_type") == "selected":
            event_id = _positive_int(event.get("id"))
            if event_id is None:
                exclusions["malformed_usage_event_identity"] += 1
                continue
            selection_lookup[(task_id, event_id)] = event
            snapshot = event.get("lesson_snapshot")
            if not isinstance(snapshot, list):
                exclusions["malformed_usage_event_snapshot"] += 1
                continue
            for lesson in snapshot:
                adoption_id = _positive_int(lesson.get("adoption_id")) if isinstance(lesson, dict) else None
                if adoption_id is None:
                    continue
                key = (task_id, adoption_id)
                bucket = selected_by_task.setdefault(key, {
                    "snapshots": [],
                    "task_contexts": [],
                    "inject_selection_ids": set(),
                    "shadow_selection_ids": set(),
                    "prompt_roles": set(),
                })
                bucket["snapshots"].append(lesson)
                bucket["task_contexts"].append(event.get("task_context"))
                if event.get("mode") == "inject":
                    bucket["inject_selection_ids"].add(event_id)
                elif event.get("mode") == "shadow":
                    bucket["shadow_selection_ids"].add(event_id)
        elif event.get("event_type") == "prompt_included":
            selection_id = _positive_int(event.get("selection_event_id"))
            role = event.get("consumer_role")
            if selection_id is None or role not in {"planner", "worker"}:
                exclusions["malformed_prompt_exposure_event"] += 1
                continue
            selection = selection_lookup.get((task_id, selection_id))
            if selection is None:
                # The page importer validates cross-page links before commit.
                # Keep this additional guard for old/corrupt local ledgers.
                continue
            if selection.get("event_type") != "selected" or selection.get("mode") != "inject":
                continue
            if _canonical(selection.get("task_context")) != _canonical(event.get("task_context")):
                exclusions["prompt_exposure_task_context_mismatch"] += 1
                continue
            for lesson in selection.get("lesson_snapshot", []):
                if isinstance(lesson, dict) and type(lesson.get("adoption_id")) is int:
                    key = (task_id, lesson["adoption_id"])
                    if key in selected_by_task:
                        selected_by_task[key]["prompt_roles"].add(role)

    lesson_rows: dict[int, dict[str, Any]] = {}
    for key, bucket in selected_by_task.items():
        task_id, adoption_id = key
        task_info = task_infos.get(task_id)
        if task_info is None:
            exclusions["task_not_eligible_for_comparison"] += 1
            continue
        snapshots = bucket["snapshots"]
        lesson_ids = {snapshot.get("lesson_id") for snapshot in snapshots}
        lesson_hashes = {snapshot.get("lesson_sha256") for snapshot in snapshots}
        if len(lesson_ids) != 1 or len(lesson_hashes) != 1:
            exclusions["lesson_snapshot_changed_within_task"] += 1
            continue
        task_contexts = bucket["task_contexts"]
        if not task_contexts or any(not isinstance(item, dict) for item in task_contexts):
            exclusions["missing_selection_time_task_context"] += 1
            continue
        if len({_sha256(item) for item in task_contexts}) != 1:
            exclusions["task_context_changed_within_task"] += 1
            continue
        cohort = _task_cohort(task_contexts[0], task_info["outcome"])
        if cohort is None:
            exclusions["ambiguous_scope_or_model_profile"] += 1
            continue
        first = snapshots[0]
        states = task_info["states"]
        current = states.get(adoption_id)
        if current is None:
            reason = "current_state_missing_due_to_truncation" if task_info["states_truncated"] else "current_state_missing"
            exclusions[reason] += 1
            lesson_rows.setdefault(adoption_id, _new_lesson_row(first, adoption_id))["invalidation_reasons"][reason] += 1
            continue
        invalid_reason = None
        if current.get("adoption_status") == "revoked":
            invalid_reason = "revoked"
        elif current.get("lesson_status") == "retired":
            invalid_reason = "retired"
        elif current.get("adoption_status") != "active" or current.get("lesson_status") != "adopted":
            invalid_reason = "not_currently_adopted"
        elif current.get("current_lesson_sha256") != next(iter(lesson_hashes)):
            invalid_reason = "lesson_content_or_scope_changed"
        if invalid_reason:
            exclusions[invalid_reason] += 1
            lesson_rows.setdefault(adoption_id, _new_lesson_row(first, adoption_id))["invalidation_reasons"][invalid_reason] += 1
            continue

        lesson_row = lesson_rows.setdefault(adoption_id, _new_lesson_row(first, adoption_id))
        inject_ids = bucket["inject_selection_ids"]
        shadow_ids = bucket["shadow_selection_ids"]
        if inject_ids and shadow_ids:
            lesson_row["usage_counts"]["mixed_mode_tasks"] += 1
            exclusions["mixed_mode_same_task"] += 1
            continue
        if inject_ids:
            lesson_row["usage_counts"]["injected_selected_tasks"] += 1
            if not bucket["prompt_roles"]:
                lesson_row["usage_counts"]["selected_without_prompt_inclusion"] += 1
                exclusions["selected_but_not_in_prompt"] += 1
                continue
            lesson_row["usage_counts"]["prompt_exposed_tasks"] += 1
            lesson_row["usage_counts"]["planner_prompt_exposed_tasks"] += int("planner" in bucket["prompt_roles"])
            lesson_row["usage_counts"]["worker_prompt_exposed_tasks"] += int("worker" in bucket["prompt_roles"])
            group_name = "exposed"
        elif shadow_ids:
            lesson_row["usage_counts"]["shadow_selected_tasks"] += 1
            group_name = "shadow"
        else:
            continue

        if lesson_row["scope_kind"] == "task":
            lesson_row["usage_counts"]["task_scope_observations"] += 1
            exclusions["task_scoped_no_cross_task_control"] += 1
            continue
        observation = {
            "status": task_info["status"],
            **task_info["metrics"],
        }
        cohort_key = cohort[0]
        cohort_hash = _sha256({
            "company_id": cohort_key[0],
            "category_id": cohort_key[1],
            "model_profile_sha256": cohort_key[2],
            "task_context_sha256": cohort_key[3],
            "task_objective_sha256": cohort_key[4],
            "task_scope_shape_sha256": cohort_key[5],
        })
        cohort = lesson_row["cohorts"].setdefault(cohort_hash, {
            "company_id": cohort_key[0],
            "category_id": cohort_key[1],
            "model_profile_sha256": cohort_key[2],
            "task_context_sha256": cohort_key[3],
            "task_objective_sha256": cohort_key[4],
            "task_scope_shape_sha256": cohort_key[5],
            "exposed": [],
            "shadow": [],
        })
        cohort[group_name].append(observation)

    lesson_reports: list[dict[str, Any]] = []
    for adoption_id, lesson in sorted(lesson_rows.items()):
        cohorts: list[dict[str, Any]] = []
        for _cohort_hash, cohort in sorted(lesson["cohorts"].items()):
            exposed = cohort["exposed"]
            shadow = cohort["shadow"]
            comparison: dict[str, Any]
            if len(exposed) < min_per_group or len(shadow) < min_per_group:
                comparison = {
                    "status": "insufficient_data",
                    "exposed_n": len(exposed),
                    "shadow_n": len(shadow),
                    "minimum_per_group": min_per_group,
                }
            else:
                exposed_summary = _summarize(exposed)
                shadow_summary = _summarize(shadow)
                differences: dict[str, Any] = {}
                for metric in REPORT_METRICS:
                    left = exposed_summary["metrics"].get(metric)
                    right = shadow_summary["metrics"].get(metric)
                    differences[metric] = round(left - right, 4) if left is not None and right is not None else None
                comparison = {
                    "status": "descriptive_comparison_available",
                    "exposed": exposed_summary,
                    "shadow": shadow_summary,
                    "exposed_minus_shadow": differences,
                }
            cohorts.append({
                "company_id": cohort["company_id"],
                "category_id": cohort["category_id"],
                "model_profile_sha256": cohort["model_profile_sha256"],
                "task_context_sha256": cohort["task_context_sha256"],
                "task_objective_sha256": cohort["task_objective_sha256"],
                "task_scope_shape_sha256": cohort["task_scope_shape_sha256"],
                "comparison": comparison,
            })
        lesson_reports.append({
            "adoption_id": adoption_id,
            "lesson_id": lesson["lesson_id"],
            "kind": lesson["kind"],
            "cue": lesson["cue"],
            "action": lesson["action"],
            "scope_kind": lesson["scope_kind"],
            "usage_counts": dict(lesson["usage_counts"]),
            "invalidation_reasons": dict(lesson["invalidation_reasons"]),
            "cohorts": cohorts,
        })

    comparisons = sum(
        1 for lesson in lesson_reports for cohort in lesson["cohorts"]
        if cohort["comparison"]["status"] == "descriptive_comparison_available"
    )
    return {
        "generated_at": reference_time.isoformat().replace("+00:00", "Z"),
        "source": inputs["source"],
        "status": "descriptive_data_available" if comparisons else "insufficient_data",
        "tasks_imported": inputs["task_count"],
        "usage_events_imported": inputs["usage_event_count"],
        "terminal_tasks_eligible": len(task_infos),
        "adopted_lessons_observed": len(lesson_reports),
        "descriptive_cohorts_available": comparisons,
        "minimum_per_group": min_per_group,
        "current_state_max_age_hours": max_age_hours,
        "exclusions": dict(exclusions),
        "lessons": lesson_reports,
        "interpretation": "Descriptive matched-cohort associations only; no causal effect, model comprehension, instruction-following, or universal ranking is inferred.",
        "limitations": [
            "Prompt inclusion proves code-owned assembly into the planner/worker system prompt, not semantic comprehension or compliance.",
            "Tasks are not randomized; objective and scope-shape fingerprints reduce workload mismatch but do not remove all difficulty, selection, operator or execution confounding.",
            "Only tasks with complete usage pagination, fresh adoption-state snapshots and exact company/category/model-profile matches are compared.",
            "Task-scoped lessons have no cross-task control group; mixed-mode tasks and selections without prompt inclusion are excluded.",
            "Wilson intervals quantify binomial sampling uncertainty inside observed cohorts only; they are not causal confidence intervals and do not correct selection bias.",
            "Findings, retests and task outcome values are reported as ARTEX snapshots and are not independently verified by this evaluator.",
        ],
    }


def _new_lesson_row(snapshot: dict[str, Any], adoption_id: int) -> dict[str, Any]:
    return {
        "adoption_id": adoption_id,
        "lesson_id": snapshot.get("lesson_id"),
        "kind": snapshot.get("kind"),
        "cue": snapshot.get("cue"),
        "action": snapshot.get("action"),
        "scope_kind": snapshot.get("scope_kind"),
        "usage_counts": Counter(),
        "invalidation_reasons": Counter(),
        "cohorts": {},
    }
