"""Deterministic, evidence-backed evaluation of ARTEX task execution.

The evaluator reports a quality vector, not an uncalibrated single score. Source
claims remain attributed to ARTEX; review states remain distinct from execution
success; generated learning candidates are advisory and never auto-adopted.
"""

from __future__ import annotations

from collections import Counter, defaultdict
import re
from typing import Any

from .artex_evidence import EvidenceLedger


TERMINAL_STATES = {"done", "failed", "timeout"}
REVIEW_STATES = {
    "pending_human_review", "approved_to_send", "rejected", "delivery_unknown",
    "delivered_pending_review", "remote_review_unknown", "approved_in_artex",
    "rejected_in_artex",
}


def _count(value: Any) -> int | None:
    return value if type(value) is int and value >= 0 else None


def _payload(events: list[dict[str, Any]], event_type: str) -> list[dict[str, Any]]:
    return [
        item["payload"] for item in events
        if item.get("event_type") == event_type and isinstance(item.get("payload"), dict)
    ]


def _planner_error_category(item: dict[str, Any]) -> str:
    """Classify explicit planner error records without exposing raw error text."""
    summary = item.get("summary")
    value = summary.lower()[:2000] if isinstance(summary, str) else ""
    if re.search(r"timeout|timed out|deadline exceeded", value):
        return "timeout"
    if re.search(r"provider|model|llm|upstream|rate limit|\b429\b|\b5\d\d\b", value):
        return "provider_or_model"
    if re.search(r"empty context|empty task goal|no goals|without usable planning context", value):
        return "empty_context"
    if re.search(r"database|storage|persist|commit|postgres|sqlite", value):
        return "persistence"
    if re.search(r"blocked|denied|scope|permission|unauthorized|invalid|refus", value):
        return "policy_or_validation"
    return "unknown"


def _tool_metrics(activity: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]]:
    calls: dict[tuple[str, str], dict[str, Any]] = {}
    results: dict[tuple[str, str], dict[str, Any]] = {}
    duplicate_calls = 0
    duplicate_results = 0
    for item in activity:
        kind = item.get("kind")
        call_id = item.get("tool_use_id")
        worker = item.get("worker")
        if kind not in {"tool_use", "tool_result"} or not isinstance(call_id, str) or not call_id:
            continue
        if not isinstance(worker, str):
            continue
        key = (worker, call_id)
        target = calls if kind == "tool_use" else results
        if key in target:
            if kind == "tool_use":
                duplicate_calls += 1
            else:
                duplicate_results += 1
            continue
        target[key] = item

    by_tool: dict[str, Counter[str]] = defaultdict(Counter)
    paired = 0
    failed = 0
    unpaired = 0
    mismatched = 0
    for key, call in calls.items():
        result = results.get(key)
        tool = call.get("tool")
        if not isinstance(tool, str) or not tool.strip():
            tool = "unknown"
        stats = by_tool[tool]
        stats["calls"] += 1
        if result is None:
            unpaired += 1
            stats["unpaired"] += 1
            continue
        result_tool = result.get("tool")
        if isinstance(result_tool, str) and result_tool and result_tool != tool:
            mismatched += 1
            stats["mismatched"] += 1
            continue
        paired += 1
        stats["paired"] += 1
        if result.get("is_error") is True:
            failed += 1
            stats["failed"] += 1
        elif result.get("is_error") is False:
            stats["succeeded"] += 1
        else:
            stats["unknown_result"] += 1

    orphan_results = len(set(results) - set(calls))
    per_tool: dict[str, dict[str, Any]] = {}
    for tool, stats in sorted(by_tool.items()):
        denominator = stats["paired"] - stats["unknown_result"]
        per_tool[tool] = {
            **dict(stats),
            "success_rate": round(stats["succeeded"] / denominator, 4) if denominator else None,
            "failure_rate": round(stats["failed"] / denominator, 4) if denominator else None,
            "interpretation": "handler-level result only; not proof the tool output was useful",
        }
    summary = {
        "calls": len(calls),
        "paired_results": paired,
        "successful_results": paired - failed - sum(v["unknown_result"] for v in by_tool.values()),
        "failed_results": failed,
        "unpaired_calls": unpaired,
        "orphan_results": orphan_results,
        "mismatched_pairs": mismatched,
        "duplicate_call_ids": duplicate_calls,
        "duplicate_result_ids": duplicate_results,
    }
    return summary, per_tool


def _review_metrics(proposals: list[dict[str, Any]]) -> dict[str, Any]:
    statuses: Counter[str] = Counter()
    events: Counter[str] = Counter()
    for proposal in proposals:
        status = proposal.get("status")
        if status in REVIEW_STATES:
            statuses[status] += 1
        for event in proposal.get("events", []):
            if isinstance(event, dict) and isinstance(event.get("event_type"), str):
                events[event["event_type"]] += 1
    return {
        "proposal_count": sum(statuses.values()),
        "statuses": dict(statuses),
        "local_approved": events["local_approved"],
        "local_rejected": events["local_rejected"],
        "remote_approved": statuses["approved_in_artex"],
        "remote_rejected": statuses["rejected_in_artex"],
        "pending_remote_review": statuses["delivered_pending_review"] + statuses["remote_review_unknown"],
        "event_counts": dict(events),
        "interpretation": "recorded proposal-review lifecycle; not a review of every task finding",
    }


def _mythic_finding_review_metrics(reviews: list[dict[str, Any]]) -> dict[str, Any]:
    review_statuses = Counter(
        item.get("review_status") for item in reviews
        if isinstance(item.get("review_status"), str)
    )
    verification_statuses = Counter(
        item.get("verification_status") for item in reviews
        if isinstance(item.get("verification_status"), str)
    )
    return {
        "review_events": len(reviews),
        "review_statuses": dict(review_statuses),
        "verification_statuses": dict(verification_statuses),
        "accepted": review_statuses["accepted"],
        "rejected": review_statuses["rejected"],
        "needs_investigation": review_statuses["needs_investigation"],
        "reproduced": verification_statuses["reproduced"],
        "not_reproducible": verification_statuses["not_reproducible"],
        "fixed": verification_statuses["fixed"],
        "interpretation": "MYTHIC human decisions recorded through the review CLI; not inferred from ARTEX source status",
    }


def build_task_evaluation_report(
    ledger: EvidenceLedger,
    *,
    max_tasks: int = 2000,
    max_activity_events: int = 500_000,
    max_events_per_task: int = 50_000,
) -> dict[str, Any]:
    """Build deterministic task, planner, tool, quality and review metrics."""
    inputs = ledger.task_evaluation_inputs(
        max_tasks=max_tasks,
        max_activity_events=max_activity_events,
        max_events_per_task=max_events_per_task,
    )
    exclusions: Counter[str] = Counter()
    task_reports: list[dict[str, Any]] = []
    aggregate_tools: dict[str, Counter[str]] = defaultdict(Counter)
    planner_totals: Counter[str] = Counter()
    planner_error_categories: Counter[str] = Counter()
    review_totals: Counter[str] = Counter()
    mythic_review_totals: Counter[str] = Counter()
    outcome_totals: Counter[str] = Counter()
    quality_totals: Counter[str] = Counter()
    learning_candidates: list[dict[str, Any]] = []

    for task_id, record in sorted(inputs["tasks"].items(), key=lambda item: int(item[0])):
        task = record.get("task")
        outcome = record.get("outcome")
        completeness = record.get("completeness")
        events = record.get("events", [])
        if not isinstance(task, dict) or not isinstance(outcome, dict) or not isinstance(completeness, dict):
            exclusions["missing_task_outcome_or_completeness"] += 1
            continue
        status = outcome.get("status")
        if status not in TERMINAL_STATES or task.get("status") != status:
            exclusions["non_terminal_or_inconsistent_task"] += 1
            continue
        activity_meta = completeness.get("activity")
        if (
            not isinstance(activity_meta, dict)
            or activity_meta.get("may_have_more") is not False
            or type(activity_meta.get("cursor")) is not int
            or type(record.get("activity_cursor")) is not int
            or activity_meta["cursor"] != record["activity_cursor"]
            or type(activity_meta.get("limit")) is not int
            or type(record.get("last_activity_page_count")) is not int
            or record["last_activity_page_count"] >= activity_meta["limit"]
        ):
            exclusions["incomplete_activity_stream"] += 1
            continue
        if not isinstance(events, list):
            exclusions["malformed_task_events"] += 1
            continue

        activity = _payload(events, "worker_activity")
        tool_summary, tool_details = _tool_metrics(activity)
        planner_results = [
            item for item in activity
            if item.get("worker") == "planner" and item.get("kind") == "result"
        ]
        planner_error_items = [item for item in planner_results if item.get("is_error") is True]
        planner_errors = len(planner_error_items)
        task_planner_categories = Counter(_planner_error_category(item) for item in planner_error_items)
        planning_state = task.get("planning") if isinstance(task.get("planning"), dict) else {}
        planning_failures = _count(planning_state.get("failures"))
        intents = _payload(events, "worker_intent")
        intent_states = Counter(
            item.get("state") for item in intents if isinstance(item.get("state"), str)
        )
        findings = _payload(events, "finding")
        retests = _payload(events, "retest")
        egress = _payload(events, "egress_event")
        feedback = _review_metrics(record.get("feedback_proposals", []))
        mythic_reviews = _mythic_finding_review_metrics(record.get("mythic_finding_reviews", []))
        source_finding_dispositions = Counter(
            item.get("status") for item in findings if isinstance(item.get("status"), str)
        )
        source_finding_verification = Counter(
            item.get("verification_status")
            for item in findings if isinstance(item.get("verification_status"), str)
        )

        finding_metrics = outcome.get("findings") if isinstance(outcome.get("findings"), dict) else {}
        retest_metrics = outcome.get("retests") if isinstance(outcome.get("retests"), dict) else {}
        token_metrics = outcome.get("tokens") if isinstance(outcome.get("tokens"), dict) else {}
        numeric = {
            "wall_seconds": _count(outcome.get("wall_seconds")),
            "tool_calls_reported": _count(outcome.get("tool_calls")),
            "skill_misses": _count(outcome.get("skill_misses")),
            "input_tokens": _count(token_metrics.get("input_tokens")),
            "output_tokens": _count(token_metrics.get("output_tokens")),
            "findings_total": _count(finding_metrics.get("total")),
            "findings_confirmed": _count(finding_metrics.get("confirmed")),
            "findings_open": _count(finding_metrics.get("open")),
            "false_positives": _count(finding_metrics.get("false_positive")),
            "duplicates": _count(finding_metrics.get("duplicate")),
            "retests_reproduced": _count(retest_metrics.get("reproduced")),
            "retests_fixed": _count(retest_metrics.get("fixed")),
            "retests_inconclusive": _count(retest_metrics.get("inconclusive")),
        }
        fixed_denominator = (numeric["retests_fixed"] or 0) + (numeric["retests_reproduced"] or 0)
        finding_total = numeric["findings_total"]
        tool_attempts = tool_summary["paired_results"] - sum(
            metrics.get("unknown_result", 0) for metrics in tool_details.values()
        )
        task_report = {
            "task_id": task_id,
            "status": status,
            "evidence_event_ids": {
                key: record.get(key + "_event_id")
                for key in ("task", "outcome", "completeness")
            },
            "planner": {
                "rounds_observed": len(planner_results),
                "error_rounds": planner_errors,
                "error_rate": round(planner_errors / len(planner_results), 4) if planner_results else None,
                "latest_recovery_state": planning_state.get("state"),
                "consecutive_failures_snapshot": planning_failures,
                "error_categories": dict(task_planner_categories),
                "intent_states": dict(intent_states),
            },
            "tools": {"summary": tool_summary, "by_tool": tool_details},
            "quality_vector": {
                **numeric,
                "finding_confirmation_rate": (
                    round((numeric["findings_confirmed"] or 0) / finding_total, 4)
                    if finding_total else None
                ),
                "retest_fixed_rate": (
                    round((numeric["retests_fixed"] or 0) / fixed_denominator, 4)
                    if fixed_denominator else None
                ),
                "tool_result_success_rate": (
                    round(tool_summary["successful_results"] / tool_attempts, 4)
                    if tool_attempts else None
                ),
                "egress_denials_observed": sum(
                    1 for item in egress
                    if str(item.get("action", item.get("decision", ""))).lower() in {"blocked", "deny", "denied"}
                ),
                "finding_records_observed": len(findings),
                "completed_retests_observed": len(retests),
            },
            "review": feedback,
            "mythic_finding_reviews": mythic_reviews,
            "source_finding_review_snapshot": {
                "finding_records": len(findings),
                "dispositions": dict(source_finding_dispositions),
                "verification_statuses": dict(source_finding_verification),
                "trust": "ARTEX-reported status only; not MYTHIC independent verification",
            },
            "data_quality": {
                "activity_cursor": activity_meta["cursor"],
                "activity_page_complete_at_capture": True,
                "source_event_count": len(events),
                "activity_event_count": len(activity),
                "source_trust": "ARTEX-reported; not independently verified by this evaluator",
            },
        }
        task_reports.append(task_report)
        outcome_totals[status] += 1
        planner_totals["rounds"] += len(planner_results)
        planner_totals["errors"] += planner_errors
        planner_totals["tasks_with_errors"] += int(planner_errors > 0)
        planner_error_categories.update(task_planner_categories)
        for tool, metrics in tool_details.items():
            for key in ("calls", "paired", "succeeded", "failed", "unpaired", "unknown_result", "mismatched"):
                aggregate_tools[tool][key] += metrics.get(key, 0)
        review_totals["proposals"] += feedback["proposal_count"]
        review_totals["local_approved"] += feedback["local_approved"]
        review_totals["local_rejected"] += feedback["local_rejected"]
        review_totals["remote_approved"] += feedback["remote_approved"]
        review_totals["remote_rejected"] += feedback["remote_rejected"]
        review_totals["tasks_with_local_rejection"] += int(feedback["local_rejected"] > 0)
        review_totals["tasks_with_remote_rejection"] += int(feedback["remote_rejected"] > 0)
        mythic_review_totals["review_events"] += mythic_reviews["review_events"]
        for key in ("accepted", "rejected", "needs_investigation", "reproduced", "not_reproducible", "fixed"):
            mythic_review_totals[key] += mythic_reviews[key]
        for key in ("findings_confirmed", "false_positives", "retests_fixed", "retests_reproduced", "skill_misses"):
            if numeric[key] is not None:
                quality_totals[key] += numeric[key]

        if planner_errors >= 3:
            learning_candidates.append({
                "category": "planner_reliability",
                "task_id": task_id,
                "signal": "repeated_planner_error_rounds",
                "observed_count": planner_errors,
                "error_categories": dict(task_planner_categories),
                "evidence_event_ids": [
                    item["event_id"] for item in events
                    if item.get("event_type") == "worker_activity"
                    and item.get("payload", {}).get("worker") == "planner"
                    and item.get("payload", {}).get("kind") == "result"
                    and item.get("payload", {}).get("is_error") is True
                ][:20],
                "action": "review planner error classification and recovery path; no automatic prompt or policy change",
            })

    tool_report: dict[str, dict[str, Any]] = {}
    for tool, counts in sorted(aggregate_tools.items()):
        denominator = counts["paired"] - counts["unknown_result"]
        tool_report[tool] = {
            **dict(counts),
            "success_rate": round(counts["succeeded"] / denominator, 4) if denominator else None,
            "failure_rate": round(counts["failed"] / denominator, 4) if denominator else None,
        }
        if denominator >= 5 and counts["failed"] / denominator >= 0.4:
            learning_candidates.append({
                "category": "tool_reliability",
                "tool": tool,
                "signal": "elevated_handler_error_rate",
                "attempts": denominator,
                "failures": counts["failed"],
                "failure_rate": round(counts["failed"] / denominator, 4),
                "action": "inspect tool error classes and environment dependencies before changing tool selection",
            })

    if review_totals["tasks_with_remote_rejection"] >= 2 or review_totals["tasks_with_local_rejection"] >= 2:
        learning_candidates.append({
            "category": "feedback_quality",
            "signal": "review_rejections_across_multiple_tasks",
            "tasks_with_local_rejection": review_totals["tasks_with_local_rejection"],
            "tasks_with_remote_rejection": review_totals["tasks_with_remote_rejection"],
            "action": "review evidence selection and recommendation quality before preparing further feedback proposals",
        })

    evaluated = len(task_reports)
    completed = outcome_totals["done"]
    return {
        "schema_version": 1,
        "status": "evaluation_data_available" if evaluated else "insufficient_data",
        "source": inputs["source"],
        "input_sha256": inputs["input_sha256"],
        "source_event_count": inputs["source_event_count"],
        "tasks_discovered": inputs["task_count"],
        "tasks_evaluated": evaluated,
        "tasks_excluded": dict(exclusions),
        "task_completion": {
            "terminal_tasks": evaluated,
            "done": completed,
            "failed": outcome_totals["failed"],
            "timeout": outcome_totals["timeout"],
            "done_rate": round(completed / evaluated, 4) if evaluated else None,
        },
        "planner_reliability": {
            "rounds_observed": planner_totals["rounds"],
            "error_rounds": planner_totals["errors"],
            "error_rate": round(planner_totals["errors"] / planner_totals["rounds"], 4)
            if planner_totals["rounds"] else None,
            "tasks_with_errors": planner_totals["tasks_with_errors"],
            "error_categories": dict(planner_error_categories),
        },
        "tool_reliability": {
            "by_tool": tool_report,
            "interpretation": "paired tool_result is_error is a handler-level outcome, not a measure of usefulness or contribution to task success",
        },
        "quality_totals": dict(quality_totals),
        "review_outcomes": dict(review_totals),
        "mythic_finding_review_outcomes": {
            **dict(mythic_review_totals),
            "unlinked_review_events": inputs["unlinked_finding_review_count"],
            "not_yet_matched_to_imported_task": inputs["unmatched_finding_review_count"],
            "interpretation": "only review events written by the current MYTHIC review CLI are included; older JSON-only review history is not backfilled or guessed",
        },
        "task_reports": task_reports,
        "learning_candidates": learning_candidates,
        "learning_policy": {
            "automatic_adoption": False,
            "automatic_prompt_changes": False,
            "automatic_policy_changes": False,
            "requires_human_review": True,
            "principle": "measure first; preserve source provenance; validate candidate improvements on later comparable tasks",
        },
        "limitations": [
            "ARTEX task status, findings, retests and worker activity are external source claims, not independent MYTHIC verification.",
            "A successful tool result means the handler returned without an error flag; it does not prove the result was correct or useful.",
            "Planner errors are counted from explicit planner result events; silent reasoning defects cannot be inferred from activity telemetry.",
            "MYTHIC finding-review metrics include events recorded by the current review CLI; older JSON-only review history is not backfilled, and reviews without a linked ARTEX task are reported separately.",
            "This report is descriptive and does not infer causality, model comprehension, or general capability from task completion alone.",
        ],
    }
