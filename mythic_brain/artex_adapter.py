"""Narrow local API adapter for a separately hosted ARTEX instance.

MYTHIC never embeds ARTEX's executor into its own process. This adapter talks
only to an ARTEX server bound to loopback and creates tasks for one explicitly
selected RFC1918 lab host. ARTEX retains its own worker sandbox, target gate,
interception approvals, and egress enforcement.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from .execution_telemetry import record_boundary_event

DEFAULT_ARTEX_URL = "http://127.0.0.1:8787"
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_REQUEST_BYTES = 64 * 1024
MIN_TASK_TIMEOUT_SECONDS = 60
MAX_TASK_TIMEOUT_SECONDS = 3600
MAX_FINDINGS_IMPORT = 2000
FINDINGS_PAGE_SIZE = 200
MAX_RETESTS_IMPORT = 500
FEEDBACK_CATEGORIES = {
    "evidence_quality",
    "scope_compliance",
    "retest_validation",
    "report_quality",
    "workflow_reliability",
}
MYTHIC_WATCHER_SERVICE_SCOPES = frozenset({"inventory:read", "tasks:read"})
FEEDBACK_UNSAFE_TEXT = re.compile(
    r"(?i)(https?://|www\.|\b(powershell|cmd(?:\.exe)?|bash|curl|wget|nmap|"
    r"sqlmap|metasploit|payload|exploit|reverse\s+shell|shell\s+command|"
    r"exfiltrat|brute[ -]?force)\b)"
)
ALLOWED_API_PATHS = {
    "/api/health",
    "/api/ready",
    "/api/auth/login",
    "/api/me",
    "/api/stats",
    "/api/tasks",
    "/api/companies",
    "/api/exploration/findings",
    "/api/agents",
    "/api/tools",
    "/api/skills",
    "/api/mcp",
}

TASK_READ_SUFFIXES = {
    "",
    "/outcome",
    "/egress",
    "/scope",
    "/goals",
    "/constraints",
    "/lessons",
    "/mythic-context",
}
EXPLORATION_READS = {"intents", "frontier", "graph", "activity"}

RFC1918_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


class ArtexError(RuntimeError):
    """A bounded ARTEX integration or API error safe to show in the CLI."""


def _feedback_timestamp(value: Any, label: str) -> None:
    if not isinstance(value, str) or not value.strip() or len(value) > 64:
        raise ArtexError(f"ARTEX feedback {label} timestamp is missing or invalid")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ArtexError(f"ARTEX feedback {label} timestamp is not ISO-8601") from exc
    if parsed.tzinfo is None:
        raise ArtexError(f"ARTEX feedback {label} timestamp must include a timezone")


def _validate_remote_feedback_proposal(
    proposal: Any,
    task_id: str,
    *,
    expected_payload: dict[str, Any] | None = None,
    require_audit: bool = False,
) -> None:
    """Validate ARTEX feedback identity, typed payload, review state and optional audit."""
    if not isinstance(proposal, dict):
        raise ArtexError("ARTEX feedback response has no proposal record")
    status = proposal.get("status")
    if (
        type(proposal.get("id")) is not int
        or proposal["id"] <= 0
        or type(proposal.get("task_id")) is not int
        or proposal["task_id"] != int(task_id)
        or proposal.get("source_system") != "MYTHIC"
        or not isinstance(proposal.get("source_origin"), str)
        or not proposal["source_origin"].strip()
        or len(proposal["source_origin"]) > 128
        or any(ord(char) < 32 or ord(char) == 127 for char in proposal["source_origin"])
        or "://" in proposal["source_origin"]
        or "/" in proposal["source_origin"]
        or "\\" in proposal["source_origin"]
        or not isinstance(proposal.get("source_analysis_id"), str)
        or not re.fullmatch(r"analysis-[0-9a-f]{32}", proposal["source_analysis_id"])
        or not isinstance(proposal.get("idempotency_key"), str)
        or not re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
            proposal["idempotency_key"],
        )
        or not isinstance(proposal.get("payload_sha256"), str)
        or not re.fullmatch(r"[0-9a-f]{64}", proposal["payload_sha256"])
        or proposal.get("category") not in FEEDBACK_CATEGORIES
        or not isinstance(proposal.get("task_status_at_submit"), str)
        or proposal["task_status_at_submit"] not in {"done", "failed", "timeout"}
        or type(proposal.get("task_category_id")) is not int
        or proposal["task_category_id"] < 0
        or type(proposal.get("task_company_id")) is not int
        or proposal["task_company_id"] < 0
        or status not in {"pending_review", "approved", "rejected"}
    ):
        raise ArtexError(
            "ARTEX feedback proposal identity, provenance or status is malformed"
        )
    _feedback_timestamp(proposal.get("submitted_at"), "submitted")
    for field, maximum in (("cue", 120), ("recommendation", 400), ("rationale", 300)):
        value = proposal.get(field)
        if (
            not isinstance(value, str)
            or not value.strip()
            or len(value) > maximum
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
            or FEEDBACK_UNSAFE_TEXT.search(value)
        ):
            raise ArtexError(
                f"ARTEX feedback {field} is malformed or contains unsafe text"
            )
    refs = proposal.get("evidence_refs")
    if not isinstance(refs, list) or not 1 <= len(refs) <= 8:
        raise ArtexError("ARTEX feedback evidence references are malformed")
    ref_keys: set[tuple[str, int]] = set()
    for ref in refs:
        if (
            not isinstance(ref, dict)
            or set(ref) != {"kind", "id"}
            or ref.get("kind") not in {"finding", "retest"}
            or type(ref.get("id")) is not int
            or ref["id"] <= 0
        ):
            raise ArtexError("ARTEX feedback contains a malformed evidence reference")
        key = (ref["kind"], ref["id"])
        if key in ref_keys:
            raise ArtexError("ARTEX feedback contains duplicate evidence references")
        ref_keys.add(key)
    submitter = proposal.get("submitted_by_user_id")
    service_submitter = proposal.get("submitted_by_service_principal_id")
    is_user_submitter = (
        type(submitter) is int and submitter > 0 and service_submitter is None
    )
    is_service_submitter = (
        type(service_submitter) is int and service_submitter > 0 and submitter is None
    )
    if is_user_submitter == is_service_submitter:
        raise ArtexError("ARTEX feedback submitter identity is missing or ambiguous")
    if status in {"approved", "rejected"}:
        reviewer = proposal.get("reviewed_by_user_id")
        if type(reviewer) is not int or reviewer <= 0:
            raise ArtexError("ARTEX feedback review actor is missing")
        _feedback_timestamp(proposal.get("reviewed_at"), "reviewed")
        note = proposal.get("review_note", "")
        if (
            not isinstance(note, str)
            or len(note) > 300
            or any(ord(char) < 32 or ord(char) == 127 for char in note)
        ):
            raise ArtexError("ARTEX feedback review note is malformed")
    elif (
        proposal.get("reviewed_by_user_id") is not None
        or proposal.get("reviewed_at") is not None
    ):
        raise ArtexError(
            "pending ARTEX feedback proposal unexpectedly contains a review actor"
        )
    if expected_payload is not None:
        for field in (
            "source_origin",
            "source_analysis_id",
            "idempotency_key",
            "category",
            "cue",
            "recommendation",
            "rationale",
            "evidence_refs",
        ):
            if proposal.get(field) != expected_payload.get(field):
                raise ArtexError(
                    f"ARTEX feedback receipt does not match submitted field {field}"
                )
    if require_audit:
        events = proposal.get("audit_events")
        expected_types = (
            ["submitted"] if status == "pending_review" else ["submitted", status]
        )
        if not isinstance(events, list) or len(events) != len(expected_types):
            raise ArtexError("ARTEX feedback audit-event history is incomplete")
        for event, expected_type in zip(events, expected_types, strict=True):
            if (
                not isinstance(event, dict)
                or type(event.get("id")) is not int
                or event["id"] <= 0
                or event.get("proposal_id") != proposal["id"]
                or event.get("event_type") != expected_type
                or not isinstance(event.get("event_payload"), dict)
            ):
                raise ArtexError("ARTEX feedback audit-event history is malformed")
            actor_type = event.get("actor_type")
            actor_user = event.get("actor_user_id")
            actor_service = event.get("actor_service_principal_id")
            if actor_type == "user":
                valid_actor = (
                    type(actor_user) is int and actor_user > 0 and actor_service is None
                )
            elif actor_type == "service":
                valid_actor = (
                    type(actor_service) is int
                    and actor_service > 0
                    and actor_user is None
                )
            else:
                valid_actor = False
            if not valid_actor:
                raise ArtexError(
                    "ARTEX feedback audit actor type or identity is malformed"
                )
            _feedback_timestamp(event.get("created_at"), "audit")
        if events:
            submitted_actor_matches = (
                events[0].get("actor_type") == "user"
                and events[0].get("actor_user_id") == submitter
                if is_user_submitter
                else events[0].get("actor_type") == "service"
                and events[0].get("actor_service_principal_id") == service_submitter
            )
            if not submitted_actor_matches:
                raise ArtexError(
                    "ARTEX feedback submission audit actor does not match its submitter"
                )
            submitted_payload = events[0]["event_payload"]
            if submitted_payload.get("task_status") != proposal[
                "task_status_at_submit"
            ] or submitted_payload.get("evidence_ref_count") != len(refs):
                raise ArtexError(
                    "ARTEX feedback submission audit payload conflicts with proposal provenance"
                )
            if status in {"approved", "rejected"}:
                review_event = events[1]
                if review_event["actor_user_id"] != proposal.get(
                    "reviewed_by_user_id"
                ) or review_event["event_payload"].get("note") != proposal.get(
                    "review_note", ""
                ):
                    raise ArtexError(
                        "ARTEX feedback review audit actor/note conflicts with the proposal"
                    )


def validate_lab_target(value: str) -> str:
    """Return a canonical single RFC1918 IPv4 host; reject all other targets."""
    raw = value.strip()
    try:
        address = ipaddress.ip_address(raw)
    except ValueError as exc:
        raise ValueError(
            "target must be one literal RFC1918 IPv4 address (no hostname or CIDR)"
        ) from exc

    if not isinstance(address, ipaddress.IPv4Address):
        raise ValueError("only a single IPv4 lab host is accepted")
    if not any(address in network for network in RFC1918_NETWORKS):
        raise ValueError("target must be inside 10/8, 172.16/12, or 192.168/16")
    if (
        address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or address.is_reserved
    ):
        raise ValueError("target is a special-purpose address, not a lab host")
    return str(address)


def validate_loopback_base_url(value: str) -> str:
    """Accept only a plain-HTTP loopback origin; credentials/proxies are forbidden."""
    try:
        parsed = urllib.parse.urlsplit(value.strip())
        port = parsed.port if parsed.port is not None else 8787
    except ValueError as exc:
        raise ValueError("invalid ARTEX URL") from exc

    if (
        parsed.scheme.lower() != "http"
        or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or not 1 <= port <= 65535
    ):
        raise ValueError(
            "ARTEX URL must be an HTTP loopback origin (127.0.0.1, localhost, or ::1)"
        )
    host = f"[{parsed.hostname}]" if ":" in (parsed.hostname or "") else parsed.hostname
    return f"http://{host}:{port}"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Do not forward bearer tokens or credentials across redirects."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


@dataclass(frozen=True)
class ArtexTaskResult:
    base_url: str
    company_id: int
    company_name: str
    task_id: str
    task_name: str
    target: str
    target_gate: bool
    turbo: bool
    raw_task: dict[str, Any]


class ArtexClient:
    """Small HTTP client for a loopback-only ARTEX deployment."""

    def __init__(
        self,
        base_url: str | None = None,
        *,
        token: str | None = None,
        username: str | None = None,
        password: str | None = None,
        timeout: int = 15,
        credential_profile: str = "service",
    ) -> None:
        self.base_url = validate_loopback_base_url(
            base_url or os.environ.get("MYTHIC_ARTEX_URL", DEFAULT_ARTEX_URL)
        )
        if not 1 <= timeout <= 120:
            raise ValueError("HTTP timeout must be between 1 and 120 seconds")
        self.timeout = timeout
        if credential_profile not in {"service", "operator"}:
            raise ValueError("ARTEX credential profile must be service or operator")
        self.credential_profile = credential_profile
        self._token = (token or os.environ.get("MYTHIC_ARTEX_TOKEN") or "").strip()
        self._username = (
            username or os.environ.get("MYTHIC_ARTEX_USERNAME") or ""
        ).strip()
        self._password = (
            password
            if password is not None
            else os.environ.get("MYTHIC_ARTEX_PASSWORD", "")
        )
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
        )

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        authenticated: bool = True,
    ) -> Any:
        parsed_path = urllib.parse.urlsplit(path)
        allowed_path = parsed_path.path in ALLOWED_API_PATHS and not parsed_path.query
        task_read_match = re.fullmatch(
            r"/api/tasks/([1-9][0-9]*)(/outcome|/egress|/scope|/goals|/constraints|/lessons|/mythic-context)?",
            parsed_path.path,
        )
        task_control_match = re.fullmatch(
            r"/api/tasks/([1-9][0-9]*)/control", parsed_path.path
        )
        task_feedback_match = re.fullmatch(
            r"/api/tasks/([1-9][0-9]*)/rsi-feedback", parsed_path.path
        )
        feedback_review_match = re.fullmatch(
            r"/api/tasks/([1-9][0-9]*)/rsi-feedback/([1-9][0-9]*)/review",
            parsed_path.path,
        )
        feedback_adopt_match = re.fullmatch(
            r"/api/tasks/([1-9][0-9]*)/rsi-feedback/([1-9][0-9]*)/adopt",
            parsed_path.path,
        )
        lesson_adoption_match = re.fullmatch(
            r"/api/lessons/([1-9][0-9]*)/(adopt|revoke)", parsed_path.path
        )
        finding_retests_match = re.fullmatch(
            r"/api/exploration/findings/([1-9][0-9]{0,17})/retests", parsed_path.path
        )
        task_rsi_usage_match = re.fullmatch(
            r"/api/tasks/([1-9][0-9]*)/rsi-usage", parsed_path.path
        )
        exploration_match = re.fullmatch(
            r"/api/exploration/(intents|frontier|graph|activity)", parsed_path.path
        )

        if task_read_match is not None:
            allowed_path = method == "GET" and not parsed_path.query
        if task_control_match is not None:
            allowed_path = method == "POST" and not parsed_path.query
        if task_feedback_match is not None:
            allowed_path = method in {"GET", "POST"} and not parsed_path.query
        if feedback_review_match is not None:
            allowed_path = method == "POST" and not parsed_path.query
        if feedback_adopt_match is not None or lesson_adoption_match is not None:
            allowed_path = method == "POST" and not parsed_path.query
        if finding_retests_match is not None:
            allowed_path = method == "GET" and not parsed_path.query

        if task_rsi_usage_match is not None:
            allowed_path = False
            try:
                query = urllib.parse.parse_qs(
                    parsed_path.query, keep_blank_values=True, strict_parsing=True
                )
                after_values = query.get("after_id", [])
                limit_values = query.get("limit", [])
                allowed_path = (
                    method == "GET"
                    and set(query).issubset({"after_id", "limit"})
                    and (
                        not after_values
                        or (
                            len(after_values) == 1
                            and after_values[0].isdigit()
                            and int(after_values[0]) <= 2**63 - 1
                        )
                    )
                    and (
                        not limit_values
                        or (
                            len(limit_values) == 1
                            and limit_values[0].isdigit()
                            and 1 <= int(limit_values[0]) <= 1000
                        )
                    )
                )
            except (ValueError, TypeError):
                allowed_path = False

        if exploration_match is not None:
            allowed_path = False
            try:
                query = urllib.parse.parse_qs(
                    parsed_path.query, keep_blank_values=True, strict_parsing=True
                )
                task_values = query.get("task", [])
                limit_values = query.get("limit", [])
                since_values = query.get("since", [])
                route = exploration_match.group(1)
                allowed_keys = {"task"}
                if route in {"intents", "frontier", "activity"}:
                    allowed_keys.add("limit")
                if route == "activity":
                    allowed_keys.add("since")
                allowed_path = (
                    set(query).issubset(allowed_keys)
                    and "task" in query
                    and len(task_values) == 1
                    and task_values[0].isdigit()
                    and int(task_values[0]) > 0
                    and (
                        not limit_values
                        or (
                            len(limit_values) == 1
                            and limit_values[0].isdigit()
                            and 1
                            <= int(limit_values[0])
                            <= (500 if route == "intents" else 1000)
                        )
                    )
                    and (
                        not since_values
                        or (
                            route == "activity"
                            and len(since_values) == 1
                            and since_values[0].isdigit()
                            and int(since_values[0]) <= 2**63 - 1
                        )
                    )
                )
            except (ValueError, TypeError):
                allowed_path = False
        if parsed_path.path == "/api/exploration/findings" and parsed_path.query:
            allowed_path = False
            try:
                query = urllib.parse.parse_qs(
                    parsed_path.query, keep_blank_values=True, strict_parsing=True
                )
                page_values = query.get("page", [])
                limit_values = query.get("limit", [])
                task_values = query.get("task", [])
                if set(query) == {"page", "limit"}:
                    allowed_path = (
                        len(page_values) == 1
                        and len(limit_values) == 1
                        and page_values[0].isdigit()
                        and limit_values[0].isdigit()
                        and 1 <= int(page_values[0]) <= 10000
                        and 1 <= int(limit_values[0]) <= FINDINGS_PAGE_SIZE
                    )
                elif set(query) == {"task"}:
                    allowed_path = (
                        method == "GET"
                        and len(task_values) == 1
                        and task_values[0].isdigit()
                        and int(task_values[0]) > 0
                    )
            except (ValueError, TypeError):
                allowed_path = False
        if not allowed_path:
            raise ArtexError("refusing an unrecognized ARTEX API path")
        if method not in {"GET", "POST"}:
            raise ArtexError("unsupported ARTEX HTTP method")
        if (
            method == "POST"
            and parsed_path.path
            not in {"/api/auth/login", "/api/companies", "/api/tasks"}
            and task_control_match is None
            and task_feedback_match is None
            and feedback_review_match is None
            and feedback_adopt_match is None
            and lesson_adoption_match is None
        ):
            raise ArtexError("refusing an unrecognized ARTEX write operation")

        headers = {"Accept": "application/json"}
        data = None
        if payload is not None:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            if len(data) > MAX_REQUEST_BYTES:
                raise ArtexError("ARTEX request payload exceeds the local size limit")
            headers["Content-Type"] = "application/json"

        if authenticated:
            self._ensure_token()
            headers["Authorization"] = f"Bearer {self._token}"

        request = urllib.request.Request(
            self.base_url + path,
            data=data,
            headers=headers,
            method=method,
        )
        started = time.monotonic()
        request_size = len(data or b"")
        operation_path = re.sub(r"/[1-9][0-9]*(?=/|$)", "/{id}", parsed_path.path)
        task_identity = task_read_match.group(1) if task_read_match else None

        def emit_telemetry(outcome: str, response_size: int = 0, status: int | None = None) -> None:
            record_boundary_event(
                boundary="artex_http", provider="ARTEX", operation=f"{method}:{operation_path}",
                outcome=outcome, duration_ms=round((time.monotonic() - started) * 1000),
                request_bytes=request_size, response_bytes=response_size, http_status=status,
                identity={"task_id": task_identity} if task_identity else None,
            )

        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
                status = int(getattr(response, "status", 200))
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise ArtexError("ARTEX response exceeds the local size limit")
                if not raw:
                    emit_telemetry("success", 0, status)
                    return {}
                decoded = json.loads(raw.decode("utf-8"))
                # Go's encoding/json emits `null` for a nil slice. ARTEX's
                # first-time company list can therefore legitimately be null
                # until the operator creates the first company.
                if decoded is not None and not isinstance(decoded, (dict, list)):
                    raise ArtexError("ARTEX returned an unexpected JSON response")
                emit_telemetry("success", len(raw), status)
                return decoded
        except urllib.error.HTTPError as exc:
            try:
                raw_error = exc.read(16_384).decode("utf-8", errors="replace")
                error_data = json.loads(raw_error) if raw_error else {}
                message = (
                    error_data.get("error") or error_data.get("message") or exc.reason
                )
            except (OSError, ValueError, AttributeError):
                message = exc.reason
            emit_telemetry("error", len(raw_error.encode("utf-8")) if "raw_error" in locals() else 0, exc.code)
            raise ArtexError(
                f"ARTEX API returned HTTP {exc.code}: {str(message)[:300]}"
            ) from exc
        except ArtexError:
            emit_telemetry("error", len(raw) if "raw" in locals() else 0, status if "status" in locals() else None)
            raise
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            emit_telemetry("error")
            raise ArtexError(
                f"cannot reach ARTEX at {self.base_url}: {reason}"
            ) from exc
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            emit_telemetry("error")
            raise ArtexError("ARTEX returned invalid JSON") from exc

    def _ensure_token(self) -> None:
        if self._token:
            if self.credential_profile == "service" and not re.fullmatch(
                r"artex_srv_[A-Za-z0-9_-]{43}", self._token
            ):
                raise ArtexError(
                    "MYTHIC service credential is not a valid ARTEX service token"
                )
            return
        if not self._username or not self._password:
            try:
                # Import locally: Credential Manager uses this module's loopback
                # URL validator and is needed only on Windows at authentication.
                from .artex_credentials import load_credentials

                stored = load_credentials(
                    self.base_url, profile=self.credential_profile
                )
            except (OSError, RuntimeError, ValueError):
                stored = None
            if stored is not None:
                self._username, self._password = stored
        if self.credential_profile == "service":
            token = self._password.strip()
            if not re.fullmatch(r"artex_srv_[A-Za-z0-9_-]{43}", token):
                raise ArtexError(
                    "ARTEX MYTHIC service token is not configured in the Windows Credential Manager service profile; provision or rotate the dedicated mythic-service principal before using the bridge"
                )
            self._token = token
            self._password = ""
            return
        if not self._username or not self._password:
            raise ArtexError(
                "ARTEX authentication is required; configure Windows Credential Manager "
                "with `mythic.py artex auth-configure`, or set MYTHIC_ARTEX_TOKEN / "
                "MYTHIC_ARTEX_USERNAME and MYTHIC_ARTEX_PASSWORD"
            )
        result = self._request(
            "POST",
            "/api/auth/login",
            {"username": self._username, "password": self._password},
            authenticated=False,
        )
        if not isinstance(result, dict):
            raise ArtexError("ARTEX login returned an unexpected response")
        token = result.get("token")
        if not isinstance(token, str) or not token.strip():
            raise ArtexError("ARTEX login did not return a session token")
        self._token = token.strip()

    def _require_operator(self, operation: str) -> None:
        """Keep privileged ARTEX mutations on the separately stored human identity."""
        if self.credential_profile != "operator":
            raise ArtexError(
                f"{operation} requires the ARTEX operator credential profile; "
                "the MYTHIC service principal is restricted to its explicitly granted service scopes"
            )

    def verify_service_identity(self) -> dict[str, Any]:
        """Verify the dedicated service identity and its permitted task-read route."""
        if self.credential_profile != "service":
            raise ArtexError(
                "service identity verification requires the service credential profile"
            )
        identity = self._request("GET", "/api/me")
        if not isinstance(identity, dict):
            raise ArtexError("ARTEX returned an unexpected service identity response")
        principal_id = identity.get("service_principal_id")
        principal_name = identity.get("service_principal_name")
        scopes = identity.get("service_scopes")
        if (
            identity.get("account_type") != "service"
            or type(principal_id) is not int
            or principal_id <= 0
            or principal_name != "mythic-service"
            or not isinstance(scopes, list)
            or any(not isinstance(scope, str) or not scope for scope in scopes)
            or set(scopes) != MYTHIC_WATCHER_SERVICE_SCOPES
            or len(scopes) != len(MYTHIC_WATCHER_SERVICE_SCOPES)
        ):
            raise ArtexError(
                "ARTEX credential is not the expected scoped mythic-service principal"
            )
        task_result = self._request("GET", "/api/tasks")
        if not isinstance(task_result, dict) or not isinstance(
            task_result.get("tasks"), list
        ):
            raise ArtexError(
                "mythic-service authenticated but its permitted task-read route could not be verified"
            )
        finding_result = self.findings()
        if (
            not isinstance(finding_result, dict)
            or type(finding_result.get("retrieved")) is not int
            or finding_result.get("retrieved") < 0
            or type(finding_result.get("complete")) is not bool
        ):
            raise ArtexError(
                "mythic-service authenticated but its permitted findings-read route could not be verified"
            )
        return {
            "account_type": "service",
            "service_principal_id": principal_id,
            "service_principal_name": principal_name,
            "service_scopes": sorted(scopes),
            "task_read_verified": True,
            "task_count": len(task_result["tasks"]),
            "findings_read_verified": True,
            "findings_retrieved": finding_result["retrieved"],
            "findings_snapshot_complete": finding_result["complete"],
        }

    def authenticate_password(self, username: str, password: str) -> None:
        """Authenticate explicitly with one password pair, bypassing cached tokens."""
        if not isinstance(username, str) or not username.strip() or len(username) > 256:
            raise ValueError("ARTEX username must contain 1-256 characters")
        if not isinstance(password, str) or not password or len(password) > 4096:
            raise ValueError("ARTEX password must contain 1-4096 characters")
        self._token = ""
        self.credential_profile = "operator"
        self._username = username.strip()
        self._password = password
        self._ensure_token()

    def status(self) -> dict[str, Any]:
        """Read public liveness/readiness endpoints without authenticating."""
        health = self._request("GET", "/api/health", authenticated=False)
        ready = self._request("GET", "/api/ready", authenticated=False)
        if not isinstance(health, dict) or not isinstance(ready, dict):
            raise ArtexError("ARTEX returned an unexpected health/readiness response")
        return {
            "base_url": self.base_url,
            "health": health,
            "ready": ready,
        }

    def control_plane_overview(self) -> dict[str, Any]:
        """Return a bounded, redacted inventory of ARTEX runtime capabilities.

        This is deliberately read-only. It reports which agent/tool/skill/MCP
        capabilities are configured without returning prompts, schemas, command
        specifications, file paths, MCP arguments, URLs, or environment values.
        Task execution and reviewed writes remain separate typed operations.
        """
        status = self.status()
        identity = self._request("GET", "/api/me")
        if not isinstance(identity, dict):
            raise ArtexError("ARTEX returned an unexpected identity response")
        if self.credential_profile == "service":
            if (
                identity.get("account_type") != "service"
                or type(identity.get("service_principal_id")) is not int
                or identity.get("service_principal_id") <= 0
                or identity.get("service_principal_name") != "mythic-service"
                or not isinstance(identity.get("service_scopes"), list)
                or any(
                    not isinstance(scope, str) or not scope
                    for scope in identity.get("service_scopes", [])
                )
                or set(identity.get("service_scopes", []))
                != MYTHIC_WATCHER_SERVICE_SCOPES
                or len(identity.get("service_scopes", []))
                != len(MYTHIC_WATCHER_SERVICE_SCOPES)
            ):
                raise ArtexError(
                    "ARTEX credential is not an independent MYTHIC service principal"
                )
        identity_summary = {
            "account_type": identity.get("account_type", "human"),
            "service_principal_id": identity.get("service_principal_id"),
            "service_principal_name": identity.get("service_principal_name"),
            "service_scopes": identity.get("service_scopes", []),
        }
        stats = self._request("GET", "/api/stats")
        if not isinstance(stats, dict):
            raise ArtexError("ARTEX returned an unexpected runtime-stats response")

        engine_mode = stats.get("engine_mode", "idle")
        llm_configured = stats.get("llm_configured")
        if engine_mode not in {"idle", "exploring", "paused", "stalled"}:
            raise ArtexError("ARTEX runtime stats contain an unsupported engine mode")
        if type(llm_configured) is not bool:
            raise ArtexError("ARTEX runtime stats omit the LLM readiness flag")

        def count(value: Any, label: str) -> int:
            if type(value) is not int or value < 0:
                raise ArtexError(f"ARTEX {label} count is malformed")
            return value

        def records(path: str, key: str) -> list[dict[str, Any]]:
            response = self._request("GET", path)
            items = response.get(key) if isinstance(response, dict) else None
            if (
                not isinstance(items, list)
                or len(items) > 2000
                or any(not isinstance(item, dict) for item in items)
            ):
                raise ArtexError(
                    f"ARTEX {key} inventory is malformed or exceeds its bound"
                )
            return items

        def label(value: Any, field: str, maximum: int = 128) -> str:
            if (
                not isinstance(value, str)
                or not value.strip()
                or len(value) > maximum
                or any(ord(char) < 32 or ord(char) == 127 for char in value)
            ):
                raise ArtexError(f"ARTEX capability inventory has an invalid {field}")
            return value.strip()

        active = stats.get("active_task")
        active_task = None
        if active is not None:
            if not isinstance(active, dict):
                raise ArtexError("ARTEX active-task runtime snapshot is malformed")
            active_task = {
                "running": active.get("running"),
                "paused": active.get("paused"),
                "stalled": active.get("stalled"),
                "in_flight": count(active.get("in_flight"), "in-flight intent"),
                "llm_in_flight": count(active.get("llm_in_flight"), "in-flight LLM"),
                "goals_total": count(active.get("goals_total"), "goal"),
                "goals_met": count(active.get("goals_met"), "met goal"),
            }
            if any(
                type(active_task[field]) is not bool
                for field in ("running", "paused", "stalled")
            ):
                raise ArtexError("ARTEX active-task state flags are malformed")

        health_ok = status["health"].get("ok")
        if health_ok is None:
            health_ok = status["health"].get("status") == "ok"
        database_ready = status["ready"].get("ready")
        if type(health_ok) is not bool or type(database_ready) is not bool:
            raise ArtexError(
                "ARTEX health/readiness response contains malformed state flags"
            )

        runtime: dict[str, Any] = {
            "health_ok": health_ok,
            "database_ready": database_ready,
            "engine_mode": engine_mode,
            "llm_configured": llm_configured,
            "active_task": active_task,
        }
        for field in ("assets", "traffic"):
            if field in stats:
                runtime[field] = count(stats[field], field)
        if "traffic_enabled" in stats:
            if type(stats["traffic_enabled"]) is not bool:
                raise ArtexError("ARTEX traffic-enabled flag is malformed")
            runtime["traffic_enabled"] = stats["traffic_enabled"]

        agents_out = []
        for item in records("/api/agents", "agents"):
            row = {
                "key": label(item.get("key"), "agent key", 64),
                "name": label(item.get("name"), "agent name"),
                "role": label(item.get("role"), "agent role", 48),
            }
            for field in ("builtin", "enabled", "web_search", "interactive_shell"):
                value = item.get(field)
                if type(value) is not bool:
                    raise ArtexError(f"ARTEX agent {field} flag is malformed")
                row[field] = value
            for field in ("tool_count", "skill_count", "mcp_count"):
                row[field] = count(item.get(field), f"agent {field}")
            agents_out.append(row)

        tools_out = []
        for item in records("/api/tools", "tools"):
            key = label(item.get("key"), "tool key", 80)
            agents = item.get("agents")
            if not isinstance(agents, list) or len(agents) > 200:
                raise ArtexError("ARTEX tool agent bindings are malformed")
            if any(not isinstance(value, str) or len(value) > 64 for value in agents):
                raise ArtexError("ARTEX tool agent binding contains an invalid key")
            kind = item.get("kind")
            if kind not in {"builtin", "command", "script", "http"}:
                raise ArtexError("ARTEX tool inventory contains an unsupported kind")
            if any(
                type(item.get(field)) is not bool
                for field in ("system", "enabled", "deferred")
            ):
                raise ArtexError("ARTEX tool inventory contains malformed flags")
            tools_out.append(
                {
                    "key": key,
                    "system": item["system"],
                    "enabled": item["enabled"],
                    "kind": kind,
                    "deferred": item["deferred"],
                    "calls": count(item.get("calls"), "tool call"),
                    "agent_binding_count": len(agents),
                }
            )

        skills_out = []
        for item in records("/api/skills", "skills"):
            files = item.get("files")
            agents = item.get("usage_agents", [])
            mcps = item.get("mcps", [])
            if (
                not isinstance(files, list)
                or len(files) > 2000
                or not isinstance(agents, list)
                or len(agents) > 200
                or not isinstance(mcps, list)
                or len(mcps) > 200
            ):
                raise ArtexError("ARTEX skill inventory is malformed")
            skills_out.append(
                {
                    "name": label(item.get("name"), "skill name", 96),
                    "file_count": len(files),
                    "calls": count(item.get("calls"), "skill call"),
                    "tasks": count(item.get("tasks"), "skill task"),
                    "usage_agent_count": len(agents),
                    "mcp_binding_count": len(mcps),
                }
            )

        mcps_out = []
        for item in records("/api/mcp", "servers"):
            tools = item.get("tools", [])
            last_ok = item.get("last_connect_ok")
            if not isinstance(tools, list) or len(tools) > 500:
                raise ArtexError("ARTEX MCP tool inventory is malformed")
            if last_ok is not None and type(last_ok) is not bool:
                raise ArtexError("ARTEX MCP connection status is malformed")
            if type(item.get("id")) is not int or item["id"] <= 0:
                raise ArtexError("ARTEX MCP inventory has an invalid server ID")
            for field in ("enabled", "insecure"):
                if type(item.get(field)) is not bool:
                    raise ArtexError(f"ARTEX MCP {field} flag is malformed")
            mcps_out.append(
                {
                    "id": item["id"],
                    "name": label(item.get("name"), "MCP server name"),
                    "transport": label(item.get("transport"), "MCP transport", 32),
                    "enabled": item["enabled"],
                    "insecure": item["insecure"],
                    "last_connect_ok": last_ok,
                    "tool_count": len(tools),
                }
            )

        return {
            "service": "ARTEX",
            "base_url": self.base_url,
            "identity": identity_summary,
            "runtime": runtime,
            "capabilities": {
                "agents": agents_out,
                "tools": tools_out,
                "skills": skills_out,
                "mcp_servers": mcps_out,
            },
            "control_boundary": {
                "read_only_inventory": True,
                "task_lifecycle_controls": ["pause", "resume", "resume_planning"],
                "knowledge_writes": "human-reviewed feedback and explicit lesson adoption only",
                "task_dispatch": "fixed single-private-host lab profile with explicit operator approval",
                "arbitrary_api_passthrough": False,
                "raw_prompts_credentials_commands_and_mcp_environment_exposed": False,
                "artex_remains_authoritative_for_scope_sandbox_approvals_and_egress": True,
                "authorization": "ARTEX server-side route permissions plus MYTHIC's local typed allowlist",
                "independent_service_identity": identity_summary["account_type"]
                == "service",
            },
        }

    def tasks(self) -> dict[str, Any]:
        result = self._request("GET", "/api/tasks")
        if not isinstance(result, dict):
            raise ArtexError("ARTEX returned an unexpected task-list response")
        return result

    def companies(self) -> dict[str, Any] | list[Any]:
        """List ARTEX companies and their operator-maintained scope metadata."""
        result = self._request("GET", "/api/companies")
        if result is None:
            return []
        if not isinstance(result, (dict, list)):
            raise ArtexError("ARTEX returned an unexpected company-list response")
        return result

    def verify_local_lab_company_identity(
        self, *, company_id: int, company_name: str, target: str
    ) -> dict[str, Any]:
        """Read back one ARTEX company and require its exact deterministic identity/scope."""
        if type(company_id) is not int or company_id <= 0:
            raise ValueError("ARTEX company ID must be a positive integer")
        if not isinstance(company_name, str) or not re.fullmatch(
            r"MYTHIC-LAB-(?:[0-9a-f]{12}|[0-9a-f]{32})", company_name
        ):
            raise ValueError("ARTEX company name is not a valid MYTHIC plan identity")
        normalized_target = validate_lab_target(target)
        payload = self.companies()
        items = payload.get("companies") if isinstance(payload, dict) else payload
        if not isinstance(items, list) or any(
            not isinstance(item, dict) for item in items
        ):
            raise ArtexError("ARTEX company inventory is incomplete or malformed")
        by_id = [item for item in items if item.get("id") == company_id]
        by_name = [item for item in items if item.get("name") == company_name]
        if len(by_id) != 1 or len(by_name) != 1 or by_id[0] is not by_name[0]:
            raise ArtexError(
                "ARTEX company ID/name does not match the deterministic MYTHIC plan identity"
            )
        scope = by_id[0].get("scope")
        if (
            not isinstance(scope, list)
            or len(scope) != 1
            or not isinstance(scope[0], dict)
            or scope[0].get("kind") != "ip"
            or scope[0].get("value") != normalized_target
        ):
            raise ArtexError(
                "ARTEX company scope is not exactly the approved single lab IPv4 host"
            )
        return {
            "company_id": company_id,
            "company_name": company_name,
            "target": normalized_target,
            "scope": [{"kind": "ip", "value": normalized_target}],
        }

    def task(self, task_id: str) -> dict[str, Any]:
        """Return one task's live status and progress counters."""
        normalized = _validate_task_id(task_id)
        result = self._request("GET", f"/api/tasks/{normalized}")
        if not isinstance(result, dict):
            raise ArtexError("ARTEX returned an unexpected task detail response")
        return result

    def task_mythic_context(self, task_id: str) -> dict[str, Any]:
        """Verify that ARTEX persisted this task's exact MYTHIC snapshot."""
        normalized = _validate_task_id(task_id)
        result = self._request("GET", f"/api/tasks/{normalized}/mythic-context")
        if not isinstance(result, dict) or str(result.get("task_id", "")) != normalized:
            raise ArtexError("ARTEX returned an unexpected MYTHIC context response")
        if result.get("mounted") is False:
            return result
        snapshot = result.get("snapshot")
        if not isinstance(snapshot, dict):
            raise ArtexError(
                "ARTEX reports a mounted MYTHIC context but omitted its snapshot"
            )
        version = snapshot.get("version")
        digest = snapshot.get("sha256")
        content = snapshot.get("content")
        if (
            not isinstance(version, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", version)
            or not isinstance(digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or not isinstance(content, str)
            or not content
            or len(content.encode("utf-8")) > 24 * 1024
            or hashlib.sha256(content.encode("utf-8")).hexdigest() != digest
        ):
            raise ArtexError(
                "ARTEX returned a MYTHIC architecture snapshot with invalid hash or bounds"
            )
        return result

    def task_view(self, task_id: str, view: str) -> Any:
        """Read one allowlisted view of a task's native ARTEX workflow."""
        normalized = _validate_task_id(task_id)
        if view in {"status", "outcome", "egress", "scope", "goals", "constraints"}:
            suffix = "" if view == "status" else f"/{view}"
            result = self._request("GET", f"/api/tasks/{normalized}{suffix}")
        elif view in EXPLORATION_READS:
            params: dict[str, str] = {"task": normalized}
            if view in {"intents", "frontier"}:
                params["limit"] = "500"
            elif view == "activity":
                params.update({"since": "0", "limit": "300"})
            result = self._request(
                "GET", f"/api/exploration/{view}?{urllib.parse.urlencode(params)}"
            )
        elif view == "findings":
            result = self._request(
                "GET",
                f"/api/exploration/findings?{urllib.parse.urlencode({'task': normalized})}",
            )
        elif view == "lessons":
            result = self._request("GET", f"/api/tasks/{normalized}/lessons")
        elif view == "mythic-context":
            result = self.task_mythic_context(normalized)
        else:
            raise ValueError(
                "task view must be status, outcome, egress, scope, goals, constraints, "
                "intents, frontier, graph, activity, findings, lessons, or mythic-context"
            )
        if view == "lessons":
            if (
                not isinstance(result, dict)
                or not isinstance(result.get("lessons"), list)
                or any(not isinstance(item, dict) for item in result["lessons"])
                or type(result.get("count")) is not int
                or result["count"] != len(result["lessons"])
                or result.get("mode") not in {"off", "shadow", "inject"}
                or not isinstance(result.get("block"), str)
            ):
                raise ArtexError("ARTEX returned an unexpected task lessons response")
            if len(result["lessons"]) > 50 or len(result["block"]) > 1800:
                raise ArtexError(
                    "ARTEX task lessons response exceeded its documented limits"
                )
            lesson_ids: set[int] = set()
            for item in result["lessons"]:
                lesson_id = item.get("id")
                if (
                    type(lesson_id) is not int
                    or lesson_id <= 0
                    or lesson_id in lesson_ids
                    or item.get("kind") not in {"positive", "negative", "caution"}
                    or not isinstance(item.get("cue"), str)
                    or not item["cue"].strip()
                    or len(item["cue"]) > 160
                    or not isinstance(item.get("action"), str)
                    or not item["action"].strip()
                    or len(item["action"]) > 320
                    or not isinstance(item.get("status"), str)
                    or not item["status"].strip()
                    or type(item.get("support")) is not int
                    or item["support"] < 1
                    or not isinstance(item.get("evidence"), list)
                    or not item["evidence"]
                    or any(
                        not isinstance(ref, str) or not ref.strip() or len(ref) > 240
                        for ref in item["evidence"]
                    )
                    or item["support"] != len(item["evidence"])
                    or type(item.get("category_id")) is not int
                    or item["category_id"] < 0
                    or type(item.get("company_id")) is not int
                    or item["company_id"] < 0
                ):
                    raise ArtexError(
                        "ARTEX task lessons include a malformed lesson record"
                    )
                lesson_ids.add(lesson_id)
        if not isinstance(result, (dict, list)):
            raise ArtexError("ARTEX returned an unexpected task workflow response")
        return result

    def verify_local_lab_task_submission(
        self,
        *,
        task_id: str,
        company_id: int,
        company_name: str,
        task_name: str,
        target: str,
        expected_goal: str | None = None,
        expected_mythic_context_sha256: str | None = None,
    ) -> dict[str, Any]:
        """Independently verify an existing ARTEX task against MYTHIC's fixed lab envelope.

        This method is read-only. It deliberately requires the task, scope and
        MYTHIC-context endpoints to agree; missing fields are not treated as
        implicit success.
        """
        normalized_task_id = _validate_task_id(task_id)
        normalized_target = validate_lab_target(target)
        if type(company_id) is not int or company_id <= 0:
            raise ValueError("ARTEX company ID must be a positive integer")
        if not isinstance(company_name, str) or not re.fullmatch(
            r"MYTHIC-LAB-[0-9a-f]{32}", company_name
        ):
            raise ValueError(
                "ARTEX company name is not the deterministic MYTHIC plan identity"
            )
        if (
            not isinstance(task_name, str)
            or not task_name.strip()
            or len(task_name) > 80
        ):
            raise ValueError("ARTEX task name is malformed")

        self.verify_local_lab_company_identity(
            company_id=company_id,
            company_name=company_name,
            target=normalized_target,
        )

        task = self.task(normalized_task_id)
        returned_id = task.get("id")
        if (
            str(returned_id) != normalized_task_id
            or task.get("name") != task_name
            or task.get("company_ids") != [company_id]
            or task.get("target_gate") is not True
            or task.get("turbo") is not False
        ):
            raise ArtexError(
                "ARTEX task identity, company link, target gate or turbo setting does not match the approved MYTHIC plan"
            )

        scope_record = self.task_view(normalized_task_id, "scope")
        scope = scope_record.get("scope") if isinstance(scope_record, dict) else None
        if (
            not isinstance(scope, list)
            or len(scope) != 1
            or not isinstance(scope[0], dict)
            or scope[0].get("kind") != "ip"
            or scope[0].get("value") != normalized_target
        ):
            raise ArtexError(
                "ARTEX task scope is not exactly the single approved lab IPv4 host"
            )

        goal_sha256 = None
        if expected_goal is not None:
            if (
                not isinstance(expected_goal, str)
                or not expected_goal.strip()
                or len(expected_goal) > 2000
            ):
                raise ValueError("expected ARTEX goal is malformed")
            goals_record = self.task_view(normalized_task_id, "goals")
            goals = (
                goals_record.get("goals") if isinstance(goals_record, dict) else None
            )
            if (
                not isinstance(goals, list)
                or len(goals) != 1
                or not isinstance(goals[0], dict)
                or goals[0].get("text") != expected_goal
            ):
                raise ArtexError(
                    "ARTEX task goals are not exactly the single MYTHIC-approved objective"
                )
            goal_sha256 = hashlib.sha256(expected_goal.encode("utf-8")).hexdigest()

        context = self.task_mythic_context(normalized_task_id)
        snapshot = context.get("snapshot") if isinstance(context, dict) else None
        if (
            context.get("mounted") is not True
            or not isinstance(snapshot, dict)
            or snapshot.get("task_id") != int(normalized_task_id)
            or not isinstance(snapshot.get("version"), str)
            or not isinstance(snapshot.get("sha256"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", snapshot["sha256"])
        ):
            raise ArtexError(
                "ARTEX task is missing a valid mounted MYTHIC architecture snapshot"
            )
        if expected_mythic_context_sha256 is not None and (
            not isinstance(expected_mythic_context_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", expected_mythic_context_sha256)
            or snapshot["sha256"] != expected_mythic_context_sha256
        ):
            raise ArtexError(
                "ARTEX task mounted a MYTHIC architecture snapshot different from the exact approved plan"
            )

        verified = {
            "task_id": normalized_task_id,
            "company_id": company_id,
            "company_name": company_name,
            "task_name": task_name,
            "target": normalized_target,
            "company_ids": [company_id],
            "target_gate": True,
            "turbo": False,
            "scope": [{"kind": "ip", "value": normalized_target}],
            "goal_sha256": goal_sha256,
            "mythic_context_version": snapshot["version"],
            "mythic_context_sha256": snapshot["sha256"],
        }
        evidence_sha256 = hashlib.sha256(
            json.dumps(
                verified, ensure_ascii=False, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
        ).hexdigest()
        return {**verified, "evidence_sha256": evidence_sha256}

    def locate_local_lab_submission(
        self,
        *,
        company_name: str,
        task_name: str,
        target: str,
        expected_goal: str | None = None,
        expected_mythic_context_sha256: str | None = None,
    ) -> dict[str, Any]:
        """Locate a possibly partial MYTHIC submission using ARTEX read APIs only.

        A missing match is never interpreted as proof that a previous POST did
        not commit. The caller must leave the workflow uncertain in that case.
        """
        if (
            not isinstance(company_name, str)
            or not re.fullmatch(r"MYTHIC-LAB-[0-9a-f]{32}", company_name)
            or not isinstance(task_name, str)
            or not task_name.strip()
            or len(task_name) > 80
        ):
            raise ValueError("MYTHIC dispatch identity is malformed")
        normalized_target = validate_lab_target(target)
        company_payload = self.companies()
        company_items = (
            company_payload.get("companies")
            if isinstance(company_payload, dict)
            else company_payload
        )
        if not isinstance(company_items, list) or any(
            not isinstance(item, dict) for item in company_items
        ):
            raise ArtexError("ARTEX company inventory is incomplete or malformed")
        matching_companies = [
            item for item in company_items if item.get("name") == company_name
        ]
        if not matching_companies:
            return {"status": "not_found", "company_id": None, "task": None}
        if len(matching_companies) != 1:
            raise ArtexError("ARTEX contains duplicate companies for one MYTHIC plan")
        company = matching_companies[0]
        company_id = company.get("id")
        company_scope = company.get("scope")
        if (
            type(company_id) is not int
            or company_id <= 0
            or not isinstance(company_scope, list)
            or len(company_scope) != 1
            or not isinstance(company_scope[0], dict)
            or company_scope[0].get("kind") != "ip"
            or company_scope[0].get("value") != normalized_target
        ):
            raise ArtexError(
                "ARTEX company identity or scope does not match the MYTHIC plan"
            )

        task_payload = self.tasks()
        task_items = (
            task_payload.get("tasks") if isinstance(task_payload, dict) else None
        )
        if not isinstance(task_items, list) or any(
            not isinstance(item, dict) for item in task_items
        ):
            raise ArtexError("ARTEX task inventory is incomplete or malformed")
        matching_tasks = [
            item
            for item in task_items
            if item.get("name") == task_name and item.get("company_ids") == [company_id]
        ]
        if not matching_tasks:
            return {
                "status": "company_only",
                "company_id": company_id,
                "task": None,
            }
        if len(matching_tasks) != 1:
            raise ArtexError("ARTEX contains duplicate tasks for one MYTHIC company")
        task_id_value = matching_tasks[0].get("id")
        task_id = _validate_task_id(str(task_id_value))
        verification = self.verify_local_lab_task_submission(
            task_id=task_id,
            company_id=company_id,
            company_name=company_name,
            task_name=task_name,
            target=normalized_target,
            expected_goal=expected_goal,
            expected_mythic_context_sha256=expected_mythic_context_sha256,
        )
        return {
            "status": "verified_task",
            "company_id": company_id,
            "task": verification,
        }

    def task_activity(
        self, task_id: str, *, since: int = 0, limit: int = 500
    ) -> dict[str, Any]:
        """Read a bounded incremental activity page; `since` is an exclusive ARTEX sequence cursor."""
        normalized = _validate_task_id(task_id)
        if type(since) is not int or not 0 <= since <= 2**63 - 1:
            raise ValueError("activity cursor must be a non-negative integer")
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("activity limit must be between 1 and 1000")
        params = urllib.parse.urlencode(
            {"task": normalized, "since": str(since), "limit": str(limit)}
        )
        result = self._request("GET", f"/api/exploration/activity?{params}")
        if not isinstance(result, dict):
            raise ArtexError("ARTEX returned an unexpected activity response")
        items = result.get("items")
        cursor = result.get("cursor")
        if (
            not isinstance(items, list)
            or type(cursor) is not int
            or cursor < since
            or any(not isinstance(item, dict) for item in items)
        ):
            raise ArtexError("ARTEX activity response has invalid items/cursor")
        if len(items) > limit:
            raise ArtexError("ARTEX activity response exceeded the requested page size")
        return {"items": items, "cursor": cursor, "since": since, "limit": limit}

    def finding_retests(self, finding_id: int) -> list[dict[str, Any]]:
        """Read one finding's bounded retest history; never starts or changes a retest."""
        if type(finding_id) is not int or not 1 <= finding_id <= 2**63 - 1:
            raise ValueError("finding ID must be a positive integer")
        result = self._request("GET", f"/api/exploration/findings/{finding_id}/retests")
        if not isinstance(result, dict) or not isinstance(result.get("retests"), list):
            raise ArtexError("ARTEX returned an unexpected finding retests response")
        records = result["retests"]
        if len(records) > MAX_RETESTS_IMPORT:
            raise ArtexError(
                "ARTEX finding retest history exceeds MYTHIC's bounded import limit"
            )
        seen: set[int] = set()
        allowed_statuses = {"pending", "running", "completed", "failed", "stopped"}
        for item in records:
            if not isinstance(item, dict):
                raise ArtexError("ARTEX returned a malformed retest record")
            retest_id = item.get("id")
            linked_finding_id = item.get("finding_id")
            if (
                type(retest_id) is not int
                or retest_id <= 0
                or retest_id in seen
                or type(linked_finding_id) is not int
                or linked_finding_id != finding_id
                or item.get("status") not in allowed_statuses
                or not isinstance(item.get("verdict"), str)
                or len(item["verdict"]) > 32
                or not isinstance(item.get("summary"), str)
                or len(item["summary"]) > 16_000
                or not isinstance(item.get("evidence"), str)
                or len(item["evidence"]) > 128_000
                or not isinstance(item.get("notes", ""), str)
                or len(item.get("notes", "")) > 4_000
                or not isinstance(item.get("error", ""), str)
                or len(item.get("error", "")) > 4_000
            ):
                raise ArtexError(
                    "ARTEX retest record violates its ID, state, or size contract"
                )
            if item["status"] == "completed" and item["verdict"] not in {
                "reproduced",
                "fixed",
                "inconclusive",
            }:
                raise ArtexError(
                    "ARTEX completed retest is missing a supported verdict"
                )
            seen.add(retest_id)
        return records

    def create_feedback_proposal(
        self, task_id: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        """Submit a bounded retrospective proposal; ARTEX stores it pending review."""
        normalized = _validate_task_id(task_id)
        required = {
            "source_origin",
            "source_analysis_id",
            "idempotency_key",
            "category",
            "cue",
            "recommendation",
            "rationale",
            "evidence_refs",
        }
        if not isinstance(payload, dict) or set(payload) != required:
            raise ValueError(
                "feedback proposal payload has missing or unexpected fields"
            )
        if (
            not isinstance(payload.get("evidence_refs"), list)
            or not 1 <= len(payload["evidence_refs"]) <= 8
        ):
            raise ValueError(
                "feedback proposal must cite between 1 and 8 ARTEX findings/retests"
            )
        result = self._request("POST", f"/api/tasks/{normalized}/rsi-feedback", payload)
        if (
            not isinstance(result, dict)
            or not isinstance(result.get("proposal"), dict)
            or type(result.get("created")) is not bool
        ):
            raise ArtexError("ARTEX returned an unexpected feedback-proposal response")
        remote = result["proposal"]
        _validate_remote_feedback_proposal(remote, normalized, expected_payload=payload)
        if result["created"] and remote.get("status") != "pending_review":
            raise ArtexError("new ARTEX feedback proposal did not enter pending_review")
        return result

    def find_feedback_proposal(
        self, task_id: str, payload: dict[str, Any]
    ) -> dict[str, Any] | None:
        """Reconcile one possibly ambiguous POST by its immutable idempotency key."""
        if not isinstance(payload, dict) or not isinstance(
            payload.get("idempotency_key"), str
        ):
            raise ValueError("feedback reconciliation requires an idempotency key")
        result = self.task_feedback(task_id)
        matches = [
            item
            for item in result["proposals"]
            if item.get("idempotency_key") == payload["idempotency_key"]
        ]
        if len(matches) > 1:
            raise ArtexError(
                "ARTEX returned duplicate feedback records for one idempotency key"
            )
        if not matches:
            return None
        remote = matches[0]
        _validate_remote_feedback_proposal(
            remote,
            _validate_task_id(task_id),
            expected_payload=payload,
            require_audit=True,
        )
        return {"created": False, "proposal": remote}

    def task_feedback(self, task_id: str) -> dict[str, Any]:
        """Read the audit-safe feedback register for one task."""
        normalized = _validate_task_id(task_id)
        result = self._request("GET", f"/api/tasks/{normalized}/rsi-feedback")
        if (
            not isinstance(result, dict)
            or result.get("task_id") != int(normalized)
            or not isinstance(result.get("proposals"), list)
            or any(not isinstance(item, dict) for item in result["proposals"])
        ):
            raise ArtexError("ARTEX returned an unexpected task feedback response")
        proposal_ids: set[int] = set()
        for item in result["proposals"]:
            _validate_remote_feedback_proposal(item, normalized, require_audit=True)
            if item["id"] in proposal_ids:
                raise ArtexError(
                    "ARTEX returned duplicate feedback proposal IDs for one task"
                )
            proposal_ids.add(item["id"])
        return result

    def review_feedback_proposal(
        self, task_id: str, proposal_id: int, decision: str, note: str = ""
    ) -> dict[str, Any]:
        """Record a separate, authenticated ARTEX operator decision."""
        self._require_operator("feedback review")
        normalized = _validate_task_id(task_id)
        if type(proposal_id) is not int or proposal_id <= 0:
            raise ValueError("feedback proposal ID must be a positive integer")
        if decision not in {"approve", "reject"}:
            raise ValueError("feedback decision must be approve or reject")
        if (
            not isinstance(note, str)
            or len(note) > 300
            or any(ord(char) < 32 or ord(char) == 127 for char in note)
            or FEEDBACK_UNSAFE_TEXT.search(note)
        ):
            raise ValueError("feedback review note must be text up to 300 characters")
        result = self._request(
            "POST",
            f"/api/tasks/{normalized}/rsi-feedback/{proposal_id}/review",
            {"decision": decision, "note": note},
        )
        expected_status = "approved" if decision == "approve" else "rejected"
        if (
            not isinstance(result, dict)
            or not isinstance(result.get("proposal"), dict)
            or type(result.get("changed")) is not bool
        ):
            raise ArtexError("ARTEX returned an unexpected feedback-review response")
        proposal = result["proposal"]
        _validate_remote_feedback_proposal(proposal, normalized)
        if (
            proposal["id"] != proposal_id
            or proposal["status"] != expected_status
            or proposal.get("review_note", "") != note
        ):
            raise ArtexError(
                "ARTEX feedback-review receipt does not match the requested decision"
            )
        return result

    def adopt_feedback_proposal(
        self, task_id: str, proposal_id: int, payload: dict[str, Any]
    ) -> dict[str, Any]:
        """Promote an approved feedback proposal into a scoped native RSI lesson."""
        self._require_operator("feedback adoption")
        normalized = _validate_task_id(task_id)
        if type(proposal_id) is not int or proposal_id <= 0:
            raise ValueError("feedback proposal ID must be a positive integer")
        required = {"kind", "cue", "action", "scope", "note"}
        if not isinstance(payload, dict) or set(payload) != required:
            raise ValueError("lesson adoption payload has missing or unexpected fields")
        if not isinstance(payload.get("kind"), str) or payload["kind"] not in {
            "positive",
            "negative",
            "caution",
        }:
            raise ValueError("lesson kind must be positive, negative, or caution")
        if not isinstance(payload.get("scope"), str) or payload["scope"] not in {
            "task",
            "company",
            "category",
        }:
            raise ValueError("lesson scope must be task, company, or category")
        for field, maximum in (("cue", 160), ("action", 320), ("note", 300)):
            value = payload.get(field)
            if (
                not isinstance(value, str)
                or len(value) > maximum
                or any(ord(char) < 32 or ord(char) == 127 for char in value)
                or FEEDBACK_UNSAFE_TEXT.search(value)
                or (field != "note" and not value.strip())
            ):
                raise ValueError(f"lesson adoption {field} is malformed")
        result = self._request(
            "POST",
            f"/api/tasks/{normalized}/rsi-feedback/{proposal_id}/adopt",
            payload,
        )
        adoption = result.get("adoption") if isinstance(result, dict) else None
        returned_proposal_id = (
            adoption.get("proposal_id") if isinstance(adoption, dict) else None
        )
        if (
            not isinstance(result, dict)
            or type(result.get("created")) is not bool
            or not isinstance(adoption, dict)
            or type(adoption.get("id")) is not int
            or adoption["id"] <= 0
            or type(adoption.get("lesson_id")) is not int
            or adoption["lesson_id"] <= 0
            or adoption.get("status") != "active"
            or adoption.get("scope_kind") != payload["scope"]
            or (
                returned_proposal_id is not None
                and (
                    type(returned_proposal_id) is not int
                    or returned_proposal_id != proposal_id
                )
            )
        ):
            raise ArtexError(
                "ARTEX returned an invalid feedback lesson-adoption receipt"
            )
        return result

    def adopt_lesson_candidate(self, lesson_id: int, note: str = "") -> dict[str, Any]:
        """Adopt one evidence-backed ARTEX native candidate after human review."""
        self._require_operator("native lesson adoption")
        if type(lesson_id) is not int or lesson_id <= 0:
            raise ValueError("lesson ID must be a positive integer")
        if (
            not isinstance(note, str)
            or len(note) > 300
            or any(ord(char) < 32 or ord(char) == 127 for char in note)
            or FEEDBACK_UNSAFE_TEXT.search(note)
        ):
            raise ValueError("lesson adoption note must be text up to 300 characters")
        result = self._request(
            "POST", f"/api/lessons/{lesson_id}/adopt", {"note": note}
        )
        adoption = result.get("adoption") if isinstance(result, dict) else None
        if (
            not isinstance(result, dict)
            or type(result.get("created")) is not bool
            or not isinstance(adoption, dict)
            or type(adoption.get("id")) is not int
            or adoption["id"] <= 0
            or type(adoption.get("lesson_id")) is not int
            or adoption.get("lesson_id") != lesson_id
            or adoption.get("status") != "active"
        ):
            raise ArtexError("ARTEX returned an invalid native lesson-adoption receipt")
        return result

    def revoke_lesson_adoption(self, lesson_id: int, note: str = "") -> dict[str, Any]:
        """Revoke a lesson's active adoption(s); future task selections exclude it."""
        self._require_operator("lesson revocation")
        if type(lesson_id) is not int or lesson_id <= 0:
            raise ValueError("lesson ID must be a positive integer")
        if (
            not isinstance(note, str)
            or len(note) > 300
            or any(ord(char) < 32 or ord(char) == 127 for char in note)
            or FEEDBACK_UNSAFE_TEXT.search(note)
        ):
            raise ValueError("lesson revocation note must be text up to 300 characters")
        result = self._request(
            "POST", f"/api/lessons/{lesson_id}/revoke", {"note": note}
        )
        if (
            not isinstance(result, dict)
            or result.get("lesson_id") != lesson_id
            or type(result.get("revoked_adoptions")) is not int
            or result["revoked_adoptions"] < 1
        ):
            raise ArtexError("ARTEX returned an invalid lesson-revocation receipt")
        return result

    def task_rsi_usage(
        self, task_id: str, *, after_id: int = 0, limit: int = 250
    ) -> dict[str, Any]:
        """Read one bounded page of immutable selection/prompt events and current adoption states."""
        normalized = _validate_task_id(task_id)
        if type(after_id) is not int or not 0 <= after_id <= 2**63 - 1:
            raise ValueError("RSI usage after_id must be a non-negative integer")
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("RSI usage page limit must be between 1 and 1000")
        result = self._request(
            "GET",
            f"/api/tasks/{normalized}/rsi-usage?after_id={after_id}&limit={limit}",
        )
        if (
            not isinstance(result, dict)
            or type(result.get("task_id")) is not int
            or result["task_id"] != int(normalized)
            or type(result.get("since")) is not int
            or result["since"] != after_id
            or type(result.get("cursor")) is not int
            or result["cursor"] < after_id
            or type(result.get("limit")) is not int
            or result["limit"] != limit
            or type(result.get("has_more")) is not bool
            or not isinstance(result.get("items"), list)
            or len(result["items"]) > limit
            or not isinstance(result.get("current_states"), list)
            or len(result["current_states"]) > 1000
            or type(result.get("current_states_truncated")) is not bool
            or not isinstance(result.get("current_states_captured_at"), str)
            or not result["current_states_captured_at"].strip()
        ):
            raise ArtexError("ARTEX returned malformed RSI usage pagination metadata")
        try:
            captured = datetime.fromisoformat(
                result["current_states_captured_at"].replace("Z", "+00:00")
            )
        except ValueError as exc:
            raise ArtexError(
                "ARTEX RSI usage current-state timestamp is malformed"
            ) from exc
        if captured.tzinfo is None:
            raise ArtexError("ARTEX RSI usage current-state timestamp lacks a timezone")

        previous_id = after_id
        for item in result["items"]:
            if not isinstance(item, dict):
                raise ArtexError("ARTEX RSI usage page contains a malformed event")
            event_id = item.get("id")
            snapshot = item.get("lesson_snapshot")
            if (
                type(event_id) is not int
                or event_id <= previous_id
                or item.get("task_id") != int(normalized)
                or item.get("event_type") not in {"selected", "prompt_included"}
                or item.get("mode") not in {"shadow", "inject"}
                or not isinstance(snapshot, list)
                or not 1 <= len(snapshot) <= 8
                or not isinstance(item.get("created_at"), str)
            ):
                raise ArtexError("ARTEX RSI usage event identity or shape is invalid")
            previous_id = event_id
            task_context = item.get("task_context")
            if not isinstance(task_context, dict):
                raise ArtexError(
                    "ARTEX usage event is missing its immutable task-context snapshot"
                )
            profile_chain = task_context.get("profile_chain")
            company_ids = task_context.get("company_ids")
            profile_ids = task_context.get("llm_profile_ids")
            if (
                type(task_context.get("category_id")) is not int
                or task_context["category_id"] < 0
                or not isinstance(company_ids, list)
                or any(type(value) is not int or value <= 0 for value in company_ids)
                or len(company_ids) != len(set(company_ids))
                or not isinstance(profile_ids, list)
                or any(type(value) is not int or value <= 0 for value in profile_ids)
                or not isinstance(profile_chain, list)
                or len(profile_chain) > 32
                or type(task_context.get("profile_context_complete")) is not bool
                or type(task_context.get("llm_profile_id")) is not int
                or task_context["llm_profile_id"] < 0
                or type(task_context.get("active_llm_profile_id")) is not int
                or task_context["active_llm_profile_id"] < 0
                or type(task_context.get("llm_chain_revision")) is not int
                or task_context["llm_chain_revision"] < 0
                or type(task_context.get("llm_rotate")) is not bool
                or not isinstance(task_context.get("task_mode"), str)
                or not task_context["task_mode"].strip()
                or type(task_context.get("coverage_enabled")) is not bool
                or not isinstance(task_context.get("coverage_profile"), str)
                or not isinstance(task_context.get("coverage_risk_classes"), list)
                or type(task_context.get("turbo")) is not bool
                or type(task_context.get("timeout_seconds")) is not int
                or task_context["timeout_seconds"] < 0
                or not isinstance(task_context.get("model_profile_sha256"), str)
                or not re.fullmatch(
                    r"[0-9a-f]{64}", task_context["model_profile_sha256"]
                )
                or not isinstance(task_context.get("task_context_sha256"), str)
                or not re.fullmatch(
                    r"[0-9a-f]{64}", task_context["task_context_sha256"]
                )
                or not isinstance(task_context.get("task_objective_sha256"), str)
                or not re.fullmatch(
                    r"[0-9a-f]{64}", task_context["task_objective_sha256"]
                )
                or not isinstance(task_context.get("task_scope_shape_sha256"), str)
                or not re.fullmatch(
                    r"[0-9a-f]{64}", task_context["task_scope_shape_sha256"]
                )
                or any(
                    key in task_context
                    for key in (
                        "api_key",
                        "authorization",
                        "custom_headers",
                        "extra_body",
                        "base_url",
                    )
                )
            ):
                raise ArtexError(
                    "ARTEX task-context snapshot is malformed or contains disallowed fields"
                )
            chain_ids: list[int] = []
            previous_position = -1
            for profile in profile_chain:
                if (
                    not isinstance(profile, dict)
                    or type(profile.get("profile_id")) is not int
                    or profile["profile_id"] <= 0
                    or type(profile.get("position")) is not int
                    or profile["position"] <= previous_position
                    or not isinstance(profile.get("status"), str)
                    or not profile["status"].strip()
                    or not isinstance(profile.get("profile_sha256"), str)
                    or not re.fullmatch(r"[0-9a-f]{64}", profile["profile_sha256"])
                    or type(profile.get("profile_context_complete")) is not bool
                    or any(
                        key in profile
                        for key in (
                            "api_key",
                            "authorization",
                            "custom_headers",
                            "extra_body",
                            "base_url",
                        )
                    )
                ):
                    raise ArtexError(
                        "ARTEX task profile-chain fingerprint is malformed"
                    )
                previous_position = profile["position"]
                chain_ids.append(profile["profile_id"])
            if chain_ids != profile_ids:
                raise ArtexError(
                    "ARTEX task profile chain does not match its ordered profile IDs"
                )
            if task_context["profile_context_complete"] and (
                not profile_chain
                or any(
                    profile["profile_context_complete"] is not True
                    for profile in profile_chain
                )
            ):
                raise ArtexError(
                    "ARTEX marks an incomplete or empty profile chain as complete"
                )
            model_profile_input = {
                "profile_chain": profile_chain,
                "legacy_profile_id": task_context["llm_profile_id"],
                "active_profile_id": task_context["active_llm_profile_id"],
                "llm_rotate": task_context["llm_rotate"],
                "task_mode": task_context["task_mode"],
                "profile_context_complete": task_context["profile_context_complete"],
            }
            expected_model_hash = hashlib.sha256(
                json.dumps(
                    model_profile_input,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                ).encode("utf-8")
            ).hexdigest()
            context_without_hash = {
                key: value
                for key, value in task_context.items()
                if key != "task_context_sha256"
            }
            expected_context_hash = hashlib.sha256(
                json.dumps(
                    context_without_hash,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                ).encode("utf-8")
            ).hexdigest()
            if (
                expected_model_hash != task_context["model_profile_sha256"]
                or expected_context_hash != task_context["task_context_sha256"]
            ):
                raise ArtexError(
                    "ARTEX task/model configuration fingerprint does not match its immutable snapshot"
                )
            lesson_ids: set[int] = set()
            for lesson in snapshot:
                if (
                    not isinstance(lesson, dict)
                    or type(lesson.get("lesson_id")) is not int
                    or lesson["lesson_id"] <= 0
                    or lesson["lesson_id"] in lesson_ids
                    or lesson.get("kind") not in {"positive", "negative", "caution"}
                    or lesson.get("scope_kind")
                    not in {"native", "task", "company", "category"}
                    or lesson.get("status") not in {"candidate", "adopted"}
                    or type(lesson.get("evidence_support")) is not int
                    or lesson["evidence_support"] < 1
                    or not isinstance(lesson.get("lesson_sha256"), str)
                    or not re.fullmatch(r"[0-9a-f]{64}", lesson["lesson_sha256"])
                    or (
                        lesson.get("adoption_id") is not None
                        and (
                            type(lesson.get("adoption_id")) is not int
                            or lesson["adoption_id"] <= 0
                        )
                    )
                ):
                    raise ArtexError("ARTEX RSI usage lesson snapshot is malformed")
                lesson_ids.add(lesson["lesson_id"])
                if item["mode"] == "inject" and (
                    lesson["status"] != "adopted" or lesson.get("adoption_id") is None
                ):
                    raise ArtexError(
                        "ARTEX inject usage contains a lesson without an adoption receipt"
                    )
            if item["event_type"] == "selected":
                if (
                    item.get("consumer_role") not in {None, ""}
                    or item.get("selection_event_id") not in {None}
                    or item.get("prompt_block_sha256") not in {None, ""}
                    or item.get("prompt_block_chars") not in {None, 0}
                ):
                    raise ArtexError(
                        "ARTEX selected usage event carries prompt-only fields"
                    )
            else:
                if (
                    item["mode"] != "inject"
                    or item.get("consumer_role") not in {"planner", "worker"}
                    or type(item.get("selection_event_id")) is not int
                    or item["selection_event_id"] <= 0
                    or not isinstance(item.get("prompt_block_sha256"), str)
                    or not re.fullmatch(r"[0-9a-f]{64}", item["prompt_block_sha256"])
                    or type(item.get("prompt_block_chars")) is not int
                    or not 1 <= item["prompt_block_chars"] <= 1800
                ):
                    raise ArtexError("ARTEX prompt-inclusion event is malformed")
        if result["cursor"] != (previous_id if result["items"] else after_id):
            raise ArtexError("ARTEX RSI usage cursor does not match its ordered page")
        if result["has_more"] and len(result["items"]) != limit:
            raise ArtexError("ARTEX RSI usage has_more flag contradicts its page size")

        adoption_ids: set[int] = set()
        for state in result["current_states"]:
            if (
                not isinstance(state, dict)
                or type(state.get("adoption_id")) is not int
                or state["adoption_id"] <= 0
                or state["adoption_id"] in adoption_ids
                or type(state.get("lesson_id")) is not int
                or state["lesson_id"] <= 0
                or state.get("adoption_status") not in {"active", "revoked"}
                or state.get("lesson_status") not in {"candidate", "adopted", "retired"}
                or not isinstance(state.get("current_lesson_sha256"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", state["current_lesson_sha256"])
                or state.get("scope_kind")
                not in {"native", "task", "company", "category"}
            ):
                raise ArtexError("ARTEX current adoption-state snapshot is malformed")
            adoption_ids.add(state["adoption_id"])
        return result

    def task_evidence_bundle(
        self,
        task_id: str,
        *,
        activity_since: int = 0,
        activity_limit: int = 500,
        usage_since: int = 0,
        usage_limit: int = 250,
    ) -> dict[str, Any]:
        """Read a consistent-enough, bounded task evidence bundle using GET endpoints only.

        This method never mutates ARTEX. Every substream is retained with its own
        source name so the evidence ledger can preserve provenance and trust level.
        """
        evidence_started = time.monotonic()
        normalized = _validate_task_id(task_id)
        task = self.task(normalized)
        outcome = self._request("GET", f"/api/tasks/{normalized}/outcome")
        scope = self._request("GET", f"/api/tasks/{normalized}/scope")
        goals = self._request("GET", f"/api/tasks/{normalized}/goals")
        constraints = self._request("GET", f"/api/tasks/{normalized}/constraints")
        egress = self._request("GET", f"/api/tasks/{normalized}/egress")
        lesson_view = self.task_view(normalized, "lessons")
        intents = self.task_view(normalized, "intents")
        graph = self.task_view(normalized, "graph")
        findings = self.task_view(normalized, "findings")
        if not isinstance(findings, list) or any(
            not isinstance(item, dict) for item in findings
        ):
            raise ArtexError("ARTEX returned an unexpected task findings response")
        retests: list[dict[str, Any]] = []
        retest_findings_seen: set[int] = set()
        non_terminal_retests = 0
        if len(findings) > MAX_FINDINGS_IMPORT:
            raise ArtexError(
                "ARTEX task findings exceeded the retest-import source bound"
            )
        for finding in findings:
            # The `id` field is an exploration-node ID and must never be used as
            # a retest handle. Only the stable standalone findings-table ID is
            # accepted, and inherited related-task findings are excluded.
            if (
                finding.get("inherited") is True
                or finding.get("source_task_id") is not None
            ):
                continue
            raw_finding_id = finding.get("finding_id")
            if isinstance(raw_finding_id, str) and raw_finding_id.isdigit():
                raw_finding_id = int(raw_finding_id)
            if type(raw_finding_id) is not int or raw_finding_id <= 0:
                continue
            if raw_finding_id in retest_findings_seen:
                continue
            retest_findings_seen.add(raw_finding_id)
            retest_page = self.finding_retests(raw_finding_id)
            for retest in retest_page:
                if retest["status"] != "completed":
                    non_terminal_retests += 1
                    continue
                # A completed retest is evidence only when ARTEX has stored one
                # of its three explicit terminal verdicts.
                if retest["verdict"] not in {"reproduced", "fixed", "inconclusive"}:
                    raise ArtexError(
                        "ARTEX completed retest has an unsupported or empty verdict"
                    )
                retests.append({**retest, "task_id": normalized})
                if len(retests) > MAX_RETESTS_IMPORT:
                    raise ArtexError(
                        "ARTEX completed retests exceed MYTHIC's bounded import limit"
                    )
        activity = self.task_activity(
            normalized, since=activity_since, limit=activity_limit
        )

        lesson_usage = self.task_rsi_usage(
            normalized, after_id=usage_since, limit=usage_limit
        )

        if not isinstance(outcome, dict):
            raise ArtexError("ARTEX returned an unexpected task outcome response")
        if not isinstance(scope, dict) or not isinstance(scope.get("scope"), list):
            raise ArtexError("ARTEX returned an unexpected task scope response")
        if not isinstance(goals, dict) or not isinstance(goals.get("goals"), list):
            raise ArtexError("ARTEX returned an unexpected task goals response")
        if not isinstance(constraints, dict) or not isinstance(
            constraints.get("constraints"), list
        ):
            raise ArtexError("ARTEX returned an unexpected task constraints response")
        if not isinstance(egress, dict) or not isinstance(egress.get("entries"), list):
            raise ArtexError("ARTEX returned an unexpected task egress response")
        if not isinstance(intents, list) or any(
            not isinstance(item, dict) for item in intents
        ):
            raise ArtexError("ARTEX returned an unexpected task intents response")
        if (
            not isinstance(graph, dict)
            or not isinstance(graph.get("nodes"), list)
            or not isinstance(graph.get("edges"), list)
        ):
            raise ArtexError("ARTEX returned an unexpected task graph response")

        completeness = {
            "task_detail": "complete_single_record",
            "outcome": "complete_single_record",
            "scope": "complete_endpoint_response",
            "goals": "complete_endpoint_response",
            "constraints": "complete_endpoint_response",
            "intents": {
                "retrieved": len(intents),
                "limit": 500,
                "may_be_truncated": len(intents) >= 500,
            },
            "exploration_graph": {
                "nodes_retrieved": len(graph["nodes"]),
                "nodes_limit": 2000,
                "edges_retrieved": len(graph["edges"]),
                "edges_limit": 5000,
                "may_be_truncated": len(graph["nodes"]) >= 2000
                or len(graph["edges"]) >= 5000,
            },
            "findings": {
                "retrieved": len(findings),
                "limit": 200,
                "may_be_truncated": len(findings) >= 200,
            },
            "retests": {
                "retrieved": len(retests),
                "limit": MAX_RETESTS_IMPORT,
                "may_be_truncated": len(retests) >= MAX_RETESTS_IMPORT
                or len(findings) >= 200,
                "finding_ids_checked": sorted(retest_findings_seen),
                "non_terminal_ignored": non_terminal_retests,
                "scope": "completed retests linked to this task's own stable finding IDs",
            },
            "lessons": {
                "retrieved": lesson_view["count"],
                "limit": 50,
                "may_be_truncated": lesson_view["count"] >= 50,
                "lesson_ids": [item["id"] for item in lesson_view["lessons"]],
                "scope": "lessons visible to this task under ARTEX company/category scope",
                "rsi_mode": lesson_view["mode"],
            },
            "activity": {
                "retrieved": len(activity["items"]),
                "limit": activity_limit,
                "may_have_more": len(activity["items"]) >= activity_limit,
                "cursor": activity["cursor"],
            },
            "lesson_usage": {
                "retrieved": len(lesson_usage["items"]),
                "limit": usage_limit,
                "may_have_more": lesson_usage["has_more"],
                "cursor": lesson_usage["cursor"],
                "current_states_retrieved": len(lesson_usage["current_states"]),
                "current_states_limit": 1000,
                "current_states_truncated": lesson_usage["current_states_truncated"],
                "current_states_captured_at": lesson_usage[
                    "current_states_captured_at"
                ],
            },
            "egress": {
                "audit_written": egress.get("audit_written") is True,
                "entries_retrieved": len(egress["entries"]),
                "entries_truncated": egress.get("entries_truncated") is True,
            },
        }

        bundle = {
            "source": "ARTEX",
            "api_origin": self.base_url,
            "task_id": normalized,
            "captured_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "completeness": completeness,
            "task": task,
            "outcome": outcome,
            "scope": scope,
            "goals": goals["goals"],
            "constraints": constraints["constraints"],
            "intents": intents,
            "graph": graph,
            "findings": findings,
            "retests": retests,
            "lessons": lesson_view["lessons"],
            "lesson_mode": lesson_view["mode"],
            "activity": activity,
            "lesson_usage": lesson_usage,
            "egress": egress,
        }
        record_boundary_event(
            boundary="evidence_retrieval",
            provider="ARTEX",
            operation="task_evidence_bundle",
            outcome="success",
            duration_ms=round((time.monotonic() - evidence_started) * 1000),
            response_bytes=len(json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")),
            identity={"task_id": normalized},
        )
        return bundle

    def control_task(self, task_id: str, action: str) -> dict[str, Any]:
        """Pause/resume the ARTEX task planner and workers; never changes scope or Turbo."""
        self._require_operator("task control")
        normalized = _validate_task_id(task_id)
        if action not in {"pause", "resume", "resume_planning"}:
            raise ValueError("task action must be pause, resume, or resume_planning")
        result = self._request(
            "POST", f"/api/tasks/{normalized}/control", {"action": action}
        )
        if not isinstance(result, dict):
            raise ArtexError("ARTEX returned an unexpected task-control response")
        return result

    def findings(self) -> list[Any] | dict[str, Any]:
        """Read a bounded, paginated snapshot of ARTEX's global findings."""
        collected: list[dict[str, Any]] = []
        total: int | None = None
        page = 1
        while len(collected) < MAX_FINDINGS_IMPORT:
            result = self._request(
                "GET",
                f"/api/exploration/findings?page={page}&limit={FINDINGS_PAGE_SIZE}",
            )
            if not isinstance(result, dict):
                raise ArtexError(
                    "ARTEX returned an unexpected paginated findings response"
                )
            items = result.get("items")
            page_total = result.get("total")
            result_page = result.get("page")
            result_page_size = result.get("page_size")
            if (
                not isinstance(items, list)
                or type(page_total) is not int
                or page_total < 0
                or type(result_page) is not int
                or result_page != page
                or type(result_page_size) is not int
                or result_page_size != FINDINGS_PAGE_SIZE
                or len(items) > FINDINGS_PAGE_SIZE
                or len(collected) + len(items) > page_total
            ):
                raise ArtexError(
                    "ARTEX findings response is missing valid items/total fields"
                )
            if total is None:
                total = page_total
            elif page_total != total:
                raise ArtexError(
                    "ARTEX findings changed during pagination; retry the sync"
                )
            for item in items:
                if not isinstance(item, dict):
                    raise ArtexError("ARTEX returned a malformed finding record")
                collected.append(item)
                if len(collected) >= MAX_FINDINGS_IMPORT:
                    break
            if not items or len(collected) >= total:
                break
            page += 1

        expected = total or 0
        complete = len(collected) >= expected
        return {
            "items": collected,
            "total": expected,
            "retrieved": len(collected),
            "complete": complete,
            "limit": MAX_FINDINGS_IMPORT,
        }

    def pause_task(self, task_id: str) -> bool:
        """Fail-safe pause for a task whose create response violates the requested gate policy."""
        result = self.control_task(task_id, "pause")
        return isinstance(result, dict) and result.get("paused") is True

    def create_local_lab_task(
        self,
        *,
        target: str,
        company_name: str | None = None,
        name: str,
        goal: str,
        timeout_seconds: int = 900,
        expected_mythic_context_sha256: str | None = None,
    ) -> ArtexTaskResult:
        """Create an ARTEX task whose only initial egress scope is one RFC1918 host."""
        self._require_operator("task and company creation")
        target_ip = validate_lab_target(target)
        name = _validate_text(name, "task name", 80)
        goal = _validate_text(goal, "task goal", 2000)
        if not MIN_TASK_TIMEOUT_SECONDS <= timeout_seconds <= MAX_TASK_TIMEOUT_SECONDS:
            raise ValueError(
                f"task timeout must be between {MIN_TASK_TIMEOUT_SECONDS} and "
                f"{MAX_TASK_TIMEOUT_SECONDS} seconds"
            )

        # Load the immutable MYTHIC snapshot before the first ARTEX mutation
        # (company creation). Missing or invalid context cannot leave partial state.
        from .architecture_snapshot import load_architecture_snapshot

        mythic_context = load_architecture_snapshot()
        if expected_mythic_context_sha256 is not None and (
            not isinstance(expected_mythic_context_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", expected_mythic_context_sha256)
            or mythic_context["sha256"] != expected_mythic_context_sha256
        ):
            raise ArtexError(
                "MYTHIC architecture snapshot changed after plan approval; no ARTEX company or task was created"
            )

        # This is an authenticated operator API action. ARTEX records the company
        # scope as operator-entered and snapshots its egress grant into the task.
        company_name = (
            _validate_text(company_name, "company name", 80)
            if company_name is not None
            else f"MYTHIC-LAB-{uuid.uuid4().hex[:12]}"
        )
        company = self._request(
            "POST",
            "/api/companies",
            {
                "name": company_name,
                "scope": [{"kind": "ip", "value": target_ip}],
            },
        )
        if not isinstance(company, dict):
            raise ArtexError("ARTEX returned an unexpected company-creation response")
        company_id = company.get("id")
        scope_added = company.get("scope_added")
        if (
            not isinstance(company_id, int)
            or isinstance(company_id, bool)
            or company_id <= 0
            or type(scope_added) is not int
            or scope_added != 1
        ):
            raise ArtexError(
                "ARTEX did not confirm exactly one approved lab-host scope; task was not created"
            )
        self.verify_local_lab_company_identity(
            company_id=company_id,
            company_name=company_name,
            target=target_ip,
        )

        description = (
            f"MYTHIC-managed local CTF lab assessment. The only initial approved host is {target_ip}. "
            "Do not expand beyond the declared scope."
        )
        task_payload = {
            "name": name,
            "description": description,
            "goal": goal,
            "company_ids": [company_id],
            "timeout_seconds": timeout_seconds,
            "target_gate": True,
            "turbo": False,
            "seed_first_intent": False,
            "coverage_enabled": True,
            "task_mode": "goal",
            "mythic_context": mythic_context,
        }
        task = self._request("POST", "/api/tasks", task_payload)
        if not isinstance(task, dict):
            raise ArtexError(
                f"ARTEX accepted the task request but returned an unexpected response; "
                f"company {company_id} remains available for inspection"
            )
        task_id_value = task.get("id")
        if (
            isinstance(task_id_value, int)
            and not isinstance(task_id_value, bool)
            and task_id_value > 0
        ):
            task_id = str(task_id_value)
        elif isinstance(task_id_value, str) and task_id_value.strip().isdigit():
            task_id = task_id_value.strip()
        else:
            raise ArtexError(
                f"ARTEX accepted the task request but returned no recognizable task id; "
                f"company {company_id} remains available for inspection"
            )

        # The ARTEX handler attaches the immutable version in the task creation
        # transaction, before its background planner/worker launch. Verify that
        # the task has the exact source bytes; pause on a missing/mismatched result.
        try:
            mounted_context = self.task_mythic_context(task_id)
        except ArtexError as exc:
            mounted_context = {"mounted": False, "error": str(exc)}
        snapshot_record = mounted_context.get("snapshot")
        if (
            mounted_context.get("mounted") is not True
            or not isinstance(snapshot_record, dict)
            or snapshot_record.get("version") != mythic_context["version"]
            or snapshot_record.get("sha256") != mythic_context["sha256"]
        ):
            paused = False
            try:
                paused = self.pause_task(task_id)
            except ArtexError:
                pass
            outcome = (
                "ARTEX task was paused by the MYTHIC context fail-safe."
                if paused
                else "ARTEX pause could not be confirmed; inspect the task immediately."
            )
            raise ArtexError(
                f"ARTEX created task {task_id} but did not confirm the exact MYTHIC architecture snapshot. {outcome}"
            )

        target_gate = task.get("target_gate") is True
        turbo = task.get("turbo") is True
        linked_companies = task.get("company_ids")
        if (
            not target_gate
            or turbo
            or not isinstance(linked_companies, list)
            or company_id not in linked_companies
        ):
            paused = False
            pause_error = ""
            try:
                paused = self.pause_task(task_id)
            except ArtexError as exc:
                pause_error = str(exc)
            if paused:
                outcome = (
                    "The task was immediately paused by the integration fail-safe."
                )
            else:
                outcome = "The integration fail-safe could not confirm a pause; inspect ARTEX immediately."
                if pause_error:
                    outcome += f" Pause request error: {pause_error[:180]}"
            raise ArtexError(
                f"ARTEX created task {task_id}, but its returned scope/gate settings did not "
                f"match the requested configuration. {outcome}"
            )

        return ArtexTaskResult(
            base_url=self.base_url,
            company_id=company_id,
            company_name=company_name,
            task_id=task_id,
            task_name=name,
            target=target_ip,
            target_gate=target_gate,
            turbo=turbo,
            raw_task=task,
        )


def _validate_text(value: str, label: str, maximum: int) -> str:
    normalized = value.strip()
    if not normalized or len(normalized) > maximum:
        raise ValueError(f"{label} must contain 1-{maximum} characters")
    if any(ord(char) < 32 and char not in "\t\n\r" for char in normalized):
        raise ValueError(f"{label} contains unsupported control characters")
    return normalized


def _validate_task_id(value: str) -> str:
    normalized = str(value).strip()
    if not re.fullmatch(r"[1-9][0-9]{0,17}", normalized):
        raise ValueError("ARTEX task id must be a positive decimal integer")
    return normalized
