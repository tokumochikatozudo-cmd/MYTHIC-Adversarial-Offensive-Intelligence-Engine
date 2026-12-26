from __future__ import annotations

"""Durable, approval-gated HTB TunnelMadness workflow.

DAG: preflight -> static solve -> one TCP session -> independent verification.
A transport error after write-ahead binding is interrupted_unknown and cannot replay.
"""

import hashlib, hmac, json, os, re, threading, uuid, zipfile
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from typing import Any

from mythic_paths import private_data_root
from .ctf_instance import CTFInstanceError, endpoint_from_contract, validate_ctf_endpoint
from .ctf_tunnelmadness import (
    CHALLENGE_ID, EXPECTED_ARCHIVE_NAME, EXPECTED_BINARY_SHA256,
    EXPECTED_MEMBER_NAME, TunnelMadnessError, analyze_tunnelmadness_binary,
    execute_tunnelmadness_session, sha256,
)
from .intake import IntakeError, load_intake
from .planning import PlanError, load_plan
from .task_registry import create_task_envelope
from .workflow_supervisor import WorkflowError, WorkflowSupervisor

TUNNELMADNESS_STEPS = [
    {"step_id":"preflight","capability":"ctf_tunnelmadness_preflight","depends_on":[],"effect":"read_only","idempotent":True,"max_attempts":2},
    {"step_id":"analyze","capability":"ctf_tunnelmadness_analysis","depends_on":["preflight"],"effect":"read_only","idempotent":True,"max_attempts":2},
    {"step_id":"execute","capability":"ctf_tunnelmadness_session","depends_on":["analyze"],"effect":"remote_mutation","idempotent":False,"max_attempts":1},
    {"step_id":"verify","capability":"ctf_tunnelmadness_verification","depends_on":["execute"],"effect":"read_only","idempotent":True,"max_attempts":2},
]


class TunnelMadnessWorkflowError(RuntimeError):
    """The TunnelMadness workflow could not safely advance or verify."""


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",",":"), ensure_ascii=False).encode("utf-8")


def _sha(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _storage_root() -> Path:
    return private_data_root() / "ctf" / CHALLENGE_ID


def _has_link_component(path: Path) -> bool:
    current = Path(os.path.abspath(path)).anchor
    cursor = Path(current)
    for part in Path(os.path.abspath(path)).parts[1:]:
        cursor = cursor / part
        try:
            if cursor.is_symlink() or (hasattr(cursor,"is_junction") and cursor.is_junction()):
                return True
        except OSError:
            return True
    return False


def _safe_directory(path: Path) -> Path:
    if _has_link_component(path):
        raise TunnelMadnessWorkflowError("artifact path contains a symlink or junction")
    path.mkdir(parents=True, exist_ok=True)
    if _has_link_component(path) or not path.is_dir():
        raise TunnelMadnessWorkflowError("artifact directory is not a safe regular directory")
    return path


def _write_atomic(path: Path, raw: bytes) -> None:
    _safe_directory(path.parent)
    if path.is_symlink() or (hasattr(path,"is_junction") and path.is_junction()):
        raise TunnelMadnessWorkflowError("refusing to write through a linked artifact path")
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        with temporary.open("xb") as handle:
            handle.write(raw); handle.flush(); os.fsync(handle.fileno())
        if path.exists() and path.read_bytes() != raw:
            raise TunnelMadnessWorkflowError(f"refusing to overwrite conflicting artifact {path.name}")
        if not path.exists():
            os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _write_json(path: Path, value: dict[str, Any]) -> None:
    _write_atomic(path, _canonical(value) + b"\n")


def _blob_path(relative_blob: str, expected_sha256: str) -> Path:
    if not isinstance(relative_blob,str) or not relative_blob:
        raise TunnelMadnessWorkflowError("intake blob reference is malformed")
    store = (private_data_root() / "intake").resolve(strict=True)
    path = store / relative_blob
    if _has_link_component(path):
        raise TunnelMadnessWorkflowError("intake blob path contains a link or junction")
    try:
        resolved = path.resolve(strict=True); resolved.relative_to(store)
    except (OSError,ValueError) as exc:
        raise TunnelMadnessWorkflowError("intake blob escapes the content-addressed store") from exc
    if not resolved.is_file() or sha256(resolved.read_bytes()) != expected_sha256:
        raise TunnelMadnessWorkflowError("intake blob is absent or failed SHA-256")
    return resolved


def _verified_inputs(intake_id: str, planning_preview_id: str):
    try:
        intake, preview = load_intake(intake_id), load_plan(planning_preview_id)
    except (IntakeError,PlanError,OSError,ValueError) as exc:
        raise TunnelMadnessWorkflowError("MYTHIC intake or planning preview failed integrity validation") from exc
    if (
        intake.get("status") != "ready_for_planning_review" or intake.get("issues")
        or preview.get("intake_id") != intake_id
        or preview.get("status") != "proposed_for_human_review"
        or preview.get("execution_authorized") is not False
        or preview.get("scope",{}).get("source") != "verified_local_intake_only"
    ):
        raise TunnelMadnessWorkflowError("requires a complete matching intake and non-authorizing local review plan")
    policy = preview.get("resource_policy",{})
    if any(policy.get(key) is not False for key in (
        "code_execution_allowed","network_access_allowed","dynamic_testing_allowed","source_mutation_allowed"
    )):
        raise TunnelMadnessWorkflowError("planning preview does not preserve static-only intake policy")
    if preview.get("scope",{}).get("primary_domain") != "reverse_engineering":
        raise TunnelMadnessWorkflowError("planning preview does not classify reverse engineering")

    archive_record = next((item for item in intake.get("artifacts",[])
        if isinstance(item,dict) and item.get("relative_path")==EXPECTED_ARCHIVE_NAME
        and item.get("status")=="preserved"),None)
    if not isinstance(archive_record,dict):
        raise TunnelMadnessWorkflowError(f"verified intake lacks {EXPECTED_ARCHIVE_NAME}")
    member_records = [item for item in archive_record.get("archive",{}).get("members",[])
        if isinstance(item,dict) and item.get("status")=="preserved"]
    if len(member_records)!=1 or member_records[0].get("name")!=EXPECTED_MEMBER_NAME:
        raise TunnelMadnessWorkflowError("archive inventory differs from registered profile")
    member_record = member_records[0]
    refs = {item.get("relative_path"):item for item in preview.get("artifact_refs",[]) if isinstance(item,dict)}
    archive_ref, member_ref = refs.get(EXPECTED_ARCHIVE_NAME), refs.get(EXPECTED_MEMBER_NAME)
    if (
        not isinstance(archive_ref,dict) or archive_ref.get("sha256")!=archive_record.get("sha256")
        or archive_ref.get("blob")!=archive_record.get("blob")
        or not isinstance(member_ref,dict)
        or member_ref.get("sha256")!=EXPECTED_BINARY_SHA256
        or member_record.get("sha256")!=EXPECTED_BINARY_SHA256
        or member_ref.get("blob")!=member_record.get("blob")
    ):
        raise TunnelMadnessWorkflowError("challenge archive/member references differ from registered profile")
    archive_bytes = _blob_path(archive_record["blob"],archive_record["sha256"]).read_bytes()
    if len(archive_bytes)>10_000_000:
        raise TunnelMadnessWorkflowError("challenge archive exceeds size limit")
    try:
        with zipfile.ZipFile(BytesIO(archive_bytes)) as archive:
            files=[item for item in archive.infolist() if not item.is_dir()]
            if len(files)!=1 or files[0].filename!=EXPECTED_MEMBER_NAME:
                raise TunnelMadnessWorkflowError("archive contains unexpected files")
            if files[0].file_size>2_000_000 or files[0].flag_bits&1:
                raise TunnelMadnessWorkflowError("archive member is encrypted or exceeds size limit")
            binary=archive.read(files[0])
    except (OSError,zipfile.BadZipFile,RuntimeError) as exc:
        raise TunnelMadnessWorkflowError("challenge ZIP could not be read safely") from exc
    if sha256(binary)!=EXPECTED_BINARY_SHA256:
        raise TunnelMadnessWorkflowError("binary hash does not match the registered TunnelMadness profile")
    preserved = _blob_path(member_record["blob"],member_record["sha256"]).read_bytes()
    if preserved!=binary:
        raise TunnelMadnessWorkflowError("preserved member differs from extracted source bytes")
    return intake, preview, binary, sha256(archive_bytes)


def preflight_tunnelmadness(intake_id: str, planning_preview_id: str, *, host: str, port: int) -> dict[str,Any]:
    try:
        host,port=validate_ctf_endpoint(host,port)
    except CTFInstanceError as exc:
        raise TunnelMadnessWorkflowError(str(exc)) from exc
    intake,preview,binary,archive_digest=_verified_inputs(intake_id,planning_preview_id)
    return {
        "challenge_id":CHALLENGE_ID,"intake_id":intake_id,"planning_preview_id":planning_preview_id,
        "archive_sha256":archive_digest,"binary_sha256":sha256(binary),"binary_bytes":len(binary),
        "planning_preview_integrity_sha256":preview["integrity_sha256"],
        "intake_integrity_sha256":intake["integrity_sha256"],
        "endpoint":{"host":host,"port":port,"protocol":"TCP"},
        "network_policy":{"connections":1,"host_discovery":False,"port_scanning":False,
            "endpoint_expansion":False,"automatic_retry":False,"remote_command_execution":False},
    }


def _analysis_path(workflow_id: str) -> Path:
    if not re.fullmatch(r"wf-[0-9a-f]{32}",workflow_id):
        raise TunnelMadnessWorkflowError("invalid workflow ID")
    return _storage_root()/"workflows"/workflow_id/"analysis.json"


def _run_directory(run_id: str) -> Path:
    if not re.fullmatch(r"tm-[0-9a-f]{32}",run_id):
        raise TunnelMadnessWorkflowError("invalid TunnelMadness run ID")
    return _storage_root()/"runs"/run_id


def _append_event(path: Path, run_id: str, event_type: str, payload: dict[str,Any]) -> None:
    events=_read_events(path) if path.exists() else []
    body={"sequence":len(events)+1,"run_id":run_id,"event_type":event_type,
        "captured_at":datetime.now(UTC).isoformat().replace("+00:00","Z"),
        "payload":payload,"previous_sha256":events[-1]["event_sha256"] if events else "0"*64}
    event={**body,"event_sha256":_sha(body)}
    with path.open("ab") as handle:
        handle.write(_canonical(event)+b"\n");handle.flush();os.fsync(handle.fileno())


def _read_events(path: Path) -> list[dict[str,Any]]:
    if _has_link_component(path.parent) or path.is_symlink():
        raise TunnelMadnessWorkflowError("event history contains a symlink or junction")
    try: lines=path.read_text(encoding="utf-8").splitlines()
    except OSError as exc: raise TunnelMadnessWorkflowError("event history is unavailable") from exc
    events=[]; previous="0"*64
    for expected,line in enumerate(lines,1):
        try: event=json.loads(line)
        except json.JSONDecodeError as exc: raise TunnelMadnessWorkflowError("event JSON is invalid") from exc
        if not isinstance(event,dict): raise TunnelMadnessWorkflowError("event is not an object")
        body={key:value for key,value in event.items() if key!="event_sha256"}
        if event.get("sequence")!=expected or event.get("previous_sha256")!=previous or event.get("event_sha256")!=_sha(body):
            raise TunnelMadnessWorkflowError("event chain or sequence validation failed")
        previous=event["event_sha256"];events.append(event)
    return events


def _frame(direction: str, raw: bytes) -> bytes:
    if direction not in {"CLIENT","SERVER"}: raise TunnelMadnessWorkflowError("invalid transcript direction")
    return f"< {direction} {len(raw)} >\n".encode("ascii")+raw


def _unframe(raw: bytes) -> tuple[bytes,bytes]:
    cursor=0; output={}; header=re.compile(rb"< (CLIENT|SERVER) ([0-9]{1,8}) >\n")
    while cursor<len(raw):
        match=header.match(raw,cursor)
        if not match: raise TunnelMadnessWorkflowError("transcript framing is invalid")
        start=match.end();end=start+int(match.group(2))
        if end>len(raw) or match.group(1) in output: raise TunnelMadnessWorkflowError("transcript is truncated or duplicated")
        output[match.group(1)]=raw[start:end];cursor=end
    if set(output)!={b"CLIENT",b"SERVER"}: raise TunnelMadnessWorkflowError("transcript lacks client/server record")
    return output[b"CLIENT"],output[b"SERVER"]


def _receipt(adapter_id: str,digest: str,**extra: Any) -> dict[str,Any]:
    return {"schema_version":1,"adapter_id":adapter_id,"adapter_version":1,
        "output_sha256":digest,"output_ref":f"sha256:{digest}",**extra}


def create_tunnelmadness_workflow(intake_id: str, *, planning_preview_id: str, host: str,
    port: int, supervisor: WorkflowSupervisor|None=None) -> dict[str,Any]:
    """Create the workflow contract; no remote connection is made."""
    preflight=preflight_tunnelmadness(intake_id,planning_preview_id,host=host,port=port)
    contract=create_task_envelope("ctf_tunnelmadness_execution",inputs={
        "challenge_id":CHALLENGE_ID,"intake_id":intake_id,"planning_preview_id":planning_preview_id,
        "host":preflight["endpoint"]["host"],"port":str(preflight["endpoint"]["port"])})
    store=supervisor or WorkflowSupervisor()
    workflow=store.create_workflow(contract,TUNNELMADNESS_STEPS,deadline_seconds=1800)
    return {**workflow,"preflight_manifest_sha256":_sha(preflight),
        "approval_required":True,"execution_started":False,"network_access":False}


def _heartbeat(store: WorkflowSupervisor,workflow_id: str,step_id: str,token: str):
    stop=threading.Event()
    def beat():
        while not stop.wait(8):
            try: store.heartbeat(workflow_id,step_id,token)
            except WorkflowError: stop.set()
    thread=threading.Thread(target=beat,name=f"mythic-tunnel-{step_id}",daemon=True);thread.start()
    return stop,thread


def _run_local_step(store: WorkflowSupervisor,workflow_id: str,step_id: str,capability: str,
    operation,source_artifact_sha256: str|None=None) -> dict[str,Any]:
    claim=store.claim_step(workflow_id,step_id)
    stop,thread=_heartbeat(store,workflow_id,step_id,claim["lease_token"])
    try:
        output=operation()
        if not isinstance(output,dict): raise TunnelMadnessWorkflowError("local adapter returned non-object result")
        digest=_sha(output);extra={}
        if source_artifact_sha256 is not None: extra["source_artifact_sha256"]=source_artifact_sha256
        store.complete_step(workflow_id,step_id,claim["lease_token"],output_sha256=digest,
            receipt=_receipt(capability,digest,**extra))
        return {"output":output,"digest":digest}
    except Exception:
        current=store.get_workflow(workflow_id)
        active=next(item for item in current["steps"] if item["step_id"]==step_id)
        if active["state"]=="running":
            store.fail_step(workflow_id,step_id,claim["lease_token"],error_code=f"{step_id}_failed",retryable=True)
        raise
    finally:
        stop.set();thread.join(timeout=1)



def _execute_session_step(
    store: WorkflowSupervisor, workflow_id: str, contract: dict[str,Any],
    analysis: dict[str,Any],
) -> dict[str,Any]:
    endpoint=endpoint_from_contract(contract["inputs"])
    route=analysis.get("route")
    if not isinstance(route,str) or not route:
        raise TunnelMadnessWorkflowError("static solver output lacks a route")
    run_id=f"tm-{uuid.uuid4().hex}"
    run_dir=_safe_directory(_run_directory(run_id))
    plan={
        "schema_version":1,"run_id":run_id,"workflow_id":workflow_id,
        "challenge_id":CHALLENGE_ID,"intake_id":contract["inputs"]["intake_id"],
        "planning_preview_id":contract["inputs"]["planning_preview_id"],
        "endpoint":endpoint,"binary_sha256":analysis["binary_sha256"],
        "maze_sha256":analysis["maze"]["maze_sha256"],"route":route,
        "route_length":len(route),
        "network_policy":{"connections":1,"host_discovery":False,"port_scanning":False,
            "endpoint_expansion":False,"automatic_retry":False,"remote_command_execution":False},
        "created_at":datetime.now(UTC).isoformat().replace("+00:00","Z"),
    }
    plan["plan_sha256"]=_sha(plan)
    _write_json(run_dir/"plan.json",plan)
    # The immutable transcript is created once, after the response is captured.
    events_path=run_dir/"events.jsonl"
    _append_event(events_path,run_id,"workflow_run_created",{
        "workflow_id":workflow_id,"plan_sha256":plan["plan_sha256"]})
    _append_event(events_path,run_id,"exact_endpoint_pinned",endpoint)
    _append_event(events_path,run_id,"static_route_bound",{
        "route_length":len(route),"binary_sha256":analysis["binary_sha256"]})

    claim=store.claim_step(workflow_id,"execute")
    stop,thread=_heartbeat(store,workflow_id,"execute",claim["lease_token"])
    bound=False
    try:
        # The immutable run and exact target are committed before socket creation.
        store.record_ctf_run_binding(
            workflow_id,"execute",claim["lease_token"],run_id=run_id,
            plan_sha256=plan["plan_sha256"],endpoint=endpoint)
        bound=True
        _append_event(events_path,run_id,"pre_network_run_binding_committed",{
            "workflow_id":workflow_id,"run_id":run_id,
            "plan_sha256":plan["plan_sha256"],"endpoint":endpoint,"no_replay":True})
        session=execute_tunnelmadness_session(endpoint["host"],endpoint["port"],route)
        transcript=_frame("CLIENT",session["client_input"])+_frame("SERVER",session["server_output"])
        _write_atomic(run_dir/"transcript.bin",transcript)
        body={
            "schema_version":1,"run_id":run_id,"workflow_id":workflow_id,
            "challenge_id":CHALLENGE_ID,"intake_id":contract["inputs"]["intake_id"],
            "planning_preview_id":contract["inputs"]["planning_preview_id"],
            "endpoint":endpoint,"binary_sha256":analysis["binary_sha256"],
            "maze_sha256":analysis["maze"]["maze_sha256"],"route":route,
            "route_length":len(route),"connection_count":session["connection_count"],
            "automatic_retry":session["automatic_retry"],
            "client_input_sha256":session["client_input_sha256"],
            "server_output_sha256":session["server_output_sha256"],
            "transcript_sha256":sha256(transcript),
            "server_output_bytes":len(session["server_output"]),
            "flag":session["flag"],"status":session["status"],
            "created_at":datetime.now(UTC).isoformat().replace("+00:00","Z")}
        body["report_sha256"]=_sha(body)
        _write_json(run_dir/"report.json",body)
        _append_event(events_path,run_id,"client_route_sent",{
            "client_input_sha256":session["client_input_sha256"],"route_length":len(route)})
        _append_event(events_path,run_id,"server_response_preserved",{
            "server_output_sha256":session["server_output_sha256"],
            "transcript_sha256":body["transcript_sha256"],
            "response_bytes":body["server_output_bytes"]})
        _append_event(events_path,run_id,"remote_result_observed",{
            "status":session["status"],"flag_observed":bool(session["flag"]),
            "report_sha256":body["report_sha256"]})
        if session["status"]!="completed_verified":
            store.fail_step(workflow_id,"execute",claim["lease_token"],
                error_code="remote_session_result_unverified",retryable=False)
            return {"status":"needs_reconciliation","run_id":run_id,"report":body}
        receipt={
            "schema_version":1,"adapter_id":"ctf_tunnelmadness_session",
            "adapter_version":1,"workflow_id":workflow_id,"run_id":run_id,
            "challenge_id":CHALLENGE_ID,"endpoint":endpoint,
            "status":"completed_verified","report_sha256":body["report_sha256"],
            "output_sha256":body["report_sha256"]}
        store.complete_step(workflow_id,"execute",claim["lease_token"],
            output_sha256=body["report_sha256"],receipt=receipt)
        store.record_component_handoff(
            workflow_id,"tunnelmadness_adapter","completion_verifier",
            artifact_sha256=body["report_sha256"],artifact_kind="execution_report",
            trust_state="adapter_report_unverified",step_id="execute")
        return {"status":"completed_verified","run_id":run_id,"report":body}
    except Exception:
        current=store.get_workflow(workflow_id)
        active=next(item for item in current["steps"] if item["step_id"]=="execute")
        if active["state"]=="running":
            if bound or store.ctf_run_binding(workflow_id) is not None:
                # Once the write-ahead receipt exists, uncertainty is terminal:
                # never replay even if failure happened before the socket call.
                store.fail_step(workflow_id,"execute",claim["lease_token"],
                    error_code="remote_execution_uncertain",retryable=False)
            else:
                # No write-ahead binding means the transport boundary was never crossed.
                store.release_unstarted_ctf_step(
                    workflow_id,"execute",claim["lease_token"],
                    reason="pre-network binding did not commit")
        raise
    finally:
        stop.set()
        thread.join(timeout=1)


def verify_tunnelmadness_run(run_id: str) -> dict[str,Any]:
    """Independently verify source hashes, recomputed route, transcript and events."""
    run_dir=_run_directory(run_id)
    if _has_link_component(run_dir):
        raise TunnelMadnessWorkflowError("run directory contains a symlink or junction")
    try:
        plan=json.loads((run_dir/"plan.json").read_text(encoding="utf-8"))
        report=json.loads((run_dir/"report.json").read_text(encoding="utf-8"))
        transcript=(run_dir/"transcript.bin").read_bytes()
    except (OSError,json.JSONDecodeError) as exc:
        raise TunnelMadnessWorkflowError("run plan/report/transcript is missing or malformed") from exc
    plan_body={key:value for key,value in plan.items() if key!="plan_sha256"}
    report_body={key:value for key,value in report.items() if key!="report_sha256"}
    expected_status=report.get("status")
    if (
        plan.get("plan_sha256")!=_sha(plan_body)
        or report.get("report_sha256")!=_sha(report_body)
        or plan.get("run_id")!=run_id or report.get("run_id")!=run_id
        or plan.get("workflow_id")!=report.get("workflow_id")
        or plan.get("challenge_id")!=CHALLENGE_ID
        or report.get("challenge_id")!=CHALLENGE_ID
        or plan.get("endpoint")!=report.get("endpoint")
        or expected_status not in {"completed_verified","response_without_flag"}
        or report.get("connection_count")!=1
        or report.get("automatic_retry") is not False
    ):
        raise TunnelMadnessWorkflowError("run identity, digest or session semantics are invalid")
    try:
        endpoint=report["endpoint"]
        host,port=validate_ctf_endpoint(endpoint["host"],endpoint["port"])
    except (KeyError,TypeError,CTFInstanceError) as exc:
        raise TunnelMadnessWorkflowError("preserved endpoint is invalid") from exc
    expected_endpoint={"host":host,"port":port,"protocol":"TCP"}
    if endpoint!=expected_endpoint:
        raise TunnelMadnessWorkflowError("preserved endpoint is not canonical")

    _intake,_preview,binary,_archive_sha=_verified_inputs(
        report["intake_id"],report["planning_preview_id"])
    if sha256(binary)!=report.get("binary_sha256") or sha256(binary)!=plan.get("binary_sha256"):
        raise TunnelMadnessWorkflowError("run binary differs from preserved challenge source")
    analysis=analyze_tunnelmadness_binary(binary)
    if (
        analysis["route"]!=report.get("route") or analysis["route"]!=plan.get("route")
        or analysis["maze"]["maze_sha256"]!=report.get("maze_sha256")
        or analysis["maze"]["maze_sha256"]!=plan.get("maze_sha256")
    ):
        raise TunnelMadnessWorkflowError("preserved solver route differs from independent recomputation")
    if sha256(transcript)!=report.get("transcript_sha256"):
        raise TunnelMadnessWorkflowError("session transcript failed SHA-256 verification")
    client_input,server_output=_unframe(transcript)
    expected_input=b"\n".join(move.encode("ascii") for move in analysis["route"])+b"\n"
    if (
        client_input!=expected_input
        or sha256(client_input)!=report.get("client_input_sha256")
        or sha256(server_output)!=report.get("server_output_sha256")
        or len(server_output)!=report.get("server_output_bytes")
    ):
        raise TunnelMadnessWorkflowError("session transcript differs from the solver or report")
    match=re.search(rb"HTB\{[^\r\n\x00]{1,160}\}",server_output)
    flag=match.group(0).decode("ascii","replace") if match else None
    if expected_status=="completed_verified" and (not flag or report.get("flag")!=flag):
        raise TunnelMadnessWorkflowError("server transcript does not contain the reported flag")
    if expected_status=="response_without_flag" and (flag or report.get("flag") is not None):
        raise TunnelMadnessWorkflowError("flag state conflicts with the preserved response")

    events=_read_events(run_dir/"events.jsonl")
    by_type={item["event_type"]:item for item in events}
    required={
        "workflow_run_created","exact_endpoint_pinned","static_route_bound",
        "pre_network_run_binding_committed","client_route_sent",
        "server_response_preserved","remote_result_observed"}
    if not required.issubset(by_type):
        raise TunnelMadnessWorkflowError("event chain is incomplete for a completed session")
    if (
        by_type["pre_network_run_binding_committed"]["payload"].get("endpoint")!=endpoint
        or by_type["remote_result_observed"]["payload"].get("report_sha256")!=report["report_sha256"]
        or by_type["server_response_preserved"]["payload"].get("transcript_sha256")!=report["transcript_sha256"]
        or by_type["client_route_sent"]["payload"].get("client_input_sha256")!=report["client_input_sha256"]
    ):
        raise TunnelMadnessWorkflowError("event receipts do not match the immutable session report")
    return {
        "status":expected_status,"run_id":run_id,"workflow_id":report["workflow_id"],
        "challenge_id":CHALLENGE_ID,"endpoint":endpoint,
        "binary_sha256":sha256(binary),"route_length":len(analysis["route"]),
        "route_recomputed":True,"transcript_sha256":sha256(transcript),
        "event_chain_valid":True,"artifacts_valid":True,
        "report_sha256":report["report_sha256"],"flag":flag,
        "run_directory":str(run_dir)}



def run_tunnelmadness_workflow(
    workflow_id: str, *, workflow_approval_code: str,
    confirm_authorized_instance: bool,
    supervisor: WorkflowSupervisor|None=None,
) -> dict[str,Any]:
    """Run the approved DAG; the remote stage is exactly one non-replayable session."""
    if confirm_authorized_instance is not True:
        raise TunnelMadnessWorkflowError("explicit confirmation of the exact spawned HTB instance is required")
    store=supervisor or WorkflowSupervisor()
    workflow=store.get_workflow(workflow_id)
    if workflow.get("task_class")!="ctf_tunnelmadness_execution":
        raise TunnelMadnessWorkflowError("workflow is not the registered TunnelMadness task class")
    if not isinstance(workflow_approval_code,str) or not hmac.compare_digest(
        workflow_approval_code,workflow["approval_code"]):
        raise TunnelMadnessWorkflowError("approval code does not match this exact persisted workflow")
    if [item["step_id"] for item in workflow["steps"]]!=["preflight","analyze","execute","verify"]:
        raise TunnelMadnessWorkflowError("persisted workflow DAG differs from the registered graph")
    if workflow["state"]=="awaiting_approval":
        store.approve_workflow(workflow_id,workflow_approval_code,confirm_authorized_lab=True)
    elif workflow["state"] not in {"ready","running","needs_reconciliation"}:
        return {"workflow":workflow,"status":workflow["state"],"automatic_retry":False}

    contract=store.task_contract(workflow_id)
    inputs=contract["inputs"]
    endpoint=endpoint_from_contract(inputs)
    intake_id,preview_id=inputs["intake_id"],inputs["planning_preview_id"]
    states={item["step_id"]:item for item in store.get_workflow(workflow_id)["steps"]}

    if states["execute"]["state"]=="interrupted_unknown":
        return {"workflow":store.get_workflow(workflow_id),
            "status":"needs_reconciliation",
            "ctf_run_binding":store.ctf_run_binding(workflow_id),
            "automatic_retry":False}

    if states["preflight"]["state"]=="pending":
        result=_run_local_step(store,workflow_id,"preflight",
            "ctf_tunnelmadness_preflight",
            lambda:preflight_tunnelmadness(intake_id,preview_id,
                host=endpoint["host"],port=endpoint["port"]))
        store.record_component_handoff(
            workflow_id,"intake","tunnelmadness_adapter",
            artifact_sha256=result["digest"],artifact_kind="preflight_manifest",
            trust_state="source_provenance_preserved",step_id="preflight")

    states={item["step_id"]:item for item in store.get_workflow(workflow_id)["steps"]}
    if states["analyze"]["state"]=="pending":
        def analyse()->dict[str,Any]:
            _intake,_preview,binary,_archive_digest=_verified_inputs(intake_id,preview_id)
            report=analyze_tunnelmadness_binary(binary)
            if report["binary_sha256"]!=EXPECTED_BINARY_SHA256:
                raise TunnelMadnessWorkflowError("binary is outside the registered challenge profile")
            folder=_safe_directory(_analysis_path(workflow_id).parent)
            _write_json(folder/"analysis.json",report)
            return report
        _run_local_step(store,workflow_id,"analyze",
            "ctf_tunnelmadness_analysis",analyse)

    states={item["step_id"]:item for item in store.get_workflow(workflow_id)["steps"]}
    if states["execute"]["state"]=="pending":
        analysis_path=_analysis_path(workflow_id)
        if _has_link_component(analysis_path) or not analysis_path.is_file():
            raise TunnelMadnessWorkflowError("persisted static analysis is missing")
        try:
            analysis=json.loads(analysis_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise TunnelMadnessWorkflowError("persisted static analysis is malformed") from exc
        receipt=store.step_receipt(workflow_id,"analyze")
        if not isinstance(receipt,dict) or _sha(analysis)!=receipt.get("output_sha256"):
            raise TunnelMadnessWorkflowError("static analysis differs from its durable success receipt")
        result=_execute_session_step(store,workflow_id,contract,analysis)
        if result["status"]!="completed_verified":
            return {"workflow":store.get_workflow(workflow_id),
                "status":"needs_reconciliation","run_id":result.get("run_id"),
                "report":result.get("report"),"automatic_retry":False}

    states={item["step_id"]:item for item in store.get_workflow(workflow_id)["steps"]}
    if states["execute"]["state"]=="interrupted_unknown":
        return {"workflow":store.get_workflow(workflow_id),
            "status":"needs_reconciliation",
            "ctf_run_binding":store.ctf_run_binding(workflow_id),
            "automatic_retry":False}

    if states["execute"]["state"]!="succeeded":
        return {"workflow":store.get_workflow(workflow_id),
            "status":store.get_workflow(workflow_id)["state"],"automatic_retry":False}

    states={item["step_id"]:item for item in store.get_workflow(workflow_id)["steps"]}
    if states["verify"]["state"]=="pending":
        execute_receipt=store.step_receipt(workflow_id,"execute")
        if not isinstance(execute_receipt,dict):
            raise TunnelMadnessWorkflowError("remote execution has no durable result receipt")
        run_id=execute_receipt.get("run_id")
        verification=_run_local_step(
            store,workflow_id,"verify","ctf_tunnelmadness_verification",
            lambda:verify_tunnelmadness_run(run_id),
            source_artifact_sha256=execute_receipt["report_sha256"])
        store.record_component_handoff(
            workflow_id,"completion_verifier","evidence_ledger",
            artifact_sha256=execute_receipt["report_sha256"],
            artifact_kind="verified_completion_report",
            trust_state="independently_verified",step_id="verify")

    final=store.get_workflow(workflow_id)
    execute_receipt=store.step_receipt(workflow_id,"execute")
    run_id=execute_receipt.get("run_id") if isinstance(execute_receipt,dict) else None
    verification=verify_tunnelmadness_run(run_id) if run_id else None
    return {
        "workflow":final,"status":final["state"],"challenge_id":CHALLENGE_ID,
        "run_id":run_id,
        "report_sha256":execute_receipt.get("report_sha256") if isinstance(execute_receipt,dict) else None,
        "verification":verification,
        "flag":verification.get("flag") if isinstance(verification,dict) else None,
        "automatic_retry":False,
        "component_handoffs":store.component_handoffs(workflow_id),
    }


def reconcile_tunnelmadness_workflow(
    workflow_id: str, *, operator_confirmed: bool, note: str,
    supervisor: WorkflowSupervisor|None=None,
) -> dict[str,Any]:
    """Resolve uncertainty solely from a preserved report; never create another session."""
    if operator_confirmed is not True:
        raise TunnelMadnessWorkflowError("explicit operator confirmation is required for reconciliation")
    if not isinstance(note,str) or not 8<=len(note.strip())<=240:
        raise TunnelMadnessWorkflowError("reconciliation note must contain 8-240 characters")
    store=supervisor or WorkflowSupervisor()
    workflow=store.get_workflow(workflow_id)
    if workflow["task_class"]!="ctf_tunnelmadness_execution" or workflow["state"]!="needs_reconciliation":
        raise TunnelMadnessWorkflowError("workflow is not an uncertain TunnelMadness execution")
    execute=next(item for item in workflow["steps"] if item["step_id"]=="execute")
    if execute["state"]!="interrupted_unknown":
        raise TunnelMadnessWorkflowError("remote execution step is not interrupted-unknown")
    binding=store.ctf_run_binding(workflow_id)
    if binding is None:
        raise TunnelMadnessWorkflowError("no durable pre-network run identity exists; inspect supervisor state, do not replay")
    verification=verify_tunnelmadness_run(binding["run_id"])
    if verification.get("event_chain_valid") is not True or verification.get("artifacts_valid") is not True:
        raise TunnelMadnessWorkflowError("preserved run fails independent verification; do not replay")
    if verification["status"]=="response_without_flag":
        resolved=store.resolve_interrupted(
            workflow_id,"execute",outcome="failed",
            operator_confirmed=True,note=note)
        return {"workflow":resolved,"status":resolved["state"],
            "run_id":binding["run_id"],"verification":verification,
            "automatic_retry":False}
    if verification["status"]!="completed_verified" or not verification.get("flag"):
        raise TunnelMadnessWorkflowError("preserved response does not establish a verified outcome")
    digest=verification["report_sha256"]
    receipt={
        "schema_version":1,"adapter_id":"ctf_tunnelmadness_session",
        "adapter_version":1,"workflow_id":workflow_id,"run_id":binding["run_id"],
        "challenge_id":CHALLENGE_ID,"endpoint":binding["endpoint"],
        "status":"completed_verified","report_sha256":digest,"output_sha256":digest}
    resolved=store.resolve_interrupted(
        workflow_id,"execute",outcome="succeeded",
        operator_confirmed=True,note=note,
        evidence_sha256=digest,receipt=receipt)
    return {"workflow":resolved,"status":resolved["state"],
        "run_id":binding["run_id"],"verification":verification,
        "flag":verification["flag"],"automatic_retry":False}
