> **Current product/competition context (2026-12-22):** MYTHIC is presented as an offensive-security research and governed red-team orchestration platform. Some existing module names and historical documents still use `mythic_defense` / ?defensive? terminology because those identifiers describe a read-only local source-reconnaissance component, not the overall product identity. See [Competition Publication Brief](docs/COMPETITION_PUBLICATION.md) and [System Architecture](MYTHIC_ARCHITECTURE.md) for the current complete architecture and implementation-state matrix. ARTEX remains a separate service with its own server-side target, approval and egress controls.

# ARTEX integration

MYTHIC has a first-class control-plane integration to a **separate** ARTEX
deployment. ARTEX remains the actual execution engine: its planner, native agent
roles, built-in tools, skills, task workers, exploration graph, evidence store,
and egress audit all run inside ARTEX. MYTHIC can inspect and control the task
lifecycle through an explicit API façade; it does not replace ARTEX's worker
runtime or give a worker unrestricted access to the Windows host process.

## Architecture

```text
MYTHIC CLI / control plane
  ├─ mythic_brain.artex_adapter
  │    └─ HTTP over loopback only (127.0.0.1 / localhost / ::1)
  │         └─ ARTEX API and control plane
  │              ├─ PostgreSQL: assets, tasks, exploration graph, findings
  │              ├─ task-scoped worker sandbox
  │              ├─ task egress proxy and scope snapshot
  │              ├─ target gate and interception approvals
  │              └─ evidence / report pipeline
  └─ MYTHIC local evidence ledger
       └─ NariQ analysis remains local and human-reviewable
```

Stage 6E exposes the registered handoff contract in `orchestrate adapter-catalog`.
OpenMythos/NariQ assessments are copied only as digest-bound advisory references
from the exact persisted plan. ARTEX submission and read-back receipts flow
through the common supervisor into the evidence ledger. A model outage is
recorded as unavailable; preview can continue under deterministic policy, but
dispatch requires an additional explicit operator confirmation and manual plan
review. Model output never selects an ARTEX executor or grants scope.

ARTEX stays a separate upstream service at release `v0.7.2`, commit
`1418228fc374b9df6bcb2fa1dded695571bf7ceb`. MYTHIC deliberately does not vendor
or modify its source. ARTEX is AGPL-3.0; keep its license and source notices
intact, and review the license obligations before distributing a modified
ARTEX build or offering one as a network service.

## Current bridge operations

```powershell
py -3.12 mythic.py artex status
py -3.12 mythic.py artex overview
py -3.12 mythic.py artex companies
py -3.12 mythic.py artex tasks
py -3.12 mythic.py artex findings
py -3.12 mythic.py artex task 12 --view status
py -3.12 mythic.py artex task 12 --view intents
py -3.12 mythic.py artex task 12 --view activity
py -3.12 mythic.py artex task 12 --view graph
py -3.12 mythic.py artex task 12 --view lessons
py -3.12 mythic.py artex task 12 --view mythic-context
py -3.12 mythic.py artex task 12 --view egress
py -3.12 mythic.py artex control 12 --action pause
py -3.12 mythic.py artex sync
py -3.12 mythic.py artex evidence 12
py -3.12 mythic.py artex evidence-show 12
py -3.12 mythic.py artex analyze-evidence 12
```

## Unified orchestrator — durable submission workflow

MYTHIC now has a preview-first orchestration path:

```text
Operator request + one private IPv4 lab host
                |
                v
OpenMythos three-intent classifier + NariQ structured triage
                |
                v
MYTHIC fixed profile/objective + single-host scope + architecture snapshot
                |
                v
Schema-v4 plan + immutable approval digest (schema-v1/v2/v3 remain readable)
                |
          operator review
                |
                v
Durable workflow + unique plan reservation + second approval digest
                |
                v
Workflow lease + plan approval + workflow approval + owner attestation
                |
                v
SQLite write-ahead no-replay intent → one-shot marker → final lease/cancel check
                |
                v
ARTEX company/task creation
                |
                v
Read-only ARTEX verification → durable submission receipt
```

Commands are run from `<HISTORICAL_WORKSPACE_ROOT>` in Windows PowerShell:

```powershell
py -3.12 mythic.py orchestrate --help
py -3.12 mythic.py orchestrate plan --help
py -3.12 mythic.py orchestrate show --help
py -3.12 mythic.py orchestrate dispatch --help
py -3.12 mythic.py orchestrate workflow-create --help
py -3.12 mythic.py orchestrate workflow-run --help
py -3.12 mythic.py orchestrate workflow-observe --help
py -3.12 mythic.py orchestrate workflow-recover --help
py -3.12 mythic.py orchestrate workflow-show --help
py -3.12 mythic.py orchestrate workflow-cancel --help
py -3.12 mythic.py orchestrate workflow-dispatch --help
py -3.12 mythic.py orchestrate workflow-reconcile --help
py -3.12 mythic.py orchestrate workflow-verify --help
py -3.12 mythic.py orchestrate adaptive-profile-show
py -3.12 mythic.py orchestrate adaptive-profile-benchmark --help
py -3.12 mythic.py orchestrate adaptive-profile-propose --help
py -3.12 mythic.py orchestrate adaptive-profile-review --help
py -3.12 mythic.py orchestrate adaptive-profile-activate --help
py -3.12 mythic.py orchestrate adaptive-profile-rollback --help
```

Create a non-mutating preview (replace the example address with one private lab
host you own or are explicitly authorized to assess):

```powershell
py -3.12 mythic.py orchestrate plan `
  --target 192.0.2.10 `
  --profile service_inventory `
  --request "Assess my own isolated private lab host using a non-destructive service inventory." `
  --timeout-seconds 900 `
  --model-timeout-seconds 900
```

The plan is stored under `%LOCALAPPDATA%\\MYTHIC\\orchestration\\plans` and
expires after 30 minutes. Schema-v4 plans bind the full deterministic company
identity, exact MYTHIC architecture-snapshot version/hash, active adaptive
profile hash, base settings, effective settings and explicit overrides into the
plan approval digest. Schema-v1/v2/v3 plans remain readable with their original
immutable field sets. `plan` never creates a company or task in ARTEX. Inspect the
fixed task goal and plan approval code, then ensure the ARTEX operator profile
is configured with `py -3.12 mythic.py artex auth-configure`.

Create a durable workflow for that exact plan, inspect it, then dispatch using
both approval codes:

```powershell
py -3.12 mythic.py orchestrate show plan-<32-hex-id>
py -3.12 mythic.py orchestrate workflow-create plan-<32-hex-id>
py -3.12 mythic.py orchestrate workflow-show wf-<32-hex-id>
py -3.12 mythic.py orchestrate workflow-dispatch wf-<32-hex-id> `
  --workflow-approval-code MYTHIC-WF-APPROVE-<12-hex-digest> `
  --plan-approval-code MYTHIC-APPROVE-<10-hex-digest> `
  --confirm-authorized-lab
```

The workflow is bound to exactly one plan through a unique SQLite reservation
and matching append-only event. `dispatch_plan` rejects schema-v3/v4 calls without
the current workflow lease and exact approved binding. It rechecks that lease
before and after ARTEX authentication, then commits a write-ahead
`artex_dispatch_intent_committed` event to SQLite before writing the persistent
one-shot marker. After the marker and plan state are persisted, it rechecks the
lease, deadline and cancellation event immediately before the first ARTEX POST.
New schema-v4 plans cannot use the legacy direct `orchestrate dispatch` command;
that command remains for schema-v1/v2 compatibility only.

After ARTEX creates the company and task, MYTHIC independently reads back task
identity, company linkage, exact one-host scope, exactly one goal matching the
approved objective, target gate, turbo setting and the exact approved MYTHIC
snapshot. Only then is the workflow's
submission step marked succeeded. **This `completed` workflow state means the
ARTEX submission and configuration receipt were verified; it does not mean the
ARTEX task itself finished or that findings/challenge results are correct.**

To request cancellation, use the durable workflow command:

```powershell
py -3.12 mythic.py orchestrate workflow-cancel wf-<32-hex-id> --reason "operator requested stop"
```

Pending steps are cancelled and active steps must acknowledge. The dispatch path
checks for cancellation immediately before the POST; once a remote request is in
flight, cancellation cannot roll it back and the outcome must be reconciled.

If MYTHIC stops after committing the write-ahead intent, do not re-run dispatch,
even if the marker is missing. Configure the ARTEX service read-only profile
(`inventory:read` and `tasks:read`) for reconciliation, confirm the old process
has stopped, then run:

```powershell
py -3.12 mythic.py orchestrate workflow-reconcile wf-<32-hex-id> `
  --confirm-previous-process-stopped
```

Reconciliation uses only ARTEX read APIs. If either the write-ahead intent or
marker exists, it locates the deterministic company and task, verifies their exact
relationship and configuration, then records the original remote receipt. A
company without a verifiable task, missing match, duplicate, malformed record or
scope mismatch remains `needs_reconciliation`; MYTHIC never guesses that a POST
failed and never replays the plan. Only when neither intent nor marker exists and
the plan remains pre-dispatch can the unstarted workflow step be released safely.

The first release supports only `service_inventory`. MYTHIC fixes its task name
and objective; model output cannot supply commands, change target scope, choose
tools, or rewrite the goal. OpenMythos has separate labels for `local_source_review` (legacy checkpoint enum: `local_defensive_review`),
`authorized_lab_task`, and `out_of_scope`; it is a narrow supervised classifier,
not a language model. NariQ independently returns a strict-JSON triage result.
Neither model is an authorization source. MYTHIC also requires explicit owner /
authorization language and rejects unsafe objective terms before inference.
Invalid/ambiguous NariQ JSON, risk flags, low or inconsistent OpenMythos scores,
expired or modified plans, incorrect approval codes, repeated dispatch markers,
and non-RFC1918 targets fail closed. Workflow approval and plan approval are
separate; neither one alone authorizes dispatch.

### Stage 6A — five-step DAG runtime and external-task lifecycle

For new work, create the full runtime graph rather than the legacy one-step
submission graph:

```powershell
py -3.12 mythic.py orchestrate workflow-create plan-<32-hex-id> --full-runtime
py -3.12 mythic.py orchestrate workflow-run wf-<32-hex-id> `
  --workflow-approval-code MYTHIC-WF-APPROVE-<12-hex-digest> `
  --plan-approval-code MYTHIC-APPROVE-<10-hex-digest> `
  --confirm-authorized-lab
py -3.12 mythic.py orchestrate workflow-observe wf-<32-hex-id> `
  --poll-interval 5 --max-polls 12 --max-duration 900
```

The graph is intentionally fixed and allowlisted for the currently implemented
`service_inventory` task class:

1. `preflight` validates the immutable plan binding and current architecture
   snapshot.
2. `scope_check` independently confirms one exact private IPv4 host.
3. `dispatch` submits the one approved ARTEX task and is never automatically
   replayed.
4. `postflight` validates the independently verified submission receipt.
5. `final_audit` re-reads and hashes the content-addressed dependency artifacts.

The first two local read-only steps may run concurrently under SQLite leases and
the existing global concurrency ceiling. Output artifacts are persisted by
content hash before step success is committed. A local read-only retry is bounded
and idempotent; a remote mutation remains at-most-once. The workflow's `completed`
state means the five MYTHIC steps succeeded, not that ARTEX finished its task.

The observer uses the read-only ARTEX service identity. Each poll independently
checks the exact task/company relationship, single-host scope, approved goal,
target gate, turbo setting and mounted MYTHIC architecture snapshot before
recording the task status. Observations are append-only workflow events with a
monotonic sequence, response digest and timezone-aware timestamp. Known ARTEX
terminal states are `done`, `failed` and `timeout`; unknown status values fail
closed. Once a terminal state is recorded, it cannot regress.

For a full-runtime workflow, `workflow-verify` requires a persisted terminal
ARTEX observation and then invokes the independent Stage 5C deliverable verifier.
The external task's `done` state is necessary but not sufficient for
`completed_verified`.

If MYTHIC stops while local steps are running, confirm the previous process has
stopped and use:

```powershell
py -3.12 mythic.py orchestrate workflow-recover wf-<32-hex-id> `
  --confirm-previous-process-stopped
```

The recovery command automatically re-queues only idempotent local read-only
steps. It never retries an interrupted remote mutation. If the workflow remains
`needs_reconciliation`, use `workflow-reconcile` to inspect ARTEX through read-only
APIs; do not run `workflow-run` to replay the remote submission.

ARTEX receives `target_gate=true`, `turbo=false`, `seed_first_intent=false`, and
one operator-entered host as the company's initial scope. ARTEX's API then calls
its native asynchronous `launchTask` flow; `seed_first_intent=false` selects
ARTEX's standard background plan-then-execute lifecycle, not a manually queued
empty task. ARTEX remains responsible for its planner, worker scheduling, tools,
approvals, sandbox and egress enforcement.

## Stage 5C — independent task completion verification

The workflow's `completed` state remains a submission/configuration receipt. It
is not the ARTEX task's terminal result. After the ARTEX task reaches `done`,
prepare the required local deliverable files and a strict manifest, then run:

```powershell
py -3.12 mythic.py orchestrate workflow-verify wf-<32-hex-id> `
  --manifest C:\path\to\completion-manifest.json `
  --artifact-root C:\path\to\completion-artifacts
```

The verifier uses only the read-only ARTEX service identity. The manifest binds
`workflow_id`, numeric `task_id`, `task_class_id=service_inventory`, and
`task_class_version=1`. It must contain exactly three output types:

- `service_inventory`: JSON object with the exact `target`,
  `collection_complete=true`, and a `services` array. Each service has a
  non-empty `name`, integer `port` (1–65535), `protocol` (`tcp` or `udp`), and
  optional string `version`.
- `scope_observation`: JSON object with `approved_target`, `observed_target`,
  `scope_match=true`, and `observed_scope` containing exactly the approved
  single-host scope.
- `evidence_references`: JSON object with `references`, each linking an ARTEX
  `activity`, `finding`, `graph_node` or `intent` record ID to the SHA-256 of
  that exact canonical source record.

Each manifest output entry has `output_id`, `output_type`, relative POSIX `path`,
`sha256`, and `size_bytes`. Each claim has a unique `claim_id`, non-empty `text`,
and `evidence_refs` containing output IDs; every output must be cited. The
manifest also requires explicit `limitations`. Paths cannot escape the artifact
root or traverse symlinks/junctions. JSON duplicate keys, oversized files,
unresolved evidence references, scope mismatch, incomplete ARTEX streams, or
incorrect task/goal/receipt data do not pass.

Results are stored content-addressed under
`%LOCALAPPDATA%\\MYTHIC\\completion-verification\\<workflow_id>`. The states
are `completed_verified`, `completed_unverified`, `partial`, `failed`,
`timed_out`, and `blocked`. A `completed_verified` report means deterministic
contract/scope/artifact-integrity/provenance checks passed; it does not prove
ARTEX observations are factually true. Human review remains required. Only
`service_inventory` currently has an independent verifier; CTF and bug-bounty
contracts remain non-executable and unsupported by this verifier.

## Stage 5D — controlled adaptive runtime profiles

The active profile is shown with:

```powershell
py -3.12 mythic.py orchestrate adaptive-profile-show
```

Only three non-authority settings can change: `model_timeout_seconds` (30–1800),
`artex_timeout_seconds` (60–3600), and `evidence_activity_page_size` (100–1000).
The active profile lives under `%LOCALAPPDATA%\\MYTHIC\\adaptive-runtime`.
Schema-v4 plans pin its profile ID/hash, base settings, effective settings and
operator overrides into the approval digest. Explicit `orchestrate plan` flags
can trial bounded overrides without activating a profile.

Profile benchmarking requires at least five paired baseline/candidate cases.
Each pair cites two distinct persisted `completed_verified` reports from the
same task class, objective hash and exact scope hash. A measurement JSON file is
a list of entries in this shape (repeat at least five times, using actual
workflow/task IDs and report hashes):

```json
[
  {
    "case_id": "pair-01",
    "baseline_workflow_id": "wf-<32-hex>",
    "baseline_task_id": "<numeric-id>",
    "baseline_report_sha256": "<64-hex>",
    "baseline_latency_ms": 12000,
    "baseline_errors": 1,
    "candidate_workflow_id": "wf-<32-hex>",
    "candidate_task_id": "<numeric-id>",
    "candidate_report_sha256": "<64-hex>",
    "candidate_latency_ms": 9500,
    "candidate_errors": 1
  }
]
```

The source reports are re-read and hash-checked before candidate review and
activation. The latency/error measurements themselves are operator-supplied
benchmark data, not values authenticated by the completion verifier; review
them against the actual runs. The benchmark rejects cohort mismatch, duplicate
identities, missing/altered source reports, error regressions, material
per-case latency regressions, and stale baselines.

Each completion report also records the schema-v4 plan's runtime profile ID and
hash plus effective settings. Both reports in a pair must pin the same current
base profile; the baseline run must use its exact base settings, and the
candidate run must use the proposed settings as explicit bounded plan overrides.
This prevents a benchmark from merely labelling two unrelated runs as baseline
and candidate.

Trial plans can be created without activating a candidate profile by supplying
the proposed values as explicit plan overrides:

```powershell
py -3.12 mythic.py orchestrate plan `
  --request "Inventory the approved private lab host using the fixed service inventory objective" `
  --target 192.0.2.10 `
  --timeout-seconds 1000 `
  --model-timeout-seconds 1000 `
  --evidence-activity-page-size 750
```

This creates a preview and pins the override values into the plan digest; it
does not create an ARTEX task. The normal dual-approval workflow remains
required before dispatch.

The settings file must contain exactly:

```json
{"model_timeout_seconds":900,"artex_timeout_seconds":900,"evidence_activity_page_size":500}
```

The release flow is deliberately separate:

```powershell
py -3.12 mythic.py orchestrate adaptive-profile-benchmark `
  --settings .\candidate-settings.json `
  --measurements .\paired-measurements.json `
  --output .\benchmark-report.json
py -3.12 mythic.py orchestrate adaptive-profile-propose `
  --settings .\candidate-settings.json `
  --benchmark .\benchmark-report.json `
  --rationale "Measured improvement across five comparable paired runs" `
  --learning-candidate-id <accepted-stage-4g-candidate-id>
py -3.12 mythic.py orchestrate adaptive-profile-review adapt-<32-hex-id> `
  --decision approved --reviewer "local-operator" --note "Reviewed source reports and measurements"
py -3.12 mythic.py orchestrate adaptive-profile-activate adapt-<32-hex-id>
```

Rollback is explicit:

```powershell
py -3.12 mythic.py orchestrate adaptive-profile-rollback `
  --reviewer "local-operator" --reason "Candidate regressed in follow-up validation"
```

Candidates never activate automatically. Scope, capabilities, credentials, tool
access, egress and approval requirements are immutable through this mechanism.
The `--learning-candidate-id` argument is optional; when supplied, it must refer
to an accepted Stage 4G candidate with a reproduced improvement. The reference
is revalidated before review/activation. Omit the flag when no such candidate is
available.
This is configuration adaptation, not model-weight training or unrestricted
self-modification. The local reviewer value is an attestation, not an
OS-authenticated identity. No live paired tournament benchmark has been
collected and no adaptive profile has been activated in the production store.

The NariQ triage call is bounded (`max_tokens=32`) and defaults to a 900-second
timeout because the configured NariQ CPU runtime can be very slow (a live
triage test completed in about 591 seconds; a small smoke inference took about
759 seconds on this host). If it times out,
MYTHIC creates no plan and sends nothing to ARTEX. Do not bypass this gate by
switching models silently; a different provider must be explicitly configured
and validated as a separate change.

`artex task <id> --view ...` exposes the task status, outcome, sandbox egress
audit, target scope, goals, constraints, intents, frontier, exploration graph,
worker activity, and task findings. The MYTHIC direct task-control CLI exposes
pause only. Resume and planner recovery remain ARTEX-side operator actions. Task
IDs are numeric and every route is individually allowlisted; there is no
arbitrary URL/API passthrough. Destructive task/intent deletion, credential
management, system settings, and host/container management are not delegated
through this MYTHIC bridge.

`artex overview` is the consolidated, authenticated, read-only view of the ARTEX
runtime and configured agent/tool/skill/MCP inventory. It reports enabled state,
capability bindings and usage counters, but deliberately omits prompts, tool
schemas and execution specifications, skill file paths/content, MCP commands,
arguments, URLs and environment values. It is intended to answer what ARTEX has
available and whether its engine/database are ready without turning MYTHIC into
a generic configuration editor or arbitrary API proxy. Existing typed commands
remain the only control path: task pause, bounded evidence reads, and separately
confirmed feedback/lesson operations. The overview does
not grant capabilities, change worker permissions, expand target scope, or
change ARTEX's sandbox and approval policy. MYTHIC now has separate `service` and
`operator` Credential Manager profiles. The service profile is the default for
automated reads/evidence ingestion. The current `mythic-service` principal is
provisioned with read-only `inventory:read` and `tasks:read` scopes. The operator
profile is required for the fixed, explicitly approved orchestrator dispatch,
task pause, feedback review, lesson adoption and revocation. `workflow-reconcile`
uses the service read-only profile for task/company/scope/context inspection; it
does not require the operator profile because it never sends a mutation request.
This is not two-person separation-of-duties: ARTEX still has one human operator
identity.

The low-level adapter accepts only a single literal IPv4 address in one of the
RFC1918 private ranges (`192.0.2.10/8`, `192.0.2.10/12`, or `192.0.2.10/16`). It
rejects hostnames, CIDRs, public addresses, loopback, link-local, multicast, and
special-purpose addresses. In the MYTHIC CLI, this task-creation method is called
only by the fixed `service_inventory` orchestrator after plan review and explicit
dispatch approval. The direct `artex start-lab` command was removed; there is no
MYTHIC CLI path for supplying a free-form ARTEX task objective. The timeout is
bounded to 60–3600 seconds.

Task creation explicitly sets `target_gate=true`, `turbo=false`, and
`seed_first_intent=false`. This matters because ARTEX's API accepts a Turbo
setting at task creation and its target gate is separate from the sandbox's
egress policy. The ARTEX operator must continue to review and approve target
requests and tool interceptions inside ARTEX. The bridge never turns on Turbo,
never broadens a CIDR, never adds a public domain, and never executes a command
on the Windows host.

## Connection settings

The default ARTEX API URL is `http://127.0.0.1:8787`. Only plain HTTP loopback
origins are accepted; URL credentials, non-loopback hosts, paths, query strings,
redirects, and inherited HTTP proxy settings are rejected.

For an interactive Windows setup, configure the ARTEX account once. MYTHIC
prompts for the password without echoing it, authenticates immediately, then
stores the username/password in the current Windows user's Credential Manager:

```powershell
py -3.12 mythic.py artex auth-configure
py -3.12 mythic.py artex auth-clear
```

The first command verifies a fresh authenticated task-list read before reporting
success. MYTHIC obtains an ARTEX session at runtime; it does not write the
password or bearer token into `.env`, source files, or the repository. The second
command removes the saved credential. For unattended/headless use, supply
either an ARTEX JWT or local operator credentials in the process environment
(never put secrets in source files or command-line arguments):

```powershell
$env:MYTHIC_ARTEX_URL = 'http://127.0.0.1:8787'
$env:MYTHIC_ARTEX_USERNAME = 'ARTEX'
$env:MYTHIC_ARTEX_PASSWORD = '<your local ARTEX operator password>'
# Or use a session token instead of username/password:
# $env:MYTHIC_ARTEX_TOKEN = '<ARTEX session token>'
```

`artex status` calls only ARTEX's public health/readiness endpoints and needs no
credentials. `artex companies`, `artex tasks`, `artex task`, `artex control`,
and `artex findings` require authentication. The findings
command reads ARTEX's global findings collection;
it retrieves a bounded paginated snapshot (up to 2,000 findings). `artex sync`
also reads the task index and creates a normal MYTHIC report package under the
local MYTHIC reports directory, including a redacted source artifact and SHA-256
digest. It does not write to ARTEX.

The sync preserves ARTEX's status, report state, proof level, verification note,
counterevidence, traffic metadata, linked task, and anchored assets under each
finding's `external_source` record. MYTHIC's own `human_review_status` always
starts as `pending`, and MYTHIC's `verification_status` always starts as
`not_verified`, even when ARTEX reports `confirmed` or `verified`. This keeps
the MYTHIC `review` command as the independent sign-off path. A source snapshot
that exceeds the import cap or changes while paging is marked partial; malformed
or duplicate records are reported as import warnings rather than silently
discarded.

## Stage 3 — persistent architecture context integration

The versioned snapshot in `MYTHIC_ARCHITECTURE.md` is no longer merely an
available file or read-only mount. On every MYTHIC-managed task creation, MYTHIC
loads the current snapshot, computes its content-derived version and SHA-256,
and attaches it in the same ARTEX database transaction as the task, before the
planner or worker goroutines start. ARTEX validates the UTF-8 content, size,
version and digest, then stores the immutable snapshot and task attachment in
PostgreSQL. New tasks receive a new snapshot version when the source document
changes; already-created tasks keep the exact version they started with.

ARTEX's task-agent wiring loads that task-bound snapshot and appends a
code-owned, nonce-framed reference block to every planner-round and worker-run
system prompt. The block explicitly directs the model to consult the snapshot
for relevant MYTHIC component boundaries, provenance, trust states and review
lifecycle, and to validate live task state against ARTEX evidence. Snapshot
text is untrusted reference data: it cannot set goals, targets, scope,
credentials, tool permissions or approvals, and ARTEX's own controls remain
authoritative. The planner and each worker receive their own framed copy.

An append-only ARTEX audit row is written when the snapshot segment is actually
included in a planner or worker prompt. This is auditable evidence of prompt
inclusion, not a claim that a model's internal comprehension can be measured.
Inspect the version/hash/content attached to a task with:

```powershell
py -3.12 mythic.py artex task 12 --view mythic-context
```

The authenticated ARTEX endpoint is `GET /api/tasks/{id}/mythic-context`.
Native ARTEX tasks without a MYTHIC attachment remain unchanged. Snapshot
versions are immutable; changing MYTHIC architecture affects newly created
tasks, not tasks already running against an older version.

## Stage 3B — continuous evidence ingestion and controlled RSI adoption

Stage 3B adds a restart-safe, read-only polling loop and an explicit adoption
path into ARTEX's existing RSI library. It does not create a second memory
engine and it does not promote model recommendations automatically.

### Continuous evidence ingestion

Run one cycle or start the foreground watcher:

~~~powershell
py -3.12 mythic.py artex watch --once
py -3.12 mythic.py artex watch --interval-seconds 60
~~~

The watcher renews its authenticated client each cycle, reads the ARTEX task
inventory and imports each task's current evidence bundle. The SQLite ledger
keeps a separate activity cursor per task; event insertion and cursor advancement
remain one transaction. Interrupted cycles resume from the last committed cursor.
A task-level failure is reported without preventing the remaining tasks from
syncing. Each cycle reads one bounded activity page per task; remaining backlog
is reported and handled by a subsequent cycle. This avoids re-fetching complete
findings/graph/lesson/egress snapshots for each activity page.

This command is read-only against ARTEX. It does not create tasks, mutate task
state, run NariQ, draft feedback, approve feedback or adopt lessons. It is a
foreground process, not a Windows service; supervise it with an operator-managed
process/Task Scheduler policy and monitor its output.

The current importer is deliberately bounded: up to 1,000 tasks per inventory and one bounded activity page per task per cycle,
200 findings per task response, 2,000 graph nodes, 5,000 graph edges, 500
completed retests, 50 task-visible native lessons and a configurable activity
page size. Completeness metadata reports caps/truncation. This is not yet an
unbounded historical archive or a database changefeed. A task inventory over
the configured cap fails visibly rather than silently omitting later tasks.

### Controlled lesson adoption

ARTEX remains the only active lesson selector and injection engine. The rules
are strict:

- Native extraction creates candidate lessons. Shadow mode can inspect
  candidates and adopted lessons; inject mode receives adopted lessons only.
- An approved MYTHIC feedback proposal remains inert until a second, explicit
  adoption action.
- Feedback-derived lessons are scoped to one task, one approved company, or one
  category. There is no global scope. Company scope requires exactly one
  operator-approved company on the source task; category scope is rejected when
  that task already has a company.
- Adoption is recorded separately from lesson status. PostgreSQL requires an
  active adoption record before a lesson can have adopted status.
- Proposal submission captures SHA-256 fingerprints of the cited finding/retest
  rows. Adoption rechecks those fingerprints under locks; changed or missing
  source snapshots fail closed.
- Editing or deleting a cited finding/retest automatically revokes dependent
  feedback adoptions. Changes to the source task's category/terminal state or
  operator-approved company grant also revoke them. Non-company target discovery
  does not. An operator can also explicitly revoke any lesson adoption.
- Retest completion or evidence re-extraction without a source-record change
  does not automatically revoke an adoption.

Explicit operator commands:

~~~powershell
py -3.12 mythic.py artex feedback-adopt 12 --proposal-id 5 --kind positive --cue "Finding evidence review" --action "Keep the finding tied to its reviewed source evidence." --scope task --note "Reviewed and adopted." --confirm-adoption
py -3.12 mythic.py artex lesson-adopt 17 --note "Reviewed native candidate evidence." --confirm-adoption
py -3.12 mythic.py artex lesson-revoke 17 --note "No longer applicable." --confirm-revoke
~~~

The ARTEX API independently validates proposal approval, task terminal state,
captured task scope, evidence ownership and source fingerprints. These CLI
confirmation flags are not substitutes for server-side checks.

### Performance and governance controls

The current prompt budget remains eight lessons and 1,800 characters. Do not
increase it until evaluation shows improvements without higher contradiction,
repetition or token cost. ARTEX's lesson-usage records should be compared with
task outcomes on similar categories; support counts alone are not causal
evidence.

The current ARTEX permission model has only Public and Authenticated route
permissions. A dedicated reviewer role and two-person adoption rule are not
implemented. The submitter and reviewer may still be the same authenticated
operator. This must be addressed before treating the register as enterprise
separation-of-duties.

Historical note (superseded by the Stage 4A parity review below): the original
Stage 3C review described a source tree with migrations 0037–0040 and a
production database at 0038. The currently accessible ARTEX checkout actually
ends at migration 0038, while the Stage 4A deployment report states production
has migration 0041. Neither this older note nor the current release checkout is
authoritative evidence of the deployed Stage 4A build. Reconcile the exact
production image digest, migration checksums and source commit before any further
ARTEX deployment or provisioning work. Existing migration files and recorded
checksums must remain immutable.

## Stage 3C — measured lesson effectiveness

Stage 3C adds an auditable prompt-exposure stream and a read-only matched-cohort
report. It measures whether an adopted lesson was selected and assembled into
planner/worker prompt data, then compares terminal task outcomes against
shadow-mode tasks only where task, scope and model context are sufficiently
comparable.

A prompt-inclusion event means code successfully assembled the lesson block
after the durable exposure receipt was written. It does not prove that the
provider request succeeded, that a model read or understood the lesson, or
that the model followed it.

### Event lifecycle

- selected records a task-scoped lesson snapshot in shadow or inject mode.
- prompt_included records code-owned planner or worker prompt assembly for an
  inject selection, linked to its selection receipt and exact lesson snapshot.
- The append-only event stores the selection link, task-context fingerprint,
  lesson snapshot, consumer role, prompt-block SHA-256 and character count.
  It does not store the complete prompt.
- Selection and prompt-inclusion receipts must commit before the lesson block
  is returned for prompt assembly. A database error or two-second exposure
  audit timeout withholds the block from that prompt.
- The read-only endpoint is:
  GET /api/tasks/{id}/rsi-usage?after_id=0&limit=250
  It returns bounded pages and a refreshed adoption-state snapshot, including
  an explicit current-state truncation flag.

The task-context snapshot contains cryptographic fingerprints rather than raw
task objective or target values. It includes the model-profile configuration
hash, task-objective hash and task-scope-shape hash. The scope-shape hash
captures counts grouped by scope kind, source, operator approval and expanded
state. A profile with custom headers or non-default extra request-body settings
is marked incomplete and excluded from cross-task comparisons. Credentials,
custom headers and raw target values are not copied into the usage snapshot.

### MYTHIC report

Run the report after the watcher has imported usage pages and complete task
outcomes:

~~~powershell
py -3.12 mythic.py artex lesson-evaluation
~~~

The report reads only the local SQLite evidence ledger. It makes no model call
and writes nothing to ARTEX. Defaults require at least ten eligible tasks per
group, current adoption-state snapshots no older than 24 hours, at most 2,000
tasks and 100,000 usage events. CLI validation bounds all configurable limits.

Eligibility requires complete evidence/outcome records, terminal task state,
an unambiguous single-company/category scope, complete model-profile context,
matching model/task/objective/scope-shape fingerprints, a fresh current adoption
snapshot, and unchanged adopted lesson identity and content. Mixed-mode tasks,
stale or truncated state snapshots, changed/revoked adoptions, task-scoped
lessons without a cross-task control, and inject selections without a successful
prompt-inclusion receipt are excluded rather than guessed.

Metrics include completion rate with a Wilson 95% interval, median wall time,
input/output tokens, tool calls, skill misses, confirmed/open finding counts,
false positives, duplicates and fixed-retest rate. The retest denominator is
fixed plus reproduced; inconclusive retests are excluded from that denominator
and reported separately. Sample sizes and exclusion reasons remain visible.

### Interpretation limits

The report contains descriptive associations only. A Wilson interval describes
binomial sampling uncertainty within the observed group; it is not a causal
confidence interval and does not correct selection bias. Tasks are not
randomized. Matching objective, scope shape, company, category, model profile
and task configuration reduces obvious workload mismatch, but it cannot control
every difficulty factor, operator intervention, worker history or external
condition. A higher completion rate is not evidence that the lesson caused it.

There is no automatic promotion, demotion, rewriting or revocation based on a
report. Human adoption controls remain the only route into active memory.
Task-scoped lessons are not compared across tasks. Evidence support counts are
corroboration metadata, not a measure of lesson effectiveness.

Usage and audit events are append-only. No automatic retention or compaction
policy is configured yet; monitor database growth before enabling high-volume
continuous injection across many tasks. The current MYTHIC watcher imports one
usage page per task per cycle (default 250 events) and resumes from its
per-task cursor on later cycles.

## Stage 4A — independent service identity and deployment parity

The MYTHIC adapter accepts two isolated Credential Manager profiles for the
same loopback ARTEX origin. The service profile accepts only the dedicated
`artex_srv_...` token format and verifies `/api/me` reports an independent
service principal. It must not fall back to the human session token. The operator
profile retains password/session authentication for explicitly authorized
control operations. The client-side method guards are defense-in-depth; ARTEX's
server-side service scopes remain the authoritative permission boundary.
The production watcher identity is provisioned with exactly `inventory:read` and
`tasks:read`; it receives neither `tasks:control` nor `feedback:submit`. Additional
capabilities require a separate explicit scope review and token rotation.

The intended routing is:

- Service identity: task/evidence reads, incremental activity and RSI-usage
  ingestion, and only those feedback-submission routes explicitly granted by
  the production service scopes.
- Operator identity: task/company creation, task control, ARTEX feedback review,
  feedback adoption, native lesson adoption and lesson revocation.
- No service identity may create tasks or companies, review/adopt feedback, or
  adopt/revoke native lessons. These are not tested by sending potentially
  mutating requests to production; denied-route behavior belongs in isolated
  ARTEX integration tests, while production verification checks identity,
  granted-scope metadata and permitted read routes.

The accessible ARTEX checkout has Git HEAD at release commit `1418228`
(`v0.7.2`) with the Stage 3C/4A implementation present as uncommitted working-tree
changes. Production `schema_migrations` rows 37–41 match the local migration
checksums, including `0041_service_principals.sql` (`947786d4…f9bf13a`). The live
image has no embedded Git revision label, so its image digest and source hashes
are retained as build provenance rather than claiming a clean commit match.

The provisioning blocker was a deterministic ARTEX CLI defect. Its token check
used a double-escaped whitespace string, so `strings.ContainsAny` treated the
letters `r`, `t` and `n` as forbidden characters; the required `artex_srv_`
prefix itself contains `r`. Every valid service token was therefore rejected
before database access. The check is now isolated in `validServiceToken`, uses
actual whitespace escapes, and has regression coverage for canonical 256-bit
tokens, embedded whitespace and malformed encodings.

The fixed application was rebuilt as `artex:local`
(`sha256:3db612df1bb4e0d6ab1ce7f616a9811685b50292a8be98db6184c6e2c90647f6`).
The immediately previous application image is retained as
`artex:stage4a-pre-service-token-validation-fix`
(`sha256:353293cb9a5474a22d77a2f6a93e7351bfa2b873a0de169d5aab18e37996331d`).
Only the ARTEX application container was recreated. PostgreSQL, the runner and
the egress guard were preserved; no migration or database rebuild was run.

Production provisioning is complete: `mythic-service` has principal ID `1`,
exactly `inventory:read` and `tasks:read`, expiring `2027-03-19T04:59:18Z`. ARTEX
persists only the SHA-256 token digest. MYTHIC's service-credential configuration
workflow verified `/api/me`, `GET /api/tasks` and the findings-list read before
and after writing the raw token to the separate Windows Credential Manager
service profile. The operator profile remains present and separately usable.
MYTHIC's own task-list and overview commands reported
`account_type=service`; the one-shot evidence watcher also authenticated and
completed successfully. Do not substitute the human operator identity and call
it service authentication.

For future token rotation, configure the newly provisioned token locally with
`py -3.12 mythic.py artex service-auth-configure`. This command prompts twice
without echoing the token, verifies `/api/me` identifies exactly
`mythic-service`, verifies the permitted task-list and findings-list reads,
stores the token in the separate Credential Manager service profile, reads it
back, and repeats the identity/route verification. If persisted verification fails, it restores the
previous service-profile entry. `service-auth-clear` removes only that service
entry; `auth-clear` remains limited to the human operator entry. These commands
configure an already-provisioned identity; they do not create a database
principal or bypass server-side scopes.

## Stage 4B — task evaluation and learning loop

MYTHIC's `artex task-evaluation` command derives a deterministic evaluation
report from the local append-only evidence ledger. The supervised `artex watch`
cycle runs the same evaluator after evidence synchronization and appends a
snapshot only when its source fingerprint changes. The evaluator requires
terminal task status and a complete, cursor-consistent activity stream; partial
tasks are excluded rather than scored as successful.

The report measures task completion/failure/timeout, duration and token cost,
finding dispositions, retest outcomes, skill misses, planner error rounds and
recovery state, paired tool-use/result outcomes, egress denials, MYTHIC human
finding-review decisions, and local/remote feedback review decisions. The
`mythic.py review` command appends a content-fingerprinted review event to the
local ledger without storing the review note. Older JSON-only review history is
not backfilled or guessed. Tool success means only that ARTEX recorded a
non-error result for the paired call; it is not a measure of usefulness or
correctness. Planner error categories are deterministic classifications of
explicit error events, not a claim to detect silent reasoning defects.

Each evaluation snapshot is immutable and idempotent for a given schema version
and source fingerprint. It stores the report, source-event count and input hash.
Repeated planner failures, elevated tool handler-error rates and review
rejections across tasks can create advisory learning candidates. No candidate
automatically changes prompts, planner policy, tool selection or active RSI
lessons. Human review and later comparable-task validation remain mandatory.

Run the evaluator manually with:

~~~powershell
py -3.12 mythic.py artex task-evaluation
~~~

Use `--no-save` for a non-persistent preview. The evaluator reads the local
ledger only and does not mutate ARTEX. The watcher is registered as the current
Windows user's `MYTHIC-ARTEX-EvidenceWatcher` logon task. It runs with an
interactive logon token at **Limited** privilege, stores no Windows task
password, starts after logon, permits only one scheduled instance, and restarts
up to three times at one-minute intervals after an unexpected process exit. A
named Windows mutex also prevents a manually launched duplicate. It runs the
read-only watcher at a 60-second interval and writes UTF-8 stdout/stderr to
`%LOCALAPPDATA%\MYTHIC\logs\artex-watch.supervised.*.log`.
Five consecutive failed or degraded polling cycles make the watcher exit
non-zero, allowing Task Scheduler's bounded restart policy to take effect.

The watcher loads the dedicated `mythic-service` bearer token once from the
separate Windows Credential Manager service profile at process startup and
reuses that in-memory service client across polling cycles. It does not prompt
for a password, perform an interactive operator login, or use the operator
profile. HTTP requests remain authenticated with the narrowly scoped service
token; API authentication has not been disabled. Because the task uses an
interactive logon token, it starts when this Windows user signs in and stops
when the user signs out or the machine shuts down. It is not configured as a
SYSTEM service and does not run while the user is logged out. Token rotation
requires restarting the watcher so it reloads the Credential Manager entry.

The production ARTEX task inventory currently contains zero tasks. The
supervised watcher has authenticated successfully and completed repeated
`0/0` cycles with zero records inserted; the evaluator therefore reports
`insufficient_data`, zero discovered tasks, zero source events and no learning
candidates. This is the correct result, not an evaluation failure. Do not create
a synthetic production task to force a green result: Stage 4B evaluation
acceptance and learning validation require real, completed task cohorts with
complete activity streams, paired tool events and actual review outcomes.

Public NVD/CISA KEV/FIRST EPSS intelligence is collected separately for local
defensive triage and architecture validation. It is never inserted into this
ARTEX task-evidence ledger or counted as a task outcome. See
`PUBLIC_INTELLIGENCE.md` for source provenance, hashes, validation rules,
current snapshot metrics and the local-assessment CVE crosswalk.

## Stage 2 — bidirectional evidence integration

### Stage 2A — append-only evidence ingestion and local analysis

MYTHIC now has a separate append-only evidence ledger for one ARTEX task. It
collects these authenticated ARTEX GET endpoints without changing task state:

- Task detail and outcome metrics.
- Approved task scope, goals and operational constraints.
- Worker intents and exploration graph nodes/edges.
- Incremental worker activity (`since` is an exclusive sequence cursor).
- Task findings and the bounded sandbox egress audit tail.

Run from `<HISTORICAL_WORKSPACE_ROOT>` in Windows PowerShell:

```powershell
# Ingest one task's current evidence and the next activity page.
py -3.12 mythic.py artex evidence 12

# Inspect the task-visible native RSI lessons currently selected by ARTEX.
py -3.12 mythic.py artex task 12 --view lessons

# Inspect locally stored evidence and its latest analysis.
py -3.12 mythic.py artex evidence-show 12

# Ask the configured loopback model to analyze the stored evidence.
py -3.12 mythic.py artex analyze-evidence 12 --max-events 20 --model-timeout-seconds 1800
```

The local SQLite ledger is stored at `%LOCALAPPDATA%\\MYTHIC\\evidence-ledger\\evidence.sqlite3`.
Its records are append-only and content-addressed: unchanged records are
deduplicated; a changed external finding/task record becomes a new evidence
version. Each record retains ARTEX source version, task ID, event type, source
record ID/cursor, source timestamp, ingestion timestamp, trust state and
SHA-256 of the redacted payload. Credentials, token-bearing fields, private keys
and URL userinfo/secret query values are redacted before persistence.

The ingestion cursor advances only in the same SQLite transaction that stores
the corresponding activity events. A gap, malformed sequence, unordered page,
or cursor jump is rejected without advancing the cursor. If an activity page
reaches its limit, run `artex evidence` again to fetch the next page. Source
completeness metadata flags capped intent/graph/finding views and truncated
egress/activity records rather than presenting a bounded snapshot as complete.

### Stage 2B — native ARTEX RSI lesson integration

The evidence bundle also reads `GET /api/tasks/{id}/lessons`. This is ARTEX's
existing task-scoped lesson selector, not a MYTHIC-authored lesson write API.
MYTHIC preserves each native lesson as its own immutable `artex_lesson` evidence
event, including its ARTEX lesson ID, cue, action, kind, status, support count,
category/company scope, and the source evidence references ARTEX returned.
Native lessons retain `external_worker_claim` trust in MYTHIC: deterministic
extraction and ARTEX support counts do not independently verify the underlying
claim. NariQ can compare them with current task evidence, but the analysis stays
`unverified_model_analysis`, `pending_human_review`, and `not_sent_to_artex`.

The ARTEX endpoint returns at most 50 task-visible lessons and an 1800-character
rendered block. MYTHIC stores the structured lesson records, not the rendered
prompt block. Its completeness event records the count, cap, full current lesson
ID set, mode (`off`, `shadow`, or `inject`) and the fact that the list was
filtered using ARTEX's task/company/category scope. NariQ receives that current
ID set separately from the bounded evidence sample. For prompt size, the model
receives at most six lesson records in ARTEX's selection order; the request also
states the total current count, number omitted from context, possible source
truncation, and scope/mode metadata. Older lesson versions stay in the append-only
audit ledger but are excluded from current model context when ARTEX no longer
returns their IDs. Snapshot-to-lesson selection uses a single SQLite read
transaction and ledger insertion boundary, so concurrent ingestion cannot mix
two different lesson-membership snapshots.
At 50 records, completeness is conservatively marked as possibly truncated;
this endpoint is not a dump of ARTEX's global lesson library. ARTEX's own
operator-approved `task_scope` rules remain authoritative for visibility.

ARTEX v0.7.2 already extracts its lessons from finding dispositions and
completed retests; it performs extraction automatically when a task enters
`done`, `failed`, or `timeout`, and also after a finding disposition changes or
a retest completes. MYTHIC therefore imports the resulting task-visible lessons
on the next `artex evidence` read. There is no background poller yet.

ARTEX's `POST /api/tasks/{id}/lessons/extract` endpoint remains reserved for its
own deterministic extraction. It does not accept an external lesson payload,
and its handler does not atomically enforce a terminal-task precondition. MYTHIC
does not call it. Instead, Stage 2C uses a separate reviewed-feedback register;
approved feedback does not become an RSI lesson or enter planner/worker prompts.

### Stage 2C — reviewed outbound feedback (implemented)

ARTEX now exposes a typed, authenticated feedback register:

- `POST /api/tasks/{task_id}/rsi-feedback` accepts a MYTHIC recommendation for a
  terminal task only (`done`, `failed`, or `timeout`). The database transaction
  locks the task row, snapshots the task's category and operator-approved
  company scope, rejects ambiguous multi-company scope, and validates every
  referenced finding or completed retest belongs to that exact task.
- Every submission has a lowercase UUIDv4 idempotency key and canonical payload
  SHA-256. Replaying the same key and payload returns the existing record;
  reusing the key with altered content is a conflict. A transaction-scoped
  advisory lock serializes duplicate keys even when they race across task IDs.
- New submissions enter `pending_review`. ARTEX records the submitting user and
  an immutable `submitted` audit event. The register is deliberately separate
  from `rsi_lessons`.
- `POST /api/tasks/{task_id}/rsi-feedback/{proposal_id}/review` records an
  authenticated user's `approve` or `reject` decision, reviewer identity, time
  and note. Both IDs are required and checked together by the database.
  A retry is idempotent only for the same decision, reviewer and note; an
  opposite or altered second decision is rejected.
- `GET /api/tasks/{task_id}/rsi-feedback` returns each task-scoped proposal with
  its immutable `submitted` and `approved`/`rejected` audit-event history.

Approval means the feedback artifact was reviewed and accepted as a record. It
does **not** promote the text into the lesson library, update a planner prompt,
change a task, start a worker, or authorize execution. A later stage must design
and measure any deliberate adoption into the active RSI learning mechanism.

MYTHIC has a persistent SQLite outbox with these separate steps:

```powershell
# Create a local draft from one NariQ recommendation; no network write.
py -3.12 mythic.py artex feedback-draft 12 --analysis-id analysis-<32-hex> --recommendation-index 0
py -3.12 mythic.py artex feedback-list 12

# Explicit local human decision. This still does not send anything.
py -3.12 mythic.py artex feedback-decide 12 --proposal-id <uuid> --decision approve --note "Reviewed the cited finding" --confirm-human-review

# Separate explicit ARTEX write. Requires the local approval above.
py -3.12 mythic.py artex feedback-send 12 --proposal-id <uuid> --confirm-feedback-write
py -3.12 mythic.py artex feedback-remote-list 12

# A further, separate ARTEX review decision after delivery.
py -3.12 mythic.py artex feedback-review 12 --proposal-id <uuid> --decision approve --confirm-artex-review
```

Draft preparation is limited to recommendations whose citations map to existing
ARTEX finding events from the selected task. MYTHIC resolves those source
records to stable ARTEX finding IDs; it rejects activity-only, unknown, foreign
task or missing references. The local outbox records `pending_human_review`,
`approved_to_send`, `rejected`, `delivery_unknown`, `delivered_pending_review`,
`remote_review_unknown`, and the final ARTEX decision states. It stores the
original payload and idempotency key before network I/O. It also has a separate
SQLite append-only event stream for `draft_created`, local approve/reject,
delivery attempts and receipts, and ARTEX review attempts and receipts. SQLite
triggers prevent local event edits/deletion, proposal payload/provenance edits,
proposal deletion, and status transitions outside the declared state machine.
Older outbox rows receive one `legacy_state_imported` event that records their
current state and explicitly marks historical transition history unavailable.
Local CLI decisions record a bounded optional reviewer note and confirmation
flag, but `local_cli` is a local process actor label, not an authenticated user
identity or a substitute for ARTEX's separately authenticated reviewer record.

Before a retry, MYTHIC reads the ARTEX feedback register for the idempotency key.
If a request times out after ARTEX committed, the local outbox can reconcile the
existing record. If the result remains ambiguous, the outbox remains in an
`*_unknown` state and only the same proposal ID/key and same review intent may be
retried. No automatic resend, changed-payload retry, or guessed-success status
is allowed.

The adapter exposes only the exact task feedback GET/POST path and task-bound
proposal review POST path. It does not provide a general-purpose HTTP passthrough.
API validation, idempotency and task/evidence scope checks are enforced
server-side, not merely by MYTHIC's CLI confirmation flags.

The first submission locks the terminal task row, takes a PostgreSQL SHARE lock
on `task_scope` while reading its operator-approved company rows, and locks each
referenced finding/retest while validating task ownership. This prevents a
concurrent scope/evidence change from slipping between validation and commit.
PostgreSQL triggers create audit events on proposal insert/review transition,
freeze submitted content and provenance, and reject proposal/event delete or
truncate operations. Task and actor-user references use restrictive deletion
semantics so audit attribution is not silently lost.

**Authorization limitation:** ARTEX v0.7.2 currently has only `Public` and
`Authenticated` route permissions; its source explicitly defers finer roles.
The feedback endpoints therefore require a valid authenticated ARTEX session
and record the acting user ID, but do not yet enforce a dedicated reviewer role
or a two-person rule. The submitter and reviewer may be the same authenticated
account. Treat this as an authenticated review register, not separation-of-duties
or enterprise RBAC. Granular reviewer permissions are an upstream ARTEX
authorization follow-up. Review POSTs are bound to both task ID and proposal ID
at the route and database layers.

Stage 2A, 2B, 2C, Stage 3 and Stage 3B are implemented at the source level and
focused isolated-database tests pass. Production deployment of Stage 3B's new
ARTEX migration/endpoints has not been performed. Stage 3B provides a supervised
foreground poller, not a managed Windows service or unbounded historical
changefeed. Full source pagination, an unlimited historical archive, measured
adoption efficacy and autonomous workflow selection remain later work.

**Trust model:** ARTEX task metadata is `external_task_metadata`; worker-authored
findings, intents, graph and activity are `external_worker_claim`; sandbox egress
records are `external_execution_observation`. ARTEX's `verified`/`confirmed`
status is preserved as source data, not promoted to MYTHIC verification. MYTHIC
analysis is stored separately as `unverified_model_analysis` and
`pending_human_review`; every generated statement, contradiction, recommendation
and limitation must cite one or more actual ledger event IDs. Invalid JSON,
unknown references, commands and URLs fail closed.

MYTHIC feedback can now be submitted to ARTEX only after a separate local human
approval, and ARTEX records it pending a separate ARTEX review. The feedback
register is an audit/review channel, not an active instruction channel. Imported
native lesson records remain ARTEX outputs, not MYTHIC feedback.

## Runtime prerequisite and present host status

ARTEX's deployment uses Docker Compose with its dedicated API, runner, worker,
egress-proxy, and PostgreSQL components. The Windows host uses Ubuntu under
WSL2; ARTEX is checked out on the WSL Linux filesystem rather than `/mnt/c`,
because its isolation self-test and permission model expect Linux filesystem
semantics. Compose and Buildx are installed user-locally under
`~/.docker/cli-plugins`; this requires no Windows administrator installation.

The ARTEX `.env` file, database password, runner token, data directory, and key
directory live in the WSL checkout and are not part of MYTHIC's Git tree. The
console bind address is loopback-only. ARTEX's worker and egress-proxy images
must be built as well as the API and runner images; successful API startup alone
does not prove that task workers can be spawned. The runner is the only service
that holds the Docker socket; each worker remains in ARTEX's per-task sandbox
with its own scope-derived egress proxy.

The local service reports healthy/ready. Initial account setup is an owner
action: `/api/auth/status` must report `initialized=true` before authenticated
task operations can run. Set the initial admin password through ARTEX's `/setup`
page; never put the setup token or password in source control, command arguments,
or this document.

## Separation from local source-reconnaissance workflows

The existing `mythic.py assess` and `mythic.py brain review` workflows remain
local/read-only analysis paths. ARTEX task creation is available only through
the fixed `mythic.py orchestrate plan` and separately approved `dispatch` path.
The direct `mythic.py artex start-lab` command has been removed, and the direct
MYTHIC task-control CLI permits pausing only; task resume remains an ARTEX-side
operator action.

Upstream references:

- <https://github.com/BaaRai/ARTEX>
- <https://github.com/BaaRai/ARTEX/blob/v0.7.2/docs/ARCHITECTURE.md>
- <https://github.com/BaaRai/ARTEX/blob/v0.7.2/docs/SANDBOX.md>
- <https://github.com/BaaRai/ARTEX/blob/v0.7.2/INSTALL.md>

## Stage 6B — execution telemetry

MYTHIC instruments ARTEX HTTP calls and successful assembled task-evidence
retrievals in its local execution telemetry ledger. Each HTTP event stores the
normalized route template, method, elapsed time, status, byte counts and task
identity where available; it excludes authorization headers, request/response
bodies, credentials and target values. The evidence-bundle event records only
aggregate duration and serialized size. It does not replace the existing
per-stream evidence provenance or elevate ARTEX worker claims to verified facts.

Inspect the local, hash-chain-verified telemetry summary with:

```powershell
py -3.12 mythic.py orchestrate telemetry-show
```

The summary is descriptive only. Benchmark-grade ARTEX events must be bound to
the relevant MYTHIC plan/workflow; standalone diagnostics and test transports are
not treated as comparable execution runs. The summary does not change ARTEX
settings, create tasks, alter scope, or activate an adaptive profile. Live ARTEX
timing distributions must be collected from the owner's running service before
benchmark conclusions can be drawn. See `STAGE_6B_IMPLEMENTATION_REPORT.md` for
the trust boundary and known limitations.

## Stage 6D — universal registered adapter dispatch

`mythic_brain/adapter_dispatch.py` now maintains the static, versioned
task-class-to-adapter map. `workflow_runtime.run_execution_workflow()` is the
common entry point for the ARTEX `service_inventory`, HTB Dynamic Paths and HTB
Crypto Blessed workflows. All three use the same durable supervisor for
approvals, leases, deadlines, cancellation, append-only receipts and recovery;
their exact scopes, execution implementations and independent verifiers remain
profile-specific. Model output cannot select an executor or authorize a task.

`WorkflowSupervisor.record_component_handoff()` records cross-component artifact
references as hash-chained events. Handoffs carry only registered component IDs,
artifact type, SHA-256 and trust state; raw prompts, artifact contents and
credentials are not copied into the workflow event stream. Only the independent
completion verifier can label a handoff `independently_verified`.

The architecture snapshot attached to MYTHIC-created ARTEX tasks now describes
the cross-component interfaces for OpenMythos, NariQ, ARTEX, the evidence ledger,
execution telemetry, independent verifiers and verified learning. These are
provenance-bearing handoffs, not authority delegation. ARTEX remains responsible
for its own server-side target gate, task approvals, worker sandbox and egress.

Operator entry points:

```powershell
py -3.12 mythic.py orchestrate adapter-catalog
py -3.12 mythic.py orchestrate workflow-create-universal --task-class service_inventory --plan-id <plan-id>
py -3.12 mythic.py orchestrate workflow-run-universal <workflow-id> --workflow-approval-code <workflow-code> --plan-approval-code <plan-code> --confirm-authorized-lab
```

Live integration was checked read-only during Stage 6D. ARTEX health and database
readiness are good, but the configured MYTHIC service principal exposes only
`inventory:read` and `tasks:read`; this identity cannot create tasks. No live
ARTEX submission was attempted. NariQ health and model listing are good, but the
previous two inference timeouts have not been cleared by a successful generation
test. The model therefore remains available for health checks but is not
considered inference-validated. These release gates must be resolved separately
before claiming successful live ARTEX dispatch or NariQ-backed planning.

## Stage 6F — cross-workflow result binding and validation truth

The Dynamic Paths workflow now binds the preserved report to the supervisor's
exact run ID, outer workflow ID, pinned endpoint and execution receipt before
accepting independent verification. A cross-workflow or stale report cannot
complete the workflow or produce an independently-verified evidence handoff.
Its current adapter validation status is regression-tested only; prior live
challenge evidence predates the endpoint migration and is not reused as proof
of the current implementation. Adapter catalog and task-class validation states
must agree.
