# Stage 4I — Evidence Provenance & Controlled Empirical Validation

**Date:** 2026-12-19
**Status:** Implemented and locally verified
**Scope:** Source-artifact identity, extraction provenance, workload equivalence,
evidence-quality gates, and a preflight of authorized local historical artifacts

## 1. Executive result

Stage 4I replaces the weak, operator-entered workload fingerprint used by new
learning proposals with a structured workload context and a source-artifact
manifest. New proposals must use evidence dataset schema version 2. Each
observation identifies its source artifact, a locator within that artifact, and
the same derived workload-context fingerprint. Original source bytes and extracted
UTF-8 text are copied into a local SHA-256-addressed store. New candidate records
use candidate schema/content version 3 and re-verify their source snapshots when
loaded.

Existing Stage 4G candidate schema-v1 and Stage 4H candidate schema-v2 records
remain readable. Stage 4G's original schema-v1 *input dataset* is no longer
accepted for new proposals; that is an intentional evidence-quality gate, not a
break in persisted-candidate compatibility.

**Empirical decision:** the available local historical reports pass byte-level
artifact preflight, but they do not form a valid baseline-versus-intervention
dataset. They are repeat scans with no recorded intervention. The local ARTEX
evidence ledger contains zero task events and zero task-evaluation/analysis runs.
No empirical improvement candidate was fabricated from those reports.

## 2. New evidence dataset contract (schema version 2)

The manifest has an exact top-level field set:

- `schema_version`: exact integer `2`.
- `dataset_id`, `created_at`, and `source_label`.
- `workload_context`: exact structured descriptor described below.
- `workload_fingerprint`: SHA-256 of the canonical workload-context object.
- `intervention`: operator description of the intended candidate-side change.
- `artifacts`: source-artifact and extraction records.
- `observations`: baseline/candidate outcomes with source and workload references.

### 2.1 Structured workload context

The context must contain exactly these fields:

`task_family`, `target_class`, `target_version`, `environment_sha256`,
`toolchain_sha256`, `configuration_sha256`, `model_id`, `model_version`,
`model_configuration_sha256`, `evaluation_protocol_sha256`,
`success_criteria_sha256`, and `scope_sha256`.

Every value must be non-empty. Fields ending in `_sha256` must be lowercase
64-character SHA-256 digests. The fingerprint is computed from UTF-8 JSON with
sorted keys, compact separators, and `ensure_ascii=False`:

```python
import hashlib
import json

canonical = json.dumps(
    workload_context,
    sort_keys=True,
    separators=(",", ":"),
    ensure_ascii=False,
).encode("utf-8")
workload_fingerprint = hashlib.sha256(canonical).hexdigest()
```

Each observation must also carry `workload_context_sha256`, and it must exactly
match the dataset's derived `workload_fingerprint`. This prevents observations
from silently declaring different workload signatures inside one comparison.
It validates the consistency of the supplied declarations; it does not
independently measure the runtime environment or authenticate the declarations.

### 2.2 Source-artifact record

Each artifact has exactly these fields:

`artifact_id`, `source_path`, `media_type`, `source_system`, `source_record_id`,
`captured_at`, `sha256`, `size_bytes`, `extracted_text_path`,
`extracted_text_sha256`, `extracted_text_size_bytes`, `extractor`,
`extractor_version`, `extracted_at`, and `extraction_config_sha256`.

The source and extracted-text paths are relative POSIX paths beneath the manifest
directory. Absolute paths, drive/URI paths, traversal components, symlinks, and
junctions are rejected. Capture and extraction timestamps must include an
explicit UTC offset; extraction cannot predate capture. Source bytes and extracted
text are read with bounded reads and independently checked against their declared
sizes and hashes. Extracted text must be valid UTF-8.

The original artifact and extracted text are copied to:

`%LOCALAPPDATA%\MYTHIC\verified-learning\artifacts\sha256\<digest>.blob`

The files are content-addressed and marked read-only where supported. Candidate
loading re-hashes the stored bytes rather than trusting the original source path.
The candidate also records the source-relative path, source-system/record labels,
extractor identity/version, extraction timestamp, and extraction-configuration
digest.

### 2.3 Observation record and evidence-quality gate

Each observation contains the original Stage 4G fields:
`observation_id`, `cohort`, `outcome`, `evidence_ref`, and `evidence_excerpt`, plus
`artifact_id`, `evidence_locator`, and `workload_context_sha256`.

The gate requires:

- 10–200 observations, with at least five in each cohort.
- A unique observation ID and valid `baseline`/`candidate` and `success`/`failure`
  values.
- A known artifact ID and a non-empty source locator for every observation.
- The exact evidence excerpt to occur in the referenced extracted text.
- Every declared artifact to support at least one observation.
- At least two distinct source artifacts in each cohort.
- Every observation's workload signature to match the canonical shared context.
- Source and extracted-text byte lengths and SHA-256 digests to match their records.

Limits: manifest/candidate JSON 2 MiB; source artifact 5 MiB each; extracted text
512 KiB each; total source plus extraction snapshots 25 MiB; 200 artifacts maximum;
2,000 characters maximum per evidence excerpt.

## 3. Candidate persistence and compatibility

- New candidate schema/content version: **3**.
- Candidate schema-v3 adds `evidence_provenance`, containing the shared workload
  context, intervention description, artifact metadata/content references, and a
  fixed evidence-quality gate record.
- Candidate load rechecks the workload-context fingerprint, each observation's
  workload signature, the source-dataset digest, content-addressed artifact sizes
  and hashes, extracted-text UTF-8 validity, and excerpt-to-artifact linkage.
- Existing candidate schema-v1 and schema-v2 loaders remain supported. Stage 4G
  schema-v1 event history still uses its existing migration/recovery path; Stage
  4H schema-v2 records remain schema-v2 through later transitions.
- New schema-v1 evidence manifests are rejected for new proposals. The CLI's
  `brain learn-propose` path therefore cannot silently create an unprovenanced
  candidate.

Example command after preparing a schema-v2 manifest and its local artifact files:

```powershell
python mythic.py brain learn-propose `
  --evidence-file .\evidence\matched-workload-v2.json `
  --lesson "Analysis-only lesson supported by the cited observations."

python mythic.py brain learn-verify <candidate-id>
python mythic.py brain learn-show <candidate-id>
```

The `learn-verify` output now includes `evidence_quality_gate` and
`source_artifact_count`. Acceptance remains a separate human CLI decision.
Accepted candidates remain inert advisory records: no prompt injection, training,
routing, policy, permissions, execution authorization, or ARTEX dispatch is added.

## 4. Historical local artifact preflight

Two existing local assessment runs were inspected:

| Run | Generated (UTC) | Report SHA-256 | Findings |
|---|---|---|---:|
| `20261219T061848Z-91183eb4` | `2026-12-19T06:18:59.685932+00:00` | `ce98800b186d4cb517fb7086af6b3c36c39be86d50c4c421212d6e1834916705` | 188 |
| `20261219T062627Z-5089bc2c` | `2026-12-19T06:26:35.970521+00:00` | `56a6cca3fd5320a7ae502367e81268eacdd3645f666e3999aa1628c0cb66423a` | 188 |

The reports identify the same project label (`UNLISTED mythic`) and have the same
scanner metadata:

- Python AST: `stdlib-ast-3.12`, completed.
- OSV Scanner: `2.7.1`, completed.
- Trivy: `0.77.0`, completed.
- Both summaries report zero scanner errors and the same severity totals.

All 188 finding IDs are present in both reports. After excluding the per-run
`detected_at` field and the `references` field (which changed on two findings),
the normalized finding digest is identical:

`616a3d01d169dd954bcdd7793f16f2180215f3440179981ebe08e57ff87036b6`

The finding-ID-set digest is also identical:

`82c5ecd7796ea5a44efc236e5f2d798134bc0b4d33f6f0316ea77fd83911df74`

The eight report/raw-scanner artifacts (two reports plus three redacted scanner
outputs per run) passed the new artifact preflight: **8 artifacts**, **7,308,190
source bytes**, and **16 content-addressed source/extraction references** verified.
The preflight snapshot store and temporary extraction files were removed after
the check.

This demonstrates that the provenance machinery can verify actual local
historical bytes and deterministic extraction metadata. It does **not** establish
an intervention, independent observations, or a baseline-versus-candidate outcome
comparison. The two runs are repeat scans, not a controlled experiment. Their
identical finding IDs and normalized content are repeatability evidence only.

The local ARTEX SQLite evidence ledger was opened read-only. Counts were:

| Table | Rows |
|---|---:|
| `evidence_events` | 0 |
| `task_evaluation_runs` | 0 |
| `evidence_analysis_runs` | 0 |

Therefore, no eligible historical ARTEX task outcome cohort was available. No
real-data learning candidate was created or accepted.

## 5. Verification results

| Check | Result |
|---|---|
| Focused verified-learning/provenance suite | 43 passed |
| Full MYTHIC defensive suite | 276 passed, 2 skipped, 94 subtests passed |
| OpenMythos suite | 76 passed |
| PentestGPT non-Docker/non-live suite | 129 passed, 26 deselected |
| Real CLI schema-v2 proposal → verify → accept → revoke | Passed with synthetic local evidence and isolated `LOCALAPPDATA` |
| Historical source-artifact preflight | 8 artifacts and 16 content references verified |
| Ruff lint on provenance/learning module and tests | Passed |
| Ruff format check on changed provenance/learning module and tests | Passed |
| Critical syntax/undefined-name Ruff checks on `mythic.py` | Passed |
| Python compilation of changed Python files | Passed |
| `git diff --check` | Passed |

PentestGPT exclusions: 22 Docker/live tests and four Windows symlink-privilege-
dependent tests. No PentestGPT source or tests were changed. No ARTEX service,
production database, scanner, target, or external network endpoint was contacted.
The complete configured Ruff profile across the legacy `mythic.py` and ARTEX
adapter/test files is not claimed clean; Stage 4H documented 46 pre-existing
findings in those files. Stage 4I linted the new provenance module, the verified-
learning module and its tests, and ran critical syntax/undefined-name checks on
the CLI entry point without broad legacy cleanup.

## 6. Files changed

- `mythic_brain/learning_provenance.py` — schema-v2 provenance validation,
  workload-context hashing, bounded source reads, content-addressed snapshots,
  source preflight, and load-time snapshot verification.
- `mythic_brain/verified_learning.py` — candidate schema-v3 creation/loading,
  per-observation workload signature checks, and v1/v2 candidate compatibility.
- `tests_defensive/test_verified_learning.py` — provenance fixtures, content
  snapshot, artifact preflight, traversal, workload mismatch, excerpt mismatch,
  tamper, and legacy compatibility tests.
- `mythic.py` — schema-v2 CLI help and evidence-quality details in proposal/verify
  output.
- `README mythic.md` — Stage 4I implementation and evidence decision.
- `STAGE_4G_VERIFIED_LEARNING_REPORT.md` — Stage 4I compatibility follow-up.
- `STAGE_4H_INDEPENDENT_LEARNING_AUDIT_REPORT.md` — Stage 4I schema follow-up.
- `STAGE_4I_EVIDENCE_PROVENANCE_REPORT.md` — this report.

No dependency was added. No ARTEX, OpenMythos, PentestGPT, scanner, or deployment
source was changed by Stage 4I.

## 7. Residual limitations and safeguards

- The source-system identity, record ID, capture timestamp, extraction method,
  extractor version, and extraction-configuration digest are operator-supplied.
  They are not digitally signed or independently authenticated.
- The workload fingerprint proves that the declared context is internally
  consistent and that every observation repeats the same digest. It does not
  independently inspect each run's actual runtime environment, target state,
  toolchain, model, or configuration.
- The extractor is not automatically rerun during candidate loading. The recorded
  extracted-text bytes are pinned and re-hashed, and cited excerpts are checked
  against them; the extractor's claimed origin remains an attestation.
- SHA-256 is unsigned. A privileged actor able to rewrite the candidate and all
  content-addressed blobs can recompute the hashes. Filesystem permissions,
  backups, and trusted custody remain necessary.
- Read-only file attributes are defense in depth, not hardware immutability.
- A failed candidate write after artifact snapshotting can leave unreferenced
  content-addressed blobs. They are harmless but no garbage-collection command is
  introduced in this stage.
- The five-observation minimum is a basic floor, not statistical power. The Wilson
  intervals and success-rate difference remain descriptive. The system does not
  prove independence, eliminate selection bias, validate outcome labels, establish
  causality, or support generalization.
- The historical reports do not contain a documented intervention or matched
  baseline/candidate outcomes. Empirical learning must remain blocked until such
  authorized evidence is available.
- The Stage 4G/4H register remains separate from ARTEX native RSI. No automatic
  transfer, prompt injection, training, policy update, or execution consumer exists.

## 8. Handoff

**Stage 4I is complete and locally verified.** The provenance gate is active for
new proposals, candidate schema-v3 records revalidate their evidence snapshots,
older candidate records remain readable, and the real historical artifact
preflight completed. No genuine matched intervention dataset was present, so no
real-data improvement claim was made. Stage 4J or any further integration work
remains outside this approval and requires a separate user decision.
