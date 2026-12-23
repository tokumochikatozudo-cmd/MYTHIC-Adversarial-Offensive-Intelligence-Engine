# MYTHIC Public Vulnerability Intelligence

## Purpose and trust boundary

MYTHIC has a separate offline public-intelligence store for dependency reconnaissance for authorized red-team planning
triage and architecture validation. It is not part of the ARTEX task-evidence
ledger. Public CVE records must never be counted as ARTEX tasks, planner errors,
tool outcomes, completed retests, or human review decisions.

The collector imports structured metadata only. It deliberately omits NVD
descriptions, CISA notes, and CISA required-action prose so externally supplied
text is not passed into model prompts or treated as instructions. CVE IDs,
source timestamps, CVSS, CWE IDs, CISA catalog membership, and EPSS values are
retained with source provenance.

## Sources

- NVD CVE API 2.0: current CVE records, seven-day publication window, and the
  `hasKev` view for cross-source reconciliation. API pagination is checked and
  unauthenticated requests are throttled conservatively.
- CISA Known Exploited Vulnerabilities catalog: current KEV membership and
  catalog release metadata. Current CISA membership is kept distinct from an
  NVD `hasKev` flag when the sources disagree.
- FIRST EPSS daily CSV: daily exploitation-probability estimates and percentiles.
  EPSS is a population-level probability for observed exploitation within the
  next 30 days, not a severity score or an asset-specific risk score.

The source interfaces and interpretation are documented at:

- https://nvd.nist.gov/developers/vulnerabilities
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- https://www.first.org/epss/data
- https://www.first.org/epss/faq

## Collection and storage

Run from the MYTHIC workspace:

```powershell
py -3.12 -m mythic_brain.public_vulnerability_intel --days 7
```

To enrich a MYTHIC local read-only assessment report with its CVE references:

```powershell
py -3.12 -m mythic_brain.public_vulnerability_intel --days 7 --report "<path-to-report.json>"
```

The default store is `%LOCALAPPDATA%\MYTHIC\public-intel`:

- `raw/` contains exact downloaded source payloads.
- `latest-manifest.json` records source URLs, retrieval timestamps, API/catalog
  versions, record counts, hashes, pagination status and quality checks.
- `snapshot-*.json` contains normalized records for one immutable snapshot.
- `public-intel.sqlite3` stores content-hashed snapshots and CVE records. Update
  and delete triggers protect stored rows; conflicting content under an
  existing snapshot ID is rejected.
- `local-assessment-crosswalk-*.json` maps CVE references from a specific
  local-read-only MYTHIC report to NVD/CISA/EPSS metadata. It keeps scanner
  severity separate from CVSS and EPSS and does not assert installed-version
  applicability.

## Validation rules

- NVD pages must retain a consistent `totalResults`, advance monotonically and
  account for every returned row.
- CVE IDs must match the canonical CVE form.
- CVSS values must be in [0, 10]; EPSS and percentile values must be in [0, 1].
- Duplicate EPSS CVE rows are rejected.
- CISA and EPSS dates are checked for freshness; stale feeds do not receive a
  successful freshness status.
- Raw payloads, normalized snapshots and crosswalks are SHA-256 hashed.
- NVD/CISA membership mismatches are preserved for review, not silently
  reconciled. The 2026-12-19 snapshot had two CVEs returned by NVD `hasKev` but
  absent from the current CISA catalog; they were not promoted to current CISA
  KEV members.

## Snapshot captured 2026-12-19 UTC

- NVD: 4,684 CVEs published in the preceding seven-day window.
- NVD `hasKev`: 1,863 records.
- CISA KEV: catalog version `2026.12.18`, 1,861 records.
- NVD/CISA KEV overlap: 1,861; mismatch: 2.
- FIRST EPSS: 430,243 scores, score date `2026-12-18`, model version
  `v2026.06.15`.
- Merged snapshot: 6,629 unique CVEs; EPSS coverage 6,224 (93.89%).

The local MYTHIC read-only assessment was scanned after refreshing the local
OSV and Trivy vulnerability databases. It returned 188 deduplicated findings:
19 critical, 85 high, 76 medium, 7 low and 1 unknown. The scanners completed
without execution errors. The assessment includes dependency manifests and
lockfiles under both `OpenMythos/` and `PentestGPT/`; findings are scanner
observations and remain pending human review.

Scanner versions were OSV-Scanner `2.7.1` and Trivy `0.77.0`. The local OSV
PyPI offline database was refreshed on 2026-12-19. Trivy's database metadata
reported `UpdatedAt=2026-12-18T19:11:35Z`, downloaded on
`2026-12-19T06:26:13Z`, with its next update due at
`2026-12-19T19:11:35Z`. The actual MYTHIC scan used offline database mode, so
the scan itself did not send project dependency metadata to vulnerability
services.

The assessment crosswalk contained 96 unique CVE IDs, all 96 found in NVD and
all 96 enriched with a current EPSS score. None was a current CISA KEV member.
The highest EPSS score in that set was 0.07721 and the median was 0.003925.
These figures are prioritization context only: the crosswalk does not prove the
affected package version is deployed or reachable in a running environment.

## Training policy and ARTEX cohort boundary

The current OpenMythos router is a small supervised intent classifier, not a
general-purpose language model. Its existing checkpoint was trained on the
curated routing corpus (688 training examples and 58 synthetic held-out
examples; prior held-out accuracy 82.76%, macro-F1 0.831). The five current
route smoke tests selected the expected route, but the public-target case had
only 0.549 confidence. Router output remains advisory; deterministic policy and
human approval are authoritative.

The NVD/CISA/EPSS records are not valid labels for that intent classifier or for
ARTEX planner/tool/review performance. CISA KEV is a positive known-exploitation
catalog, not a complete negative/positive outcome set; EPSS is itself a
probability estimate, not an observed task outcome. Retraining a task-success
model from these records would create label leakage or incorrect labels.
Therefore, this snapshot is used for ingestion, provenance, data-quality,
cross-reference and triage-pipeline testing—not to overwrite the active model.

The dedicated ARTEX service watcher remains the only path that accumulates real
ARTEX task evidence. At this snapshot, ARTEX had zero tasks, so task evaluation
and learning acceptance correctly remain `insufficient_data`. The first real
cohort requires ARTEX-created tasks with completed outcomes, planner events,
paired tool results and actual review decisions. No synthetic production tasks
are to be created to force acceptance.
