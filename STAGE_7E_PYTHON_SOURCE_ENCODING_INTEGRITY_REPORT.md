# Stage 7E — Python Source-Encoding Integrity Follow-on

**Canonical stage:** Stage 7E — Solver Development and Validation
**Implementation date:** 26 December 2026
**Status:** Implemented and regression-validated locally
**Scope:** Correctness fix to the existing offline Python project defensive-review capability; no new execution profile or authority is introduced.

## 1. Executive summary

The Stage 7E Python project review already preserved source bytes, resolved a registered defensive-review capability, required explicit approval, ran a bounded AST scanner under durable supervision, independently reproduced the report and returned evidence-backed results. A source-encoding inconsistency remained before and inside that workflow.

Python permits a source-encoding declaration in the first or second line of a file (PEP 263), and Python tooling also accepts a UTF-8 byte-order mark. The intake dependency inspector and the AST scanner instead decoded bytes as UTF-8 with replacement characters. A valid non-UTF-8 project could consequently be marked as a parse failure during intake and blocked before capability resolution. Even if it reached the scanner, replacement decoding could cause MYTHIC to parse text that no longer represented the preserved source bytes.

This follow-on introduces one shared, strict Python source decoder and uses it in intake-time Python import inspection, `setup.py` static metadata parsing and final AST analysis. The same preserved bytes now yield the same decoded Python source at both the resolver and analysis boundaries. Invalid or unknown encodings remain explicit parse/coverage failures; MYTHIC does not silently rewrite undecodable bytes and continue as though coverage were complete.

## 2. Reproduced defect and impact

The defect was reproduced using a local Python file that declared `latin-1` and contained a non-ASCII identifier (`café`). Before the fix, the AST scanner returned `completed_with_limits`, scanned zero files, recorded one parse error and produced zero findings, despite the source being valid Python under its declared encoding.

The first failure boundary was earlier than the scanner: `mythic_brain.intake._python_imports()` also decoded preserved blobs as UTF-8 with replacement. Its `python_source_static_parse_incomplete` issue changed intake to a review-required state, and the deterministic capability resolver correctly refused to dispatch the Python project review. Fixing only the final scanner would therefore have left the end-to-end feature unavailable for the affected project.

## 3. Implemented correction

### 3.1 Shared source-decoding contract

`mythic_defense.ast_scanner.decode_python_source(raw_source: bytes)` is the common decoder. It:

1. Requires a byte sequence, preserving the rule that decoding begins from the original preserved bytes.
2. Uses `tokenize.detect_encoding()` to apply Python's PEP 263 source-encoding detection and UTF-8 BOM behavior.
3. Decodes with the detected codec in strict mode.
4. Raises on invalid bytes or an invalid/unknown encoding instead of inserting U+FFFD replacement characters.

### 3.2 Intake integration

`mythic_brain.intake._python_imports()` now reads the preserved blob bytes and calls the shared decoder before parsing imports. Decoding and syntax errors are recorded as explicit parse errors in the dependency assessment. The static `setup.py` dependency-metadata path also uses the shared decoder before its AST inspection; it never imports or executes `setup.py`.

### 3.3 Analysis integration

`scan_python_sources()` calls the same decoder before `ast.parse()`. A failed decode is counted as a parse/coverage limitation. The scanner continues to use the original preserved bytes for source identity and the existing deterministic resource limits, finding rules and evidence paths.

## 4. Regression coverage

New tests exercise:

1. A Latin-1 source file with a PEP 263 cookie and non-ASCII identifier; the AST scanner identifies its direct `eval` call.
2. A UTF-8 BOM source file; the scanner parses it and identifies its direct `eval` call.
3. Invalid UTF-8 under a declared UTF-8 encoding; no replacement-decoded source is analyzed and a parse limitation is reported.
4. Intake dependency inspection for a Latin-1 Python file; imports are collected without a false parse error, while the supplied requirements manifest resolves the declared external import.
5. The complete guided Python project review of a Latin-1 project; the goal resolves to `python_project_static_review`, receives explicit test approval, completes preflight/analysis/verification and independently reproduces a report containing the expected source-linked static finding.

The end-to-end fixture is local and synthetic. The reviewed project is never imported or executed, no dynamic tests are run, source files are not changed and no network or live target is contacted.

## 5. Validation results

Validated on the active Windows workspace with Python **3.12.10**:

| Validation | Result |
|---|---:|
| Focused intake, AST scanner, Python review, resolver, guided execution, completion and supervisor regression | **143 passed, 3 skipped** |
| Full `tests_defensive` suite | **678 passed, 5 skipped, 102 subtests passed** |
| Full-suite duration | **215.09 seconds** |
| Clean dedicated publication clone after CI lint corrections (pinned submodules initialized and local OpenMythos patch applied) | **678 passed, 5 skipped, 102 subtests passed in 213.10 seconds** |
| Ruff **0.17.8**, exact 16-file hosted-CI lint command | Passed after four diagnostics were corrected |

Compilation, whitespace/diff checks and documentation-link validation are recorded in the repository's current README validation table after the final publication review. The first hosted workflow passed its full-history Gitleaks job but its Ruff step reported four style diagnostics in three first-party files; the test step was skipped as a consequence. The import-order and equivalent-condition corrections are included in the publication follow-up. Full guided execution on native Linux/WSL was not part of this follow-on; no cross-platform parity claim is made.

## 6. Security and correctness boundaries

- Original intake bytes and SHA-256 provenance remain authoritative; decoding does not mutate or normalize the stored source blob.
- No reviewed Python code is imported, compiled for execution, evaluated or executed.
- No package installation or dependency resolution is performed. Dependency inspection remains static and advisory.
- No network access, target interaction or source-tree mutation is introduced.
- The four AST checks remain direct syntax-pattern rules: dynamic `eval`/`exec`, subprocess calls with literal `shell=True`, Requests calls with literal `verify=False`, and direct `pickle.load`/`pickle.loads` calls.
- The scanner does not resolve arbitrary aliases, wrappers, variable propagation, interprocedural data flow, runtime reachability or exploitability. Findings are not confirmed vulnerabilities; absence of a match is not proof of safety.
- A decoding or parser failure reduces the claimed coverage. It is not converted into a clean result.
- Hashes and local evidence receipts establish integrity relationships over captured bytes and records; they are not digital signatures or proof of external truth.

## 7. Changed implementation and test files

- `mythic_defense/ast_scanner.py` — shared strict PEP 263-aware decoding and scanner integration.
- `mythic_brain/intake.py` — consistent decoder for preserved-source dependency inspection and `setup.py` static AST metadata.
- `tests_defensive/test_python_ast_scanner_bounds.py` — encoding-cookie, UTF-8 BOM and invalid-byte fixtures.
- `tests_defensive/test_intake.py` — source-encoding consistency in dependency inspection.
- `tests_defensive/test_python_project_review.py` — end-to-end guided review and independent report reproduction for a non-UTF-8 project.
- `STAGE_7_ROADMAP.md`, `STAGE_7G_USER_EXPERIENCE_RELIABILITY_REPORT.md`, `docs/OPERATOR_GUIDE.md` and `README.md` — milestone and operator documentation updates.

## 8. Architectural disposition

The Python review's request-to-evidence path now uses a consistent source-decoding contract from intake through independent report reproduction. This closes the reproduced PEP 263 gap; it does not complete MYTHIC's broader universal orchestration roadmap. The current Stage 7 guided allowlist remains exactly three local read-only profiles. Direct connected-file ingestion, unified sandbox/permission enforcement across every execution surface, broader per-task objective verifiers, full cross-platform guided execution evidence and representative unseen-task solver benchmarks remain open work.

The original Stage 7E Python review report remains the detailed record of the workflow's design, AST rules, archive-member handling, resource ceilings, supervisor lifecycle and evidence verification. This document records only the subsequent source-encoding correction and its regression evidence.
