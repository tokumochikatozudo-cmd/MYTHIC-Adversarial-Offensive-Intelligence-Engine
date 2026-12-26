# Stage 7E — Offline Text-Encoding Analysis (First Specialist Expansion)

**Status:** Implemented and validated against the full local defensive regression suite.
**Execution boundary:** Local-only, bounded, read-only analysis inside the existing `ctf_static_artifact_review` workflow.

**Static artifact adapter:** Version 2.

**Encoding engine:** Version 1.

## 1. Objective

The existing generic CTF static-artifact adapter previously recognized file formats, bounded metadata and source-linked text evidence, but did not evaluate common textual encodings. This increment adds a reproducible offline text-transformation analysis layer to the existing static report.

This is not a general CTF solver and does not establish that a challenge is solved. It generates deterministic, source-bound encoding hypotheses that a separate verifier can reproduce from preserved bytes.

## 2. Transformations

The new module `mythic_brain/ctf_text_encoding.py` implements bounded decoders for:

- Base64 and Base32;
- hexadecimal text;
- URL percent escapes;
- eight-bit binary ASCII groups;
- Morse letters, digits and a bounded punctuation set;
- Caesar shifts, including ROT13.

Layered pipelines are explored to a maximum depth of two, for example Base64 followed by hexadecimal decoding. Only candidates that meet the UTF-8/readability/English-marker thresholds are emitted, with a separate redacted classification for detected common flag-like formats.

## 3. Resource and safety limits

| Limit | Value |
|---|---:|
| Source bytes analyzed per file/member | 64 KiB |
| Maximum source lines | 96 |
| Maximum line/segment length | 8 KiB |
| Candidate source segments | 160 |
| Decode attempts (successful and unsuccessful) | 320 |
| Pipeline depth | 2 |
| Returned hypotheses | 16 |
| Individual decoded output | 8 KiB |

The decoder is a pure function over bytes supplied by MYTHIC's preserved intake. It does not execute code, invoke a process, connect to a network, alter source files, extract archive members to disk, or write decoded content as an artifact.

## 4. Evidence model

Each returned hypothesis contains:

- source relative path (or archive-member locator);
- SHA-256 of the preserved source artifact/member;
- source byte offset and line number;
- SHA-256 of the encoded source segment;
- ordered transform pipeline;
- SHA-256 and byte size of decoded bytes;
- bounded classification and score;
- redacted preview;
- `decoded_content_stored=false`, `flag_value_disclosed=false` and `independent_replay_required=true`.

The raw decoded value is never written into the report. Common flag-like prefixes (`HTB{...}`, `FLAG{...}`, `CTF{...}` and compatible variants) are replaced in previews by a generic redaction marker. Secret-like assignments such as password/token/API-key values are redacted as well. The decoded digest remains so a verifier can reproduce the candidate without disclosing the value.

The top-level report now contains `text_encoding_summary`, including top-level/archive-member hypothesis counts, engine version and non-persistence/non-disclosure invariants. The existing CTF static-artifact report schema and adapter version are advanced to version 2 for this expanded output.

## 5. Independent verification

The existing `verify_ctf_static_artifact_report` path re-runs `analyze_ctf_artifacts` from the preserved intake and planning preview. Therefore the deterministic encoding hypotheses, source offsets, segment hashes, transform pipelines, decoded hashes, redacted previews and aggregate summary are included in the recomputed report hash. The workflow's existing `preflight -> analyze -> verify` DAG remains intact.

The encoding engine itself is deterministic: the same bytes, source locator and source digest produce the same bounded hypothesis list and order. If a report or hypothesis is changed, the recomputed report hash differs.

## 6. Integration

The feature is integrated into the version-2 `ctf_static_artifact_review` adapter rather than creating a parallel execution engine. The report schema is also version 2. Existing goals and task-class contracts remain compatible, but the adapter binding version is part of the capability-registry fingerprint: old Stage 7B resolution receipts and Stage 7C execution bindings created against static adapter v1 are stale and must be resolved/prepared again. This is intentional fail-closed behavior.

The analyzer runs on eligible top-level UTF-8 text artifacts and on bounded UTF-8 archive members already preserved by intake. Existing archive traversal, decompression limits, symlink/path defenses, sensitive-file exclusions and no-extraction behavior remain authoritative.

Findings are categorized as `text_encoding_hypothesis` or `archive_member_text_encoding_hypothesis`. The finding text explicitly says the result is an offline hypothesis, not a verified challenge result. The existing local-only goal execution and supervisor flow remains the only execution path; Stage 7C/7D approval and workflow checks are unchanged.

## 7. Known limitations

- No AES, DES, RSA, elliptic-curve cryptography, modern authenticated encryption or password-cracking capability is added.
- No arbitrary decompressor chain, executable decoder, shell, disassembler, debugger or emulator is invoked.
- No brute-force wordlist or unbounded key search is performed.
- Readability classification is heuristic. A false positive is possible; every item remains explicitly a hypothesis.
- A common flag-like string is not accepted as proof of a challenge result. Remote challenge validation is not part of this increment.
- Binary data and unsupported encodings are skipped or left to existing format-specific static analyzers.

This feature improves triage of a subset of offline CTF text challenges. It does not claim universal challenge coverage or readiness for live/remote challenge execution.

## 8. Validation

The final combined Stage 7E/7F focused integration bundle passed **131 tests, 1 skipped**. It includes top-level and ZIP-member analysis, report reproduction, v2 receipt enforcement, local workflow recovery, completion-chain validation and redaction of quoted multi-word secret assignments. The dedicated Router Web firmware/workflow regressions passed **8 tests**. The complete `tests_defensive` suite passed **647 tests, 4 skipped, and 102 subtests** in **383.63 seconds**. Python compilation and `git diff --check` passed. Ruff is unavailable in the active project virtual environment; no Ruff pass is claimed. The earlier full-suite run that could not return its result is superseded by this completed run.

## 9. Next specialist increments

Further offline profiles should be added only as versioned, independently reproducible capabilities: for example, carefully bounded classical substitution analysis or simple structured-format challenge solvers. Each must include source-bound evidence, false-positive handling, strict resource limits, semantic regression fixtures and independent replay. Strong cryptography, unknown binary formats and remote challenge interaction must remain separate task families with their own threat model and validation requirements.
