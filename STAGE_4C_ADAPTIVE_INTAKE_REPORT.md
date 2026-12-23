# Stage 4C — Adaptive Intake

**Date:** 2026-12-19

**Status:** Implemented and verified; awaiting approval for Stage 4D

**Scope:** Local, defensive, read-only intake only

## 1. Result

Stage 4C adds a deterministic intake boundary before MYTHIC planning. The previous
`brain review` entry point accepted one local repository directory and a question;
it did not provide a general multi-input artifact inventory, safe archive-member
preservation, dependency/completeness assessment, or durable intake context.

The new intake path accepts multiple local files, directories, and supported
archives; preserves accepted content in a content-addressed store; derives
multi-domain and dependency signals; records missing or contradictory inputs;
and writes a resumable, integrity-checked JSON record. It does not invoke a model,
execute supplied code, contact a target, create a plan, or create an ARTEX task.

## 2. Files changed

- `mythic_brain/intake.py` — new deterministic intake service, archive readers,
  content-addressed storage, domain/dependency assessment, record persistence,
  and resume verification.
- `mythic.py` — added `brain intake` and `brain intake-show` commands and arguments.
- `tests_defensive/test_intake.py` — new intake regression suite.
- `README mythic.md` — documented Stage 4C behavior, commands, bounds, and limits.
- `STAGE_4C_ADAPTIVE_INTAKE_REPORT.md` — this implementation and verification record.

No new runtime dependency was added; the intake implementation uses the Python
standard library and the existing local source-redaction helper.

## 3. Intake workflow

### 3.1 Inputs and preservation

- Accepts 1–32 local input paths; each can be a file or directory.
- Inventories up to 512 files and up to 512 archive members globally per intake.
- Stores accepted original files and archive-member contents as SHA-256-addressed
  blobs under `%LOCALAPPDATA%\\MYTHIC\\intake` by default.
- Repeated identical content reuses the same blob and is recorded as a duplicate.
- Records the source label, relative path, size, modification timestamp, SHA-256,
  blob reference, and non-executing metadata.
- Stores task instructions after redaction and records their raw-text SHA-256.
  An `--instructions-file` is not copied as a raw artifact; its path and hash
  provenance are recorded.

### 3.2 Filesystem and archive safety

- Rejects UNC and detected Windows mapped-network paths, symlinks, and junctions.
- Does not follow links found inside directories or archives.
- Reads regular files only; special filesystem entries are skipped and reported.
- Excludes credential/private-key paths and common generated/vendor directories;
  every excluded path is listed in the intake record.
- ZIP and TAR-family members are streamed into the content-addressed store. No
  archive member is extracted into the supplied source tree or an arbitrary path.
- Blocks traversal paths, duplicate archive member names, links/special files,
  encrypted ZIP members, oversized members, and high-ratio ZIP members.
- Empty archives are reported. Nested archives are preserved as opaque members
  and flagged; they are not recursively expanded.
- 7z/RAR inputs are preserved as top-level artifacts but marked unsupported for
  member inspection. Malformed ZIP/TAR inputs are explicitly reported.

### 3.3 Resource limits

| Limit | Value |
|---|---:|
| Input paths | 32 |
| Directory/file inventory | 512 entries |
| Per-file size | 32 MiB |
| Aggregate preserved content | 128 MiB |
| Archive members, global per intake | 512 |
| Uncompressed archive-member data per archive | 64 MiB |
| ZIP compression ratio | 200:1 |
| Instruction text | 8,000 characters |
| Instructions-file size | 32 KiB |
| Python AST dependency scan | 1 MiB per source file |
| Manifest metadata sample | 128 KiB per file |

Resource-limit exclusions are represented in the manifest and affect intake
completeness; they are not silently treated as fully inspected inputs.

## 4. Assessment produced

- **File-format signals:** common ELF, PE/DOS, PDF, ZIP, gzip, SQLite, PNG, PCAP,
  and PCAPNG signatures are detected from bytes as well as file extensions.
- **Multi-domain classification:** cryptography, reverse engineering, digital
  forensics, programming, web security, and data analysis can all be represented
  together. The primary label is the strongest deterministic signal, not a
  calibrated confidence score.
- **Specialist capability hints:** each detected domain maps to a named review
  capability for later planning; no specialist agent is started during intake.
- **Dependency observations:** common manifests are detected across Python,
  JavaScript/TypeScript, Go, Rust, JVM, PHP, Ruby, C/C++, .NET, and Swift projects.
  Python import statements are parsed with `ast` only and compared against
  standard-library modules, local modules, and declared dependency names.
- **Missing-input detection:** task-instruction file references and requirements
  include references are checked against the collected inventory.
- **Malformed/incomplete detection:** malformed or truncated supported manifests,
  missing manifests, unresolved Python import candidates, unsupported or malformed
  archives, skipped entries, and missing inputs are explicitly surfaced.
- **Contradiction detection:** simple deterministic checks flag conflicting
  instruction pairs such as offline/network requirements or static-only/positive
  execution requests. Negated instructions are not treated as positive execution
  requests.
- **Complexity and uncertainty:** 1–5 deterministic rubric scores and a bounded
  resource estimate are included. They are heuristics, not measured runtime or
  calibrated model confidence.

Python import names not found in manifests are **unresolved candidates**, not proof
that a runtime package is missing. Import analysis is Python-specific; other
languages receive manifest-presence checks but not equivalent import-level
dependency analysis in this stage. Dynamic imports and dependency aliases outside
the explicit mapping may be missed.

## 5. Persistence and resumption

Commands:

```powershell
python mythic.py brain intake --input "C:\\path\\to\\source" --input "C:\\path\\to\\evidence.zip" --instructions "Review the local source."
python mythic.py brain intake --input "C:\\path\\to\\source" --instructions-file "C:\\path\\to\\task.md"
python mythic.py brain intake-show <intake-id>
```

`intake-show` validates the JSON record checksum and re-hashes every preserved
blob, checking both SHA-256 and size before returning the saved context. The
manifest uses unsigned SHA-256 checksums: this detects accidental or uncoordinated
content changes but is not a digital signature and does not authenticate the
original source or operator.

`ready_for_planning_review` means only that no configured intake issue was found.
It is not an execution authorization, a target authorization, or permission to
create an ARTEX task. Records with incomplete inputs or assessment gaps remain
marked for attention.

## 6. Verification

| Check | Result |
|---|---:|
| Focused intake tests | 25 passed, 1 platform skip |
| Full MYTHIC defensive suite | 192 passed, 2 skipped, 92 subtests passed |
| OpenMythos suite | 76 passed |
| PentestGPT non-Docker/non-live suite | 129 passed, 26 deselected |
| Python compile checks | Passed |
| Ruff lint | Passed |
| Ruff format check | Passed |
| `git diff --check` | Passed |
| CLI create → `intake-show` → blob re-verification smoke test | Passed |

PentestGPT's 26 deselected tests comprise 22 Docker/live tests and four Windows
symlink-privilege-dependent tests (three symlink setup cases and one dependent
setup-once test). Those four were excluded because the Windows environment does
not grant symlink creation privilege; no source changes were made to hide or
rewrite those tests.

The focused intake suite includes tests for multiple inputs and domains, ZIP/TAR
members, traversal paths, archive symlinks/special entries, ZIP-bomb ratio limits,
archive-member limits, empty/nested archives, missing/malformed inputs, dependency
manifest gaps, undeclared Python import candidates, syntax errors, instruction
conflicts, sensitive-file exclusion, non-regular filesystem entries, duplicate
hashes, resume integrity, and CLI instruction-file handling.

## 7. Fixture-specific limitation

The actual HTB `crypto_blessed/server.py` fixture was not present in the MYTHIC
workspace during this stage. A synthetic fixture with the same relative path and
representative cryptography/source-code signals was used to test multi-domain
classification and intake behavior. No claim is made that the real HTB challenge
source was inspected or tested. A fixture-specific acceptance pass remains
available once that exact file is placed in the workspace.

## 8. Safety and change boundary

- No supplied source or challenge code was executed.
- No network requests or target interactions were made by intake.
- No model inference or NariQ server startup was performed.
- No ARTEX service, production container, PostgreSQL database, task, or credential
  was modified.
- No persistent environment-variable or provider configuration was changed.
- CLI smoke-test artifacts were created under a temporary directory and removed
  after verification.
- Existing uncommitted workspace changes were preserved; no reset, clean, or
  destructive repository operation was performed.

## 9. Handoff

**Stage 4C is complete. Stage 4D — Adaptive Planning has not started.** The next
stage may consume the saved intake schema and build a plan only after separately
reviewing completeness, uncertainty, domain signals, missing dependencies, and
the read-only policy. Await explicit user approval before proceeding.
