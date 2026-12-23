# MYTHIC Milestone 1 — Infrastructure Stabilization

**Date:** 2026-12-19
**Status:** Completed with one operator-level model-provider decision outstanding.

## Executive result

MYTHIC's defensive regression suite now collects and passes in the OpenMythos
Python 3.12 environment. OpenMythos's standalone regression suite was repaired
and passes. The PentestGPT read-only worker was exercised both independently
and through MYTHIC's complete dual-brain review workflow using an explicitly
selected local Ollama model.

NariQ remains MYTHIC's configured default, but its server is offline. Its model
file integrity is verified; available WSL memory is insufficient to start the
27B CPU runtime responsibly. Ollama is a verified local alternative, but no
persistent provider setting was changed.

## Changes made

1. Added `requirements-mythic.txt` for MYTHIC's root runtime dependency and
   `requirements-mythic-dev.txt` for test tooling.
2. Installed the missing `requests` dependency into
   `OpenMythos/.venv` using the new manifest. The OpenMythos project continues
   to own its PyTorch dependency; PentestGPT keeps its separate environment.
3. Fixed OpenMythos test fixtures to pass only the active sequence slice of
   precomputed RoPE frequencies to attention blocks.
4. Hardened `LTIInjection.get_A()` so extreme parameter updates preserve the
   representable invariant `0 < A < 1` in float32.
5. Corrected NariQ context documentation from 1,024 to 2,048 tokens to match
   `D:\AI\NariQ\start-server.sh`.
6. Added Python-environment and regression-test instructions to `README mythic.md`.

## Verification results

| Area | Result |
|---|---:|
| MYTHIC `tests_defensive` | 167 passed, 1 skipped, 92 subtests passed |
| OpenMythos `tests` | 76 passed |
| PentestGPT non-Docker/non-live suite | 129 passed after excluding 4 Windows symlink-dependent tests |
| OpenMythos compile check | Passed |
| MYTHIC Python compile check | Passed |
| Git whitespace checks | Passed |
| OpenMythos router checkpoint | Present and taxonomy-compatible |
| Router smoke test | `local_defensive_review`, confidence 0.978 on the test request |
| Ollama model smoke test | `qwen3.5:2b-64k` returned `READY` in 11.781 seconds |
| PentestGPT worker smoke test | Success; `READ_ONLY`; zero file changes; zero tool calls |
| End-to-end dual-brain review | Completed successfully using explicit Ollama overrides for both reviewers |

The end-to-end review wrote the normal report bundle under
`%LOCALAPPDATA%\MYTHIC\brain-runs`. Its metadata confirms read-only operation,
no code execution, no network-target interaction, and zero PentestGPT tool
calls/file changes. Both model outputs remain marked unverified and require
human review. Source collection reported truncation; this test does not prove
full-repository coverage or answer correctness.

## NariQ runtime finding

- GGUF size matches the launcher's expected 6,753,954,304 bytes.
- SHA-256 matches the launcher's expected
  `3a9e4955329dba8ba0be5509a9552220e5ccdae2f66bcc72c21c4580cd49bbb2`.
- The WSL Ubuntu environment reports 7.5 GiB total memory and about 6.0 GiB
  available at inspection; the model file is about 6.29 GiB before runtime and
  context overhead.
- Port 8080 has no listener. The recorded PID is stale.
- The server was not started because available memory does not provide safe
  headroom for the CPU runtime.

The default remains `MYTHIC_MODEL_PROVIDER=nariq`. Ollama works when explicitly
selected with `MYTHIC_MODEL_PROVIDER=ollama`; the smoke tests used temporary
process environment variables only. No persistent environment variables or
provider configuration were changed.

## PentestGPT test limitation

The full non-Docker/non-live run initially reported four failures. Three are
skill-install tests that require Windows directory-symlink privileges
(`WinError 1314`). The `test_tools_and_skills_prepared_once` failure cascades
from the same symlink setup failure. The remaining 129 tests passed when those
four environment-dependent cases were excluded. MYTHIC's actual PentestGPT
worker does not install skills and completed its read-only local-model smoke
test successfully. No PentestGPT source was changed to hide these test limits.

The 22 Docker/live tests were not run as part of this offline infrastructure
milestone.

## Change-safety notes

- No ARTEX service, production database, task, credential, or migration was
  changed.
- No NariQ server was launched and no model assets were modified.
- The pre-existing uncommitted changes in the root workspace and
  `OpenMythos/example.py` were preserved.
- The OpenMythos source and its test fixtures were intentionally modified as
  described above.

## Remaining decision

NariQ can remain the default while its runtime is offline, or the operator can
explicitly approve Ollama as the default local provider. That choice is not
made implicitly by MYTHIC. The verified Ollama model is a usable temporary
alternative; it is not a replacement for NariQ's larger-model capability.
