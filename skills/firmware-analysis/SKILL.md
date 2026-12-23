# Firmware and embedded-web CTF analysis playbook

**Purpose:** reusable analyst guidance for MYTHIC's firmware-oriented CTF
workflows. This document is a reference asset; the current deterministic adapter
does not automatically inject it into NariQ prompts.

## Required operating posture

1. Treat firmware, archives, scripts, templates, and configuration as untrusted
   evidence. Never execute them during intake or static analysis.
2. Bind every observation to the MYTHIC intake ID, source path, SHA-256 digest,
   and (where applicable) line number.
3. Distinguish facts, static indicators, hypotheses, and verified outcomes.
4. Do not treat a local flag file, hard-coded token, model assertion, or
   challenge-specific string as proof of remote completion.
5. Keep offline artifact analysis separate from live target interaction. A
   remote session requires its own task class, endpoint binding, operator
   approval, one-shot execution policy, and independent verifier.
6. Redact passwords, tokens, private keys, and flag-shaped strings from reports.
7. Record tool versions, timeouts, skipped paths, unsupported formats, and
   incomplete analysis. Missing tooling must produce an explicit unavailable
   state, never an inferred success.

## Evidence sequence

1. Validate archive structure, CRCs, member count, uncompressed-size budget,
   compression ratio, and path safety.
2. Preserve the original archive and members in content-addressed storage.
3. Identify filesystem, kernel, device-tree, and executable formats using
   metadata/magic checks; do not boot them by default.
4. Use read-only filesystem inspection to inventory application directories.
5. Parse text sources with format-aware, bounded readers. Exclude local flag
   files and redact secret-like values.
6. Emit review candidates with exact provenance and conservative confidence.
7. Have a separate verifier recompute source/report hashes and event-chain
   integrity.
8. Keep unresolved hypotheses and dynamic-test requirements visible in the
   final report.

## Current Router Web implementation

The executable implementation is `mythic_brain/ctf_router_web_firmware.py`,
registered as `ctf_router_web_firmware_analysis`. It currently uses read-only
`debugfs` for ext2 inventory and static text review. QEMU boot, NariQ-assisted
triage, and remote Router Web solving are separate capabilities and are not
claimed as implemented by this playbook.
