# Stage 6G — TunnelMadness deterministic CTF workflow

**Date:** 2026-12-23

**Workspace:** `D:\MYTHIC-Workspace\MYTHIC`

**Status:** Source implementation and local regression validation completed. Live HTB session intentionally remains operator-approved/pending.

## 1. Incident determination

The failed run was not one isolated language-model mistake. The interactive console passed every unrecognized input to a Q&A-only model prompt that explicitly denied shell/tool access. It discarded useful prior turns when calling that prompt, and the model could not consult MYTHIC's task registry or invoke an adapter. Meanwhile, the task registry contained no executable general reverse-engineering adapter for this challenge, and the adapter catalogue did not offer a matching execution route. The result was predictable: repeated generic safety disclaimers, fabricated CLI suggestions, false claims that local execution was unavailable, and requests for evidence that was already present locally.

NariQ's connection refusal was a separate failure. The active console inference provider was Ollama with `qwen3.5:2b`; the installed `ollama_client` already has automatic local-provider selection. The narrow OpenMythos classifier is a supervised route classifier, not a general reasoning model or task executor. Its status reports 688 synthetic training examples, 58 validation examples, 82.76% validation accuracy, and an explicit limitation that it is not general-purpose. A 2B language model and a narrow classifier should not be trusted to invent task execution capabilities.

## 2. Implemented architecture

The TunnelMadness path is now statically registered and routed without requiring NariQ inference:

1. **Console context:** the agent console retains a bounded 12-turn context. The model prompt uses that context and may provide analysis, but cannot invent CLI commands, adapters, execution results, permissions, or scope.
2. **Deterministic task routing:** a complete TunnelMadness request is recognized only when the challenge, authorized HTB context, local archive name, and exactly one IPv4:port are present. The router discovers the expected archive in Downloads, starts intake and planning, and creates a workflow. It does not connect to the target.
3. **Registered task contract:** `ctf_tunnelmadness_execution` is registered in the task registry and universal adapter catalogue, with separate preflight, analysis, session, and verification capabilities.
4. **Static artifact analysis:** the analyzer validates the registered ELF64 little-endian x86-64 profile and parses its embedded maze table. It never executes the supplied binary.
5. **Bounded session execution:** after workflow approval and exact-instance confirmation, the adapter sends only validated movement characters to the one pinned TCP endpoint. It has no scanning, shell, endpoint discovery, scope expansion, or automatic retry capability.
6. **Durable no-replay semantics:** the workflow writes its run/endpoint binding before opening the socket. Any uncertainty after that marker is terminal for automatic execution and requires evidence-based reconciliation.
7. **Independent verification:** a separate stage recomputes the path from the preserved source, checks the captured client/server transcript, verifies hashes and the local event chain, and extracts a flag only from the server response.

The workflow approval lifetime is 30 minutes. It can be recreated from the preserved intake and planning preview if that window expires.

## 3. TunnelMadness artifact findings

The supplied `rev_tunnelmadness.zip` archive was inspected without executing its binary. It contains one member:

- `rev_tunnelmadness/tunnel`
- 144,144 bytes
- SHA-256: `58f55828da6e94c33731837d127f68742ac66dcea43958080bcf09eec2aac29d`
- ELF64, little-endian, x86-64, PIE
- Symbols include `main`, `get_cell`, `prompt_and_update_pos`, `get_flag`, and `maze`
- Embedded maze: 20 × 20 × 20 cells, 16 bytes per cell
- Start: `(0, 0, 0)`; exit: `(19, 19, 19)`
- The input parser uses whitespace-skipping single-character input; movement commands are validated one at a time.

The deterministic shortest route reconstructed from the preserved maze is:

```text
UUURFURURRFRRFFUUFURRUFUFFRFUFUUUUFFRRUUUFURFDFFUFFRRRRRFRR
```

Route length: 59 moves. The route ends at `(19, 19, 19)`.

The local binary includes a test-looking `HTB{fake_flag_for_testing}` string. It is not treated as a flag. A real flag is accepted only from the preserved server response.

## 4. Regression and verification

Validation completed in the local workspace:

- Python compilation: all eight changed/new runtime modules passed.
- Task-registry and adapter-binding validation: passed.
- Focused new and existing agent/task/adapter suites: 79 passed.
- Full defensive suite: **526 passed, 2 skipped, 102 subtests passed**.
- Full mock workflow: preflight, static solve, one injected transport, independent verification, and component handoffs all succeeded.
- At-most-once failure test: a simulated connection failure after write-ahead binding left the execute step `interrupted_unknown`; a second workflow call did not invoke the transport again.
- CLI help lists create, run, verify, and reconcile operations.
- The missing `requests==2.34.2` dependency was installed from the project's existing pinned requirement so the full test suite could be collected.

The mock transport's `HTB{TEST_ONLY_MOCKED_TRANSPORT}` is test data, not a challenge result.

## 5. Explicitly unverified / remaining scope

No live connection was made to `154.57.164.77:35089` during this implementation and no real flag has been claimed. The remote execution stage remains an explicit operator action.

This is a **challenge-specific TunnelMadness adapter**, not a universal reverse-engineering solver. The generic `ctf_artifact_analysis` class remains contract-only, and the unified orchestrator's broader profile classifier has not been converted into an arbitrary CTF execution engine. Future challenge types need their own reviewed, registered adapters and regression fixtures.

The architectural objective should be autonomous progress within a verified task contract and the operator-approved target scope—not arbitrary shell access or unrestricted network reach. Model output remains advisory; registered code owns execution, durable state, evidence, retry semantics, and verification.
