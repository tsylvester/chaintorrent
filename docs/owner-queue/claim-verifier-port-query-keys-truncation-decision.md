# `claim-verifier-port` `QueryKeys` silent truncation at `max_keys_returned`

- **Kind:** decision
- **Status:** open
- **Source:** Split from `docs/owner-queue/claim-verifier-port-recovery-and-substitute-defects.md` (Discovery 3; origin: `.agent/handoffs/archive/orchestrate@132e3d33.md`), `validate-discovery` verdict (`27e8f11a-2ceb-4434-942d-73b8db5d3ac1`): **`owner decision`**.
  - `packages/claim-verifier-port/src/port_substitute/substitute_invoke.rs:212-226` silently caps matched records with `.take(max_keys)` without signaling truncation, matching `port_substitute/mod.rs:195`, while `VerifierKeyQueryOutput` (`declaration/mod.rs:64`) carries no truncation field. Conflicts with `PC-07` and `bounded-calls.md` (refuse work past declared bounds).
- **Question:** When `QueryKeys` matches more `VerifierKeyRecord` entries than `input_form.max_keys_returned`, should `IClaimVerifierPort` refuse fail-closed with a `ValueRefusal` or return a truncated `VerifierKeyQueryOutput` carrying explicit truncation metadata?
  - **Option A — Fail-closed `ValueRefusal` (`CorrectRequest`):** Add `MatchedVerifierKeysLimitExceeded { available_keys, max_keys }` in `port_substitute`; update `port/mod.rs:39` prose and `port_substitute` doc/tests. No public API change or coupled set.
  - **Option B — Add explicit truncation metadata (`truncated: bool` or `total_matching_keys: usize`) to `VerifierKeyQueryOutput`:** Coupled revision across built folders `packages/claim-verifier-port/src/{declaration,port,call,port_substitute}` (plus check `plan-orchestrator`/`settings-catalogue` tests).
- **Blocks:** `packages/claim-verifier-port/src/port_substitute`, `packages/claim-verifier-port/src/port` (and `declaration`/`call` if Option B).
- **Resolution:** (awaiting owner decision)
- **Owner Request for Information:** Why are records being capped against `.take(max_keys)`? Is there a written obligation to do so, or was that an agent's decision that wasn't grounded from planning, the consequences of which are now imposed on at least three owner-queue items? 