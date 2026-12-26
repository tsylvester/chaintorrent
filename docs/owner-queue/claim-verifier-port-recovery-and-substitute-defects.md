# `claim-verifier-port` recovery, eager substitute mutation, and silent truncation

- **Kind:** discovery report
- **Status:** open
- **Source:** Preserved finding from `.agent/handoffs/archive/orchestrate@132e3d33.md`, verified on `HEAD` `96da3d2a`:
  > `claim-verifier-port`: incorrect `SupplyNewProof` recovery on voucher-request refusals; substitute state/nonce advances before future is polled; `.take(max_keys)` hides truncation.
  1. `packages/claim-verifier-port/src/error/mod.rs:284-292`: `ClaimVerifierError::recovery_action` maps every `MemberValueRefusal` with `VoucherRequest(Some(_) | None)` unconditionally to `ClaimVerifierRecoveryAction::SupplyNewProof`, even when `raw_proof_material` is unconsumed (`Some(_)`) and the refusal is key/nonce/config-related (e.g., `NoActiveSigningKey` at `substitute_request.rs:178-186, 206-214`, `VoucherNonceExhausted` at `substitute_request.rs:224-230`).
  2. `packages/claim-verifier-port/src/port_substitute/substitute_invoke.rs:320-327`: `IClaimVerifierPort::invoke` runs `execute_invoke_sync` eagerly before returning the boxed future, committing `raw_proof_material` (`substitute_request.rs:491-493`), mutating `guard.next_voucher_nonces`/`guard.issued_voucher_count` (`substitute_request.rs:536-537`), and inserting `guard.spent_vouchers` (`substitute_verify.rs:560`) before the future is polled.
  3. `packages/claim-verifier-port/src/port_substitute/substitute_invoke.rs:212-226`: `handle_query_keys` silently caps results with `.take(max_keys)` (line 223) without checking whether more keys matched or signaling truncation.
- **Blocks:** `packages/claim-verifier-port/src/error`, `packages/claim-verifier-port/src/port_substitute` (does not block unrelated Wave 1 concrete or `plan-orchestrator` units).
- **Resolution:** (pending `validate-discovery`)
