# `claim-verifier-port` `recovery_action` for non-proof `VoucherRequest` refusals

- **Kind:** decision
- **Status:** open
- **Source:** Split from `docs/owner-queue/claim-verifier-port-recovery-and-substitute-defects.md` (Discovery 1; origin: `.agent/handoffs/archive/orchestrate@132e3d33.md`), `validate-discovery` verdict (`27e8f11a-2ceb-4434-942d-73b8db5d3ac1`): **`owner decision`**.
  - `packages/claim-verifier-port/src/error/mod.rs:284-292` maps every `MemberValueRefusal` with `VoucherRequest(Some(_) | None)` to `ClaimVerifierRecoveryAction::SupplyNewProof`, even for non-proof refusals (`NoActiveSigningKey`, `VoucherNonceExhausted`, `TlsProfileDecode`, `UpstreamTargetIneligible`, `CoveredRecordLimitExceeded`), conflicting with `XA-04` safe recovery messaging.
  - Neither `family-errors.md` nor the planning docs settle how `ClaimVerifierRecoveryAction` is chosen while keeping member error sources opaque.
- **Question:** How should `claim-verifier-port` determine `ClaimVerifierRecoveryAction` for member-sourced `VoucherRequest` failures where `raw_proof_material` is unconsumed (`Some(_)`) and the refusal is not proof rejection?
  - **Option A — Member-supplied `ClaimVerifierRecoveryAction` on `ClaimVerifierMemberErrorConstructorParams`:** Coupled revision across built folders `packages/claim-verifier-port/src/{error,call,port_substitute}`. Keeps `ValueRefusal` disposition unchanged while reporting accurate recovery actions (`SupplyNewProof`, `CorrectRequest`, `RestoreVerifierAndResubmit`).
  - **Option B — Reclassify operational verifier refusals (`NoActiveSigningKey`, `VoucherNonceExhausted`) as `PreEffectFailure`:** Built folders `packages/claim-verifier-port/src/{port,port_substitute}`. Leaves `error` public API unchanged, changes `disposition()` for those two refusals to `PreEffectFailure` (request-side refusals remain `SupplyNewProof` unless also reclassified).
- **Blocks:** `packages/claim-verifier-port/src/error`, `packages/claim-verifier-port/src/port_substitute` (and `call` if Option A; `port` if Option B).
- **Resolution:** (awaiting owner decision)
- **Owner Request for Information:** Shouldn't the family provide a generic error group in its interface for non-proof refusals, so that the cause of an error can be more accurately stated and traced, without naming a concrete's specific error? 