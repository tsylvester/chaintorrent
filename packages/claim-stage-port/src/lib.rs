//! Write-path irreversible in-process application stage family-port package for First-Finder-independent `CT-CLAIM-VOUCHER-V1` escrow claim settlement, explicit `VoucherNonce` (`X33`) anti-replay enforcement, claimant parameter-set registration, zero-re-encryption sidecar addition, voluntary credential migration, and lapsed-lease escrow claim and sidecar-addition reconciliation (`+ reconcile`, zero `port_substitute`).
//!
//! Owns the closed `ClaimStageIdentifier` member identifier (`escrow_claim`), First-Finder-independent `CT-CLAIM-VOUCHER-V1` escrow claim, `VoucherNonce` (`X33`), claimant parameter-set registration, zero-re-encryption sidecar-addition, and voluntary migration form descriptors (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`), static member declarations with `compensable`, `terminal`, and `resumable` finality modes, and concrete-independent `ClaimStageDisposition` and `ClaimStageRefusalDetail` failure classifications with thread-safe `ClaimStageError` carrying opaque member sources and returning unconsumed single-use voucher and key inputs by move on pre-effect refusal (`PC-03` to `PC-07`, `CD-06`, `XA-04`, `X33`).
//!
//! Exposes the dynamically dispatchable `Send`-future `IClaimStagePort` trait executing voucher-backed escrow claim settlement, claimant parameter-set registration, zero-re-encryption sidecar addition, and voluntary credential migration without leaking concrete or adapter types, the claim-stage voucher-form, `VoucherNonce` (`X33`) nonce-policy, sidecar-compatibility, and finality acceptance function (`IC-05`), the single `claim-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes with `test-support` producer and consumer contract runners, and the lapsed-lease escrow claim and sidecar-addition reconciliation entrypoint over `idempotency-store-port` and `IClaimStagePort` (`XA-03`, `PC-03` to `PC-07`, `CD-06`, `LC-09`) over `boundary-wrappers`, `protocol-products`, and `idempotency-store-port`.

pub mod declaration;

pub mod error;

pub mod port;

pub mod acceptance;

pub mod call;

pub mod reconcile;
