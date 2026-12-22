//! Dynamically dispatchable `Send`-future `IIdentityPort` trait for publisher authority binding, zero-maintainer escrow identity, and `bytes64` DID anchor construction and verification over [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-port interface folder owns the sole dynamically dispatchable port trait (`IIdentityPort`) and its family-named return and future type aliases (`IdentityPortCallReturn`, `IdentityPortCallFuture`) for the in-process `identity-port` family.
//! It states the boundary exclusively in the family's own domain terms over the closed forms and envelopes of [`crate::declaration`] and the concrete-independent error surface of [`crate::error`], leaking zero concrete member types, zero vendor or cryptographic library types, and zero per-function return wrappers across the port.
//! Because this folder holds only the port trait interface and its return/future type aliases (zero functions, zero owned object types, zero `reconcile` surface, and zero `port_substitute`), it carries no branch contract and proves every requirement tag through `///` executable documentation examples alongside `#[cfg(test)]` trait-object and `Send`-future contract assertions.
//!
//! Requirements:
//! - `IW-01`
//! - `IW-03`
//! - `PC-01`
//! - `PC-02`
//! - `S42`
//!
//! Architectural surface and owned interface types:
//! - `pub type IdentityPortCallReturn = Result<IdentityPortOutput, IdentityError>;`
//!   - Direct two-arm `Result` returning `IdentityPortOutput` from [`crate::declaration`] on `Ok` or `IdentityError` from [`crate::error`] on `Err`, with zero per-function return wrapper.
//! - `pub type IdentityPortCallFuture<'a> = Pin<Box<dyn Future<Output = IdentityPortCallReturn> + Send + 'a>>;`
//!   - Family-named heap-allocated `Send` future (`std::pin::Pin`, `std::future::Future`) borrowing `&'a self` without imposing `'static` on implementers and resolving directly to `IdentityPortCallReturn`.
//!   - Rationale: returning a heap-allocated `Send` future keeps `IIdentityPort` dynamically dispatchable across multi-threaded async executors while letting in-process concretes perform direct or transitive asynchronous inner family calls without changing the port signature.
//! - `pub trait IIdentityPort: Send + Sync`
//!   - Dynamically dispatchable (`dyn`-compatible) port trait declaring `Send + Sync` supertraits alone, zero `Sized` bound on `Self` or any supertrait, zero associated constants, zero associated types, zero generic methods, zero `async fn`, zero `impl Trait` opaque return types, and zero occurrences of `Self` outside the `&self` receiver.
//!   - Declares one cohesive fixed three-arity method:
//!     `fn invoke<'a>(&'a self, params: IdentityPortParams, payload: IdentityCallPayload) -> IdentityPortCallFuture<'a>;`
//!   - Rationale (cohesive single method): every `identity-port` concrete (`publisher_authority`, `escrow`, or any further concrete member) provides `IIdentityPort` whole without leaving any operation unimplemented or refusing by construction; operation and authority-posture selection travel inside `IdentityPortParams` (`plan_params: IdentityPlanParams`) and `IdentityCallPayload` (`idempotency_key: StageIdempotencyKey`, `input: IdentityPortInput`) from [`crate::declaration`], gated against each member's static `IdentityMemberDeclaration` by pre-run acceptance and on-receipt descriptor validation.
//!   - Rationale (extensibility and concrete isolation): `IIdentityPort` names no `IdentityIdentifier` variants and no concrete-specific parameters or outputs, so adding a further concrete member adds only its concrete package, its `IdentityIdentifier` variant in [`crate::declaration`], and its composition-root match arm without altering `IIdentityPort`.
//!   - Rationale (zero `reconcile` and zero `port_substitute`): `identity-port` is a strictly non-irreversible (`IdentityFinalityMode::NonIrreversible`) in-process family that performs zero irreversible side effects and wraps zero OS or outside-service process boundaries; `IdentityCallPayload` therefore carries fresh `IdentityPortInput` directly with zero `ResumeByKey` arm, and the package owns neither a `reconcile` folder nor a `port_substitute` folder (nor any mock variant on `IdentityIdentifier`).
//!
//! Port behavioral contract and domain invariants honored by every `IIdentityPort` implementer:
//! - Pre-decode receipt acceptance and product-boundary discipline:
//!   - On receipt of `invoke(&self, params, payload)`, every implementer validates `params.plan_params` and `payload.input.input_slot_forms()` against its static `IdentityMemberDeclaration` before decoding any product wrapper encoding, failing closed with `IdentityError` (`IdentityDisposition::ValueRefusal`, `IdentityRefusalDetail::ReceiptFormRefusal { expected_slot }`) on any unaccepted slot form or operation mismatch.
//!   - Every received product wrapper (`PrincipalId`, `DeploymentId`, `ParameterSetDigest`, `HandshakeKeyCommitment`, `PqKeyCommitment`, `DidDocumentAnchor`, `EnvelopePublicKeyProduct`, `PopStatementProduct`, `DidAnchorRecordProduct`) is read exclusively through its owning package's `decode_receipt` conformance check, and every emitted boundary product (`PublisherAuthorityBindingProduct`, `EscrowIdentityCommitmentProduct`, `DidAnchorRecordProduct`) is constructed exclusively through its form encoder (`try_new`) in [`crate::declaration`].
//! - Separable identity capabilities and explicit publisher authority binding (`BindPublisher` -> `IdentityPortOutput::PublisherBound(PublisherAuthorityBindingProduct)`; `IW-01`, `IW-03`, `PC-01`, `S42`):
//!   - Binds separable `IdentityCapabilityLayer` capabilities (`PrincipalAccount`, `ChainSigning`, `HandshakeSigning`, `PostQuantumAnchor`, `RecipientEnvelopeKey`, `KeyCustody`, `AccountRecovery`) to one `PrincipalId` (`EvmBytes20` on `Base` EVM or `ProtocolBytes64` `bytes64` on `Chain_PQ` from [`protocol_products::deployment_identity`]) without requiring matching keys across layers (`admits_distinct_key_from`), while forbidding key reuse between `RecipientEnvelopeKey` and signing or anchor layers (`forbids_key_reuse_with`) and honoring `plan_params.require_distinct_layer_keys`.
//!   - Keeps all secret-bearing identity layers classified as `SecretCustodyClass::CustodyProtected` via [`boundary_wrappers::secret_wrapper`] with zero raw secret bytes crossing `IIdentityPort` in requests, outputs, or errors.
//!   - Under `DeploymentAuthorityPosture::ExplicitPublisher` from [`protocol_products::compatibility_suite`], binds scheme-tagged `(scheme_id, key_commitment: bytes64)` `HandshakeKeyCommitment` (`PostQuantumOrHybridHandshake` on `Chain_PQ`; `PostQuantumOrHybridHandshake` or `LaunchStageHandshake` when `plan_params.allow_launch_stage_ed25519_handshake` permits on `Base` EVM; refusing `AnySchemeSigner`), mandatory Day-1 `bytes64` `ML-DSA-87` `PqKeyCommitment`, `bytes64` RFC 8785 JCS `DidDocumentAnchor`, recipient-delivery-only `EnvelopePublicKeyProduct` paired with algebra-matching `PopStatementProduct` from [`protocol_products::envelope_and_pop_forms`] (refusing `Q17g` pairwise device-pairing algebras), and explicit-nonce/counter `ReplayKeyingModeIdentifier` (`IntentCounter`, `VoucherIdentifier`, `RotationCounter`; refusing signature-byte nullifiers).
//! - Zero-maintainer First Finder escrow identity commitment (`CommitEscrow` -> `IdentityPortOutput::EscrowCommitted(EscrowIdentityCommitmentProduct)`; `PC-02`, `S42`):
//!   - Under `DeploymentAuthorityPosture::FirstFinderEscrow` from [`protocol_products::compatibility_suite`], binds non-reusable `DeploymentId`, non-zero `64`-byte `asset_root`, escrow `ParameterSetDigest`, bounded `source_provenance`, verified `HashCardUpstreamAttestationView` (`SignedSourceStatement` verified against the source-key table or explicit `RecordedAbsence`), and optional distinct non-zero `superseded_dead_root` solely on `AppendOnlyDeadRootReplacement`.
//!   - Structurally records zero commitment to the maintainer's identity and grants zero publisher rights to the First Finder across `InitialAssetEscrow`, `CoexistingEscrowDeployment` (admitting a later escrow deployment of the same asset holding the same bytes under its own escrow set), and `AppendOnlyDeadRootReplacement` (appending a replacement entry under a fresh root without rebinding or removing a dead root).
//! - `W3C CID v1.0` / `RFC 9964` `AKP` and `ChainTorrentModuleLweEnvelopeKey2026` `bytes64` DID anchor construction and verification (`ConstructDid` -> `IdentityPortOutput::DidConstructed(DidAnchorRecordProduct)`, `VerifyDid` -> `IdentityPortOutput::DidVerified(DidAnchorRecordProduct)`; `IW-03`, `S42`):
//!   - Constructs and verifies `DidAnchorRecordProduct` over [`protocol_products::key_commitment`] enforcing `W3C CID v1.0` `JsonWebKey` (`RFC 9964` `AKP`, `64`-byte `SHA-512` thumbprint, `priv` strictly forbidden, never mixing `publicKeyJwk` and `publicKeyMultibase`) or `Multikey` (`0x1212`/`0x1211`/`0x120d`), suite-tagged `ChainTorrentModuleLweEnvelopeKey2026` recipient envelope key representation, recipient-delivery-only `EnvelopePublicKeyFormDescriptor`, exact equality between `on_chain_jcs_digest` and the decoded `jcs_anchor_digest`, and exact principal and anchor-digest match against `expected_principal_id` and `expected_on_chain_jcs_digest` on `VerifyDid`.
//! - Idempotency correlation, non-blocking async execution, failure dispositions, and single-use recovery:
//!   - Receives `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] inside `IdentityCallPayload` for run correlation and deterministic inner-call child-key derivation (`derive_child`).
//!   - Returned `IdentityPortCallFuture<'a>` futures never block their executor thread and never hold lock guards across await points.
//!   - Surfaces every refusal or concrete failure through `IdentityError` from [`crate::error`] pairing concrete-independent `IdentityDisposition` with either a uniquely owned opaque `BoxedIdentityMemberError` source or closed `IdentityRefusalDetail` (`ReceiptFormRefusal`, `SlotRelationRefusal`, `Declaration`, etc.), preserving move-recovery of any unconsumed `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] on `ValueRefusal` and `PreEffectFailure` while keeping all diagnostic formatting secret-free.
//!
//! Verification and test-support disposition:
//! - Owns no object structs, no standalone functions, and no `port_substitute` (per the non-irreversible in-process scope of `identity-port`).
//! - Proves `IW-01`, `IW-03`, `PC-01`, `PC-02`, and `S42` on its public interface through `///` executable documentation examples (exercising `&dyn IIdentityPort` / `Box<dyn IIdentityPort>` dispatch across `BindPublisher`, `CommitEscrow`, `ConstructDid`, and `VerifyDid`, plus concrete-independent `IdentityError` refusal propagation) and `#[cfg(test)]` compile-time and runtime assertions verifying `dyn`-compatibility, `Send + Sync`, zero `Sized` bound, and `IdentityPortCallFuture<'a>: Future<Output = IdentityPortCallReturn> + Send`.

mod interface;
mod interface_types;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error;

pub use self::interface::IIdentityPort;
pub use self::interface_types::{IdentityPortCallFuture, IdentityPortCallReturn};
