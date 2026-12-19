//! Cohesive dynamically dispatchable chain-forms port interface and boundary parameter, invocation-payload, and chain-canonical output types over [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This public interface-only family-port folder owns the cohesive `dyn`-compatible `IChainFormsPort` trait (`Send + Sync`, zero `Sized` bound, zero associated types or constants, zero generic methods, `&self` shared-reference receiver, zero `async fn` or `impl Trait` returns, and zero leaked concrete, vendor, or algebraic-capability types) together with its synchronous direct two-arm return aliases and typed boundary parameter, invocation-envelope, payload, and output data types across classical-launch `Base` `evm` (`20`-byte `EvmBytes20` identity, `256`-bit `32`-byte `EvmWords256` layout, `eip155:<chain_id>` `EIP-712` explicit-`IntentNonce` intents) and post-quantum `Chain_PQ` `pq` (`64`-byte `ProtocolBytes64` native identity `LC04`, `512`-bit `64`-byte `PqWords512` `QRVM` layout `BS33`, `CAIP-2` `chainpq:<chain_id>` `ML-DSA-87` `"ct_signIntent"` explicit-`IntentNonce` intents `BS32`, `X33`).
//! Because every chain-forms member (`evm` and `pq`) is a pure deterministic in-process product transform (`ChainFormsEffectPosture::PureStatelessTransform` in [`crate::declaration`], with zero process-boundary I/O and zero inner family selections), `IChainFormsPort` methods execute synchronously and return `Result<<Method>Output, ChainFormsError>` directly without boxing futures or wrapping outcomes in per-function return structs, while `&self` plus `Send + Sync` allows `Arc<dyn IChainFormsPort>` handles to share safely across concurrent orchestrator stages with zero interior lock guards.
//! Separating chain-canonical principal derivation, statement-transcript framing, unsigned-intent framing, signed-intent assembly, and signed-intent transcript extraction from cryptographic signing and verification keeps `IChainFormsPort` independent of signature concretes and raw signing keys (`CR-07` over [`boundary_wrappers::secret_wrapper`], with `KeyedDigest` `KMAC256` fingerprinting and form-descriptor-only `Debug` diagnostics preserved across every boundary product), while preserving linear move-only single-use custody (`SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] and `SignedIntentProduct` / `ClaimVoucherProduct` from [`protocol_products::intent_and_voucher_forms`]) across both `Ok` outputs and pre-effect `ChainFormsError` refusals from [`crate::error`].
//! Because this folder holds only the `IChainFormsPort` trait, pure data boundary structs and closed enums, named synchronous return aliases, and `#[cfg(any(test, feature = "test-support"))]` owned-object builders — with zero production functions, zero inherent methods, and zero receipt-decoder implementation — it carries no function branch contract and proves its `Requirements:` tags through `///` executable documentation examples and tagged `#[cfg(test)]` unit tests.
//!
//! Requirements:
//! - `CR-09`
//! - `LC-13`
//! - `BS32`
//! - `BS33`
//!
//! Architectural surface and owned types across `interface.rs`, `interface_statement.rs`, and `interface_intent.rs` (split by operation domain under the file-length bound, with zero shared prefix or suffix across every closed enum's variants and zero `Option<T>` fields so `test-support` `*Overrides` structs never nest `Option<Option<T>>`):
//! - Cohesive dynamically dispatchable port trait `IChainFormsPort` (`pub trait IChainFormsPort: Send + Sync`) and direct synchronous two-arm return aliases in `interface.rs` over `ChainFormsError` from [`crate::error`]:
//!   - Every `evm` and `pq` concrete implements all five operations whole, with fixed three-argument arity `(&self, params: <Method>Params, payload: <Method>Payload) -> <Method>Return` matching `ChainFormsOperationKind` in [`crate::declaration`] one-to-one:
//!     - `fn derive_principal(&self, params: DerivePrincipalParams, payload: DerivePrincipalPayload) -> DerivePrincipalReturn` (`DerivePrincipalReturn = Result<DerivePrincipalOutput, ChainFormsError>`).
//!     - `fn encode_statement_transcript(&self, params: EncodeStatementTranscriptParams, payload: EncodeStatementTranscriptPayload) -> EncodeStatementTranscriptReturn` (`EncodeStatementTranscriptReturn = Result<EncodeStatementTranscriptOutput, ChainFormsError>`).
//!     - `fn encode_unsigned_intent_transcript(&self, params: EncodeUnsignedIntentTranscriptParams, payload: EncodeUnsignedIntentTranscriptPayload) -> EncodeUnsignedIntentTranscriptReturn` (`EncodeUnsignedIntentTranscriptReturn = Result<EncodeUnsignedIntentTranscriptOutput, ChainFormsError>`).
//!     - `fn assemble_signed_intent(&self, params: AssembleSignedIntentParams, payload: AssembleSignedIntentPayload) -> AssembleSignedIntentReturn` (`AssembleSignedIntentReturn = Result<AssembleSignedIntentOutput, ChainFormsError>`).
//!     - `fn extract_signed_intent_transcript(&self, params: ExtractSignedIntentTranscriptParams, payload: ExtractSignedIntentTranscriptPayload) -> ExtractSignedIntentTranscriptReturn` (`ExtractSignedIntentTranscriptReturn = Result<ExtractSignedIntentTranscriptOutput, ChainFormsError>`).
//!   - Unified family-call return alias `ChainFormsPortReturn = Result<ChainFormsOutput, ChainFormsError>` for `chain-forms-port/call` dispatch over `dyn IChainFormsPort`.
//!   - Every `<Method>Payload` binds `idempotency_key: StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] alongside `<Method>InvocationEnvelope` (`Fresh(<Method>Input)` — boxed as `Fresh(Box<EncodeUnsignedIntentTranscriptInput>)` on `EncodeUnsignedIntentTranscriptInvocationEnvelope` to bound enum variant size disparity — or `ResumeByKey`) so concretes attribute `ChainFormsStageKeyContext::Bound` deterministically on `ChainFormsError` and share uniform invocation-envelope dispatch with `plan-orchestrator` (where stateless `PureStatelessTransform` members hold zero durable store custody and refuse `ResumeByKey` fail-closed before any side effect).
//! - Principal-derivation boundary types in `interface.rs` (`ChainFormsOperationKind::DerivePrincipal`, `LC-13`, `LC04`, `BS33`, `X33`):
//!   - `DerivePrincipalParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub plan_params: ChainFormsPlanParams`, `pub input_forms: ChainIdentityInputForms`, `pub expected_identity_form: ChainIdentityFormDescriptor` from [`crate::declaration`], and `pub expected_compatibility_form: CompatibilityStatementFormDescriptor` from [`protocol_products::compatibility_suite`].
//!   - `EvmPrincipalBindingInput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) holding `pub compatibility_statement: CompatibilityStatementProduct` from [`protocol_products::compatibility_suite`], `pub handshake_key_commitment: HandshakeKeyCommitment`, `pub pq_key_commitment: PqKeyCommitment` (`InitialMlDsa87Anchor`), and `pub did_document_anchor: DidDocumentAnchor` from [`protocol_products::key_commitment`].
//!   - `PqPrincipalBindingInput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) holding `pub compatibility_statement: CompatibilityStatementProduct` from [`protocol_products::compatibility_suite`], `pub pq_key_commitment: PqKeyCommitment` (`InitialMlDsa87Anchor` native `0x03` `ML-DSA-87` authority), and `pub did_document_anchor: DidDocumentAnchor` from [`protocol_products::key_commitment`].
//!   - Closed sum `DerivePrincipalInput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) enumerating `EvmAccount(EvmPrincipalBindingInput)` and `PqNativePrincipal(PqPrincipalBindingInput)`; modeling classical-launch `Base` (`handshake_key_commitment` + post-quantum anchor) and native `Chain_PQ` (`ML-DSA-87` post-quantum anchor without a classical handshake slot) as closed variants makes cross-chain slot combinations unrepresentable without `Option<HandshakeKeyCommitment>`.
//!   - Closed envelope `DerivePrincipalInvocationEnvelope` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) enumerating `Fresh(DerivePrincipalInput)` and `ResumeByKey`, paired inside `DerivePrincipalPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; `{ pub idempotency_key: StageIdempotencyKey, pub envelope: DerivePrincipalInvocationEnvelope }`).
//!   - `DerivePrincipalOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) holding `pub identity_form: ChainIdentityFormDescriptor`, `pub word_layout: ChainWordLayout`, `pub derived_principal: PrincipalId` from [`protocol_products::deployment_identity`] (`20`-byte `EvmBytes20` vs `64`-byte `ProtocolBytes64` `LC04`), `pub pq_key_commitment: PqKeyCommitment`, and `pub did_document_anchor: DidDocumentAnchor`.
//! - Delivery-settlement and recipient-registration statement-transcript boundary types in `interface_statement.rs` (`ChainFormsOperationKind::EncodeStatementTranscript`, `CR-09`, `LC-13`, `LC04`, `BS33`, `S32`):
//!   - `EncodeStatementTranscriptParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub plan_params: ChainFormsPlanParams`, `pub input_forms: ChainStatementInputForms`, `pub expected_compatibility_form: CompatibilityStatementFormDescriptor` from [`protocol_products::compatibility_suite`], and `pub expected_transcript_form: ChainStatementTranscriptFormDescriptor` from [`crate::declaration`].
//!   - `DeliveryStatementTranscriptInput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) holding `pub caip2_chain_id: Caip2ChainId` from [`protocol_products::intent_and_voucher_forms`], `pub compatibility_statement: CompatibilityStatementProduct` from [`protocol_products::compatibility_suite`], and `pub delivery_statement: DeliveryStatementProduct` from [`protocol_products::delivery_statements`].
//!   - `RecipientPopTranscriptInput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) holding `pub caip2_chain_id: Caip2ChainId`, `pub compatibility_statement: CompatibilityStatementProduct`, and `pub pop_statement: PopStatementProduct` from [`protocol_products::envelope_and_pop_forms`] (reusing the recipient public-key commitment already bound inside `PopStatementProduct` so no duplicate public-key input slot can drift).
//!   - Closed sum `EncodeStatementTranscriptInput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) enumerating `DeliverySettlement(DeliveryStatementTranscriptInput)` and `RecipientPopRegistration(RecipientPopTranscriptInput)`, wrapped in `EncodeStatementTranscriptInvocationEnvelope` (`Fresh(EncodeStatementTranscriptInput)`, `ResumeByKey`) inside `EncodeStatementTranscriptPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; `{ pub idempotency_key: StageIdempotencyKey, pub envelope: EncodeStatementTranscriptInvocationEnvelope }`).
//!   - Verified binding summaries (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) surfacing receipt-decoded cross-family metadata directly on the output without re-decoding:
//!     - `DeliveryStatementTranscriptSummary` holding `pub suite_id: CompatibilitySuiteId`, `pub capability_choice: AlgebraicCapabilityChoice`, `pub credential_form: CredentialForm`, and `pub identity_scope: IdentityScope` from [`protocol_products::credential_forms`], `pub verifier_form: VerifierForm`, `pub statement_version: DeliveryStatementVersion`, and `pub purpose: DeliveryPurpose` from [`protocol_products::delivery_statements`], `pub asset_root_scheme: CommitmentSchemeId` and `pub asset_root: MerkleRoot` from [`protocol_products::merkle_commitment`], plus `pub parameter_set_digest: ParameterSetDigest`, `pub source_entitlement: EntitlementId`, `pub target_entitlement: EntitlementId`, `pub old_interval: IntervalIndex`, `pub new_interval: IntervalIndex`, `pub author_principal: PrincipalId`, and `pub recipient_principal: PrincipalId` from [`protocol_products::deployment_identity`].
//!     - `RecipientPopTranscriptSummary` holding `pub suite_id: CompatibilitySuiteId`, `pub envelope_algebra: EnvelopeAlgebraIdentifier`, `pub public_key_form: EnvelopePublicKeyFormDescriptor`, and `pub pop_form: PopStatementFormDescriptor` from [`protocol_products::envelope_and_pop_forms`], `pub registrant_principal: PrincipalId`, and `pub registrant_pq_key_commitment: PqKeyCommitment` from [`protocol_products::key_commitment`].
//!     - Closed sum `StatementTranscriptBindingSummary` enumerating `DeliverySettlement(Box<DeliveryStatementTranscriptSummary>)` (boxed to bound variant size disparity against `RecipientPopRegistration`) and `RecipientPopRegistration(RecipientPopTranscriptSummary)`.
//!   - `EncodeStatementTranscriptOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) holding `pub transcript_form: ChainStatementTranscriptFormDescriptor`, `pub word_layout: ChainWordLayout`, `pub transcript: ChainStatementTranscriptProduct` (`256`-bit `32`-byte `EvmWords256` vs `512`-bit `64`-byte `PqWords512` `QRVM` word-aligned transcript binding `Alternative D` `shared_t3_context_digest` under `S32`), and `pub summary: StatementTranscriptBindingSummary`.
//! - Unsigned explicit-nonce intent-transcript boundary types in `interface_intent.rs` (`ChainFormsOperationKind::EncodeUnsignedIntentTranscript`, `LC-13`, `LC04`, `BS32`, `BS33`, `X33`):
//!   - `EncodeUnsignedIntentTranscriptParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub plan_params: ChainFormsPlanParams`, `pub input_forms: ChainUnsignedIntentInputForms`, and `pub expected_intent_transcript_form: ChainIntentTranscriptFormDescriptor` from [`crate::declaration`].
//!   - Closed non-single-use attachment presence enums (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) matching `ChainFormsPlanParams` expectations without `Option<Option<T>>` override states:
//!     - `IntentReleaseSetAttachment` (`Unconstrained`, `AdmittedSet(ReleaseCompatibilitySetProduct)`), `IntentHashCardAttachment` (`Unattached`, `HashCard(DeploymentHashCardProduct)` over [`protocol_products::compatibility_suite`]), `IntentContentTermsAttachment` (`Unattached`, `Terms(ContentTermsProduct)`), and `IntentPaymentAssetAttachment` (`Unattached`, `PaymentAsset(PaymentAssetId)` over [`protocol_products::deployment_identity`]).
//!     - `IntentStatementTranscriptAttachment` (`Unattached`, `Transcript(ChainStatementTranscriptProduct)` over [`crate::declaration`]) and `IntentPqCommitmentAttachment` (`Unattached`, `PqCommitment(PqKeyCommitment)` over [`protocol_products::key_commitment`], binding `RotationGuardedMlDsa87` on `IntentActionKind::RotatePqKeyCommitment`).
//!     - Grouped inside `IntentProtocolAttachments` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; `{ pub release_compatibility_set: IntentReleaseSetAttachment, pub hash_card: IntentHashCardAttachment, pub content_terms: IntentContentTermsAttachment, pub payment_asset: IntentPaymentAssetAttachment, pub statement_transcript: IntentStatementTranscriptAttachment, pub pq_key_commitment: IntentPqCommitmentAttachment }`).
//!   - Closed move-only single-use attachment presence enums (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`):
//!     - `IntentDeploymentAllocationAttachment` (`Absent`, `SingleUseAllocation(SingleUseWrapper)` over [`boundary_wrappers::single_use_wrapper`] for single-use `PublicSingleUseMaterialKind::DeploymentId` allocations) and `IntentClaimVoucherAttachment` (`Absent`, `ClaimVoucher(ClaimVoucherProduct)` over [`protocol_products::intent_and_voucher_forms`] for `CT-CLAIM-VOUCHER-V1` `ClaimEscrow` vouchers), grouped inside `IntentSingleUseAttachments` (`{ pub deployment_allocation: IntentDeploymentAllocationAttachment, pub claim_voucher: IntentClaimVoucherAttachment }`).
//!   - `EncodeUnsignedIntentTranscriptInput` (`!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`) holding `pub caip2_chain_id: Caip2ChainId` (`eip155:<chain_id>` vs `chainpq:<chain_id>` `BS32`), `pub target_contract: PrincipalId`, `pub acting_identity: PrincipalId`, `pub action_kind: IntentActionKind`, `pub intent_nonce: IntentNonce` (`ReplayKeyingModeIdentifier::IntentCounter` `X33`), `pub expires_at_unix_seconds: u64`, `pub call_payload: Vec<u8>`, `pub protocol_attachments: IntentProtocolAttachments`, and `pub single_use_attachments: IntentSingleUseAttachments`.
//!   - `EncodeUnsignedIntentTranscriptInvocationEnvelope` (`Fresh(Box<EncodeUnsignedIntentTranscriptInput>)`, boxed to bound variant size disparity against `ResumeByKey`, and `ResumeByKey`) and `EncodeUnsignedIntentTranscriptPayload` (`{ pub idempotency_key: StageIdempotencyKey, pub envelope: EncodeUnsignedIntentTranscriptInvocationEnvelope }`, both `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`).
//!   - `EncodeUnsignedIntentTranscriptOutput` (`!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`) holding `pub intent_transcript_form: ChainIntentTranscriptFormDescriptor`, `pub word_layout: ChainWordLayout`, `pub caip2_namespace: Caip2ChainNamespace`, `pub intent_transcript: ChainIntentTranscriptProduct` (signature-free so `unsigned_txid` stays invariant across re-signing `X33`), and `pub returned_single_use_attachments: IntentSingleUseAttachments` (returning borrow-inspected single-use deployment allocations and claim vouchers unconsumed by move on `Ok` so downstream settlement stages take single-commit custody, while `ChainFormsError` recovers them via `ChainFormsSingleUseInput` on pre-effect `Err` refusals).
//! - Signed-intent assembly boundary types in `interface_intent.rs` (`ChainFormsOperationKind::AssembleSignedIntent`, `LC-13`, `BS32`, `BS33`, `X33`):
//!   - `AssembleSignedIntentParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub plan_params: ChainFormsPlanParams`, `pub input_forms: ChainAssembleIntentInputForms` from [`crate::declaration`], and `pub expected_signed_intent_form: SignedIntentFormDescriptor` from [`protocol_products::intent_and_voucher_forms`].
//!   - Closed signer-commitment sum `IntentSignerKeyCommitmentInput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) enumerating `Handshake(HandshakeKeyCommitment)` and `PqAnchor(PqKeyCommitment)` over [`protocol_products::key_commitment`], matching `ChainIntentSignerCommitmentForm` in [`crate::declaration`].
//!   - `AssembleSignedIntentInput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) holding `pub intent_transcript: ChainIntentTranscriptProduct`, `pub signer_key_commitment: IntentSignerKeyCommitmentInput`, `pub signer_scheme: SignatureSchemeId`, and detached `pub signature_bytes: Vec<u8>` produced externally by `signature-port` or signing-only `wallet-port` (`EIP-1193` `EIP-712` on `eip155:<chain_id>` vs `WalletConnect v2` `"ct_signIntent"` `ML-DSA-87` on `chainpq:<chain_id>` `BS32`, enforcing `0` `secp256k1` rotation, migration, or native `Chain_PQ` authority `X33`).
//!   - `AssembleSignedIntentInvocationEnvelope` (`Fresh(AssembleSignedIntentInput)`, `ResumeByKey`) and `AssembleSignedIntentPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; `{ pub idempotency_key: StageIdempotencyKey, pub envelope: AssembleSignedIntentInvocationEnvelope }`).
//!   - `AssembleSignedIntentOutput` (`!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`) holding `pub signed_intent_form: SignedIntentFormDescriptor`, `pub target_single_use_form: SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`], `pub caip2_chain_id: Caip2ChainId`, `pub intent_nonce: IntentNonce`, `pub signer_scheme: SignatureSchemeId`, and move-only `pub signed_intent: SignedIntentProduct`.
//! - Signed-intent transcript extraction boundary types in `interface_intent.rs` (`ChainFormsOperationKind::ExtractSignedIntentTranscript`, `LC-13`, `LC04`, `BS32`, `BS33`, `X33`):
//!   - `ExtractSignedIntentTranscriptParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub plan_params: ChainFormsPlanParams`, `pub accepted_signed_intent_form: SignedIntentFormDescriptor`, and `pub expected_intent_transcript_form: ChainIntentTranscriptFormDescriptor`.
//!   - `ExtractSignedIntentTranscriptInput` (`!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`; `{ pub signed_intent: SignedIntentProduct }`), `ExtractSignedIntentTranscriptInvocationEnvelope` (`Fresh(ExtractSignedIntentTranscriptInput)`, `ResumeByKey`), and `ExtractSignedIntentTranscriptPayload` (`{ pub idempotency_key: StageIdempotencyKey, pub envelope: ExtractSignedIntentTranscriptInvocationEnvelope }`).
//!   - `ExtractedIntentSignerSummary` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) holding `pub caip2_chain_id: Caip2ChainId`, `pub target_contract: PrincipalId`, `pub acting_identity: PrincipalId`, `pub action_kind: IntentActionKind`, `pub intent_nonce: IntentNonce`, `pub expires_at_unix_seconds: u64`, `pub signer_scheme: SignatureSchemeId`, and `pub signer_key_commitment_bytes: [u8; BYTES64_IDENTIFIER_BYTES]` (`BYTES64_IDENTIFIER_BYTES` from [`protocol_products::deployment_identity`]).
//!   - `ExtractSignedIntentTranscriptOutput` (`!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`) holding `pub intent_transcript_form: ChainIntentTranscriptFormDescriptor`, `pub word_layout: ChainWordLayout`, `pub intent_transcript: ChainIntentTranscriptProduct`, `pub signer_summary: ExtractedIntentSignerSummary`, and move-only `pub signed_intent: SignedIntentProduct` (returned unconsumed by move on `Ok` and inside `ChainFormsError` as `ChainFormsSingleUseInput::SignedIntent` on pre-effect `Err` refusals so downstream `submission-port` and `chain-port` stages preserve single-nonce custody).
//! - Unified operation boundary sums in `interface_intent.rs` consumed by `chain-forms-port/call` and `plan-orchestrator` across all five `ChainFormsOperationKind` variants:
//!   - `ChainFormsOperationParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `DerivePrincipal(DerivePrincipalParams)`, `EncodeStatementTranscript(EncodeStatementTranscriptParams)`, `EncodeUnsignedIntentTranscript(EncodeUnsignedIntentTranscriptParams)`, `AssembleSignedIntent(AssembleSignedIntentParams)`, and `ExtractSignedIntentTranscript(ExtractSignedIntentTranscriptParams)`.
//!   - `ChainFormsInput` (`!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`): `DerivePrincipal(DerivePrincipalInput)`, `EncodeStatementTranscript(EncodeStatementTranscriptInput)`, `EncodeUnsignedIntentTranscript(Box<EncodeUnsignedIntentTranscriptInput>)` (boxed to bound variant size disparity across the unified input sum), `AssembleSignedIntent(AssembleSignedIntentInput)`, and `ExtractSignedIntentTranscript(ExtractSignedIntentTranscriptInput)`, wrapped in `ChainFormsInvocationEnvelope` (`Fresh(ChainFormsInput)`, `ResumeByKey`).
//!   - `ChainFormsOutput` (`!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`): `DerivePrincipal(DerivePrincipalOutput)`, `EncodeStatementTranscript(EncodeStatementTranscriptOutput)`, `EncodeUnsignedIntentTranscript(EncodeUnsignedIntentTranscriptOutput)`, `AssembleSignedIntent(AssembleSignedIntentOutput)`, and `ExtractSignedIntentTranscript(ExtractSignedIntentTranscriptOutput)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` across `mock.rs`, `mock_statement.rs`, `mock_intent.rs`, and `mock_extract.rs` (split by operation domain under the file-length bound, owning zero `port_substitute` because `chain-forms-port` is a pure in-process product-transform family rather than an external-service or OS process-boundary port, with reusable producer and consumer contract runners owned by `chain-forms-port/call`):
//!   - `#[derive(Default)]` `<Struct>Overrides` and `build_<struct>(overrides: <Struct>Overrides) -> <Struct>` builders for all `27` owned boundary structs, composing valid defaults from [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and `protocol_products` `test-support` builders:
//!     - Principal-derivation builders in `mock.rs`: `DerivePrincipalParamsOverrides` / `build_derive_principal_params`, `EvmPrincipalBindingInputOverrides` / `build_evm_principal_binding_input`, `PqPrincipalBindingInputOverrides` / `build_pq_principal_binding_input`, `DerivePrincipalPayloadOverrides` / `build_derive_principal_payload`, and `DerivePrincipalOutputOverrides` / `build_derive_principal_output`.
//!     - Statement-transcript builders in `mock_statement.rs`: `EncodeStatementTranscriptParamsOverrides` / `build_encode_statement_transcript_params`, `DeliveryStatementTranscriptInputOverrides` / `build_delivery_statement_transcript_input`, `RecipientPopTranscriptInputOverrides` / `build_recipient_pop_transcript_input`, `EncodeStatementTranscriptPayloadOverrides` / `build_encode_statement_transcript_payload`, `DeliveryStatementTranscriptSummaryOverrides` / `build_delivery_statement_transcript_summary`, `RecipientPopTranscriptSummaryOverrides` / `build_recipient_pop_transcript_summary`, and `EncodeStatementTranscriptOutputOverrides` / `build_encode_statement_transcript_output`.
//!     - Unsigned-intent builders in `mock_intent.rs`: `EncodeUnsignedIntentTranscriptParamsOverrides` / `build_encode_unsigned_intent_transcript_params`, `IntentProtocolAttachmentsOverrides` / `build_intent_protocol_attachments`, `IntentSingleUseAttachmentsOverrides` / `build_intent_single_use_attachments`, `EncodeUnsignedIntentTranscriptInputOverrides` / `build_encode_unsigned_intent_transcript_input`, `EncodeUnsignedIntentTranscriptPayloadOverrides` / `build_encode_unsigned_intent_transcript_payload`, and `EncodeUnsignedIntentTranscriptOutputOverrides` / `build_encode_unsigned_intent_transcript_output`.
//!     - Signed-intent assembly builders in `mock_intent.rs`: `AssembleSignedIntentParamsOverrides` / `build_assemble_signed_intent_params`, `AssembleSignedIntentInputOverrides` / `build_assemble_signed_intent_input`, `AssembleSignedIntentPayloadOverrides` / `build_assemble_signed_intent_payload`, and `AssembleSignedIntentOutputOverrides` / `build_assemble_signed_intent_output`.
//!     - Signed-intent extraction builders in `mock_extract.rs`: `ExtractSignedIntentTranscriptParamsOverrides` / `build_extract_signed_intent_transcript_params`, `ExtractSignedIntentTranscriptInputOverrides` / `build_extract_signed_intent_transcript_input`, `ExtractSignedIntentTranscriptPayloadOverrides` / `build_extract_signed_intent_transcript_payload`, `ExtractedIntentSignerSummaryOverrides` / `build_extracted_intent_signer_summary`, and `ExtractSignedIntentTranscriptOutputOverrides` / `build_extract_signed_intent_transcript_output`.

mod interface;
mod interface_intent;
mod interface_statement;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_extract;
#[cfg(any(test, feature = "test-support"))]
mod mock_intent;
#[cfg(any(test, feature = "test-support"))]
mod mock_statement;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_intent_and_dispatch;
#[cfg(test)]
mod test_principal_and_statement;
#[cfg(test)]
mod test_unified_sums;

pub use self::interface::{
    AssembleSignedIntentReturn, ChainFormsPortReturn, DerivePrincipalInput,
    DerivePrincipalInvocationEnvelope, DerivePrincipalOutput, DerivePrincipalParams,
    DerivePrincipalPayload, DerivePrincipalReturn, EncodeStatementTranscriptReturn,
    EncodeUnsignedIntentTranscriptReturn, EvmPrincipalBindingInput,
    ExtractSignedIntentTranscriptReturn, IChainFormsPort, PqPrincipalBindingInput,
};
pub use self::interface_intent::{
    AssembleSignedIntentInput, AssembleSignedIntentInvocationEnvelope, AssembleSignedIntentOutput,
    AssembleSignedIntentParams, AssembleSignedIntentPayload, ChainFormsInput,
    ChainFormsInvocationEnvelope, ChainFormsOperationParams, ChainFormsOutput,
    EncodeUnsignedIntentTranscriptInput, EncodeUnsignedIntentTranscriptInvocationEnvelope,
    EncodeUnsignedIntentTranscriptOutput, EncodeUnsignedIntentTranscriptParams,
    EncodeUnsignedIntentTranscriptPayload, ExtractSignedIntentTranscriptInput,
    ExtractSignedIntentTranscriptInvocationEnvelope, ExtractSignedIntentTranscriptOutput,
    ExtractSignedIntentTranscriptParams, ExtractSignedIntentTranscriptPayload,
    ExtractedIntentSignerSummary, IntentClaimVoucherAttachment, IntentContentTermsAttachment,
    IntentDeploymentAllocationAttachment, IntentHashCardAttachment, IntentPaymentAssetAttachment,
    IntentPqCommitmentAttachment, IntentProtocolAttachments, IntentReleaseSetAttachment,
    IntentSignerKeyCommitmentInput, IntentSingleUseAttachments,
    IntentStatementTranscriptAttachment,
};
pub use self::interface_statement::{
    DeliveryStatementTranscriptInput, DeliveryStatementTranscriptSummary,
    EncodeStatementTranscriptInput, EncodeStatementTranscriptInvocationEnvelope,
    EncodeStatementTranscriptOutput, EncodeStatementTranscriptParams,
    EncodeStatementTranscriptPayload, RecipientPopTranscriptInput, RecipientPopTranscriptSummary,
    StatementTranscriptBindingSummary,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DerivePrincipalOutputOverrides, DerivePrincipalParamsOverrides,
    DerivePrincipalPayloadOverrides, EvmPrincipalBindingInputOverrides,
    PqPrincipalBindingInputOverrides, build_derive_principal_output, build_derive_principal_params,
    build_derive_principal_payload, build_evm_principal_binding_input,
    build_pq_principal_binding_input,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_extract::{
    ExtractSignedIntentTranscriptInputOverrides, ExtractSignedIntentTranscriptOutputOverrides,
    ExtractSignedIntentTranscriptParamsOverrides, ExtractSignedIntentTranscriptPayloadOverrides,
    ExtractedIntentSignerSummaryOverrides, build_extract_signed_intent_transcript_input,
    build_extract_signed_intent_transcript_output, build_extract_signed_intent_transcript_params,
    build_extract_signed_intent_transcript_payload, build_extracted_intent_signer_summary,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_intent::{
    AssembleSignedIntentInputOverrides, AssembleSignedIntentOutputOverrides,
    AssembleSignedIntentParamsOverrides, AssembleSignedIntentPayloadOverrides,
    EncodeUnsignedIntentTranscriptInputOverrides, EncodeUnsignedIntentTranscriptOutputOverrides,
    EncodeUnsignedIntentTranscriptParamsOverrides, EncodeUnsignedIntentTranscriptPayloadOverrides,
    IntentProtocolAttachmentsOverrides, IntentSingleUseAttachmentsOverrides,
    build_assemble_signed_intent_input, build_assemble_signed_intent_output,
    build_assemble_signed_intent_params, build_assemble_signed_intent_payload,
    build_encode_unsigned_intent_transcript_input, build_encode_unsigned_intent_transcript_output,
    build_encode_unsigned_intent_transcript_params,
    build_encode_unsigned_intent_transcript_payload, build_intent_protocol_attachments,
    build_intent_single_use_attachments,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_statement::{
    DeliveryStatementTranscriptInputOverrides, DeliveryStatementTranscriptSummaryOverrides,
    EncodeStatementTranscriptOutputOverrides, EncodeStatementTranscriptParamsOverrides,
    EncodeStatementTranscriptPayloadOverrides, RecipientPopTranscriptInputOverrides,
    RecipientPopTranscriptSummaryOverrides, build_delivery_statement_transcript_input,
    build_delivery_statement_transcript_summary, build_encode_statement_transcript_output,
    build_encode_statement_transcript_params, build_encode_statement_transcript_payload,
    build_recipient_pop_transcript_input, build_recipient_pop_transcript_summary,
};
