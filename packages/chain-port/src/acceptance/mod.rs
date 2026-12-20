//! Chain slot-form, identity-width, settlement-tier, and pre-fold service-capability acceptance function over [`crate::ledger_views`], [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`], [`chain_forms_port::declaration`], [`chain_forms_port::acceptance`], and [`envelope_port::declaration`].
//!
//! This family-port folder sits directly above [`crate::ledger_views`] and [`crate::declaration`] and owns `chain-port`'s single pre-run DAG-fold and on-receipt pre-decode acceptance function (`accept_chain`), with zero process-boundary, concrete, adapter, vendor RPC, or algebraic-capability types on its surface.
//! Given a member's pre-fold `ChainMemberDeclaration` and invariant-checked stage `ChainStagePlanParams` from [`crate::declaration`] (over `ChainIdentifier` and `ArchiveEnvelopeSourceKind` from [`crate::ledger_views`]) together with an operation's closed `ChainInputForms`, execution-scope and output-custody descriptors, and borrowed single-use wrapper inspection mode, it verifies holder-scoped least-authority `ChainAccessScope` containment and pre-fold service-read `ChainServiceCapabilities` (`IC-05`).
//! It checks `256`-bit classical-launch `Base` `evm` (`32`-byte `EvmWords256`, `20`-byte `EvmBytes20` principals, `32`-byte `EvmUint256` entitlements) versus `512`-bit post-quantum `Chain_PQ` `pq` (`64`-byte `PqWords512`, `64`-byte `ProtocolBytes64` principals and entitlements) alignment via [`chain_forms_port::declaration`] and [`chain_forms_port::acceptance`], enforces settlement-tier pricing floors, and returns computed `ChainOutputForms` or a distinct `ChainCompositionRefusal` directly without reading runtime payload bytes.
//! On every call, it enforces read-only stage scope (`IdempotencyScopeKind`) and public multi-use output custody (`OutputSlotCustodyMode::PublicMultiUse`) from [`boundary_wrappers::idempotency_primitives`], refuses secret-backed wrappers carrying `SecretFormDescriptor`, `SecretMaterialKind`, or `SecretCustodyClass` from [`boundary_wrappers::secret_wrapper`] on public chain slots, and checks non-consuming borrowed `SingleUseFormDescriptor`, `SingleUsePayloadKind`, and `PublicSingleUseMaterialKind` bounds from [`boundary_wrappers::single_use_wrapper`].
//! It validates `PrincipalIdFormDescriptor`, `EntitlementIdFormDescriptor`, `DeploymentIdFormDescriptor`, `IntervalIndexFormDescriptor`, `SettlementTierIdentifier`, `ContentTermsFormDescriptor`, and `PaymentAssetIdFormDescriptor` from [`protocol_products::deployment_identity`], `PieceGeometryWireEncoding` and `PieceGeometryForm` codec coherence from [`protocol_products::piece_geometry`], and `MerkleObjectRole`, `CommitmentSchemeId`, and `MerkleRootForm` commitments from [`protocol_products::merkle_commitment`].
//! Across ledger view, proof-transport, archive-recovery, and resource-estimation slots, it validates `HandshakeKeyCommitmentFormDescriptor`, `PqKeyCommitmentFormDescriptor`, `DidDocumentAnchorFormDescriptor`, and `TlsProfileDescriptorFormDescriptor` constraints from [`protocol_products::key_commitment`], `SwarmCodecKind`, `SwarmLocatorScope`, and `SwarmLocatorForm` deployment-locator rules from [`protocol_products::swarm_locators`], and `AlgebraicCapabilityChoice` and `ParameterSetFormDescriptor` capability admission from [`protocol_products::credential_forms`].
//! It further enforces `EnvelopeAlgebraIdentifier`, `EnvelopePublicKeyFormDescriptor`, `PopStatementFormDescriptor`, and recipient-only `EnvelopeProductFormDescriptor` rules from [`protocol_products::envelope_and_pop_forms`] alongside `EnvelopeIdentifier` and `EnvelopeChannelRole` member-role alignment from [`envelope_port::declaration`], `VerifierForm`, `DeliveryStatementVersion`, and `DeliveryStatementFormDescriptor` service-capability admission from [`protocol_products::delivery_statements`], `IntentActionKind`, `SignedIntentFormDescriptor`, and `ClaimVoucherFormDescriptor` rules from [`protocol_products::intent_and_voucher_forms`], and `SuiteCanonicalCodecIdentifier`, `CompatibilityStatementFormDescriptor`, `ReleaseCompatibilitySetFormDescriptor`, and `DeploymentHashCardFormDescriptor` admission from [`protocol_products::compatibility_suite`].
//!
//! Requirements:
//! - `IC-05`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Closed domain, slot, and borrowed single-use inspection identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `ChainAcceptanceDomain` (`ChainAcceptanceDomainAdmissionReturn = Result<ChainAcceptanceDomain, ChainCompositionRefusal>`; `Domain` at `1_u8` `"acceptance_domain"`, `CheckedSlot` at `2_u8` `"acceptance_slot"`, `SingleUseInspection` at `3_u8` `"single_use_inspection_mode"`), exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, `try_from_name(name: &str)` (`TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so zeroed memory and `32`-byte or `64`-byte ABI zero-padding never alias a valid identifier), and `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`).
//!   - `ChainAcceptanceSlot` (`ChainAcceptanceSlotAdmissionReturn = Result<ChainAcceptanceSlot, ChainCompositionRefusal>`), exposing `ALL` (`31` variants in strictly ascending `Ord` and `wire_code` order, wire codes `1_u8..=31_u8` with `0_u8` reserved and refused), `const fn name(self) -> &'static str` (`"selected_chain_member"` through `"single_use_custody"`), `try_from_name(name: &str)` (`TryFrom<&str>`), `const fn wire_code(self) -> u8`, and `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) so refusals identify the failing slot as a typed identifier rather than text:
//!     - Plan, scope, capability, and addressing slots (`1_u8..=10_u8`): `SelectedChainMember`, `ChainFormsSelection`, `ExecutionScope`, `OutputCustodyMode`, `HolderAccessScope`, `ServiceCapabilities`, `WordLayout`, `PrincipalAddress`, `EntitlementToken`, and `SettlementTier`.
//!     - Authorization, deployment, geometry, locator, and identity-anchor slots (`11_u8..=21_u8`): `AttemptContext`, `AssetRootCommitment`, `DeploymentIdentity`, `DeploymentHashCard`, `PieceGeometry`, `ContentTerms`, `SwarmLocator`, `ParameterSet`, `CompatibilitySuite`, `HandshakeCommitment`, and `PostQuantumAnchor`.
//!     - DID, envelope, delivery-verifier, proof-transport, archive-recovery, estimation, TLS, and custody slots (`22_u8..=31_u8`): `DidDocumentAnchor`, `EnvelopeKeyAndPop`, `DeliveryVerifierAndStatement`, `PaymentAsset`, `ProofTransportPacket`, `ArchiveEnvelopeRecovery`, `ResourceEstimationTarget`, `ClaimVoucher`, `TlsTransportProfile`, and `SingleUseCustody`.
//!   - `ChainSingleUseInspection` (`FoldDeclarationOnly`, `BorrowedReceiptWrapper(SingleUseFormDescriptor)` over [`boundary_wrappers::single_use_wrapper`]), exposing `const fn mode_name(&self) -> &'static str` (`"fold_declaration_only"`, `"borrowed_receipt_wrapper"`) and `const fn mode_wire_code(&self) -> u8` (`1_u8`, `2_u8`).
//!     Separating `FoldDeclarationOnly` from `BorrowedReceiptWrapper` is required because `chain-port` performs zero irreversible mutations and never consumes `SingleUseWrapper` custody (`consumes_single_use_input() == false` across all thirteen `ChainInputSlot` variants), while `EstimateFeeAndResources` borrows variable-length `SignedIntentProduct` and `ClaimVoucherProduct` single-use wrappers whose exact `declared_byte_length` exists only on receipt, allowing pre-run DAG folding to compute output forms strictly from declarations and stage plan parameters without guessing runtime payload lengths while fixed `65`-byte `DeploymentIdFormDescriptor::CanonicalBytes64` single-use allocations validate deterministically in both modes.
//! - Four-slot acceptance signature types and primary function (omitting `Default` in production):
//!   - `ChainAcceptanceDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): fieldless collaborator struct because `accept_chain` is a pure deterministic synchronous predicate calling zero injected ports while preserving the standalone four-slot signature.
//!   - `ChainAcceptanceParams { pub declaration: ChainMemberDeclaration, pub plan_params: ChainStagePlanParams }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) over [`crate::declaration`].
//!   - `ChainAcceptancePayload { pub input_forms: ChainInputForms, pub execution_scope: IdempotencyScopeKind, pub output_custody_mode: OutputSlotCustodyMode, pub single_use_inspection: ChainSingleUseInspection }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) over [`crate::declaration`] and [`boundary_wrappers::idempotency_primitives`].
//!   - `ChainAcceptanceReturn` (`Result<ChainOutputForms, ChainCompositionRefusal>`) and `AcceptChainFn` (`fn(&ChainAcceptanceDeps, ChainAcceptanceParams, ChainAcceptancePayload) -> ChainAcceptanceReturn`), returning computed `ChainOutputForms` or `ChainCompositionRefusal` directly with zero per-function return wrapper structs, implemented by `pub fn accept_chain(deps: &ChainAcceptanceDeps, params: ChainAcceptanceParams, payload: ChainAcceptancePayload) -> ChainAcceptanceReturn`.
//! - Distinct pre-run and pre-decode composition refusal error `ChainCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - Kept structurally distinct from runtime `ChainError`, `ConfigurationRefusal`, and pre-fold `ServiceDeclarationRefusal` because DAG-fold and pre-decode receipt form refusals occur before payload decoding or RPC execution, preventing callers and `plan-orchestrator` from conflating an inadmissible stage composition or holder-scope widening attempt with a pre-fold RPC probe failure or post-admission runtime value refusal (`IC-05`).
//!   - Boundary intake, member, input-chain, chain-forms, and operation variants: `UnknownIdentifierName { domain: ChainAcceptanceDomain, unrecognized_name: String }`, `UnknownWireCode { domain: ChainAcceptanceDomain, wire_code: u8 }`, `SelectedChainDisagreement { declared_chain: ChainIdentifier, expected_chain: ChainIdentifier }`, `InputChainDisagreement { declared_chain: ChainIdentifier, input_chain: ChainIdentifier }`, `ChainFormsMemberDisagreement { slot: ChainAcceptanceSlot, expected_chain_forms: ChainFormsIdentifier, actual_chain_forms: ChainFormsIdentifier }`, and `OperationSlotDisagreement { plan_operation: ChainOperation, input_operation: ChainOperation }`.
//!   - Execution-scope, output-custody, holder least-authority scope, and TLS-profile variants: `DisallowedSagaRunExecutionScope { scope_kind: IdempotencyScopeKind }`, `InadmissibleReadOnlyOutputCustody { actual_mode: OutputSlotCustodyMode }`, `HolderScopeWideningRefused { slot: ChainAcceptanceSlot, operation: ChainOperation }`, `ArchiveReadPermissionDenied { chain: ChainIdentifier }`, `AliasNamespaceScopeDenied { chain: ChainIdentifier }`, and `TlsTransportProfileDisagreement { expected_profile: TlsProfileDescriptorFormDescriptor, actual_profile: TlsProfileDescriptorFormDescriptor }`.
//!   - Delegated `chain-forms` resolution/alignment, word-layout, and addressing-width variants: `ChainFormsDeclaration { slot: ChainAcceptanceSlot, source: ChainFormsDeclarationError }`, `ChainFormsAlignmentRefused { slot: ChainAcceptanceSlot, source: ChainFormsCompositionRefusal }`, `WordLayoutConflict { slot: ChainAcceptanceSlot, expected_layout: ChainWordLayout, actual_layout: ChainWordLayout }`, `PrincipalWidthConflict { slot: ChainAcceptanceSlot, expected_principal_form: PrincipalIdFormDescriptor, actual_principal_form: PrincipalIdFormDescriptor }`, and `EntitlementWidthConflict { slot: ChainAcceptanceSlot, expected_entitlement_form: EntitlementIdFormDescriptor, actual_entitlement_form: EntitlementIdFormDescriptor }`.
//!   - Settlement-tier pricing and finality-floor variants: `PricedDeploymentRequiresSoftOrHigherTier { slot: ChainAcceptanceSlot, attempted_tier: SettlementTierIdentifier }` and `InsufficientSettlementTier { slot: ChainAcceptanceSlot, attempted_tier: SettlementTierIdentifier, required_floor: SettlementTierIdentifier }`.
//!   - Service-policy, delivery-statement-version, and compatibility-suite variants: `InadmissibleHashCardPolicy { chain: ChainIdentifier, hash_card_form: DeploymentHashCardFormDescriptor, is_priced: bool }`, `UnsupportedServiceContentTermsForm { chain: ChainIdentifier, content_terms_form: ContentTermsFormDescriptor }`, `UnsupportedServicePaymentAssetForm { chain: ChainIdentifier, payment_asset_form: PaymentAssetIdFormDescriptor }`, `UnsupportedServiceVerifierForm { chain: ChainIdentifier, verifier_form: VerifierForm }`, `UnsupportedDeliveryStatementVersion { chain: ChainIdentifier, statement_version: DeliveryStatementVersion }`, and `IncompatibleSuiteOrReleaseCapability { slot: ChainAcceptanceSlot, chain: ChainIdentifier, release_form: ReleaseCompatibilitySetFormDescriptor, statement_form: CompatibilityStatementFormDescriptor }`.
//!   - Commitment, swarm-locator, and key/anchor commitment variants: `InadmissibleCommitmentScheme { slot: ChainAcceptanceSlot, chain: ChainIdentifier, scheme_id: CommitmentSchemeId }`, `InadmissibleMerkleCommitmentForm { slot: ChainAcceptanceSlot, chain: ChainIdentifier, root_form: MerkleRootForm }`, `InadmissibleSwarmLocatorForm { slot: ChainAcceptanceSlot, expected_scope: SwarmLocatorScope, actual_form: SwarmLocatorForm }`, and `InadmissibleKeyOrAnchorCommitmentForm { slot: ChainAcceptanceSlot }`.
//!   - Envelope/PoP, delivery-collaborator, proof-transport, and archive-recovery variants: `InadmissibleEnvelopeOrPopForm { slot: ChainAcceptanceSlot, chain: ChainIdentifier }`, `IncompatibleDeliveryStatementCollaborators { statement_form: DeliveryStatementFormDescriptor, verifier_form: VerifierForm, envelope_public_key_form: EnvelopePublicKeyFormDescriptor }`, `InadmissibleProofTransportOperation { chain: ChainIdentifier, slot: ChainAcceptanceSlot }`, and `InadmissibleArchiveEnvelopeSourceOrForm { chain: ChainIdentifier, source_kind: ArchiveEnvelopeSourceKind, envelope_form: EnvelopeProductFormDescriptor }`.
//!   - Plan-expectation and single-use custody variants: `PlanExpectationViolated { slot: ChainAcceptanceSlot }`, `UnexpectedSingleUseWrapper { operation: ChainOperation, slot: ChainAcceptanceSlot }`, `SecretMaterialOnPublicChainSlot { slot: ChainAcceptanceSlot, material_kind: SecretMaterialKind, custody_class: SecretCustodyClass }`, and `InadmissibleSingleUsePublicForm { slot: ChainAcceptanceSlot, expected_material: PublicSingleUseMaterialKind, actual_form: SingleUseFormDescriptor, min_bytes: usize, max_bytes: usize }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, `#[derive(Default)]` `Option`-override builders (`ChainAcceptanceDepsOverrides`, `build_chain_acceptance_deps`, `ChainAcceptanceParamsOverrides`, `build_chain_acceptance_params`, `ChainAcceptancePayloadOverrides`, `build_chain_acceptance_payload`) across both `ChainIdentifier::Base` and `ChainIdentifier::ChainPq`, plus standalone function mock `mock_accept_chain` matching `AcceptChainFn` with zero extra parameters or hidden call-recording state.
//!
//! Branches (`ChainAcceptanceDomain`, `ChainAcceptanceSlot`, and `ChainSingleUseInspection` spellings, wire codes, and boundary admissions):
//! - `BRANCH-ACCEPTANCE-IDENTIFIER-SPELLING-AND-WIRE-CODE`:
//!   Condition: any closed variant of `ChainAcceptanceDomain` (`3` variants), `ChainAcceptanceSlot` (`31` variants), or `ChainSingleUseInspection` (`2` variants) is queried via `name(self)` / `mode_name(&self)` or `wire_code(self)` / `mode_wire_code(&self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling or distinct nonzero `u8` wire code (`1_u8..=N`).
//!   Dependency: none.
//!   Outcome: returns the variant's exact `&'static str` spelling or nonzero `u8` wire code.
//! - `BRANCH-ACCEPTANCE-IDENTIFIER-ADMIT-KNOWN-NAME`:
//!   Condition: boundary `name: &str` equals a declared variant's `name()` spelling in `ChainAcceptanceDomain::ALL` or `ChainAcceptanceSlot::ALL`.
//!   Decision: compares `name` against every member in `<Identifier>::ALL` via `<Identifier>::name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-ACCEPTANCE-IDENTIFIER-REFUSE-UNKNOWN-NAME`:
//!   Condition: boundary `name: &str` matches no member in `<Identifier>::ALL` (including empty, uppercase, whitespace-padded, mock, or unrecognized spellings).
//!   Decision: fails closed at the text intake boundary with the target closed set's `ChainAcceptanceDomain` identifier.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(ChainCompositionRefusal::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-ACCEPTANCE-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code: u8` equals a declared variant's nonzero `wire_code()` in `ChainAcceptanceDomain::ALL` or `ChainAcceptanceSlot::ALL`.
//!   Decision: compares `wire_code` against every member in `<Identifier>::ALL` via `<Identifier>::wire_code`.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-ACCEPTANCE-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code: u8` matches no member in `<Identifier>::ALL` (including reserved `0_u8` and out-of-range codes).
//!   Decision: fails closed at the wire intake boundary with the target closed set's `ChainAcceptanceDomain` identifier.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(ChainCompositionRefusal::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`ChainCompositionRefusal::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE-NONE`:
//!   Condition: any domain-local `ChainCompositionRefusal` variant without a wrapped `ChainFormsDeclarationError` or `ChainFormsCompositionRefusal` is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` with zero wildcard arms formats secret-free diagnostic output from closed identifier and form-descriptor `name()` spellings and scalar bounds (never `Debug` text or secret bytes), and returns `None` from `Error::source`.
//!   Dependency: closed identifier and form-descriptor `name()` methods from [`crate::ledger_views`], [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`], [`chain_forms_port::declaration`], and [`envelope_port::declaration`], plus `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message (`std::fmt::Result`) or returns `None`.
//! - `BRANCH-COMPOSITION-REFUSAL-SOURCE-CHAIN-FORMS-DECLARATION-ERROR`:
//!   Condition: `ChainCompositionRefusal::ChainFormsDeclaration { slot, source }` is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: formats secret-free context naming `slot.name()` alongside `source` and surfaces `Some(source)` referencing the carried `ChainFormsDeclarationError` intact without erasing type recovery.
//!   Dependency: `ChainFormsDeclarationError` from [`chain_forms_port::declaration`].
//!   Outcome: writes the secret-free diagnostic (`std::fmt::Result`) or returns `Some(source)` referencing the underlying `ChainFormsDeclarationError`.
//! - `BRANCH-COMPOSITION-REFUSAL-SOURCE-CHAIN-FORMS-REFUSAL`:
//!   Condition: `ChainCompositionRefusal::ChainFormsAlignmentRefused { slot, source }` is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: formats secret-free context naming `slot.name()` and surfaces `Some(source)` referencing the carried `ChainFormsCompositionRefusal` intact without erasing type recovery.
//!   Dependency: `ChainFormsCompositionRefusal` from [`chain_forms_port::acceptance`].
//!   Outcome: writes the secret-free diagnostic (`std::fmt::Result`) or returns `Some(source)` referencing the underlying `ChainFormsCompositionRefusal`.
//!
//! Branches (`accept_chain` common pre-operation validation, chain/operation alignment, execution-scope/output-custody checks, holder-scope containment, and borrowed single-use gating):
//! - `BRANCH-ACCEPT-SELECTED-CHAIN-DISAGREEMENT`:
//!   Condition: `params.declaration.identifier() != params.plan_params.expected_chain()`.
//!   Decision: refuses cross-chain wiring between `Base` and `Chain_PQ` before inspecting operation slot descriptors (`IC-05`).
//!   Dependency: `ChainMemberDeclaration::identifier` and `ChainStagePlanParams::expected_chain` from [`crate::declaration`] over `ChainIdentifier` from [`crate::ledger_views`].
//!   Outcome: returns `Err(ChainCompositionRefusal::SelectedChainDisagreement { declared_chain: params.declaration.identifier(), expected_chain: params.plan_params.expected_chain() })`.
//! - `BRANCH-ACCEPT-INPUT-CHAIN-DISAGREEMENT`:
//!   Condition: member and stage-plan chain identifiers match, and `payload.input_forms.chain_identifier() != params.declaration.identifier()`.
//!   Decision: refuses operation input form bundles stamped with a `ChainIdentifier` differing from `params.declaration.identifier()` (`IC-05`).
//!   Dependency: `ChainInputForms::chain_identifier` and `ChainMemberDeclaration::identifier` from [`crate::declaration`] over `ChainIdentifier` from [`crate::ledger_views`].
//!   Outcome: returns `Err(ChainCompositionRefusal::InputChainDisagreement { declared_chain: params.declaration.identifier(), input_chain: payload.input_forms.chain_identifier() })`.
//! - `BRANCH-ACCEPT-OPERATION-SLOT-DISAGREEMENT`:
//!   Condition: member, stage-plan, and input chain identifiers match, and `params.plan_params.operation() != payload.input_forms.operation()`.
//!   Decision: refuses stage compositions where `params.plan_params.operation()` differs from the variant supplied in `payload.input_forms` (`IC-05`).
//!   Dependency: `ChainStagePlanParams::operation` and `ChainInputForms::operation` from [`crate::declaration`].
//!   Outcome: returns `Err(ChainCompositionRefusal::OperationSlotDisagreement { plan_operation: params.plan_params.operation(), input_operation: payload.input_forms.operation() })`.
//! - `BRANCH-ACCEPT-EXECUTION-SCOPE-OR-OUTPUT-CUSTODY-REFUSAL`:
//!   Condition: `payload.execution_scope == IdempotencyScopeKind::SagaRun` (misusing an enclosing run-level key directly as a port invocation scope) or `payload.output_custody_mode != OutputSlotCustodyMode::PublicMultiUse` (`output_custody_mode.is_single_use()` or `output_custody_mode.is_encrypted_at_rest()` on a read-only `chain-port` view).
//!   Decision: enforces valid stage/inner/compensation/finalizer execution scope and non-secret public multi-use output custody on read-only `chain-port` operations (`IC-05`).
//!   Dependency: `IdempotencyScopeKind`, `OutputSlotCustodyMode::is_single_use`, and `OutputSlotCustodyMode::is_encrypted_at_rest` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Err(ChainCompositionRefusal::DisallowedSagaRunExecutionScope { scope_kind: payload.execution_scope })` or `Err(ChainCompositionRefusal::InadmissibleReadOnlyOutputCustody { actual_mode: payload.output_custody_mode })`.
//! - `BRANCH-ACCEPT-HOLDER-SCOPE-REFUSAL`:
//!   Condition: execution scope and output custody are valid, and (`params.plan_params.operation() == ChainOperation::RecoverArchiveEnvelope` while `!params.declaration.access_scope().permits_archive_history_reads()`), (`matches!(params.plan_params.required_access_scope().namespace_scope(), ChainNamespaceTargetScope::AllowlistedNamespaces(_))` while `matches!(params.declaration.access_scope().namespace_scope(), ChainNamespaceTargetScope::NoAliasNamespaceReads)`), `!params.declaration.access_scope().admits_operation(params.plan_params.operation())`, or `!params.declaration.access_scope().contains_subscope(params.plan_params.required_access_scope())`.
//!   Decision: enforces holder-scoped least-authority `ChainAccessScope` containment (refusing archive-history, alias-namespace, operation, `CAIP-2` chain-ID, or contract-target widening) ahead of operation slot validation (`IC-05`).
//!   Dependency: `ChainAccessScope::permits_archive_history_reads`, `ChainAccessScope::namespace_scope`, `ChainAccessScope::admits_operation`, `ChainAccessScope::contains_subscope`, `ChainNamespaceTargetScope`, and `ChainStagePlanParams::{operation, required_access_scope}` from [`crate::declaration`].
//!   Outcome: returns `Err(ChainCompositionRefusal::ArchiveReadPermissionDenied { chain: params.declaration.identifier() })`, `Err(ChainCompositionRefusal::AliasNamespaceScopeDenied { chain: params.declaration.identifier() })`, or `Err(ChainCompositionRefusal::HolderScopeWideningRefused { slot: ChainAcceptanceSlot::HolderAccessScope, operation: params.plan_params.operation() })`.
//! - `BRANCH-ACCEPT-UNEXPECTED-BORROWED-SINGLE-USE-WRAPPER`:
//!   Condition: holder scope validates, `payload.single_use_inspection` is `ChainSingleUseInspection::BorrowedReceiptWrapper(_)`, and either the operation's `ChainOperationSlotDeclaration` in `params.declaration.operation_declaration(params.plan_params.operation())` has no `ChainInputSlot` with `accepts_borrowed_single_use_inspection()` (all twelve operations other than `EstimateFeeAndResources`) or `payload.input_forms` is `ChainInputForms::EstimateFeeAndResources(input)` with `!input.target_form.borrows_single_use_product()` (`UnsignedIntentTranscript` or `StatementTranscript`).
//!   Decision: refuses unexpected single-use wrapper custody on non-borrowing read-only chain slots (`IC-05`).
//!   Dependency: `ChainInputSlot::accepts_borrowed_single_use_inspection`, `ChainMemberDeclaration::operation_declaration`, and `ResourceEstimationInputForm::borrows_single_use_product` from [`crate::declaration`].
//!   Outcome: returns `Err(ChainCompositionRefusal::UnexpectedSingleUseWrapper { operation: params.plan_params.operation(), slot: ChainAcceptanceSlot::SingleUseCustody })`.
//!
//! Branches (`accept_chain` for `ReadServiceDeclaration`, `CurrentSettlementReference`, and `InspectReferenceTier`):
//! - `BRANCH-ACCEPT-READ-SERVICE-DECLARATION-FORMS-TLS-OR-CAPABILITY-REFUSAL`:
//!   Condition: `payload.input_forms` selects `ReadServiceDeclaration(input)` with `FoldDeclarationOnly`, and `input.expected_chain_forms != params.declaration.expected_chain_forms()`, `input.tls_profile_form != params.declaration.service_capabilities().tls_profile_form()`, or any `Some(...)` expectation on `params.plan_params` (`expected_hash_card_form()`, `expected_content_terms_form()`, `expected_payment_asset_form()`, or `expected_verifier_form()`) is refused by `params.declaration.service_capabilities()` (evaluating `admits_hash_card_form(hash_card_form, params.plan_params.is_priced_deployment())`, `admits_content_terms_form`, `admits_payment_asset_form`, and `admits_verifier_form`).
//!   Decision: verifies `ChainFormsIdentifier` and `TlsProfileDescriptorFormDescriptor` agreement alongside stage expectations over catalog pricing policy, content terms, payment assets, and delivery verifiers against pre-fold service-read `ChainServiceCapabilities` (`IC-05`).
//!   Dependency: `ChainMemberDeclaration::{expected_chain_forms, service_capabilities}`, `ChainStagePlanParams::{is_priced_deployment, expected_hash_card_form, expected_content_terms_form, expected_payment_asset_form, expected_verifier_form}`, and `ChainServiceCapabilities` predicates (`tls_profile_form`, `admits_hash_card_form`, `admits_content_terms_form`, `admits_payment_asset_form`, `admits_verifier_form`) from [`crate::declaration`], plus `TlsProfileDescriptorFormDescriptor` from [`protocol_products::key_commitment`].
//!   Outcome: returns `Err(ChainCompositionRefusal::ChainFormsMemberDisagreement { slot: ChainAcceptanceSlot::ChainFormsSelection, expected_chain_forms: params.declaration.expected_chain_forms(), actual_chain_forms: input.expected_chain_forms })`, `Err(ChainCompositionRefusal::TlsTransportProfileDisagreement { expected_profile: params.declaration.service_capabilities().tls_profile_form(), actual_profile: input.tls_profile_form })`, `Err(ChainCompositionRefusal::InadmissibleHashCardPolicy { .. })`, `Err(ChainCompositionRefusal::UnsupportedServiceContentTermsForm { .. })`, `Err(ChainCompositionRefusal::UnsupportedServicePaymentAssetForm { .. })`, or `Err(ChainCompositionRefusal::UnsupportedServiceVerifierForm { .. })`.
//! - `BRANCH-ACCEPT-READ-SERVICE-DECLARATION-VALID`:
//!   Condition: `ReadServiceDeclaration(input)` passes common pre-operation checks, carries `FoldDeclarationOnly`, matches `params.declaration.expected_chain_forms()` and `params.declaration.service_capabilities().tls_profile_form()`, and satisfies all `params.plan_params` capability expectations.
//!   Decision: computes `ChainOutputForms::ReadServiceDeclaration(ReadServiceDeclarationOutputForms { chain_identifier: params.declaration.identifier(), chain_forms: params.declaration.expected_chain_forms(), word_layout: params.declaration.identifier().word_layout(), identity_form: params.declaration.expected_chain_forms().identity_form(), principal_form: params.declaration.identifier().principal_form(), entitlement_form: params.declaration.identifier().entitlement_form(), tls_profile_form: input.tls_profile_form })` (`IC-05`).
//!   Dependency: `ChainIdentifier` projections from [`crate::ledger_views`], `ChainFormsIdentifier::identity_form` from [`chain_forms_port::declaration`], and `ReadServiceDeclarationOutputForms` and `ChainOutputForms` from [`crate::declaration`].
//!   Outcome: returns `Ok(ChainOutputForms::ReadServiceDeclaration(_))`.
//! - `BRANCH-ACCEPT-SETTLEMENT-REFERENCE-PRICING-PROOF-OR-FLOOR-REFUSAL`:
//!   Condition: `payload.input_forms` selects `CurrentSettlementReference(input)` or `InspectReferenceTier(input)` with `FoldDeclarationOnly`, and `word_layout != params.declaration.identifier().word_layout()`, (on `InspectReferenceTier`) `input.is_priced_deployment != params.plan_params.is_priced_deployment()` or `input.requires_ct_jmt_and_receipt_proofs != params.declaration.identifier().requires_ct_jmt_and_receipt_proofs()`, `SettlementTierIdentifier::validate_for_deployment_pricing(attempted_tier, params.plan_params.is_priced_deployment())` fails (`Included` on a priced deployment), or `!attempted_tier.satisfies_minimum(params.plan_params.minimum_settlement_tier())` (where `attempted_tier` is `target_settlement_tier` or `required_minimum_tier`).
//!   Decision: enforces `32`-byte `Base` versus `64`-byte `Chain_PQ` header word layout, stage pricing-posture and `Chain_PQ` `< 4 KiB` `CT-JMT-512` / `receipts_root_64B` proof-requirement parity on `InspectReferenceTier`, `Soft`+ minimum settlement finality on priced deployments, and the stage's declared `minimum_settlement_tier()` floor (`IC-05`).
//!   Dependency: `ChainIdentifier::{word_layout, requires_ct_jmt_and_receipt_proofs}` from [`crate::ledger_views`], `ChainStagePlanParams::{is_priced_deployment, minimum_settlement_tier}` from [`crate::declaration`], `ChainWordLayout` from [`chain_forms_port::declaration`], and `SettlementTierIdentifier::{validate_for_deployment_pricing, satisfies_minimum}` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(ChainCompositionRefusal::WordLayoutConflict { slot: ChainAcceptanceSlot::WordLayout, expected_layout: params.declaration.identifier().word_layout(), actual_layout: word_layout })`, `Err(ChainCompositionRefusal::PlanExpectationViolated { slot: ChainAcceptanceSlot::SettlementTier })`, `Err(ChainCompositionRefusal::InadmissibleProofTransportOperation { chain: params.declaration.identifier(), slot: ChainAcceptanceSlot::ProofTransportPacket })`, `Err(ChainCompositionRefusal::PricedDeploymentRequiresSoftOrHigherTier { slot: ChainAcceptanceSlot::SettlementTier, attempted_tier })`, or `Err(ChainCompositionRefusal::InsufficientSettlementTier { slot: ChainAcceptanceSlot::SettlementTier, attempted_tier, required_floor: params.plan_params.minimum_settlement_tier() })`.
//! - `BRANCH-ACCEPT-SETTLEMENT-REFERENCE-VALID`:
//!   Condition: `CurrentSettlementReference(input)` or `InspectReferenceTier(input)` passes common pre-operation checks, carries `FoldDeclarationOnly`, matches `params.declaration.identifier().word_layout()`, matches pricing and proof-requirement flags on `InspectReferenceTier`, and satisfies pricing and `minimum_settlement_tier()` floors.
//!   Decision: computes `ChainOutputForms::CurrentSettlementReference(CurrentSettlementReferenceOutputForms { chain_identifier: params.declaration.identifier(), word_layout: input.word_layout, settlement_tier: input.target_settlement_tier })` or `ChainOutputForms::InspectReferenceTier(InspectReferenceTierOutputForms { chain_identifier: params.declaration.identifier(), word_layout: input.word_layout, effective_minimum_tier: input.required_minimum_tier, is_priced_deployment: input.is_priced_deployment, requires_ct_jmt_and_receipt_proofs: input.requires_ct_jmt_and_receipt_proofs })` (`IC-05`).
//!   Dependency: `CurrentSettlementReferenceOutputForms`, `InspectReferenceTierOutputForms`, and `ChainOutputForms` from [`crate::declaration`].
//!   Outcome: returns `Ok(ChainOutputForms)` for `CurrentSettlementReference` or `InspectReferenceTier`.
//!
//! Branches (`accept_chain` for `EvaluateAuthorization`, `EvaluateAuthorizationBatch`, `ReadDeploymentAndLocators`, `ReadAssetSupplyAndParameterSets`, `ReadEntitlementTransitionsAndLocks`, and `ReadGrantRequestsBatch`):
//! - `BRANCH-ACCEPT-AUTHORIZATION-WIDTH-SCHEME-OR-HANDSHAKE-REFUSAL`:
//!   Condition: `payload.input_forms` selects `EvaluateAuthorization(input)` or `EvaluateAuthorizationBatch(input)` with `FoldDeclarationOnly`, and `principal_form != params.declaration.identifier().principal_form()` (`20`-byte `EvmBytes20` versus `64`-byte `ProtocolBytes64`), `entitlement_form != params.declaration.identifier().entitlement_form()` (`32`-byte `EvmUint256` versus `64`-byte `ProtocolBytes64`), (`params.declaration.identifier() == ChainIdentifier::ChainPq && asset_root_scheme != CommitmentSchemeId::CtMerkle512_4kV1`), `handshake_key_form == HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner`, or (`(params.declaration.identifier() == ChainIdentifier::ChainPq || params.plan_params.release_compatibility_form() == ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly) && handshake_key_form == HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake`).
//!   Decision: refuses wrong-width, non-`CtMerkle512_4kV1`-on-`Chain_PQ`, or non-handshake / classical-handshake-inadmissible single and batch per-attempt authorization evaluations (`IC-05`).
//!   Dependency: `ChainIdentifier` projections from [`crate::ledger_views`]; `ChainStagePlanParams::release_compatibility_form` from [`crate::declaration`]; `PrincipalIdFormDescriptor` and `EntitlementIdFormDescriptor` from [`protocol_products::deployment_identity`]; `CommitmentSchemeId` from [`protocol_products::merkle_commitment`]; `HandshakeKeyCommitmentFormDescriptor` from [`protocol_products::key_commitment`]; and `ReleaseCompatibilitySetFormDescriptor` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(ChainCompositionRefusal::PrincipalWidthConflict { slot: ChainAcceptanceSlot::PrincipalAddress, .. })`, `Err(ChainCompositionRefusal::EntitlementWidthConflict { slot: ChainAcceptanceSlot::EntitlementToken, .. })`, `Err(ChainCompositionRefusal::InadmissibleCommitmentScheme { slot: ChainAcceptanceSlot::AssetRootCommitment, chain: params.declaration.identifier(), scheme_id: asset_root_scheme })`, or `Err(ChainCompositionRefusal::InadmissibleKeyOrAnchorCommitmentForm { slot: ChainAcceptanceSlot::HandshakeCommitment })`.
//! - `BRANCH-ACCEPT-AUTHORIZATION-VALID`:
//!   Condition: `EvaluateAuthorization(input)` or `EvaluateAuthorizationBatch(input)` passes common pre-operation checks, carries `FoldDeclarationOnly`, and satisfies addressing widths, `Chain_PQ` `CtMerkle512_4kV1` commitment scheme, and release-compatible `HandshakeKeyCommitmentFormDescriptor`.
//!   Decision: computes `ChainOutputForms::EvaluateAuthorization(EvaluateAuthorizationOutputForms { .. })` or `ChainOutputForms::EvaluateAuthorizationBatch(EvaluateAuthorizationBatchOutputForms { .. })` preserving `(chain_identifier, asset_root_scheme, deployment_id_form, principal_form, entitlement_form, handshake_key_form, interval_form)` and setting `carries_ct_jmt_state_proof: params.declaration.identifier().requires_ct_jmt_and_receipt_proofs()` (`IC-05`).
//!   Dependency: `ChainIdentifier::requires_ct_jmt_and_receipt_proofs` from [`crate::ledger_views`] and `EvaluateAuthorizationOutputForms`, `EvaluateAuthorizationBatchOutputForms`, and `ChainOutputForms` from [`crate::declaration`].
//!   Outcome: returns `Ok(ChainOutputForms)` for `EvaluateAuthorization` or `EvaluateAuthorizationBatch`.
//! - `BRANCH-ACCEPT-DEPLOYMENT-POLICY-SUITE-OR-TERMS-REFUSAL`:
//!   Condition: `payload.input_forms` selects `ReadDeploymentAndLocators(input)` with `FoldDeclarationOnly`, and `!params.declaration.expected_chain_forms().admits_compatibility_statement_form(input.compatibility_statement_form)` or `!params.plan_params.release_compatibility_form().admits_statement_form(input.compatibility_statement_form)`.
//!   This branch likewise selects when `!params.declaration.service_capabilities().admits_hash_card_form(input.hash_card_form, params.plan_params.is_priced_deployment())` (`Base` `$0.00` public/dogfood guard and `$0.00` First Finder escrow guard), `!params.declaration.service_capabilities().admits_content_terms_form(input.content_terms_form)`, `!input.hash_card_form.admits_content_terms_form(input.content_terms_form)`, or an explicit `expected_hash_card_form()` / `expected_content_terms_form()` on `params.plan_params` disagrees.
//!   Decision: enforces chain-forms and release admission over `CompatibilityStatementFormDescriptor`, pre-fold service-read `Base` catalog pricing and `ContentTermsFormDescriptor` policies, `DeploymentHashCardFormDescriptor` terms compatibility, and stage plan expectations (`IC-05`).
//!   Dependency: `ChainStagePlanParams::{release_compatibility_form, is_priced_deployment, expected_hash_card_form, expected_content_terms_form}` and `ChainServiceCapabilities` predicates from [`crate::declaration`]; `ChainFormsIdentifier::admits_compatibility_statement_form` from [`chain_forms_port::declaration`]; `ContentTermsFormDescriptor` from [`protocol_products::deployment_identity`]; and `CompatibilityStatementFormDescriptor`, `ReleaseCompatibilitySetFormDescriptor::admits_statement_form`, and `DeploymentHashCardFormDescriptor::admits_content_terms_form` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(ChainCompositionRefusal::IncompatibleSuiteOrReleaseCapability { slot: ChainAcceptanceSlot::CompatibilitySuite, chain: params.declaration.identifier(), release_form: params.plan_params.release_compatibility_form(), statement_form: input.compatibility_statement_form })`, `Err(ChainCompositionRefusal::InadmissibleHashCardPolicy { .. })`, `Err(ChainCompositionRefusal::UnsupportedServiceContentTermsForm { .. })`, or `Err(ChainCompositionRefusal::PlanExpectationViolated { .. })`.
//! - `BRANCH-ACCEPT-DEPLOYMENT-GEOMETRY-OR-LOCATOR-REFUSAL`:
//!   Condition: `ReadDeploymentAndLocators(input)` passes policy, suite, and content-terms checks, and `input.ciphertext_locator_form.scope() != SwarmLocatorScope::DeploymentCiphertext`, `input.sidecar_locator_form.scope() != SwarmLocatorScope::DeploymentSidecar`, `input.sidecar_locator_form.scheme_id() != input.ciphertext_locator_form.scheme_id()`, (`(params.declaration.identifier() == ChainIdentifier::ChainPq || input.compatibility_statement_form.uses_lattice_algebra()) && input.ciphertext_locator_form.scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1`), or `SuiteCanonicalCodecIdentifier::from_piece_geometry_wire_encoding(input.piece_geometry_form.wire_encoding()).to_swarm_codec_kind()` differs from `input.ciphertext_locator_form.codec_kind()` or `input.sidecar_locator_form.codec_kind()`.
//!   Decision: enforces `PieceGeometryForm` wire-codec coherence across ciphertext and live-sidecar locators, `DeploymentCiphertext` / `DeploymentSidecar` `SwarmLocatorForm` scopes, uniform deployment commitment scheme, and Option H1 / `Chain_PQ` `CtMerkle512_4kV1` commitment-scheme restriction (`IC-05`).
//!   Dependency: `ChainIdentifier` from [`crate::ledger_views`]; `PieceGeometryForm::wire_encoding` from [`protocol_products::piece_geometry`]; `CommitmentSchemeId` from [`protocol_products::merkle_commitment`]; `SwarmLocatorScope` and `SwarmLocatorForm::{scope, scheme_id, codec_kind}` from [`protocol_products::swarm_locators`]; and `CompatibilityStatementFormDescriptor::uses_lattice_algebra` and `SuiteCanonicalCodecIdentifier::{from_piece_geometry_wire_encoding, to_swarm_codec_kind}` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(ChainCompositionRefusal::InadmissibleSwarmLocatorForm { slot: ChainAcceptanceSlot::SwarmLocator, expected_scope, actual_form })`.
//! - `BRANCH-ACCEPT-DEPLOYMENT-AND-LOCATORS-VALID`:
//!   Condition: `ReadDeploymentAndLocators(input)` passes common pre-operation checks, carries `FoldDeclarationOnly`, and satisfies compatibility-statement admission, `Base` pricing policy, `ContentTermsFormDescriptor`, `PieceGeometryForm` codec coherence, and `DeploymentCiphertext` / `DeploymentSidecar` `SwarmLocatorForm` alignment.
//!   Decision: computes `ChainOutputForms::ReadDeploymentAndLocators(ReadDeploymentAndLocatorsOutputForms { .. })` inheriting `(chain_identifier, deployment_id_form, compatibility_statement_form, hash_card_form, piece_geometry_form, content_terms_form, ciphertext_locator_form, sidecar_locator_form)` (`IC-05`).
//!   Dependency: `ReadDeploymentAndLocatorsOutputForms` and `ChainOutputForms` from [`crate::declaration`].
//!   Outcome: returns `Ok(ChainOutputForms::ReadDeploymentAndLocators(_))`.
//! - `BRANCH-ACCEPT-ASSET-SUPPLY-SCOPE-SUITE-TERMS-OR-VOUCHER-REFUSAL`:
//!   Condition: `payload.input_forms` selects `ReadAssetSupplyAndParameterSets(input)` with `FoldDeclarationOnly`, and (`input.uses_alias_lookup` while `matches!(params.declaration.access_scope().namespace_scope(), ChainNamespaceTargetScope::NoAliasNamespaceReads)` or `matches!(params.plan_params.required_access_scope().namespace_scope(), ChainNamespaceTargetScope::NoAliasNamespaceReads)`), `input.principal_form != params.declaration.identifier().principal_form()`, or `input.asset_root_form.role() != MerkleObjectRole::Plaintext` or `input.asset_root_form.scheme_id() != Some(CommitmentSchemeId::CtMerkle512_4kV1)`.
//!   This branch likewise selects when `input.pq_anchor_form != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`, `!params.declaration.service_capabilities().admits_content_terms_form(input.content_terms_form)`, `params.plan_params.expected_content_terms_form()` disagrees, `input.parameter_set_form.capability_choice()` is refused by `params.declaration.identifier().admits_capability_choice(...)` or `params.plan_params.release_compatibility_form().admits_statement_form(CompatibilityStatementFormDescriptor::from_capability_choice(...))`, or `input.claim_voucher_form != params.declaration.identifier().claim_voucher_form()`.
//!   Decision: enforces alias-namespace least authority, universal `CtMerkle512_4kV1` `Plaintext` asset-root identity, mandatory `InitialMlDsa87Anchor` publisher/claimant commitment, service and stage `ContentTermsFormDescriptor` admission, chain and release admission over `ParameterSetFormDescriptor`, and chain-matched `ClaimVoucherFormDescriptor` (`IC-05`).
//!   Dependency: `ChainIdentifier` projections from [`crate::ledger_views`]; `ChainAccessScope::namespace_scope`, `ChainNamespaceTargetScope`, `ChainServiceCapabilities::admits_content_terms_form`, and `ChainStagePlanParams::{required_access_scope, release_compatibility_form, expected_content_terms_form}` from [`crate::declaration`]; `PrincipalIdFormDescriptor` and `ContentTermsFormDescriptor` from [`protocol_products::deployment_identity`]; `MerkleObjectRole`, `CommitmentSchemeId`, and `MerkleRootForm` from [`protocol_products::merkle_commitment`]; `PqKeyCommitmentFormDescriptor` from [`protocol_products::key_commitment`]; `ParameterSetFormDescriptor::capability_choice` from [`protocol_products::credential_forms`]; `ClaimVoucherFormDescriptor` from [`protocol_products::intent_and_voucher_forms`]; and `CompatibilityStatementFormDescriptor` and `ReleaseCompatibilitySetFormDescriptor` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(ChainCompositionRefusal::AliasNamespaceScopeDenied { chain: params.declaration.identifier() })`, `Err(ChainCompositionRefusal::PrincipalWidthConflict { .. })`, `Err(ChainCompositionRefusal::InadmissibleMerkleCommitmentForm { .. })`, `Err(ChainCompositionRefusal::InadmissibleKeyOrAnchorCommitmentForm { slot: ChainAcceptanceSlot::PostQuantumAnchor })`, `Err(ChainCompositionRefusal::UnsupportedServiceContentTermsForm { .. })`, `Err(ChainCompositionRefusal::IncompatibleSuiteOrReleaseCapability { slot: ChainAcceptanceSlot::ParameterSet, .. })`, or `Err(ChainCompositionRefusal::PlanExpectationViolated { .. })`.
//! - `BRANCH-ACCEPT-ASSET-SUPPLY-VALID`:
//!   Condition: `ReadAssetSupplyAndParameterSets(input)` passes common pre-operation checks, carries `FoldDeclarationOnly`, and satisfies alias-namespace scope, principal width, `CtMerkle512_4kV1` `Plaintext` asset root, `InitialMlDsa87Anchor`, `ContentTermsFormDescriptor` admission, `ParameterSetFormDescriptor` capability admission, and `ClaimVoucherFormDescriptor`.
//!   Decision: computes `ChainOutputForms::ReadAssetSupplyAndParameterSets(ReadAssetSupplyAndParameterSetsOutputForms { .. })` inheriting `(chain_identifier, asset_root_form, principal_form, pq_anchor_form, content_terms_form, parameter_set_form, claim_voucher_form)` (`IC-05`).
//!   Dependency: `ReadAssetSupplyAndParameterSetsOutputForms` and `ChainOutputForms` from [`crate::declaration`].
//!   Outcome: returns `Ok(ChainOutputForms::ReadAssetSupplyAndParameterSets(_))`.
//! - `BRANCH-ACCEPT-TRANSITIONS-KEY-STATEMENT-VERIFIER-OR-PAYMENT-REFUSAL`:
//!   Condition: `payload.input_forms` selects `ReadEntitlementTransitionsAndLocks(input)` with `FoldDeclarationOnly`, and `input.principal_form != params.declaration.identifier().principal_form()`, `input.entitlement_form != params.declaration.identifier().entitlement_form()`, `!input.envelope_public_key_form.envelope_algebra().is_recipient_delivery_algebra()`, or `input.envelope_public_key_form.envelope_algebra().capability_choice()` is refused by `params.declaration.identifier()` or `params.plan_params.release_compatibility_form()`.
//!   This branch likewise selects when `ChainDeliveryTranscriptFormDescriptor::resolve(params.declaration.expected_chain_forms(), input.delivery_statement_form)` returns `Err(source)`, `input.delivery_statement_form.verifier_form() != input.verifier_form` or `input.delivery_statement_form.envelope_algebra() != input.envelope_public_key_form.envelope_algebra()`, `!params.declaration.service_capabilities().admits_verifier_form(input.verifier_form)` or `params.plan_params.expected_verifier_form()` disagrees, or `!params.declaration.service_capabilities().admits_payment_asset_form(input.payment_asset_form)` or `params.plan_params.expected_payment_asset_form()` disagrees.
//!   Decision: enforces addressing widths, recipient-delivery `EnvelopePublicKeyFormDescriptor` and chain/release capability admission, `ChainDeliveryTranscriptFormDescriptor::resolve` chain-forms compatibility, `(DeliveryStatementFormDescriptor, VerifierForm, EnvelopeAlgebraIdentifier)` collaborator parity, and pre-fold service-read `VerifierForm` and `PaymentAssetIdFormDescriptor` capabilities (`IC-05`).
//!   Dependency: `ChainIdentifier` projections from [`crate::ledger_views`]; `ChainServiceCapabilities` predicates and `ChainStagePlanParams::{release_compatibility_form, expected_verifier_form, expected_payment_asset_form}` from [`crate::declaration`]; `ChainDeliveryTranscriptFormDescriptor::resolve` from [`chain_forms_port::declaration`]; `PrincipalIdFormDescriptor`, `EntitlementIdFormDescriptor`, and `PaymentAssetIdFormDescriptor` from [`protocol_products::deployment_identity`]; `EnvelopeAlgebraIdentifier` and `EnvelopePublicKeyFormDescriptor` from [`protocol_products::envelope_and_pop_forms`]; `VerifierForm` and `DeliveryStatementFormDescriptor` from [`protocol_products::delivery_statements`]; and `CompatibilityStatementFormDescriptor` and `ReleaseCompatibilitySetFormDescriptor` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(ChainCompositionRefusal::PrincipalWidthConflict { .. })`, `Err(ChainCompositionRefusal::EntitlementWidthConflict { .. })`, `Err(ChainCompositionRefusal::InadmissibleEnvelopeOrPopForm { slot: ChainAcceptanceSlot::EnvelopeKeyAndPop, chain: params.declaration.identifier() })`, `Err(ChainCompositionRefusal::IncompatibleSuiteOrReleaseCapability { slot: ChainAcceptanceSlot::EnvelopeKeyAndPop, .. })`, `Err(ChainCompositionRefusal::ChainFormsDeclaration { slot: ChainAcceptanceSlot::DeliveryVerifierAndStatement, source })`, `Err(ChainCompositionRefusal::IncompatibleDeliveryStatementCollaborators { .. })`, `Err(ChainCompositionRefusal::UnsupportedServiceVerifierForm { .. })`, `Err(ChainCompositionRefusal::UnsupportedServicePaymentAssetForm { .. })`, or `Err(ChainCompositionRefusal::PlanExpectationViolated { .. })`.
//! - `BRANCH-ACCEPT-TRANSITIONS-AND-LOCKS-VALID`:
//!   Condition: `ReadEntitlementTransitionsAndLocks(input)` passes common pre-operation checks, carries `FoldDeclarationOnly`, satisfies addressing widths, recipient-delivery envelope-key admission, `ChainDeliveryTranscriptFormDescriptor::resolve`, delivery-collaborator parity, and service `VerifierForm` and `PaymentAssetIdFormDescriptor` capabilities.
//!   Decision: computes `ChainOutputForms::ReadEntitlementTransitionsAndLocks(ReadEntitlementTransitionsAndLocksOutputForms { .. })` inheriting `(chain_identifier, principal_form, entitlement_form, interval_form, envelope_public_key_form, delivery_statement_form, verifier_form, payment_asset_form)` (`IC-05`).
//!   Dependency: `ChainDeliveryTranscriptFormDescriptor::resolve` from [`chain_forms_port::declaration`] and `ReadEntitlementTransitionsAndLocksOutputForms` and `ChainOutputForms` from [`crate::declaration`].
//!   Outcome: returns `Ok(ChainOutputForms::ReadEntitlementTransitionsAndLocks(_))`.
//! - `BRANCH-ACCEPT-GRANT-REQUESTS-WIDTH-OR-ROOT-REFUSAL`:
//!   Condition: `payload.input_forms` selects `ReadGrantRequestsBatch(input)` with `FoldDeclarationOnly`, and `input.requester_principal_form != params.declaration.identifier().principal_form()`, `input.fulfilling_entitlement_form != params.declaration.identifier().entitlement_form()`, `input.asset_root_form.role() != MerkleObjectRole::Plaintext`, `matches!(input.asset_root_form, MerkleRootForm::PlaintextAbsent { .. })`, or (`params.declaration.identifier() == ChainIdentifier::ChainPq && input.asset_root_form.scheme_id() != Some(CommitmentSchemeId::CtMerkle512_4kV1)`).
//!   Decision: enforces requester principal width, fulfilling entitlement width, and non-`PlaintextAbsent` `Plaintext` asset-root commitment (`CtMerkle512_4kV1` on `Chain_PQ`) on queued grant-request reads (`IC-05`).
//!   Dependency: `ChainIdentifier` projections from [`crate::ledger_views`]; `PrincipalIdFormDescriptor` and `EntitlementIdFormDescriptor` from [`protocol_products::deployment_identity`]; and `MerkleObjectRole`, `CommitmentSchemeId`, and `MerkleRootForm` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(ChainCompositionRefusal::PrincipalWidthConflict { slot: ChainAcceptanceSlot::PrincipalAddress, .. })`, `Err(ChainCompositionRefusal::EntitlementWidthConflict { slot: ChainAcceptanceSlot::EntitlementToken, .. })`, or `Err(ChainCompositionRefusal::InadmissibleMerkleCommitmentForm { slot: ChainAcceptanceSlot::AssetRootCommitment, chain: params.declaration.identifier(), root_form: input.asset_root_form })`.
//! - `BRANCH-ACCEPT-GRANT-REQUESTS-VALID`:
//!   Condition: `ReadGrantRequestsBatch(input)` passes common pre-operation checks, carries `FoldDeclarationOnly`, and satisfies requester principal width, fulfilling entitlement width, and non-`PlaintextAbsent` `Plaintext` `MerkleRootForm` (`CtMerkle512_4kV1` on `Chain_PQ`).
//!   Decision: computes `ChainOutputForms::ReadGrantRequestsBatch(ReadGrantRequestsBatchOutputForms { .. })` inheriting `(chain_identifier, asset_root_form, requester_principal_form, fulfilling_entitlement_form)` and setting `carries_ct_jmt_state_proof: params.declaration.identifier().requires_ct_jmt_and_receipt_proofs()` (`IC-05`).
//!   Dependency: `ChainIdentifier::requires_ct_jmt_and_receipt_proofs` from [`crate::ledger_views`] and `ReadGrantRequestsBatchOutputForms` and `ChainOutputForms` from [`crate::declaration`].
//!   Outcome: returns `Ok(ChainOutputForms::ReadGrantRequestsBatch(_))`.
//!
//! Branches (`accept_chain` for `ReadAccountAndEnvelopeKeys`, `VerifyStateAndEventProofs`, `RecoverArchiveEnvelope`, and `EstimateFeeAndResources`, plus `#[cfg(any(test, feature = "test-support"))]` `mock_accept_chain`):
//! - `BRANCH-ACCEPT-ACCOUNT-IDENTITY-ANCHOR-OR-POP-REFUSAL`:
//!   Condition: `payload.input_forms` selects `ReadAccountAndEnvelopeKeys(input)` with `FoldDeclarationOnly`, and `input.identity_form != params.declaration.expected_chain_forms().identity_form()` (`EvmBytes20` versus `PqBytes64Native`), `input.account_principal_form != params.declaration.identifier().principal_form()`, `input.handshake_key_form == HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner` or (`(params.declaration.identifier() == ChainIdentifier::ChainPq || params.plan_params.release_compatibility_form() == ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly) && input.handshake_key_form == HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake`), `input.pq_anchor_form != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`, or `input.did_anchor_form != DidDocumentAnchorFormDescriptor::OnChainJcsDigest`.
//!   This branch likewise selects when `!input.envelope_public_key_form.envelope_algebra().is_recipient_delivery_algebra()`, `input.envelope_public_key_form.envelope_algebra().capability_choice()` is refused by `params.declaration.identifier()` or `params.plan_params.release_compatibility_form()`, `ChainPopTranscriptFormDescriptor::resolve(params.declaration.expected_chain_forms(), input.pop_statement_form)` returns `Err(source)`, or `input.pop_statement_form != PopStatementFormDescriptor::from_algebra(input.envelope_public_key_form.envelope_algebra())`.
//!   Decision: enforces `ChainIdentityFormDescriptor` and `20`-byte versus `64`-byte account principal width, release-admitted `HandshakeKeyCommitmentFormDescriptor`, mandatory `InitialMlDsa87Anchor` commitment, on-chain JCS DID digest form, recipient-delivery `EnvelopePublicKeyFormDescriptor` capability admission, and `ChainPopTranscriptFormDescriptor::resolve` plus `PopStatementFormDescriptor::from_algebra` PoP alignment (`IC-05`).
//!   Dependency: `ChainIdentifier` projections from [`crate::ledger_views`]; `ChainStagePlanParams::release_compatibility_form` from [`crate::declaration`]; `ChainFormsIdentifier::identity_form`, `ChainIdentityFormDescriptor::chain_forms_identifier`, and `ChainPopTranscriptFormDescriptor::resolve` from [`chain_forms_port::declaration`]; `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`]; `HandshakeKeyCommitmentFormDescriptor`, `PqKeyCommitmentFormDescriptor`, and `DidDocumentAnchorFormDescriptor` from [`protocol_products::key_commitment`]; `EnvelopeAlgebraIdentifier`, `EnvelopePublicKeyFormDescriptor`, and `PopStatementFormDescriptor` from [`protocol_products::envelope_and_pop_forms`]; and `CompatibilityStatementFormDescriptor` and `ReleaseCompatibilitySetFormDescriptor` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(ChainCompositionRefusal::ChainFormsMemberDisagreement { slot: ChainAcceptanceSlot::ChainFormsSelection, expected_chain_forms: params.declaration.expected_chain_forms(), actual_chain_forms: input.identity_form.chain_forms_identifier() })`, `Err(ChainCompositionRefusal::PrincipalWidthConflict { .. })`, `Err(ChainCompositionRefusal::InadmissibleKeyOrAnchorCommitmentForm { .. })`, `Err(ChainCompositionRefusal::InadmissibleEnvelopeOrPopForm { slot: ChainAcceptanceSlot::EnvelopeKeyAndPop, chain: params.declaration.identifier() })`, `Err(ChainCompositionRefusal::IncompatibleSuiteOrReleaseCapability { slot: ChainAcceptanceSlot::EnvelopeKeyAndPop, .. })`, or `Err(ChainCompositionRefusal::ChainFormsDeclaration { slot: ChainAcceptanceSlot::EnvelopeKeyAndPop, source })`.
//! - `BRANCH-ACCEPT-ACCOUNT-AND-ENVELOPE-KEYS-VALID`:
//!   Condition: `ReadAccountAndEnvelopeKeys(input)` passes common pre-operation checks, carries `FoldDeclarationOnly`, satisfies `ChainIdentityFormDescriptor`, principal width, release-compatible `HandshakeKeyCommitmentFormDescriptor`, `InitialMlDsa87Anchor`, and `OnChainJcsDigest` DID anchor rules, and passes recipient-delivery `EnvelopePublicKeyFormDescriptor`, `ChainPopTranscriptFormDescriptor::resolve`, and `PopStatementFormDescriptor::from_algebra` checks.
//!   Decision: computes `ChainOutputForms::ReadAccountAndEnvelopeKeys(ReadAccountAndEnvelopeKeysOutputForms { .. })` inheriting `(chain_identifier, identity_form, account_principal_form, handshake_key_form, pq_anchor_form, did_anchor_form, envelope_public_key_form, pop_statement_form)` (`IC-05`).
//!   Dependency: `ChainPopTranscriptFormDescriptor::resolve` from [`chain_forms_port::declaration`] and `ReadAccountAndEnvelopeKeysOutputForms` and `ChainOutputForms` from [`crate::declaration`].
//!   Outcome: returns `Ok(ChainOutputForms::ReadAccountAndEnvelopeKeys(_))`.
//! - `BRANCH-ACCEPT-PROOFS-CHAIN-WIDTH-OR-TIER-REFUSAL`:
//!   Condition: `payload.input_forms` selects `VerifyStateAndEventProofs(input)` with `FoldDeclarationOnly`, and `input.target_principal_form != params.declaration.identifier().principal_form()`, `input.word_layout != params.declaration.identifier().word_layout()`, or `input.reference_tier` fails `params.plan_params.is_priced_deployment()` or `params.plan_params.minimum_settlement_tier()` floors.
//!   This branch likewise selects when `!input.includes_ct_jmt_state_proofs && !input.includes_receipt_event_proofs`, or when `input.includes_ct_jmt_state_proofs` is requested on `ChainIdentifier::Base` (`!params.declaration.identifier().requires_ct_jmt_and_receipt_proofs()`).
//!   Decision: enforces addressing and word-layout widths, settlement-tier floors, non-empty proof-verification selection, and `Chain_PQ`-only `< 4 KiB` `CT-JMT-512` `ct_getProof` transport eligibility (`IC-05`).
//!   Dependency: `ChainIdentifier` projections from [`crate::ledger_views`], `ChainStagePlanParams::{is_priced_deployment, minimum_settlement_tier}` from [`crate::declaration`], `ChainWordLayout` from [`chain_forms_port::declaration`], and `PrincipalIdFormDescriptor` and `SettlementTierIdentifier` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(ChainCompositionRefusal::PrincipalWidthConflict { .. })`, `Err(ChainCompositionRefusal::WordLayoutConflict { .. })`, `Err(ChainCompositionRefusal::PricedDeploymentRequiresSoftOrHigherTier { .. })`, `Err(ChainCompositionRefusal::InsufficientSettlementTier { .. })`, or `Err(ChainCompositionRefusal::InadmissibleProofTransportOperation { chain: params.declaration.identifier(), slot: ChainAcceptanceSlot::ProofTransportPacket })`.
//! - `BRANCH-ACCEPT-PROOFS-VALID`:
//!   Condition: `VerifyStateAndEventProofs(input)` passes common pre-operation checks, carries `FoldDeclarationOnly`, matches chain principal width and word layout, satisfies pricing and `minimum_settlement_tier()` floors, and selects chain-supported state and/or receipt-event proof transport.
//!   Decision: computes `ChainOutputForms::VerifyStateAndEventProofs(VerifyStateAndEventProofsOutputForms { .. })` inheriting `(chain_identifier, target_principal_form, word_layout, reference_tier, includes_ct_jmt_state_proofs, includes_receipt_event_proofs)` (`IC-05`).
//!   Dependency: `VerifyStateAndEventProofsOutputForms` and `ChainOutputForms` from [`crate::declaration`].
//!   Outcome: returns `Ok(ChainOutputForms::VerifyStateAndEventProofs(_))`.
//! - `BRANCH-ACCEPT-ARCHIVE-RECOVERY-ROLE-SOURCE-OR-ENVELOPE-FORM-REFUSAL`:
//!   Condition: `payload.input_forms` selects `RecoverArchiveEnvelope(input)` with `FoldDeclarationOnly`, and `input.principal_form != params.declaration.identifier().principal_form()`, `input.entitlement_form != params.declaration.identifier().entitlement_form()`, `input.channel_role != EnvelopeChannelRole::RecipientDelivery`, `input.envelope_member.channel_role() != EnvelopeChannelRole::RecipientDelivery`, `!input.envelope_form.envelope_algebra().is_recipient_delivery_algebra()` (refusing `Q17g` pairwise secret-sync envelopes), or `!input.envelope_member.accepted_envelope_forms().contains(&input.envelope_form)`.
//!   This branch likewise selects when `input.envelope_form.envelope_algebra().capability_choice()` is refused by `params.declaration.identifier()` or `params.plan_params.release_compatibility_form()`, `input.source_kind.chain_identifier() != params.declaration.identifier()`, `!params.declaration.admitted_archive_envelope_forms().contains(&input.envelope_form)`, or `params.plan_params.expected_archive_envelope_form()` disagrees.
//!   Decision: enforces addressing widths, recipient-delivery `EnvelopeChannelRole` and `EnvelopeIdentifier` member-form acceptance, chain and release capability admission, chain-matched `ArchiveEnvelopeSourceKind` (`BaseCalldataOrEventLog` on `Base`; `ChainPqSegregatedTxEnvelopeTree` on `Chain_PQ`), and member declaration plus stage plan-expectation containment (`IC-05`).
//!   Dependency: `ChainIdentifier` and `ArchiveEnvelopeSourceKind::chain_identifier` from [`crate::ledger_views`]; `ChainMemberDeclaration::admitted_archive_envelope_forms` and `ChainStagePlanParams::{release_compatibility_form, expected_archive_envelope_form}` from [`crate::declaration`]; `EnvelopeIdentifier::{channel_role, accepted_envelope_forms}` and `EnvelopeChannelRole` from [`envelope_port::declaration`]; `PrincipalIdFormDescriptor` and `EntitlementIdFormDescriptor` from [`protocol_products::deployment_identity`]; `EnvelopeAlgebraIdentifier` and `EnvelopeProductFormDescriptor` from [`protocol_products::envelope_and_pop_forms`]; and `CompatibilityStatementFormDescriptor` and `ReleaseCompatibilitySetFormDescriptor` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(ChainCompositionRefusal::PrincipalWidthConflict { .. })`, `Err(ChainCompositionRefusal::EntitlementWidthConflict { .. })`, `Err(ChainCompositionRefusal::InadmissibleEnvelopeOrPopForm { slot: ChainAcceptanceSlot::ArchiveEnvelopeRecovery, chain: params.declaration.identifier() })`, `Err(ChainCompositionRefusal::IncompatibleSuiteOrReleaseCapability { slot: ChainAcceptanceSlot::ArchiveEnvelopeRecovery, .. })`, `Err(ChainCompositionRefusal::InadmissibleArchiveEnvelopeSourceOrForm { chain: params.declaration.identifier(), source_kind: input.source_kind, envelope_form: input.envelope_form })`, or `Err(ChainCompositionRefusal::PlanExpectationViolated { slot: ChainAcceptanceSlot::ArchiveEnvelopeRecovery })`.
//! - `BRANCH-ACCEPT-ARCHIVE-RECOVERY-VALID`:
//!   Condition: `RecoverArchiveEnvelope(input)` passes common pre-operation checks (including `permits_archive_history_reads`), carries `FoldDeclarationOnly`, matches addressing widths, recipient-delivery `EnvelopeChannelRole` / `EnvelopeIdentifier`, and chain `ArchiveEnvelopeSourceKind`, and selects an admitted recipient-delivery `EnvelopeProductFormDescriptor`.
//!   Decision: computes `ChainOutputForms::RecoverArchiveEnvelope(RecoverArchiveEnvelopeOutputForms { .. })` inheriting `(chain_identifier, principal_form, entitlement_form, interval_form, envelope_member, channel_role, source_kind, envelope_form)` and setting `carries_tx_envelope_inclusion_proof: params.declaration.identifier().requires_ct_jmt_and_receipt_proofs()` (`IC-05`).
//!   Dependency: `ChainIdentifier::requires_ct_jmt_and_receipt_proofs` from [`crate::ledger_views`] and `RecoverArchiveEnvelopeOutputForms` and `ChainOutputForms` from [`crate::declaration`].
//!   Outcome: returns `Ok(ChainOutputForms::RecoverArchiveEnvelope(_))`.
//! - `BRANCH-ACCEPT-ESTIMATE-WIDTH-POLICY-TRANSCRIPT-OR-VOUCHER-FORM-REFUSAL`:
//!   Condition: `payload.input_forms` selects `EstimateFeeAndResources(input)`, and `input.word_layout != params.declaration.identifier().word_layout()`, `input.acting_principal_form != params.declaration.identifier().principal_form()`, (`input.action_kind == IntentActionKind::ClaimEscrow && params.plan_params.is_priced_deployment()`), or (`params.declaration.identifier() == ChainIdentifier::Base && params.plan_params.is_priced_deployment()` while `!params.declaration.service_capabilities().admits_hash_card_form(DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage, true)` or `params.plan_params.expected_hash_card_form() != Some(DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage)`).
//!   This branch likewise selects when `input.target_form` is `UnsignedIntentTranscript(form)` differing from `ChainIntentTranscriptFormDescriptor::for_chain_forms(params.declaration.expected_chain_forms())`, `StatementTranscript(form)` disagreeing with `params.declaration.expected_chain_forms()` (determining `form.word_layout()`) or carrying `ChainStatementTranscriptFormDescriptor::Delivery(delivery_form)` failing `params.plan_params.expected_verifier_form()` or lacking any `VerifierForm::ALL` member with `vf.statement_version() == delivery_form.statement_version()` admitted by `params.declaration.service_capabilities().admits_verifier_form(vf)`, or `BorrowedClaimVoucher(form)` differing from `params.declaration.identifier().claim_voucher_form()`.
//!   Decision: enforces word-layout and acting-principal width parity, `$0.00` First Finder claim-settlement and `Base` public/dogfood pricing guards, chain-forms transcript agreement, pre-fold service delivery-verifier statement-version support, and chain-matched `ClaimVoucherFormDescriptor` (`IC-05`).
//!   Dependency: `ChainIdentifier` projections from [`crate::ledger_views`]; `ResourceEstimationInputForm`, `ChainStagePlanParams::{is_priced_deployment, expected_hash_card_form, expected_verifier_form}`, and `ChainServiceCapabilities::{admits_hash_card_form, admits_verifier_form}` from [`crate::declaration`]; `ChainWordLayout`, `ChainIntentTranscriptFormDescriptor`, `ChainDeliveryTranscriptFormDescriptor::statement_version`, and `ChainStatementTranscriptFormDescriptor` from [`chain_forms_port::declaration`]; `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`]; `VerifierForm` and `DeliveryStatementVersion` from [`protocol_products::delivery_statements`]; `IntentActionKind` and `ClaimVoucherFormDescriptor` from [`protocol_products::intent_and_voucher_forms`]; and `DeploymentHashCardFormDescriptor` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(ChainCompositionRefusal::WordLayoutConflict { .. })`, `Err(ChainCompositionRefusal::PrincipalWidthConflict { .. })`, `Err(ChainCompositionRefusal::InadmissibleHashCardPolicy { .. })`, `Err(ChainCompositionRefusal::ChainFormsMemberDisagreement { .. })`, `Err(ChainCompositionRefusal::UnsupportedServiceVerifierForm { .. })`, `Err(ChainCompositionRefusal::UnsupportedDeliveryStatementVersion { chain: params.declaration.identifier(), statement_version: delivery_form.statement_version() })`, or `Err(ChainCompositionRefusal::PlanExpectationViolated { .. })`.
//! - `BRANCH-ACCEPT-ESTIMATE-BORROWED-SIGNED-INTENT-REFUSAL`:
//!   Condition: `EstimateFeeAndResources(input)` passes width and pricing policy checks and selects `ResourceEstimationInputForm::BorrowedSignedIntent(signed_intent_form)`, and either `payload.single_use_inspection` carries a secret-backed wrapper (`SingleUsePayloadKind::Secret`) or delegated `accept_chain_forms` over `(ChainFormsDeclaration::for_identifier(params.declaration.expected_chain_forms()), ChainFormsPlanParams::for_identifier(ChainFormsPlanConstructorParams { .. }), ChainFormsOperationInputForms::ExtractSignedIntentTranscript(ChainExtractIntentInputForms { signed_intent_form }), chain_forms_single_use_inspection)` returns `Err(source)`.
//!   Decision: refuses secret-backed wrappers (`SecretMaterialKind` and `SecretCustodyClass`) on public estimation slots and delegates `SignedIntentFormDescriptor` and non-consuming `PublicSingleUseMaterialKind::SignedIntent` byte-bound verification (`1..=MAX_EVM_SIGNED_INTENT_ENCODED_BYTES` on `Base`; `1..=MAX_PQ_SIGNED_INTENT_ENCODED_BYTES` on `ChainPq`) to `accept_chain_forms` (`IC-05`).
//!   Dependency: `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`]; `SingleUseFormDescriptor` and `SingleUsePayloadKind` from [`boundary_wrappers::single_use_wrapper`]; `SignedIntentFormDescriptor`, `MAX_EVM_SIGNED_INTENT_ENCODED_BYTES`, and `MAX_PQ_SIGNED_INTENT_ENCODED_BYTES` from [`protocol_products::intent_and_voucher_forms`]; `ChainFormsDeclaration::for_identifier`, `ChainFormsPlanConstructorParams`, `ChainFormsPlanParams::for_identifier`, `ChainExtractIntentInputForms`, and `ChainFormsOperationInputForms` from [`chain_forms_port::declaration`]; and `ChainFormsSingleUseInspection` and `accept_chain_forms` from [`chain_forms_port::acceptance`].
//!   Outcome: returns `Err(ChainCompositionRefusal::SecretMaterialOnPublicChainSlot { slot: ChainAcceptanceSlot::SingleUseCustody, .. })` or `Err(ChainCompositionRefusal::ChainFormsAlignmentRefused { slot: ChainAcceptanceSlot::ResourceEstimationTarget, source })`.
//! - `BRANCH-ACCEPT-ESTIMATE-BORROWED-VOUCHER-SINGLE-USE-REFUSAL`:
//!   Condition: `EstimateFeeAndResources(input)` passes width and pricing policy checks and selects `ResourceEstimationInputForm::BorrowedClaimVoucher(claim_voucher_form)` matching `params.declaration.identifier().claim_voucher_form()` with `ChainSingleUseInspection::BorrowedReceiptWrapper(single_use_form)`, and `single_use_form.payload_kind() == SingleUsePayloadKind::Secret` or `single_use_form` is not `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::ClaimVoucher, declared_byte_length }` within `MIN_SINGLE_USE_BYTE_LENGTH..=MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES` on `Base` or `MIN_SINGLE_USE_BYTE_LENGTH..=PQ_CLAIM_VOUCHER_ENCODED_BYTES` on `ChainPq`.
//!   Decision: refuses secret-backed wrappers (`SecretMaterialKind` and `SecretCustodyClass`) on public estimation slots and refuses wrong public single-use material kinds or out-of-range claim-voucher byte lengths ahead of non-consuming borrow decoding (`IC-05`).
//!   Dependency: `SecretFormDescriptor::material_kind` and `SecretFormDescriptor::custody_class` from [`boundary_wrappers::secret_wrapper`]; `SingleUseFormDescriptor`, `SingleUsePayloadKind`, `PublicSingleUseMaterialKind`, and `MIN_SINGLE_USE_BYTE_LENGTH` from [`boundary_wrappers::single_use_wrapper`]; and `MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES` and `PQ_CLAIM_VOUCHER_ENCODED_BYTES` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Err(ChainCompositionRefusal::SecretMaterialOnPublicChainSlot { slot: ChainAcceptanceSlot::ClaimVoucher, .. })` or `Err(ChainCompositionRefusal::InadmissibleSingleUsePublicForm { slot: ChainAcceptanceSlot::ClaimVoucher, expected_material: PublicSingleUseMaterialKind::ClaimVoucher, actual_form: single_use_form, min_bytes: MIN_SINGLE_USE_BYTE_LENGTH, max_bytes })`.
//! - `BRANCH-ACCEPT-ESTIMATE-FEE-AND-RESOURCES-VALID`:
//!   Condition: `EstimateFeeAndResources(input)` passes common pre-operation checks, word-layout and acting-principal width checks, pricing policy checks, and `ResourceEstimationInputForm` (`UnsignedIntentTranscript`, `StatementTranscript`, `BorrowedSignedIntent`, or `BorrowedClaimVoucher`) alignment together with non-consuming `single_use_inspection`.
//!   Decision: computes `ChainOutputForms::EstimateFeeAndResources(EstimateFeeAndResourcesOutputForms { .. })` inheriting `(chain_identifier, word_layout, acting_principal_form, action_kind, target_form, includes_sponsorship_evaluation)` without consuming any borrowed `SingleUseWrapper` (`IC-05`).
//!   Dependency: `ChainIdentifier` from [`crate::ledger_views`] and `EstimateFeeAndResourcesOutputForms` and `ChainOutputForms` from [`crate::declaration`].
//!   Outcome: returns `Ok(ChainOutputForms::EstimateFeeAndResources(_))`.
//!
//! Branches (`mock_accept_chain`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-TEST-SUPPORT-MOCK-ACCEPT-CHAIN`:
//!   Condition: `mock_accept_chain(_deps, params, payload)` is invoked under `#[cfg(any(test, feature = "test-support"))]` through `AcceptChainFn`.
//!   Decision: projects valid default `ChainOutputForms` matching `(params.declaration.identifier(), payload.input_forms.operation())` via `#[cfg(any(test, feature = "test-support"))]` output-form builders from [`crate::declaration`] with zero extra parameters or hidden call-recording state.
//!   Dependency: `ChainMemberDeclaration::identifier`, `ChainInputForms::operation`, and `#[cfg(any(test, feature = "test-support"))]` builders from [`crate::declaration`].
//!   Outcome: returns `Ok(ChainOutputForms)`.
//!
//! Branches (canonical closed-set ordering across `ChainAcceptanceDomain`, `ChainAcceptanceSlot`, `ChainSingleUseInspection`, and ordered acceptance input structs):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set members of `ChainAcceptanceDomain` and `ChainAcceptanceSlot`, parameterized variants of `ChainSingleUseInspection` (`FoldDeclarationOnly` and `BorrowedReceiptWrapper(SingleUseFormDescriptor)`), and acceptance input bundles are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders `ChainAcceptanceDomain::ALL` and `ChainAcceptanceSlot::ALL` in strictly ascending declaration and `wire_code` order, and orders `ChainSingleUseInspection` strictly by variant (`FoldDeclarationOnly` before `BorrowedReceiptWrapper` in ascending `mode_wire_code` order) then by carried `SingleUseFormDescriptor`.
//!   Dependency: `Ord::cmp`, `ChainAcceptanceDomain::wire_code`, `ChainAcceptanceSlot::wire_code`, `ChainSingleUseInspection::mode_wire_code`, and `SingleUseFormDescriptor` ordering from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: `ChainAcceptanceDomain::ALL` and `ChainAcceptanceSlot::ALL` are strictly ascending under `Ord` with `BTreeSet` iteration reproducing `ALL`, and `ChainSingleUseInspection` orders deterministically by variant then carried descriptor field.

mod checks_account_and_estimate;
mod checks_catalog;
mod checks_core;
mod error_fmt;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_account_proofs_archive;
#[cfg(test)]
mod test_assets_and_grants;
#[cfg(test)]
mod test_auth_and_deployments;
#[cfg(test)]
mod test_common_and_service;
#[cfg(test)]
mod test_deployments;
#[cfg(test)]
mod test_estimate;
#[cfg(test)]
mod test_estimate_single_use;
#[cfg(test)]
mod test_mock_and_order;
#[cfg(test)]
mod test_proofs_and_archive;
#[cfg(test)]
mod test_service_and_settlement;
#[cfg(test)]
mod test_transitions_and_grants;

pub use self::interface::{
    AcceptChainFn, ChainAcceptanceDeps, ChainAcceptanceDomain,
    ChainAcceptanceDomainAdmissionReturn, ChainAcceptanceParams, ChainAcceptancePayload,
    ChainAcceptanceReturn, ChainAcceptanceSlot, ChainAcceptanceSlotAdmissionReturn,
    ChainCompositionRefusal, ChainSingleUseInspection,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ChainAcceptanceDepsOverrides, ChainAcceptanceParamsOverrides, ChainAcceptancePayloadOverrides,
    build_chain_acceptance_deps, build_chain_acceptance_params, build_chain_acceptance_payload,
    mock_accept_chain,
};

use crate::declaration::ChainInputForms;

use self::checks_account_and_estimate::{
    accept_estimate_fee_and_resources, accept_read_account_and_envelope_keys,
    accept_recover_archive_envelope, accept_verify_state_and_event_proofs,
};
use self::checks_catalog::{
    accept_read_asset_supply_and_parameter_sets, accept_read_deployment_and_locators,
    accept_read_entitlement_transitions_and_locks, accept_read_grant_requests_batch,
};
use self::checks_core::{
    accept_current_settlement_reference, accept_evaluate_authorization,
    accept_evaluate_authorization_batch, accept_inspect_reference_tier,
    accept_read_service_declaration, validate_common_preconditions,
};

/// Evaluates `chain-port` pre-run DAG-fold and on-receipt pre-decode slot-form, identity-width, settlement-tier, holder-scope, and pre-fold service-capability acceptance (`IC-05`) without reading runtime payload bytes.
///
/// # Examples
///
/// ```
/// // Covers: IC-05, BRANCH-ACCEPT-AUTHORIZATION-VALID, BRANCH-ACCEPT-SELECTED-CHAIN-DISAGREEMENT
/// // Contract: accept_chain computes EvaluateAuthorizationOutputForms with carries_ct_jmt_state_proof = false on Base and refuses cross-chain Base declaration versus Chain_PQ stage plan parameters.
/// // Arrange: Base ChainMemberDeclaration, Base and Chain_PQ EvaluateAuthorization ChainStagePlanParams, and a valid Base EvaluateAuthorizationInputForms payload.
/// // Act: invoke accept_chain with matching Base params and with mismatched Base declaration + Chain_PQ plan params.
/// // Assert: matching Base call returns Ok(ChainOutputForms::EvaluateAuthorization(_)) with carries_ct_jmt_state_proof == false while mismatched chains return Err(SelectedChainDisagreement).
/// use std::collections::BTreeSet;
/// use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, OutputSlotCustodyMode};
/// use chain_port::acceptance::{
///     ChainAcceptanceDeps, ChainAcceptanceParams, ChainAcceptancePayload,
///     ChainCompositionRefusal, ChainSingleUseInspection, accept_chain,
/// };
/// use chain_port::declaration::{
///     BaseRecipientArchiveEnvelopeForm, BaseUnpricedHashCardForm, BoundedQuorumEndpointCount,
///     BoundedQuorumEndpointCountConstructorParams, ChainInputForms, ChainMemberDeclaration,
///     ChainOutputForms, ChainStagePlanParams, DistinctBaseContractPair,
///     DistinctBaseContractPairConstructorParams, EvaluateAuthorizationInputForms,
///     EvaluateAuthorizationOutputForms, NonArchiveChainOperation, ValidatedBaseOperationScopeParams,
///     ValidatedBasePricingPolicySet, ValidatedBaseScopeAndCapabilitiesParams,
///     ValidatedBaseStagePricingAndHashCard, ValidatedChainMemberBinding,
///     ValidatedChainMemberDeclarationParams, ValidatedChainPqOperationScopeParams,
///     ValidatedChainPqStagePricingAndHashCard, ValidatedChainStagePlanBinding,
///     ValidatedChainStagePlanParams, ValidatedOperationIncludedScope,
///     ValidatedOperationsAndNamespaces, VerifiedBaseOperationScope,
///     VerifiedBaseScopeAndCapabilities, VerifiedChainPqOperationScope,
/// };
/// use chain_port::ledger_views::ChainIdentifier;
/// use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
/// use protocol_products::delivery_statements::VerifierForm;
/// use protocol_products::deployment_identity::{
///     ContentTermsFormDescriptor, DeploymentIdFormDescriptor, EVM_PRINCIPAL_ID_BYTES,
///     EntitlementIdFormDescriptor, EvmBytes20PrincipalView, IntervalIndexFormDescriptor,
///     PaymentAssetIdFormDescriptor, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView, SettlementTierIdentifier,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     ChainPqCaip2ChainId, ChainPqCaip2ChainIdConstructorParams, Eip155Caip2ChainId,
///     Eip155Caip2ChainIdConstructorParams,
/// };
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitmentFormDescriptor, TlsProfileDescriptorFormDescriptor,
/// };
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
///
/// // Arrange
/// let deps = ChainAcceptanceDeps;
/// let base_caip2 = Eip155Caip2ChainId::try_new(Eip155Caip2ChainIdConstructorParams {
///     chain_id: 8_453,
/// })?;
/// let pq_caip2 = ChainPqCaip2ChainId::try_new(ChainPqCaip2ChainIdConstructorParams {
///     chain_id: 512_001,
/// })?;
/// let reg = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let adapter = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let base_decl = ChainMemberDeclaration::from_validated(ValidatedChainMemberDeclarationParams {
///     member_binding: ValidatedChainMemberBinding::Base {
///         scope_and_capabilities: VerifiedBaseScopeAndCapabilities::from_validated(
///             ValidatedBaseScopeAndCapabilitiesParams {
///                 caip2_chain_id: base_caip2.clone(),
///                 allowlisted_contracts: None,
///                 operations_and_namespaces:
///                     ValidatedOperationsAndNamespaces::NoNamespacesArchiveDisallowed {
///                         primary_operation: NonArchiveChainOperation::EvaluateAuthorization,
///                         additional_operations: BTreeSet::new(),
///                     },
///                 contracts: DistinctBaseContractPair::try_new(
///                     DistinctBaseContractPairConstructorParams {
///                         registry_contract: reg,
///                         adapter_registry_contract: adapter,
///                     },
///                 )?,
///                 pricing_policy_set: ValidatedBasePricingPolicySet::ZeroPricePublicOnly,
///                 primary_content_terms_form: ContentTermsFormDescriptor::RightsHolder,
///                 additional_content_terms_forms: BTreeSet::new(),
///                 primary_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
///                 additional_verifier_forms: BTreeSet::new(),
///                 primary_payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
///                 additional_payment_asset_forms: BTreeSet::new(),
///                 tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///                 quorum_endpoint_count: BoundedQuorumEndpointCount::try_new(
///                     BoundedQuorumEndpointCountConstructorParams { endpoint_count: 3 },
///                 )?,
///             },
///         ),
///         primary_archive_envelope_form: BaseRecipientArchiveEnvelopeForm::C12MpCat5AssetMlwe,
///         additional_archive_envelope_forms: BTreeSet::new(),
///     },
///     deployment_id_allocation_form: DeploymentIdFormDescriptor::CanonicalBytes64,
/// });
/// let base_plan = ChainStagePlanParams::from_validated(ValidatedChainStagePlanParams {
///     chain_binding: ValidatedChainStagePlanBinding::Base {
///         operation_scope: VerifiedBaseOperationScope::from_validated(
///             ValidatedBaseOperationScopeParams {
///                 caip2_chain_id: base_caip2,
///                 allowlisted_contracts: None,
///                 operation_and_scope:
///                     ValidatedOperationIncludedScope::NoNamespacesArchiveDisallowed {
///                         target_operation: NonArchiveChainOperation::EvaluateAuthorization,
///                         additional_operations: BTreeSet::new(),
///                     },
///             },
///         ),
///         pricing_and_hash_card: ValidatedBaseStagePricingAndHashCard::Unpriced {
///             minimum_tier: SettlementTierIdentifier::Soft,
///             expected_hash_card_form: Some(BaseUnpricedHashCardForm::PublicRightsHolder),
///         },
///         expected_verifier_form: None,
///         expected_archive_envelope_form: None,
///     },
///     expected_content_terms_form: None,
///     expected_payment_asset_form: None,
///     observation_correlation_scope: None,
/// });
/// let pq_plan = ChainStagePlanParams::from_validated(ValidatedChainStagePlanParams {
///     chain_binding: ValidatedChainStagePlanBinding::ChainPq {
///         operation_scope: VerifiedChainPqOperationScope::from_validated(
///             ValidatedChainPqOperationScopeParams {
///                 caip2_chain_id: pq_caip2,
///                 allowlisted_contracts: None,
///                 operation_and_scope:
///                     ValidatedOperationIncludedScope::NoNamespacesArchiveDisallowed {
///                         target_operation: NonArchiveChainOperation::EvaluateAuthorization,
///                         additional_operations: BTreeSet::new(),
///                     },
///             },
///         ),
///         release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///         pricing_and_hash_card: ValidatedChainPqStagePricingAndHashCard::UnpricedCatalog {
///             minimum_tier: SettlementTierIdentifier::Soft,
///             expected_hash_card_form: None,
///         },
///         expected_verifier_form: None,
///         expected_archive_envelope_form: None,
///     },
///     expected_content_terms_form: None,
///     expected_payment_asset_form: None,
///     observation_correlation_scope: None,
/// });
/// let payload = ChainAcceptancePayload {
///     input_forms: ChainInputForms::EvaluateAuthorization(EvaluateAuthorizationInputForms {
///         chain_identifier: ChainIdentifier::Base,
///         asset_root_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///         principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
///         handshake_key_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
///     }),
///     execution_scope: IdempotencyScopeKind::StageExecution,
///     output_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
///     single_use_inspection: ChainSingleUseInspection::FoldDeclarationOnly,
/// };
///
/// // Act
/// let accepted = accept_chain(
///     &deps,
///     ChainAcceptanceParams {
///         declaration: base_decl.clone(),
///         plan_params: base_plan,
///     },
///     payload,
/// )?;
/// let cross_chain = accept_chain(
///     &deps,
///     ChainAcceptanceParams {
///         declaration: base_decl,
///         plan_params: pq_plan,
///     },
///     payload,
/// );
///
/// // Assert
/// assert_eq!(
///     accepted,
///     ChainOutputForms::EvaluateAuthorization(EvaluateAuthorizationOutputForms {
///         chain_identifier: ChainIdentifier::Base,
///         asset_root_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///         principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
///         handshake_key_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
///         carries_ct_jmt_state_proof: false,
///     })
/// );
/// assert_eq!(
///     cross_chain,
///     Err(ChainCompositionRefusal::SelectedChainDisagreement {
///         declared_chain: ChainIdentifier::Base,
///         expected_chain: ChainIdentifier::ChainPq,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn accept_chain(
    _deps: &ChainAcceptanceDeps,
    params: ChainAcceptanceParams,
    payload: ChainAcceptancePayload,
) -> ChainAcceptanceReturn {
    validate_common_preconditions(&params, payload)?;
    match payload.input_forms {
        ChainInputForms::ReadServiceDeclaration(input) => {
            accept_read_service_declaration(&params, input)
        }
        ChainInputForms::CurrentSettlementReference(input) => {
            accept_current_settlement_reference(&params, input)
        }
        ChainInputForms::InspectReferenceTier(input) => {
            accept_inspect_reference_tier(&params, input)
        }
        ChainInputForms::EvaluateAuthorization(input) => {
            accept_evaluate_authorization(&params, input)
        }
        ChainInputForms::EvaluateAuthorizationBatch(input) => {
            accept_evaluate_authorization_batch(&params, input)
        }
        ChainInputForms::ReadDeploymentAndLocators(input) => {
            accept_read_deployment_and_locators(&params, input)
        }
        ChainInputForms::ReadAssetSupplyAndParameterSets(input) => {
            accept_read_asset_supply_and_parameter_sets(&params, input)
        }
        ChainInputForms::ReadEntitlementTransitionsAndLocks(input) => {
            accept_read_entitlement_transitions_and_locks(&params, input)
        }
        ChainInputForms::ReadGrantRequestsBatch(input) => {
            accept_read_grant_requests_batch(&params, input)
        }
        ChainInputForms::ReadAccountAndEnvelopeKeys(input) => {
            accept_read_account_and_envelope_keys(&params, input)
        }
        ChainInputForms::VerifyStateAndEventProofs(input) => {
            accept_verify_state_and_event_proofs(&params, input)
        }
        ChainInputForms::RecoverArchiveEnvelope(input) => {
            accept_recover_archive_envelope(&params, input)
        }
        ChainInputForms::EstimateFeeAndResources(input) => {
            accept_estimate_fee_and_resources(&params, input, payload.single_use_inspection)
        }
    }
}
