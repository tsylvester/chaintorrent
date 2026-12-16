//! Chain-forms word-layout, identity-width, and slot-form acceptance function over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-port folder owns `chain-forms-port`'s single pre-run DAG-fold and on-receipt pre-decode acceptance function (`accept_chain_forms`), with zero process-boundary, concrete, vendor, or algebraic-capability types on its surface.
//! Given a member's static `ChainFormsDeclaration` and stage `ChainFormsPlanParams` from [`crate::declaration`] together with an operation's closed input form descriptors and single-use wrapper inspection mode, it verifies `256`-bit classical-launch `Base` `evm` (`32`-byte `EvmWords256`) versus `512`-bit post-quantum `Chain_PQ` `pq` (`64`-byte `PqWords512`) word-layout alignment (`BS33`), `20`-byte `EvmBytes20` versus `64`-byte `ProtocolBytes64` principal width and `32`-byte `EvmUint256` versus `64`-byte `ProtocolBytes64` entitlement width (`LC04`), and cross-slot descriptor relations (`IC-05`), returning computed `ChainFormsOperationOutputForms` or a distinct `ChainFormsCompositionRefusal` directly without reading runtime payload bytes.
//! It refuses secret-backed single-use wrappers carrying `SecretFormDescriptor`, `SecretMaterialKind`, or `SecretCustodyClass` from [`boundary_wrappers::secret_wrapper`] on public chain slots, checks non-consuming `SingleUseFormDescriptor`, `SingleUseScope`, `SingleUsePayloadKind`, and `PublicSingleUseMaterialKind` bounds from [`boundary_wrappers::single_use_wrapper`], and validates `PrincipalIdFormDescriptor`, `EntitlementIdFormDescriptor`, `DeploymentIdFormDescriptor`, `CompatibilitySuiteIdFormDescriptor`, `ParameterSetDigestFormDescriptor`, `IntervalIndexFormDescriptor`, `SettlementTierIdentifier`, `ContentTermsFormDescriptor`, and `PaymentAssetIdFormDescriptor` from [`protocol_products::deployment_identity`].
//! Across statement operations, it enforces Option C1 `MerkleObjectRole`, `CommitmentSchemeId`, and `MerkleRootForm` rules from [`protocol_products::merkle_commitment`], `SignatureSchemeId`, `ReplayKeyingModeIdentifier`, `HandshakeKeyCommitmentFormDescriptor`, `PqKeyCommitmentFormDescriptor`, and `DidDocumentAnchorFormDescriptor` constraints from [`protocol_products::key_commitment`], and `IdentityScope`, `AlgebraicCapabilityChoice`, and `CredentialForm` coherence from [`protocol_products::credential_forms`].
//! It likewise enforces `EnvelopeAlgebraIdentifier` and `PopStatementFormDescriptor` registration eligibility from [`protocol_products::envelope_and_pop_forms`], `VerifierForm`, `DeliveryStatementVersion`, `DeliveryPurpose`, and `DeliveryStatementFormDescriptor` compatibility from [`protocol_products::delivery_statements`], `Caip2ChainNamespace`, `IntentActionKind`, `SignedIntentFormDescriptor`, and `ClaimVoucherFormDescriptor` rules from [`protocol_products::intent_and_voucher_forms`], and `SuiteChainFormsIdentifier`, `CompatibilityStatementFormDescriptor`, `ReleaseCompatibilitySetFormDescriptor`, and `DeploymentHashCardFormDescriptor` admission from [`protocol_products::compatibility_suite`].
//!
//! Requirements:
//! - `IC-05`
//! - `LC04`
//! - `BS33`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Closed domain, slot, and single-use inspection identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `ChainFormsAcceptanceDomain` (`ChainFormsAcceptanceDomainAdmissionReturn = Result<ChainFormsAcceptanceDomain, ChainFormsCompositionRefusal>`; `Domain` at `1_u8` `"acceptance_domain"`, `CheckedSlot` at `2_u8` `"acceptance_slot"`, `SingleUseInspection` at `3_u8` `"single_use_inspection_mode"`), exposing `ALL`, total lowercase snake-case `const fn name(self) -> &'static str`, `try_from_name(name: &str)` (`TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so zeroed memory and `32`-byte or `64`-byte ABI zero-padding never alias a valid identifier), and `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`).
//!   - `ChainFormsAcceptanceSlot` (`ChainFormsAcceptanceSlotAdmissionReturn = Result<ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal>`), exposing `ALL` (`29` variants, wire codes `1_u8..=29_u8` with `0_u8` reserved and refused), `const fn name(self) -> &'static str` (`"member_declaration"` through `"single_use_custody"`), `try_from_name(name: &str)` (`TryFrom<&str>`), `const fn wire_code(self) -> u8`, and `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) so refusals identify the failing slot as a typed identifier rather than text:
//!     - Stage, identity, and anchor slots (`1_u8..=6_u8`): `MemberDeclaration`, `StagePlanParams`, `IdentityDerivation`, `HandshakeCommitment`, `PostQuantumAnchor`, and `DidDocumentAnchor`.
//!     - Statement, suite, and deployment-metadata slots (`7_u8..=19_u8`): `DeliveryStatement`, `RecipientPop`, `CompatibilitySuite`, `ReleaseCompatibilitySet`, `PrincipalAddress`, `EntitlementToken`, `IntervalTransition`, `AssetRootCommitment`, `ParameterSetDigest`, `SettlementTier`, `DeploymentHashCard`, `ContentTerms`, and `PaymentAsset`.
//!     - Explicit-nonce intent, signer, and single-use custody slots (`20_u8..=29_u8`): `Caip2Namespace`, `WordLayout`, `ReplayKeying`, `DeploymentAllocation`, `ClaimVoucher`, `UnsignedIntentTranscript`, `SignerScheme`, `SignerKeyCommitment`, `SignedIntent`, and `SingleUseCustody`.
//!   - `ChainFormsSingleUseInspection` (`FoldDeclarationOnly`, `ReceiptWrapper(SingleUseFormDescriptor)` over [`boundary_wrappers::single_use_wrapper`]), exposing `const fn mode_name(&self) -> &'static str` (`"fold_declaration_only"`, `"receipt_wrapper"`) and `const fn mode_wire_code(&self) -> u8` (`1_u8`, `2_u8`).
//!     Separating `FoldDeclarationOnly` from `ReceiptWrapper` is required because variable-length `SignedIntentProduct` and `ClaimVoucherProduct` encodings fix their exact `SingleUseWrapper` `declared_byte_length` only when a wrapper exists on receipt, allowing pre-run DAG folding to compute output forms strictly from declarations and plan parameters without guessing runtime payload lengths while fixed-width `65`-byte `DeploymentIdFormDescriptor::CanonicalBytes64` single-use allocations validate deterministically in both modes.
//! - Four-slot acceptance signature types and primary function (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash` on input structs, omitting `Default` in production):
//!   - `ChainFormsAcceptanceDeps {}`: fieldless collaborator struct because `accept_chain_forms` is a pure deterministic synchronous predicate calling zero injected ports while preserving the four-slot standalone signature.
//!   - `ChainFormsAcceptanceParams { pub declaration: ChainFormsDeclaration, pub plan_params: ChainFormsPlanParams }` over [`crate::declaration`].
//!   - `ChainFormsAcceptancePayload { pub input_forms: ChainFormsOperationInputForms, pub single_use_inspection: ChainFormsSingleUseInspection }` over [`crate::declaration`].
//!   - `ChainFormsAcceptanceReturn` (`Result<ChainFormsOperationOutputForms, ChainFormsCompositionRefusal>`) and `AcceptChainFormsFn` (`fn(&ChainFormsAcceptanceDeps, ChainFormsAcceptanceParams, ChainFormsAcceptancePayload) -> ChainFormsAcceptanceReturn`), returning computed `ChainFormsOperationOutputForms` or `ChainFormsCompositionRefusal` directly with zero per-function return wrapper structs, implemented by `pub fn accept_chain_forms(deps: &ChainFormsAcceptanceDeps, params: ChainFormsAcceptanceParams, payload: ChainFormsAcceptancePayload) -> ChainFormsAcceptanceReturn`.
//! - Distinct pre-run and pre-decode composition refusal error `ChainFormsCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - Kept structurally distinct from runtime `ChainFormsError`, `ConfigurationRefusal`, and `ServiceDeclarationRefusal` because fold and pre-decode receipt form refusals occur before payload decoding or member execution, preventing callers from conflating an inadmissible stage composition with a runtime value refusal or member failure (`IC-05`).
//!   - Boundary intake, declaration, plan-parameter, and selected-member variants: `UnknownIdentifierName { domain: ChainFormsAcceptanceDomain, unrecognized_name: String }`, `UnknownWireCode { domain: ChainFormsAcceptanceDomain, wire_code: u8 }`, `InvalidDeclaration { slot: ChainFormsAcceptanceSlot, source: ChainFormsDeclarationError }`, `InvalidPlanParams { slot: ChainFormsAcceptanceSlot, source: ChainFormsDeclarationError }`, and `SelectedMemberDisagreement { declared_member: ChainFormsIdentifier, expected_member: ChainFormsIdentifier }`.
//!   - Word-layout (`BS33`) and addressing-width (`LC04`) variants: `WordLayoutConflict { slot: ChainFormsAcceptanceSlot, expected_layout: ChainWordLayout, actual_layout: ChainWordLayout }`, `PrincipalWidthConflict { slot: ChainFormsAcceptanceSlot, expected_principal_form: PrincipalIdFormDescriptor, actual_principal_form: PrincipalIdFormDescriptor }`, and `EntitlementWidthConflict { slot: ChainFormsAcceptanceSlot, expected_entitlement_form: EntitlementIdFormDescriptor, actual_entitlement_form: EntitlementIdFormDescriptor }`.
//!   - Identity-commitment and anchor variants: `InadmissibleHandshakeCommitmentForm { slot: ChainFormsAcceptanceSlot, release_form: ReleaseCompatibilitySetFormDescriptor, handshake_form: HandshakeKeyCommitmentFormDescriptor }`, `InadmissiblePqAnchorForm { slot: ChainFormsAcceptanceSlot, expected_anchor_form: PqKeyCommitmentFormDescriptor, actual_anchor_form: PqKeyCommitmentFormDescriptor }`, and `UnsupportedDidAnchorForm { identity_form: ChainIdentityFormDescriptor, did_anchor_form: DidDocumentAnchorFormDescriptor }`.
//!   - Compatibility-suite and delivery-collaborator variants: `IncompatibleSuiteStatement { chain_forms: ChainFormsIdentifier, release_form: ReleaseCompatibilitySetFormDescriptor, capability_choice: AlgebraicCapabilityChoice, compatibility_statement_form: CompatibilityStatementFormDescriptor }` and `IncompatibleDeliveryCollaborators { statement_form: DeliveryStatementFormDescriptor, verifier_form: VerifierForm, credential_form: CredentialForm, envelope_algebra: EnvelopeAlgebraIdentifier }`.
//!   - Statement-purpose, transcript-resolution, and interval-transition variants: `DisallowedDeliveryPurpose { statement_form: DeliveryStatementFormDescriptor, identity_scope: IdentityScope, purpose: DeliveryPurpose }`, `DeliveryTranscriptResolutionFailed { chain_forms: ChainFormsIdentifier, statement_form: DeliveryStatementFormDescriptor, source: ChainFormsDeclarationError }`, `InvalidIntervalTransition { purpose: DeliveryPurpose, old_interval_form: IntervalIndexFormDescriptor, new_interval_form: IntervalIndexFormDescriptor }`, and `PopTranscriptResolutionFailed { chain_forms: ChainFormsIdentifier, pop_form: PopStatementFormDescriptor, source: ChainFormsDeclarationError }`.
//!   - Asset-root commitment, settlement-tier, and plan-expectation variants: `InadmissibleAssetRootForm { chain_forms: ChainFormsIdentifier, asset_root_form: MerkleRootForm }`, `InsufficientSettlementTier { attempted_tier: SettlementTierIdentifier, required_floor: SettlementTierIdentifier }`, and `PlanExpectationViolated { slot: ChainFormsAcceptanceSlot }`.
//!   - Explicit-nonce intent namespace, replay-keying, allocation-slot, and transcript-agreement variants: `Caip2NamespaceConflict { expected_namespace: Caip2ChainNamespace, actual_namespace: Caip2ChainNamespace }`, `InadmissibleReplayKeyingMode { expected_mode: ReplayKeyingModeIdentifier, actual_mode: ReplayKeyingModeIdentifier }`, `InvalidDeploymentAllocationSlot { action_kind: IntentActionKind, allocation_slot: DeploymentAllocationSlotExpectation }`, `IntentTranscriptFormDisagreement { expected_form: ChainIntentTranscriptFormDescriptor, actual_form: ChainIntentTranscriptFormDescriptor }`, and `SignedIntentFormDisagreement { expected_form: SignedIntentFormDescriptor, actual_form: SignedIntentFormDescriptor }`.
//!   - Signer-authority and single-use wrapper variants: `UnauthorizedIntentSignerScheme { chain_forms: ChainFormsIdentifier, action_kind: IntentActionKind, signer_scheme: SignatureSchemeId }`, `IncompatibleSignerCommitmentForm { chain_forms: ChainFormsIdentifier, action_kind: IntentActionKind, signer_scheme: SignatureSchemeId, commitment_form: ChainIntentSignerCommitmentForm }`, `UnexpectedSingleUseWrapper { operation: ChainFormsOperationKind, slot: ChainFormsAcceptanceSlot }`, `SecretMaterialOnPublicChainSlot { slot: ChainFormsAcceptanceSlot, material_kind: SecretMaterialKind, custody_class: SecretCustodyClass }`, and `InadmissibleSingleUsePublicForm { slot: ChainFormsAcceptanceSlot, expected_material: PublicSingleUseMaterialKind, actual_form: SingleUseFormDescriptor, min_bytes: usize, max_bytes: usize }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, `#[derive(Default)]` `Option`-override builders (`ChainFormsAcceptanceDepsOverrides`, `build_chain_forms_acceptance_deps`, `ChainFormsAcceptanceParamsOverrides`, `build_chain_forms_acceptance_params`, `ChainFormsAcceptancePayloadOverrides`, `build_chain_forms_acceptance_payload`) and standalone function mock `mock_accept_chain_forms` matching `AcceptChainFormsFn` with zero extra parameters.
//!
//! Branches (`ChainFormsAcceptanceDomain`, `ChainFormsAcceptanceSlot`, and `ChainFormsSingleUseInspection` spellings, wire codes, and boundary admissions):
//! - `BRANCH-ACCEPTANCE-IDENTIFIER-SPELLING-AND-WIRE-CODE`:
//!   Condition: any closed variant of `ChainFormsAcceptanceDomain` (`3` variants), `ChainFormsAcceptanceSlot` (`29` variants), or `ChainFormsSingleUseInspection` (`2` variants) is queried via `name(self)` / `mode_name(&self)` or `wire_code(self)` / `mode_wire_code(&self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling or distinct nonzero `u8` wire code (`1_u8..=N`).
//!   Dependency: none.
//!   Outcome: returns the variant's exact `&'static str` spelling or nonzero `u8` wire code.
//! - `BRANCH-ACCEPTANCE-IDENTIFIER-ADMIT-KNOWN-NAME`:
//!   Condition: boundary `name: &str` equals a declared variant's `name()` spelling in `ChainFormsAcceptanceDomain::ALL` or `ChainFormsAcceptanceSlot::ALL`.
//!   Decision: compares `name` against every member in `<Identifier>::ALL` via `<Identifier>::name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-ACCEPTANCE-IDENTIFIER-REFUSE-UNKNOWN-NAME`:
//!   Condition: boundary `name: &str` matches no member in `<Identifier>::ALL` (including empty, uppercase, whitespace-padded, or unrecognized spellings).
//!   Decision: fails closed at the text intake boundary with the target closed set's `ChainFormsAcceptanceDomain` identifier.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(ChainFormsCompositionRefusal::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-ACCEPTANCE-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code: u8` equals a declared variant's nonzero `wire_code()` in `ChainFormsAcceptanceDomain::ALL` or `ChainFormsAcceptanceSlot::ALL`.
//!   Decision: compares `wire_code` against every member in `<Identifier>::ALL` via `<Identifier>::wire_code`.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-ACCEPTANCE-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code: u8` matches no member in `<Identifier>::ALL` (including reserved `0_u8` and out-of-range codes).
//!   Decision: fails closed at the wire intake boundary with the target closed set's `ChainFormsAcceptanceDomain` identifier.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(ChainFormsCompositionRefusal::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`ChainFormsCompositionRefusal::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE-NONE`:
//!   Condition: any domain-local `ChainFormsCompositionRefusal` variant without a wrapped `ChainFormsDeclarationError` is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` with zero wildcard arms formats secret-free diagnostic output from closed identifier and form-descriptor `name()` spellings and scalar bounds, and returns `None` from `Error::source`.
//!   Dependency: closed identifier and form-descriptor `name()` methods from [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`], plus `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message (`std::fmt::Result`) or returns `None`.
//! - `BRANCH-COMPOSITION-REFUSAL-SOURCE-DECLARATION-ERROR`:
//!   Condition: an upstream-wrapping `ChainFormsCompositionRefusal` variant (`InvalidDeclaration`, `InvalidPlanParams`, `DeliveryTranscriptResolutionFailed`, or `PopTranscriptResolutionFailed`) is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` with zero wildcard arms formats secret-free diagnostic output from closed slot, member, and form-descriptor `name()` spellings alongside `source`'s `Display` output, and surfaces the wrapped `ChainFormsDeclarationError` reference intact from `Error::source` without erasing type recovery.
//!   Dependency: `ChainFormsDeclarationError` from [`crate::declaration`], closed identifier and form-descriptor `name()` methods, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message (`std::fmt::Result`) or returns `Some(source)` referencing the underlying `ChainFormsDeclarationError`.
//!
//! Branches (`accept_chain_forms`):
//! - `BRANCH-ACCEPT-INVALID-DECLARATION`:
//!   Condition: `params.declaration.validate()` returns `Err(source)` for a tampered or non-canonical `ChainFormsDeclaration`.
//!   Decision: fails closed before evaluating stage plan parameters or operation input slots (`IC-05`).
//!   Dependency: `ChainFormsDeclaration::validate` from [`crate::declaration`].
//!   Outcome: returns `Err(ChainFormsCompositionRefusal::InvalidDeclaration { slot: ChainFormsAcceptanceSlot::MemberDeclaration, source })`.
//! - `BRANCH-ACCEPT-INVALID-PLAN-PARAMS`:
//!   Condition: `params.declaration.validate()` succeeds and `params.plan_params.validate()` returns `Err(source)` because `expected_caip2_namespace`, `expected_word_layout`, `expected_principal_form`, `expected_entitlement_form`, or `expected_claim_voucher_form` disagrees with `expected_chain_forms`.
//!   Decision: refuses internally contradictory stage plan parameters ahead of slot evaluation (`IC-05`, `LC04`, `BS33`).
//!   Dependency: `ChainFormsDeclaration::validate` and `ChainFormsPlanParams::validate` from [`crate::declaration`].
//!   Outcome: returns `Err(ChainFormsCompositionRefusal::InvalidPlanParams { slot: ChainFormsAcceptanceSlot::StagePlanParams, source })`.
//! - `BRANCH-ACCEPT-SELECTED-MEMBER-DISAGREEMENT`:
//!   Condition: `params.declaration` and `params.plan_params` both validate, and `params.declaration.identifier != params.plan_params.expected_chain_forms`.
//!   Decision: refuses cross-chain member/plan wiring before inspecting operation input descriptors (`IC-05`).
//!   Dependency: `ChainFormsDeclaration::validate` and `ChainFormsPlanParams::validate` from [`crate::declaration`].
//!   Outcome: returns `Err(ChainFormsCompositionRefusal::SelectedMemberDisagreement { declared_member: params.declaration.identifier, expected_member: params.plan_params.expected_chain_forms })`.
//! - `BRANCH-ACCEPT-IDENTITY-UNEXPECTED-SINGLE-USE-WRAPPER`:
//!   Condition: `payload.input_forms` selects `DerivePrincipal` and `payload.single_use_inspection` is `ChainFormsSingleUseInspection::ReceiptWrapper(_)`.
//!   Decision: refuses unexpected single-use wrapper custody on stateless principal derivation (`IC-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(ChainFormsCompositionRefusal::UnexpectedSingleUseWrapper { operation: ChainFormsOperationKind::DerivePrincipal, slot: ChainFormsAcceptanceSlot::SingleUseCustody })`.
//! - `BRANCH-ACCEPT-IDENTITY-LAYOUT-OR-WIDTH-CONFLICT`:
//!   Condition: `payload.input_forms` selects `DerivePrincipal(identity_inputs)` with `FoldDeclarationOnly`, and `identity_inputs.word_layout() != params.plan_params.expected_word_layout` (`EvmWords256` vs `PqWords512` `BS33`) or `identity_inputs.identity_form().output_principal_form() != params.plan_params.expected_principal_form` (`EvmBytes20` `20` B vs `ProtocolBytes64` `64` B `LC04`, refusing truncated `20`-byte EVM principal derivation on `Chain_PQ` and `64`-byte native derivation on `Base`).
//!   Decision: checks `identity_inputs.word_layout()` against `params.plan_params.expected_word_layout` (`BS33`) and `identity_inputs.identity_form().output_principal_form()` against `params.plan_params.expected_principal_form` (`LC04`).
//!   Dependency: `ChainIdentityInputForms::word_layout`, `ChainIdentityInputForms::identity_form`, and `ChainIdentityFormDescriptor::output_principal_form` from [`crate::declaration`], plus `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(ChainFormsCompositionRefusal::WordLayoutConflict { slot: ChainFormsAcceptanceSlot::IdentityDerivation, expected_layout: params.plan_params.expected_word_layout, actual_layout: identity_inputs.word_layout() })` or `Err(ChainFormsCompositionRefusal::PrincipalWidthConflict { slot: ChainFormsAcceptanceSlot::IdentityDerivation, expected_principal_form: params.plan_params.expected_principal_form, actual_principal_form: identity_inputs.identity_form().output_principal_form() })`.
//! - `BRANCH-ACCEPT-IDENTITY-ANCHOR-OR-DID-REFUSAL`:
//!   Condition: `DerivePrincipal` matches `params.plan_params` word layout and principal width, and either (on `ChainIdentityInputForms::EvmBytes20`) `handshake_commitment_form == HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner` or (`params.plan_params.release_compatibility_form == ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly` and `handshake_commitment_form == HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake`), the carried `PqKeyCommitmentFormDescriptor` differs from `identity_form.required_pq_anchor_form()` (`PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`, refusing `RotationGuardedMlDsa87` on genesis principal derivation), or `!identity_form.admits_did_anchor_form(did_anchor_form)`.
//!   Decision: enforces release-admitted handshake key-commitment forms on `EvmBytes20` (refusing chain/ingest `AnySchemeSigner` and refusing `LaunchStageHandshake` under `PostQuantumOnly`), mandatory initial `ML-DSA-87` post-quantum anchor commitment, and compatible `DidDocumentAnchorFormDescriptor` on account derivation (`IC-05`, `LC04`, `BS33`).
//!   Dependency: `ChainIdentityFormDescriptor::required_pq_anchor_form` and `ChainIdentityFormDescriptor::admits_did_anchor_form` from [`crate::declaration`]; `HandshakeKeyCommitmentFormDescriptor`, `PqKeyCommitmentFormDescriptor`, and `DidDocumentAnchorFormDescriptor` from [`protocol_products::key_commitment`]; and `ReleaseCompatibilitySetFormDescriptor` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(ChainFormsCompositionRefusal::InadmissibleHandshakeCommitmentForm { slot: ChainFormsAcceptanceSlot::HandshakeCommitment, release_form: params.plan_params.release_compatibility_form, handshake_form })`, `Err(ChainFormsCompositionRefusal::InadmissiblePqAnchorForm { slot: ChainFormsAcceptanceSlot::PostQuantumAnchor, expected_anchor_form, actual_anchor_form })`, or `Err(ChainFormsCompositionRefusal::UnsupportedDidAnchorForm { identity_form, did_anchor_form })`.
//! - `BRANCH-ACCEPT-IDENTITY-VALID`:
//!   Condition: `DerivePrincipal` carries `FoldDeclarationOnly`, matches `params.declaration.identifier` (`EvmBytes20` with a release-admitted `HandshakeKeyCommitmentFormDescriptor` on `Evm`; `PqBytes64Native` with zero classical handshake slot on `Pq`), satisfies `expected_word_layout` and `expected_principal_form`, binds `PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`, and carries an admitted `DidDocumentAnchorFormDescriptor`.
//!   Decision: computes the `DerivePrincipal` output form descriptor inheriting `identity_form.output_principal_form()` (`20` B `EvmBytes20` on `Evm`; `64` B `ProtocolBytes64` on `Pq`, `LC04`) and `expected_word_layout` (`BS33`).
//!   Dependency: `ChainIdentityFormDescriptor::output_principal_form`, `ChainIdentityFormDescriptor::required_pq_anchor_form`, `ChainIdentityFormDescriptor::admits_did_anchor_form`, and `ChainFormsOperationOutputForms::DerivedPrincipal` from [`crate::declaration`].
//!   Outcome: returns `Ok(ChainFormsOperationOutputForms::DerivedPrincipal { principal_form: identity_form.output_principal_form(), word_layout: params.plan_params.expected_word_layout })`.
//! - `BRANCH-ACCEPT-STATEMENT-UNEXPECTED-SINGLE-USE-WRAPPER`:
//!   Condition: `payload.input_forms` selects `EncodeStatementTranscript` and `payload.single_use_inspection` is `ChainFormsSingleUseInspection::ReceiptWrapper(_)`.
//!   Decision: refuses unexpected single-use wrapper custody on public delivery or recipient PoP statement transcript encoding (`IC-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(ChainFormsCompositionRefusal::UnexpectedSingleUseWrapper { operation: ChainFormsOperationKind::EncodeStatementTranscript, slot: ChainFormsAcceptanceSlot::SingleUseCustody })`.
//! - `BRANCH-ACCEPT-DELIVERY-COLLABORATOR-PURPOSE-OR-TRANSCRIPT-REFUSAL`:
//!   Condition: `EncodeStatementTranscript` carries `ChainStatementInputForms::DeliveryStatement` with `FoldDeclarationOnly`, and `verifier_form != statement_form.verifier_form()`, `credential_form != statement_form.credential_form()`, `envelope_algebra != statement_form.envelope_algebra()`, `!verifier_form.admits_credential_form(credential_form)`, `!envelope_algebra.is_recipient_delivery_algebra()`, `!envelope_algebra.admits_credential_form(credential_form)`, `!statement_form.admits_purpose(purpose)` (including `DeliveryPurpose::Grant` when `!statement_form.identity_scope().admits_holder_assisted_grant()`), or `ChainDeliveryTranscriptFormDescriptor::resolve(params.declaration.identifier, statement_form)` returns `Err(source)`.
//!   Decision: verifies cross-slot `VerifierForm`, `CredentialForm`, `IdentityScope`, `EnvelopeAlgebraIdentifier`, and `DeliveryPurpose` coherence against `statement_form` and resolves `ChainDeliveryTranscriptFormDescriptor`, refusing standalone classical `ChainedSchnorr` forms on `Chain_PQ` (`IC-05`, `BS33`).
//!   Dependency: `ChainDeliveryTranscriptFormDescriptor::resolve` from [`crate::declaration`]; `IdentityScope::admits_holder_assisted_grant` and `CredentialForm` from [`protocol_products::credential_forms`]; `EnvelopeAlgebraIdentifier::is_recipient_delivery_algebra` and `EnvelopeAlgebraIdentifier::admits_credential_form` from [`protocol_products::envelope_and_pop_forms`]; and `DeliveryStatementFormDescriptor` and `VerifierForm::admits_credential_form` from [`protocol_products::delivery_statements`].
//!   Outcome: returns `Err(ChainFormsCompositionRefusal::IncompatibleDeliveryCollaborators { statement_form, verifier_form, credential_form, envelope_algebra })`, `Err(ChainFormsCompositionRefusal::DisallowedDeliveryPurpose { statement_form, identity_scope: statement_form.identity_scope(), purpose })`, or `Err(ChainFormsCompositionRefusal::DeliveryTranscriptResolutionFailed { chain_forms: params.declaration.identifier, statement_form, source })`.
//! - `BRANCH-ACCEPT-DELIVERY-SUITE-OR-RELEASE-REFUSAL`:
//!   Condition: `DeliveryStatement` passes collaborator, purpose, and transcript resolution (`delivery_transcript_form`), and `compatibility_statement_form != CompatibilityStatementFormDescriptor::from_capability_choice(statement_form.capability_choice())`, `!params.declaration.identifier.admits_compatibility_statement_form(compatibility_statement_form)`, or `!params.plan_params.release_compatibility_form.admits_statement_form(compatibility_statement_form)`.
//!   Decision: refuses mismatched `CompatibilityStatementFormDescriptor` bindings, chain-inadmissible compatibility statement forms, and `ClassicalPairingLaunch` statements under `PostQuantumOnly` releases (`IC-05`).
//!   Dependency: `ChainFormsIdentifier::admits_compatibility_statement_form` from [`crate::declaration`]; `DeliveryStatementFormDescriptor::capability_choice` from [`protocol_products::delivery_statements`]; and `CompatibilityStatementFormDescriptor::from_capability_choice` and `ReleaseCompatibilitySetFormDescriptor::admits_statement_form` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(ChainFormsCompositionRefusal::IncompatibleSuiteStatement { chain_forms: params.declaration.identifier, release_form: params.plan_params.release_compatibility_form, capability_choice: statement_form.capability_choice(), compatibility_statement_form })`.
//! - `BRANCH-ACCEPT-DELIVERY-WIDTH-LAYOUT-OR-INTERVAL-REFUSAL`:
//!   Condition: `DeliveryStatement` passes collaborator, purpose, transcript-resolution, and suite/release checks, and the carried `word_layout != params.plan_params.expected_word_layout` (`BS33`), any carried `PrincipalIdFormDescriptor` differs from `params.plan_params.expected_principal_form` (`20` B `EvmBytes20` vs `64` B `ProtocolBytes64` `LC04`), any carried `EntitlementIdFormDescriptor` differs from `params.plan_params.expected_entitlement_form` (`32` B `EvmUint256` vs `64` B `ProtocolBytes64` `LC04`), or `(purpose, old_interval_form, new_interval_form)` violates `DeliveryPurpose::records_genesis_new_interval` (`Mint` requiring `(GenesisZero, GenesisZero)`, `Grant` requiring `new_interval_form == GenesisZero`, and `Resale` or `Replacement` requiring `new_interval_form == PostGenesisPositive`).
//!   Decision: compares the carried `word_layout` directly against `params.plan_params.expected_word_layout` (`BS33`), carried principal and entitlement form descriptors against `params.plan_params` (`20`/`32`-byte versus `64`/`64`-byte addressing widths, `LC04`), and genesis versus post-genesis interval transitions (`IC-05`).
//!   Dependency: `ChainWordLayout` from [`crate::declaration`]; `PrincipalIdFormDescriptor`, `EntitlementIdFormDescriptor`, and `IntervalIndexFormDescriptor` from [`protocol_products::deployment_identity`]; and `DeliveryPurpose::records_genesis_new_interval` from [`protocol_products::delivery_statements`].
//!   Outcome: returns `Err(ChainFormsCompositionRefusal::WordLayoutConflict { slot: ChainFormsAcceptanceSlot::WordLayout, expected_layout: params.plan_params.expected_word_layout, actual_layout: word_layout })`, `Err(ChainFormsCompositionRefusal::PrincipalWidthConflict { slot: ChainFormsAcceptanceSlot::PrincipalAddress, .. })`, `Err(ChainFormsCompositionRefusal::EntitlementWidthConflict { slot: ChainFormsAcceptanceSlot::EntitlementToken, .. })`, or `Err(ChainFormsCompositionRefusal::InvalidIntervalTransition { purpose, old_interval_form, new_interval_form })`.
//! - `BRANCH-ACCEPT-DELIVERY-ROOT-ANCHOR-TIER-OR-EXPECTATION-REFUSAL`:
//!   Condition: `DeliveryStatement` passes width, layout, and interval checks, and `asset_root_form.role() != MerkleObjectRole::Plaintext`, `(params.declaration.identifier == ChainFormsIdentifier::Pq && asset_root_form.scheme_id() == Some(CommitmentSchemeId::Blake3Bao1k))`, `recipient_pq_anchor_form != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`, `!settlement_tier.satisfies_minimum(params.plan_params.expected_settlement_tier_floor)`, or any required `HashCardFormExpectation`, `ContentTermsFormExpectation`, or `PaymentAssetFormExpectation` on `params.plan_params` (including `DeploymentHashCardFormDescriptor::admits_disclosure_mode` and `admits_content_terms_form`) fails.
//!   Decision: enforces Option C1 plaintext-root role and `512`-bit `CtMerkle512_4kV1`-only commitments on `Chain_PQ`, mandatory `InitialMlDsa87Anchor` recipient commitment, stage minimum settlement-tier floor (`expected_settlement_tier_floor`), and declared stage plan expectations (`IC-05`, `BS33`).
//!   Dependency: `MerkleRootForm::role`, `MerkleRootForm::scheme_id`, `MerkleRootForm::disclosure_mode`, `MerkleObjectRole`, and `CommitmentSchemeId` from [`protocol_products::merkle_commitment`]; `PqKeyCommitmentFormDescriptor` from [`protocol_products::key_commitment`]; `SettlementTierIdentifier::satisfies_minimum` from [`protocol_products::deployment_identity`]; and `DeploymentHashCardFormDescriptor::admits_disclosure_mode` and `DeploymentHashCardFormDescriptor::admits_content_terms_form` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(ChainFormsCompositionRefusal::InadmissibleAssetRootForm { .. })`, `Err(ChainFormsCompositionRefusal::InadmissiblePqAnchorForm { .. })`, `Err(ChainFormsCompositionRefusal::InsufficientSettlementTier { attempted_tier: settlement_tier, required_floor: params.plan_params.expected_settlement_tier_floor })`, or `Err(ChainFormsCompositionRefusal::PlanExpectationViolated { .. })`.
//! - `BRANCH-ACCEPT-DELIVERY-STATEMENT-VALID`:
//!   Condition: `EncodeStatementTranscript` carries `ChainStatementInputForms::DeliveryStatement` with `FoldDeclarationOnly`, and delivery collaborator/purpose coherence, `ChainDeliveryTranscriptFormDescriptor::resolve`, suite/release admission, word layout (`BS33`), principal/entitlement widths (`LC04`), interval transitions, Option C1 `MerkleRootForm`, `InitialMlDsa87Anchor`, settlement-tier floor, and plan-parameter expectations all succeed.
//!   Decision: computes `ChainStatementTranscriptFormDescriptor::Delivery(delivery_transcript_form)` inheriting `DeliveryStatementVersion`, algebra, and `shared_t3_context_digest` presence from `statement_form` and `ChainWordLayout` / `PrincipalIdFormDescriptor` / `EntitlementIdFormDescriptor` from `params.declaration.identifier` (`IC-05`, `LC04`, `BS33`).
//!   Dependency: `ChainDeliveryTranscriptFormDescriptor::resolve`, `ChainStatementTranscriptFormDescriptor::Delivery`, and `ChainFormsOperationOutputForms::StatementTranscript` from [`crate::declaration`].
//!   Outcome: returns `Ok(ChainFormsOperationOutputForms::StatementTranscript(ChainStatementTranscriptFormDescriptor::Delivery(delivery_transcript_form)))`.
//! - `BRANCH-ACCEPT-POP-RESOLUTION-SUITE-WIDTH-OR-ANCHOR-REFUSAL`:
//!   Condition: `EncodeStatementTranscript` carries `ChainStatementInputForms::RecipientPopRegistration` with `FoldDeclarationOnly`, and `ChainPopTranscriptFormDescriptor::resolve(params.declaration.identifier, pop_form)` returns `Err(source)` (refusing off-chain `Q17g` pairwise PoPs on both chains and standalone classical `Schnorr` PoPs on `Chain_PQ`), suite/release admission over `pop_form.envelope_algebra().capability_choice()` fails, `word_layout != params.plan_params.expected_word_layout` (`BS33`), `principal_form != params.plan_params.expected_principal_form` (`LC04`), or `pq_anchor_form != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`.
//!   Decision: enforces on-chain recipient-only PoP eligibility, compatibility-suite and release admission, carried `256`-bit versus `512`-bit `word_layout` (`BS33`), carried `20` B versus `64` B `principal_form` (`LC04`), and mandatory `InitialMlDsa87Anchor` commitment (`IC-05`).
//!   Dependency: `ChainPopTranscriptFormDescriptor::resolve`, `ChainFormsIdentifier::admits_compatibility_statement_form`, and `ChainWordLayout` from [`crate::declaration`]; `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`]; `PopStatementFormDescriptor::envelope_algebra` and `EnvelopeAlgebraIdentifier::capability_choice` from [`protocol_products::envelope_and_pop_forms`]; `CompatibilityStatementFormDescriptor::from_capability_choice` and `ReleaseCompatibilitySetFormDescriptor::admits_statement_form` from [`protocol_products::compatibility_suite`]; and `PqKeyCommitmentFormDescriptor` from [`protocol_products::key_commitment`].
//!   Outcome: returns `Err(ChainFormsCompositionRefusal::PopTranscriptResolutionFailed { chain_forms: params.declaration.identifier, pop_form, source })`, `Err(ChainFormsCompositionRefusal::IncompatibleSuiteStatement { .. })`, `Err(ChainFormsCompositionRefusal::WordLayoutConflict { slot: ChainFormsAcceptanceSlot::WordLayout, .. })`, `Err(ChainFormsCompositionRefusal::PrincipalWidthConflict { slot: ChainFormsAcceptanceSlot::PrincipalAddress, .. })`, or `Err(ChainFormsCompositionRefusal::InadmissiblePqAnchorForm { slot: ChainFormsAcceptanceSlot::PostQuantumAnchor, .. })`.
//! - `BRANCH-ACCEPT-POP-STATEMENT-VALID`:
//!   Condition: `EncodeStatementTranscript` carries `ChainStatementInputForms::RecipientPopRegistration` with `FoldDeclarationOnly`, `ChainPopTranscriptFormDescriptor::resolve` succeeds, compatibility-suite and release admission hold, `principal_form` matches `expected_principal_form` (`LC04`), `word_layout` matches `expected_word_layout` (`BS33`), and `pq_anchor_form` equals `PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`.
//!   Decision: computes `ChainStatementTranscriptFormDescriptor::RecipientPop(pop_transcript_form)` inheriting recipient PoP algebra from `pop_form` and `ChainWordLayout` / `PrincipalIdFormDescriptor` from `params.declaration.identifier` (`IC-05`, `LC04`, `BS33`).
//!   Dependency: `ChainPopTranscriptFormDescriptor::resolve` and `ChainStatementTranscriptFormDescriptor::RecipientPop` from [`crate::declaration`].
//!   Outcome: returns `Ok(ChainFormsOperationOutputForms)` for `EncodeStatementTranscript` carrying `ChainStatementTranscriptFormDescriptor::RecipientPop(pop_transcript_form)`.
//! - `BRANCH-ACCEPT-UNSIGNED-INTENT-NAMESPACE-LAYOUT-OR-WIDTH-REFUSAL`:
//!   Condition: `payload.input_forms` selects `EncodeUnsignedIntentTranscript`, and `caip2_namespace != params.plan_params.expected_caip2_namespace` (`Eip155` vs `ChainPq`), `word_layout != params.plan_params.expected_word_layout` (`EvmWords256` `256`-bit vs `PqWords512` `512`-bit `QRVM` `BS33`), or either `target_contract` or `acting_identity` `PrincipalIdFormDescriptor` differs from `params.plan_params.expected_principal_form` (`20` B `EvmBytes20` vs `64` B `ProtocolBytes64` `LC04`).
//!   Decision: refuses cross-namespace `CAIP-2` domains, mismatched `256`-bit versus `512`-bit word layouts (`BS33`), and truncated `20`-byte EVM principal forms on `Chain_PQ` or `64`-byte `Chain_PQ` principal forms on `Base` (`LC04`).
//!   Dependency: `ChainWordLayout` from [`crate::declaration`], `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`], and `Caip2ChainNamespace` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Err(ChainFormsCompositionRefusal::Caip2NamespaceConflict { expected_namespace: params.plan_params.expected_caip2_namespace, actual_namespace: caip2_namespace })`, `Err(ChainFormsCompositionRefusal::WordLayoutConflict { slot: ChainFormsAcceptanceSlot::WordLayout, .. })`, or `Err(ChainFormsCompositionRefusal::PrincipalWidthConflict { slot: ChainFormsAcceptanceSlot::PrincipalAddress, .. })`.
//! - `BRANCH-ACCEPT-UNSIGNED-INTENT-REPLAY-ALLOCATION-OR-EXPECTATION-REFUSAL`:
//!   Condition: `EncodeUnsignedIntentTranscript` matches namespace, word layout, and principal widths, and `replay_mode != ReplayKeyingModeIdentifier::IntentCounter`, `(action_kind == IntentActionKind::RegisterDeployment)` disagrees with `DeploymentAllocationSlotExpectation::SingleUseAllocation(DeploymentIdFormDescriptor::CanonicalBytes64)` (or any non-`RegisterDeployment` action carries `SingleUseAllocation(_)` instead of `Absent`), or any required `HashCardFormExpectation`, `ContentTermsFormExpectation`, `PaymentAssetFormExpectation`, or `ClaimVoucherFormDescriptor` expectation on `params.plan_params` fails.
//!   Decision: enforces explicit `IntentCounter` replay keying, non-reusable single-use `deployment_id` allocation strictly on `RegisterDeployment`, and stage plan-parameter expectations (`IC-05`, `LC04`).
//!   Dependency: `DeploymentAllocationSlotExpectation` from [`crate::declaration`]; `DeploymentIdFormDescriptor::single_use_form_descriptor` from [`protocol_products::deployment_identity`]; `ReplayKeyingModeIdentifier` from [`protocol_products::key_commitment`]; and `IntentActionKind` and `ClaimVoucherFormDescriptor::principal_form` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Err(ChainFormsCompositionRefusal::InadmissibleReplayKeyingMode { expected_mode: ReplayKeyingModeIdentifier::IntentCounter, actual_mode: replay_mode })`, `Err(ChainFormsCompositionRefusal::InvalidDeploymentAllocationSlot { action_kind, allocation_slot })`, or `Err(ChainFormsCompositionRefusal::PlanExpectationViolated { .. })`.
//! - `BRANCH-ACCEPT-UNSIGNED-INTENT-SINGLE-USE-WRAPPER-REFUSAL`:
//!   Condition: `EncodeUnsignedIntentTranscript` passes descriptor checks with `payload.single_use_inspection == ChainFormsSingleUseInspection::ReceiptWrapper(single_use_form)`, and `single_use_form.payload_kind() == SingleUsePayloadKind::Secret`, `action_kind` is neither `RegisterDeployment` nor `ClaimEscrow`, or `single_use_form` disagrees with `PublicSingleUseMaterialKind::DeploymentId` (`VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES` = `65` B on `RegisterDeployment`) or `PublicSingleUseMaterialKind::ClaimVoucher` (`MIN_SINGLE_USE_BYTE_LENGTH..=MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES` on `Evm`; `MIN_SINGLE_USE_BYTE_LENGTH..=PQ_CLAIM_VOUCHER_ENCODED_BYTES` on `Pq` for `ClaimEscrow`).
//!   Decision: refuses secret-backed wrappers (`SecretMaterialKind` and `SecretCustodyClass`) on public chain slots, unexpected single-use wrappers on non-allocating and non-claim actions, and wrong public material kinds or out-of-range byte lengths (`IC-05`, `BS33`).
//!   Dependency: `SecretFormDescriptor::material_kind` and `SecretFormDescriptor::custody_class` from [`boundary_wrappers::secret_wrapper`]; `SingleUseFormDescriptor`, `SingleUsePayloadKind`, `SingleUseScope`, `PublicSingleUseMaterialKind`, and `MIN_SINGLE_USE_BYTE_LENGTH` from [`boundary_wrappers::single_use_wrapper`]; `VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES` from [`protocol_products::deployment_identity`]; and `MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES` and `PQ_CLAIM_VOUCHER_ENCODED_BYTES` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Err(ChainFormsCompositionRefusal::SecretMaterialOnPublicChainSlot { .. })`, `Err(ChainFormsCompositionRefusal::UnexpectedSingleUseWrapper { .. })`, or `Err(ChainFormsCompositionRefusal::InadmissibleSingleUsePublicForm { .. })`.
//! - `BRANCH-ACCEPT-UNSIGNED-INTENT-VALID`:
//!   Condition: `EncodeUnsignedIntentTranscript` matches `expected_caip2_namespace`, `expected_word_layout` (`BS33`), `expected_principal_form` (`LC04`), `ReplayKeyingModeIdentifier::IntentCounter`, action-matched `DeploymentAllocationSlotExpectation`, stage plan expectations, and `single_use_inspection`.
//!   Decision: computes `ChainIntentTranscriptFormDescriptor::for_chain_forms(params.declaration.identifier)` (`EvmEip712` with `32`-byte signing and `unsigned_txid` width on `Evm`; `PqMlDsa87` with `64`-byte signing and `unsigned_txid` width on `Pq`, `IC-05`, `LC04`, `BS33`).
//!   Dependency: `ChainIntentTranscriptFormDescriptor::for_chain_forms` from [`crate::declaration`].
//!   Outcome: returns `Ok(ChainFormsOperationOutputForms)` for `EncodeUnsignedIntentTranscript`.
//! - `BRANCH-ACCEPT-ASSEMBLE-INTENT-TRANSCRIPT-OR-SIGNER-REFUSAL`:
//!   Condition: `payload.input_forms` selects `AssembleSignedIntent`, and `intent_transcript_form != params.declaration.identifier.intent_transcript_form()`, `!params.declaration.identifier.admits_intent_signer_scheme(signer_scheme, action_kind)`, or `signer_commitment_form` violates the chain and action commitment rule (`Handshake(_)` refused on `Pq` and on `RotatePqKeyCommitment`; `Handshake(form)` failing `form.admits_scheme(signer_scheme)` or `PqAnchor(_)` paired with non-`MlDsa87` on `Evm`).
//!   Decision: enforces unsigned transcript descriptor agreement (`params.declaration.identifier.intent_transcript_form()`), `ML-DSA-87`-only post-quantum anchor rotation and `Chain_PQ` authority (`0` `Secp256k1` or non-`ML-DSA-87` rotation authority), and signer key-commitment form compatibility (`IC-05`, `LC04`, `BS33`).
//!   Dependency: `ChainFormsIdentifier::intent_transcript_form`, `ChainFormsIdentifier::admits_intent_signer_scheme`, `ChainIntentTranscriptFormDescriptor`, and `ChainIntentSignerCommitmentForm` from [`crate::declaration`]; `SignatureSchemeId::has_pq_rotation_and_migration_authority` and `HandshakeKeyCommitmentFormDescriptor::admits_scheme` from [`protocol_products::key_commitment`]; and `IntentActionKind` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Err(ChainFormsCompositionRefusal::IntentTranscriptFormDisagreement { expected_form: params.declaration.identifier.intent_transcript_form(), actual_form: intent_transcript_form })`, `Err(ChainFormsCompositionRefusal::UnauthorizedIntentSignerScheme { .. })`, or `Err(ChainFormsCompositionRefusal::IncompatibleSignerCommitmentForm { .. })`.
//! - `BRANCH-ACCEPT-ASSEMBLE-INTENT-SINGLE-USE-REFUSAL`:
//!   Condition: `AssembleSignedIntent` passes transcript and signer checks with `payload.single_use_inspection == ChainFormsSingleUseInspection::ReceiptWrapper(single_use_form)`, and `single_use_form.payload_kind() == SingleUsePayloadKind::Secret` or `single_use_form` is not `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::SignedIntent, declared_byte_length }` within `MIN_SINGLE_USE_BYTE_LENGTH..=MAX_EVM_SIGNED_INTENT_ENCODED_BYTES` (`1..=1_578_081` on `Evm`) or `MIN_SINGLE_USE_BYTE_LENGTH..=MAX_PQ_SIGNED_INTENT_ENCODED_BYTES` (`1..=1_578_049` on `Pq`).
//!   Decision: refuses secret-backed wrappers and malformed or out-of-range public `SignedIntent` single-use descriptors (`IC-05`, `BS33`).
//!   Dependency: `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`]; `SingleUseFormDescriptor`, `SingleUsePayloadKind`, `PublicSingleUseMaterialKind`, and `MIN_SINGLE_USE_BYTE_LENGTH` from [`boundary_wrappers::single_use_wrapper`]; and `MAX_EVM_SIGNED_INTENT_ENCODED_BYTES` and `MAX_PQ_SIGNED_INTENT_ENCODED_BYTES` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Err(ChainFormsCompositionRefusal::SecretMaterialOnPublicChainSlot { .. })` or `Err(ChainFormsCompositionRefusal::InadmissibleSingleUsePublicForm { .. })`.
//! - `BRANCH-ACCEPT-ASSEMBLE-INTENT-VALID`:
//!   Condition: `AssembleSignedIntent` satisfies unsigned transcript form, word layout (`BS33`), `CAIP-2` namespace, principal width (`LC04`), signer-scheme authority, signer key-commitment form, and `single_use_inspection`.
//!   Decision: computes `params.declaration.identifier.signed_intent_form()` (`SignedIntentFormDescriptor::EvmEip712` on `Evm`; `SignedIntentFormDescriptor::PqNativeMlDsa87` on `Pq`, `IC-05`, `LC04`, `BS33`).
//!   Dependency: `ChainFormsIdentifier::signed_intent_form` from [`crate::declaration`].
//!   Outcome: returns `Ok(ChainFormsOperationOutputForms)` for `AssembleSignedIntent`.
//! - `BRANCH-ACCEPT-EXTRACT-INTENT-FORM-OR-SINGLE-USE-REFUSAL`:
//!   Condition: `payload.input_forms` selects `ExtractSignedIntentTranscript`, and `signed_intent_form != params.declaration.identifier.signed_intent_form()` or `payload.single_use_inspection == ChainFormsSingleUseInspection::ReceiptWrapper(single_use_form)` fails secret-refusal or `PublicSingleUseMaterialKind::SignedIntent` byte-bound verification (`1..=MAX_EVM_SIGNED_INTENT_ENCODED_BYTES` on `Evm`; `1..=MAX_PQ_SIGNED_INTENT_ENCODED_BYTES` on `Pq`).
//!   Decision: refuses mismatched `SignedIntentFormDescriptor` descriptors (`params.declaration.identifier.signed_intent_form()`, `LC04`), secret-backed wrappers, and invalid `SignedIntent` single-use descriptors before non-consuming borrow decoding (`IC-05`, `BS33`).
//!   Dependency: `ChainFormsIdentifier::signed_intent_form` from [`crate::declaration`]; `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`]; `SingleUseFormDescriptor`, `SingleUsePayloadKind`, `PublicSingleUseMaterialKind`, and `MIN_SINGLE_USE_BYTE_LENGTH` from [`boundary_wrappers::single_use_wrapper`]; and `SignedIntentFormDescriptor`, `MAX_EVM_SIGNED_INTENT_ENCODED_BYTES`, and `MAX_PQ_SIGNED_INTENT_ENCODED_BYTES` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Err(ChainFormsCompositionRefusal::SignedIntentFormDisagreement { expected_form: params.declaration.identifier.signed_intent_form(), actual_form: signed_intent_form })`, `Err(ChainFormsCompositionRefusal::SecretMaterialOnPublicChainSlot { .. })`, or `Err(ChainFormsCompositionRefusal::InadmissibleSingleUsePublicForm { .. })`.
//! - `BRANCH-ACCEPT-EXTRACT-INTENT-VALID`:
//!   Condition: `ExtractSignedIntentTranscript` carries `signed_intent_form == params.declaration.identifier.signed_intent_form()` matching `expected_caip2_namespace` and `expected_principal_form` (`LC04`) and a valid `FoldDeclarationOnly` or `PublicSingleUseMaterialKind::SignedIntent` `ReceiptWrapper` descriptor.
//!   Decision: computes `ChainIntentTranscriptFormDescriptor::for_chain_forms(params.declaration.identifier)` (`EvmEip712` on `Evm`; `PqMlDsa87` on `Pq`, `IC-05`, `LC04`, `BS33`) without consuming the borrowed single-use wrapper.
//!   Dependency: `ChainIntentTranscriptFormDescriptor::for_chain_forms` from [`crate::declaration`].
//!   Outcome: returns `Ok(ChainFormsOperationOutputForms)` for `ExtractSignedIntentTranscript`.
//!
//! Branches (`mock_accept_chain_forms`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-TEST-SUPPORT-MOCK-ACCEPT-CHAIN-FORMS`:
//!   Condition: `mock_accept_chain_forms(_deps, params, payload)` is invoked under `#[cfg(any(test, feature = "test-support"))]` through `AcceptChainFormsFn`.
//!   Decision: projects valid default `ChainFormsOperationOutputForms` matching `(params.declaration.identifier, payload.input_forms)` via `#[cfg(any(test, feature = "test-support"))]` output-form builders with zero extra parameters or hidden call-recording state.
//!   Dependency: `ChainFormsIdentifier` projections and `#[cfg(any(test, feature = "test-support"))]` builders from [`crate::declaration`].
//!   Outcome: returns `Ok(ChainFormsOperationOutputForms)`.
//!
//! Branches (canonical closed-set ordering across `ChainFormsAcceptanceDomain`, `ChainFormsAcceptanceSlot`, and `ChainFormsSingleUseInspection`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: `ChainFormsAcceptanceDomain::ALL` and `ChainFormsAcceptanceSlot::ALL` are inspected across adjacent pairs and `BTreeSet` insertion, and `ChainFormsSingleUseInspection` values (`FoldDeclarationOnly` and `ReceiptWrapper(SingleUseFormDescriptor)`) are compared across distinct variants in declared order and across two `ReceiptWrapper` values differing in their carried `SingleUseFormDescriptor` field.
//!   Decision: derived `Ord` ranks parameterless `ChainFormsAcceptanceDomain` and `ChainFormsAcceptanceSlot` in strictly ascending `ALL` and `wire_code` order (`1_u8..=N`) and orders `ChainFormsSingleUseInspection` by variant in declared (`mode_wire_code`) order (`FoldDeclarationOnly` before `ReceiptWrapper(_)`) and then by its carried `SingleUseFormDescriptor` field.
//!   Dependency: `Ord::cmp`, `ChainFormsAcceptanceDomain::wire_code`, `ChainFormsAcceptanceSlot::wire_code`, and `ChainFormsSingleUseInspection::mode_wire_code`.
//!   Outcome: `ChainFormsAcceptanceDomain::ALL` and `ChainFormsAcceptanceSlot::ALL` are strictly ascending under `Ord` with strictly ascending `wire_code` and `BTreeSet` iteration reproducing `ALL`, and `ChainFormsSingleUseInspection` orders `FoldDeclarationOnly` strictly below `ReceiptWrapper(_)` with strictly ascending `mode_wire_code` across variants and orders two `ReceiptWrapper` values differing in their carried `SingleUseFormDescriptor` field by that field.

mod checks;
mod checks_intents;
mod error_fmt;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_identity;
#[cfg(test)]
mod test_intents;
#[cfg(test)]
mod test_pop_statements;
#[cfg(test)]
mod test_signed_intents;
#[cfg(test)]
mod test_statement_expectations;
#[cfg(test)]
mod test_statements;

use crate::declaration::{
    ChainFormsOperationInputForms, ChainFormsOperationKind, ChainStatementInputForms,
};

use self::checks::{
    accept_delivery_statement, accept_derive_principal, accept_recipient_pop_statement,
};
use self::checks_intents::{
    accept_assemble_signed_intent, accept_extract_signed_intent, accept_unsigned_intent,
};
pub use self::interface::{
    AcceptChainFormsFn, ChainFormsAcceptanceDeps, ChainFormsAcceptanceDomain,
    ChainFormsAcceptanceDomainAdmissionReturn, ChainFormsAcceptanceParams,
    ChainFormsAcceptancePayload, ChainFormsAcceptanceReturn, ChainFormsAcceptanceSlot,
    ChainFormsAcceptanceSlotAdmissionReturn, ChainFormsCompositionRefusal,
    ChainFormsSingleUseInspection,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ChainFormsAcceptanceDepsOverrides, ChainFormsAcceptanceParamsOverrides,
    ChainFormsAcceptancePayloadOverrides, build_chain_forms_acceptance_deps,
    build_chain_forms_acceptance_params, build_chain_forms_acceptance_payload,
    mock_accept_chain_forms,
};

/// Evaluates `chain-forms-port` pre-run DAG-fold and pre-decode on-receipt word-layout (`BS33`), identity/entitlement width (`LC04`), and cross-slot form acceptance (`IC-05`) without reading runtime payload bytes.
///
/// # Examples
///
/// ```
/// // Covers: IC-05, LC04, BS33, BRANCH-ACCEPT-UNSIGNED-INTENT-VALID, BRANCH-ACCEPT-SELECTED-MEMBER-DISAGREEMENT
/// // Contract: accept_chain_forms computes PqMlDsa87 unsigned intent output forms on Chain_PQ and refuses cross-member Evm declaration versus Pq stage plan parameters.
/// // Arrange: PQ_CHAIN_FORMS_DECLARATION, EVM_CHAIN_FORMS_DECLARATION, Chain_PQ ChainFormsPlanParams, and a valid Chain_PQ Lock unsigned intent slot bundle.
/// // Act: invoke accept_chain_forms with matching Chain_PQ params and with mismatched Evm declaration + Chain_PQ plan params.
/// // Assert: matching Chain_PQ call returns UnsignedIntentTranscript(PqMlDsa87) while mismatched member wiring returns Err(SelectedMemberDisagreement).
/// use chain_forms_port::acceptance::{
///     ChainFormsAcceptanceDeps, ChainFormsAcceptanceParams, ChainFormsAcceptancePayload,
///     ChainFormsCompositionRefusal, ChainFormsSingleUseInspection, accept_chain_forms,
/// };
/// use chain_forms_port::declaration::{
///     ChainFormsIdentifier, ChainFormsOperationInputForms, ChainFormsOperationOutputForms,
///     ChainFormsPlanConstructorParams, ChainFormsPlanParams,
///     ChainIntentTranscriptFormDescriptor, ChainUnsignedIntentInputForms, ChainWordLayout,
///     ContentTermsFormExpectation, DeploymentAllocationSlotExpectation,
///     EVM_CHAIN_FORMS_DECLARATION, HashCardFormExpectation, PQ_CHAIN_FORMS_DECLARATION,
///     PaymentAssetFormExpectation,
/// };
/// use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
/// use protocol_products::deployment_identity::{
///     PrincipalIdFormDescriptor, SettlementTierIdentifier,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainNamespace, ClaimVoucherFormDescriptor, IntentActionKind,
/// };
/// use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
///
/// // Arrange
/// let deps = ChainFormsAcceptanceDeps;
/// let pq_plan = ChainFormsPlanParams::for_identifier(ChainFormsPlanConstructorParams {
///     identifier: ChainFormsIdentifier::Pq,
///     release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///     expected_settlement_tier_floor: SettlementTierIdentifier::Soft,
///     expected_hash_card_form: HashCardFormExpectation::Unconstrained,
///     expected_content_terms_form: ContentTermsFormExpectation::Unconstrained,
///     expected_payment_asset_form: PaymentAssetFormExpectation::Unconstrained,
/// });
/// let payload = ChainFormsAcceptancePayload {
///     input_forms: ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(
///         ChainUnsignedIntentInputForms {
///             caip2_namespace: Caip2ChainNamespace::ChainPq,
///             word_layout: ChainWordLayout::PqWords512,
///             target_contract_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///             acting_identity_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///             action_kind: IntentActionKind::Lock,
///             replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
///             allocation_slot: DeploymentAllocationSlotExpectation::Absent,
///             hash_card_form: HashCardFormExpectation::Unconstrained,
///             content_terms_form: ContentTermsFormExpectation::Unconstrained,
///             payment_asset_form: PaymentAssetFormExpectation::Unconstrained,
///             claim_voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
///         },
///     ),
///     single_use_inspection: ChainFormsSingleUseInspection::FoldDeclarationOnly,
/// };
///
/// // Act
/// let accepted = accept_chain_forms(
///     &deps,
///     ChainFormsAcceptanceParams {
///         declaration: PQ_CHAIN_FORMS_DECLARATION,
///         plan_params: pq_plan,
///     },
///     payload,
/// )?;
/// let cross_member = accept_chain_forms(
///     &deps,
///     ChainFormsAcceptanceParams {
///         declaration: EVM_CHAIN_FORMS_DECLARATION,
///         plan_params: pq_plan,
///     },
///     payload,
/// );
///
/// // Assert
/// assert_eq!(
///     accepted,
///     ChainFormsOperationOutputForms::UnsignedIntentTranscript(
///         ChainIntentTranscriptFormDescriptor::PqMlDsa87,
///     )
/// );
/// assert_eq!(
///     cross_member,
///     Err(ChainFormsCompositionRefusal::SelectedMemberDisagreement {
///         declared_member: ChainFormsIdentifier::Evm,
///         expected_member: ChainFormsIdentifier::Pq,
///     })
/// );
/// # Ok::<(), ChainFormsCompositionRefusal>(())
/// ```
pub fn accept_chain_forms(
    _deps: &ChainFormsAcceptanceDeps,
    params: ChainFormsAcceptanceParams,
    payload: ChainFormsAcceptancePayload,
) -> ChainFormsAcceptanceReturn {
    params.declaration.validate().map_err(|source| {
        ChainFormsCompositionRefusal::InvalidDeclaration {
            slot: ChainFormsAcceptanceSlot::MemberDeclaration,
            source,
        }
    })?;
    params.plan_params.validate().map_err(|source| {
        ChainFormsCompositionRefusal::InvalidPlanParams {
            slot: ChainFormsAcceptanceSlot::StagePlanParams,
            source,
        }
    })?;
    let chain_forms = params.declaration.identifier;
    if chain_forms != params.plan_params.expected_chain_forms {
        return Err(ChainFormsCompositionRefusal::SelectedMemberDisagreement {
            declared_member: chain_forms,
            expected_member: params.plan_params.expected_chain_forms,
        });
    }
    match payload.input_forms {
        ChainFormsOperationInputForms::DerivePrincipal(identity_inputs) => accept_derive_principal(
            params.plan_params,
            identity_inputs,
            payload.single_use_inspection,
        ),
        ChainFormsOperationInputForms::EncodeStatementTranscript(statement_inputs) => {
            match payload.single_use_inspection {
                ChainFormsSingleUseInspection::ReceiptWrapper(_) => {
                    Err(ChainFormsCompositionRefusal::UnexpectedSingleUseWrapper {
                        operation: ChainFormsOperationKind::EncodeStatementTranscript,
                        slot: ChainFormsAcceptanceSlot::SingleUseCustody,
                    })
                }
                ChainFormsSingleUseInspection::FoldDeclarationOnly => match statement_inputs {
                    ChainStatementInputForms::DeliveryStatement(delivery) => {
                        accept_delivery_statement(chain_forms, params.plan_params, delivery)
                    }
                    ChainStatementInputForms::RecipientPopRegistration(pop) => {
                        accept_recipient_pop_statement(chain_forms, params.plan_params, pop)
                    }
                },
            }
        }
        ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(unsigned) => {
            accept_unsigned_intent(
                chain_forms,
                params.plan_params,
                unsigned,
                payload.single_use_inspection,
            )
        }
        ChainFormsOperationInputForms::AssembleSignedIntent(assemble) => {
            accept_assemble_signed_intent(
                chain_forms,
                params.plan_params,
                assemble,
                payload.single_use_inspection,
            )
        }
        ChainFormsOperationInputForms::ExtractSignedIntentTranscript(extract) => {
            accept_extract_signed_intent(
                chain_forms,
                params.plan_params,
                extract,
                payload.single_use_inspection,
            )
        }
    }
}
