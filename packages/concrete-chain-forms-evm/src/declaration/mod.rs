//! Static `EvmChainFormsDeclaration` (`ChainFormsIdentifier::Evm`, `256`-bit `EvmWords256`, `bytes20` principal addressing, and `CAIP-2` `eip155:<chain_id>` explicit-`IntentNonce` scoping with zero signature-concrete dependency) over [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`], and [`chain_forms_port::declaration`].
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! This concrete declaration folder binds the admitted zero-setting `EvmChainFormsSettings` from [`crate::settings`] to the canonical Stage-1 `Base` EVM member declaration (`EVM_CHAIN_FORMS_DECLARATION`) from [`chain_forms_port::declaration`] for pre-fold declaration-graph cycle verification, DAG fold admission, and receipt-conformance checks, carrying zero inner family selections (`ChainFormsInnerSelections::None`), zero signature-concrete or `entropy-port` dependency, zero operational settings, and zero vendor types.
//! It declares Stage-1 `Base` EVM addressing (`20`-byte `EvmBytes20` principals and `32`-byte `EvmUint256` entitlements from [`protocol_products::deployment_identity`]), `32`-byte big-endian `EvmWords256` canonical word alignment (`BS33`), `CT-MERKLE-512-4K-V1` and `BLAKE3`/`Bao` `64`-byte commitment-scheme admission from [`protocol_products::merkle_commitment`], and mandatory Day-1 `InitialMlDsa87Anchor` post-quantum anchors with `SignatureSchemeId::MlDsa87`-only `RotatePqKeyCommitment` rotation authority (`0` `Secp256k1` rotation or `Chain_PQ` migration authority, `X33`) alongside `8`-scheme `ERC-1271`/`EIP-712` device-registry signing (`LC-13`) from [`protocol_products::key_commitment`].
//! It further declares all `5` `AlgebraicCapabilityChoice` suites from [`protocol_products::credential_forms`], recipient-only `PopStatementFormDescriptor` admission refusing off-chain `Q17g` pairwise PoPs from [`protocol_products::envelope_and_pop_forms`], `ChainedSchnorr`, `UnchainedLnp22`, and `AlternativeDConjunctive` (carrying `64`-byte `shared_t3_context_digest`, `S32`) delivery transcripts from [`protocol_products::delivery_statements`], `CAIP-2` `eip155:<chain_id>` explicit-`IntentNonce` `EvmEip712` intents and `BaseDualSigned` vouchers from [`protocol_products::intent_and_voucher_forms`], `SuiteChainFormsIdentifier::Evm` compatibility suites from [`protocol_products::compatibility_suite`], secret-free `SecretWrapper::keyed_digest` transcript fingerprinting from [`boundary_wrappers::secret_wrapper`], and move-only `PublicUnscoped` `SingleUseWrapper` expectations (`DeploymentId`, `SignedIntent`, `ClaimVoucher`) from [`boundary_wrappers::single_use_wrapper`].
//!
//! Requirements:
//! - `CR-09`
//! - `LC-13`
//! - `BS33`
//! - `S32`
//! - `X33`
//!
//! Architectural surface and owned types (with zero production `Default` derives and zero shared prefix or suffix across every closed enum's variants):
//! - Static member declaration constant and strictly ascending accepted-form `const` tables (zero duplicates, matching derived `Ord` and upstream `ALL` order):
//!   - `EVM_CHAIN_FORMS_MEMBER_DECLARATION: ChainFormsDeclaration` — canonical Stage-1 `Base` EVM member declaration equal to `EVM_CHAIN_FORMS_DECLARATION` from [`chain_forms_port::declaration`] (`ChainFormsIdentifier::Evm`, `ChainWordLayout::EvmWords256`, `ChainIdentityFormDescriptor::EvmBytes20`, `Caip2ChainNamespace::Eip155`, `ChainIntentTranscriptFormDescriptor::EvmEip712`, `SignedIntentFormDescriptor::EvmEip712`, `ClaimVoucherFormDescriptor::BaseDualSigned`, `ChainFormsEffectPosture::PureStatelessTransform`, `ChainFormsCrashRepetition::PureDeterministicIdempotent`, `ChainFormsInnerSelections::None`, `can_raise_post_admission_refusal: true`, zero signature-concrete or `entropy-port` dependency).
//!   - `EVM_ADMITTED_CAPABILITY_CHOICES: [AlgebraicCapabilityChoice; 5]` (`ModuleLweCat5`, `Bls12_381`, `Bn254`, `DualModuleLweBls12_381`, `ModuleLweCat3` from [`protocol_products::credential_forms`]), `EVM_ADMITTED_COMPATIBILITY_STATEMENT_FORMS: [CompatibilityStatementFormDescriptor; 3]` (`PurePostQuantumLattice`, `HybridDualCombiner`, `ClassicalPairingLaunch` from [`protocol_products::compatibility_suite`]), and `EVM_ADMITTED_COMMITMENT_SCHEMES: [CommitmentSchemeId; 2]` (`CtMerkle512_4kV1`, `Blake3Bao1k` from [`protocol_products::merkle_commitment`]).
//!   - `EVM_ADMITTED_DELIVERY_TRANSCRIPT_FORMS: [ChainDeliveryTranscriptFormDescriptor; 3]` (`EvmChainedSchnorr`, `EvmUnchainedLnp22`, `EvmAlternativeDConjunctive`), `EVM_ADMITTED_POP_TRANSCRIPT_FORMS: [ChainPopTranscriptFormDescriptor; 3]` (`EvmClassicalSchnorr`, `EvmMlweT1ShortKey`, `EvmAlternativeDDual`), `EVM_ADMITTED_STATEMENT_TRANSCRIPT_FORMS: [ChainStatementTranscriptFormDescriptor; 6]` (the `3` EVM delivery forms followed by the `3` EVM PoP forms), and `EVM_ADMITTED_OPERATIONS: [ChainFormsOperationKind; 5]` from [`chain_forms_port::declaration`].
//!   - `EVM_ADMITTED_SINGLE_USE_MATERIAL_KINDS: [PublicSingleUseMaterialKind; 3]` (`DeploymentId`, `SignedIntent`, `ClaimVoucher` from [`boundary_wrappers::single_use_wrapper`], declaring the move-only public single-use products crossing `IChainFormsPort` slots and recovered on pre-effect or value refusals).
//!   - `EVM_ADMITTED_DEVICE_REGISTRY_SIGNER_SCHEMES: [SignatureSchemeId; 8]` (all `8` `SignatureSchemeId` variants from [`protocol_products::key_commitment`] for non-rotation `Base` `ERC-1271`/`EIP-712` intents per `LC-13`) and `EVM_PQ_ROTATION_AUTHORITY_SCHEMES: [SignatureSchemeId; 1]` (`[SignatureSchemeId::MlDsa87]`, enforcing `0` `Secp256k1` or non-`ML-DSA-87` post-quantum rotation and `Chain_PQ` migration authority per `X33`).
//! - Closed Stage-1 `Base` EVM classification enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` order and exhaustive total `const fn name(self) -> &'static str` with distinct lowercase snake-case spellings:
//!   - `EvmDeliveryTranscriptFamily`: `ChainedSchnorr`, `UnchainedLnp22`, `AlternativeDConjunctive` (`ALL` of length `3`; spellings `"chained_schnorr"`, `"unchained_lnp22"`, `"alternative_d_conjunctive"`), narrowing `ChainDeliveryTranscriptFormDescriptor` strictly to Stage-1 `Base` EVM delivery transcripts (making `Pq*` variants unrepresentable) with total projections `const fn to_port_descriptor(self) -> ChainDeliveryTranscriptFormDescriptor` and `const fn carries_shared_t3_context_digest(self) -> bool` (`true` solely for `AlternativeDConjunctive`, `S32`).
//!   - `EvmPopTranscriptFamily`: `ClassicalSchnorr`, `MlweT1ShortKey`, `AlternativeDDual` (`ALL` of length `3`; spellings `"classical_schnorr"`, `"mlwe_t1_short_key"`, `"alternative_d_dual"`), narrowing `ChainPopTranscriptFormDescriptor` strictly to Stage-1 `Base` EVM recipient PoPs (making `Pq*` and off-chain `Q17g` pairwise PoPs unrepresentable) with total projection `const fn to_port_descriptor(self) -> ChainPopTranscriptFormDescriptor`.
//!   - `EvmIntentSignerAuthorityClass`: `DeviceRegistryAccount`, `PostQuantumRotationAnchor` (`ALL` of length `2`; spellings `"device_registry_account"`, `"post_quantum_rotation_anchor"`), distinguishing `8`-scheme Stage-1 `Base` `ERC-1271`/`EIP-712` device-registry signing (`LC-13`) from `SignatureSchemeId::MlDsa87`-only `RotatePqKeyCommitment` authority (`X33`).
//!   - `EvmChainFormsDeclarationRefusalKind`: `MemberMismatch`, `PlanParamsMemberMismatch`, `DisallowedDeliveryPurpose`, `PairwisePopRefusal`, `SignerAuthorityRefusal`, `PortDeclarationFailure` (`ALL` of length `6`; spellings `"member_mismatch"`, `"plan_params_member_mismatch"`, `"disallowed_delivery_purpose"`, `"pairwise_pop_refusal"`, `"signer_authority_refusal"`, `"port_declaration_failure"`), classifying pre-fold declaration refusals for structured `tracing` events without relying on `Debug` or `Display` text.
//!   - Closed pre-fold plan-check sum `EvmStagePlanCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `GraphDiscoveryOnly`, `StagePlan(ChainFormsPlanParams)` — replacing `Option<ChainFormsPlanParams>` with a closed sum so declaration-graph cycle discovery and stage plan validation are explicit variants.
//! - Owned admitted static member declaration `EvmChainFormsDeclaration` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) with private `settings: EvmChainFormsSettings` from [`crate::settings`] and private `port_declaration: ChainFormsDeclaration` (`EVM_CHAIN_FORMS_DECLARATION`) from [`chain_forms_port::declaration`], holding zero operational knobs, zero hidden defaults, zero inner family or signature-concrete handles, and zero vendor types:
//!   - Infallible constructor `EvmChainFormsDeclaration::new(params: EvmChainFormsDeclarationConstructorParams) -> Self` taking `EvmChainFormsDeclarationConstructorParams { pub settings: EvmChainFormsSettings }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), constructing the Stage-1 `Base` EVM declaration with zero runtime checks, `unwrap`, `expect`, or `panic!` because `EvmChainFormsSettings` fixes `ChainFormsIdentifier::Evm` and `ChainWordLayout::EvmWords256` by construction.
//!   - Pure static projections for identity and addressing: `settings`, `port_declaration`, `member_identifier` (`ChainFormsIdentifier::Evm`), `suite_chain_forms` (`SuiteChainFormsIdentifier::Evm`), `word_layout` (`ChainWordLayout::EvmWords256`, `EVM_WORD_BYTES = 32`, `EVM_TRANSCRIPT_DIGEST_BYTES = 32`, `BS33`), `identity_form` (`ChainIdentityFormDescriptor::EvmBytes20`), `principal_form` (`PrincipalIdFormDescriptor::EvmBytes20`, `20` B), and `entitlement_form` (`EntitlementIdFormDescriptor::EvmUint256`, `32` B).
//!   - Pure static projections for intents, vouchers, and anchors: `caip2_namespace` (`Caip2ChainNamespace::Eip155`), `intent_transcript_form` (`ChainIntentTranscriptFormDescriptor::EvmEip712`, `EIP712_HASH_BYTES = 32`), `signed_intent_form` (`SignedIntentFormDescriptor::EvmEip712`), `claim_voucher_form` (`ClaimVoucherFormDescriptor::BaseDualSigned`), `required_pq_anchor_form` (`PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`, `X33`), `required_replay_keying_mode` (`ReplayKeyingModeIdentifier::IntentCounter`, `X33`), and `requires_handshake_key_commitment_slot` (`true`).
//!   - Pure static projections for execution posture and admitted-form slices: `effect_posture` (`ChainFormsEffectPosture::PureStatelessTransform`, `performs_irreversible_effect == false`), `crash_repetition` (`ChainFormsCrashRepetition::PureDeterministicIdempotent`), `inner_selections` (`ChainFormsInnerSelections::None`), `can_raise_post_admission_refusal` (`true`), `requires_secret_free_keyed_digest` (`true`, over `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`]), and static slice accessors (`admitted_delivery_transcript_families`, `admitted_pop_transcript_families`, `admitted_capability_choices`, `admitted_compatibility_statement_forms`, `admitted_commitment_schemes`, `admitted_single_use_material_kinds`, `admitted_operations`).
//!   - Closed-set predicates: `admits_capability_choice`, `admits_compatibility_statement_form`, `admits_commitment_scheme`, `admits_did_anchor_form`, `admits_handshake_key_commitment_form`, `admits_single_use_form` (admitting non-zero-length `SingleUseFormDescriptor::PublicUnscoped` for `DeploymentId`, `SignedIntent`, and `ClaimVoucher` and refusing secret-backed or unrelated public single-use forms from [`boundary_wrappers::single_use_wrapper`]), `intent_signer_authority_class`, and `admits_intent_signer_scheme`.
//!   - Infallible stage plan builder: `plan_params_for_stage(&self, params: EvmStagePlanParams) -> ChainFormsPlanParams` over `EvmStagePlanParams { pub release_compatibility_form: ReleaseCompatibilitySetFormDescriptor, pub expected_settlement_tier_floor: SettlementTierIdentifier, pub expected_hash_card_form: HashCardFormExpectation, pub expected_content_terms_form: ContentTermsFormExpectation, pub expected_payment_asset_form: PaymentAssetFormExpectation }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - Fallible form and signer-authority resolvers taking single typed params structs (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) and returning named two-arm `Result` aliases:
//!     - `resolve_delivery_transcript_family(&self, params: EvmDeliveryTranscriptResolveParams) -> EvmDeliveryTranscriptResolveReturn` (`EvmDeliveryTranscriptResolveParams { pub statement_form: DeliveryStatementFormDescriptor, pub purpose: DeliveryPurpose }`, `Result<EvmDeliveryTranscriptFamily, EvmChainFormsDeclarationError>`).
//!     - `resolve_pop_transcript_family(&self, params: EvmPopTranscriptResolveParams) -> EvmPopTranscriptResolveReturn` (`EvmPopTranscriptResolveParams { pub pop_form: PopStatementFormDescriptor }`, `Result<EvmPopTranscriptFamily, EvmChainFormsDeclarationError>`).
//!     - `admit_intent_signer_scheme(&self, params: EvmIntentSignerCheckParams) -> EvmIntentSignerAdmissionReturn` (`EvmIntentSignerCheckParams { pub scheme_id: SignatureSchemeId, pub action_kind: IntentActionKind }`, `Result<EvmIntentSignerAuthorityClass, EvmChainFormsDeclarationError>`).
//! - Distinct pre-fold declaration refusal `EvmChainFormsDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc` handles, zero raw secret bytes, and zero dependency on `chain-forms-port/error` because pre-fold declaration refusals are separate from runtime family errors):
//!   - `NonEvmMemberRequested { actual: ChainFormsIdentifier }`, `NonEvmPlanParams { actual: ChainFormsIdentifier }`, `PurposeDisallowedForStatementForm { statement_form: DeliveryStatementFormDescriptor, purpose: DeliveryPurpose }`, `PairwisePopDisallowedOnChain { pop_form: PopStatementFormDescriptor }`, `IntentSignerSchemeRefused { scheme_id: SignatureSchemeId, action_kind: IntentActionKind }`, and `PortDeclaration(ChainFormsDeclarationError)` (surfacing upstream `ChainFormsDeclarationError` intact via `std::error::Error::source`).
//!   - Accessors `const fn kind(&self) -> EvmChainFormsDeclarationRefusalKind` and `const fn expected_member(&self) -> ChainFormsIdentifier` (`ChainFormsIdentifier::Evm`, making a non-`Evm` expected identifier unrepresentable).
//! - Trusted standalone four-slot pre-fold declaration entrypoint:
//!   - `EvmChainFormsDeclarationDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) — fieldless dependency struct supplying the four-slot `deps` slot while holding zero collaborators because static Stage-1 `Base` EVM chain-forms declaration invokes no port or inner family call.
//!   - `EvmChainFormsDeclarationParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) carrying `expected_member: ChainFormsIdentifier` and `stage_plan_check: EvmStagePlanCheck`.
//!   - `EvmChainFormsDeclarationPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) carrying admitted `settings: EvmChainFormsSettings` from [`crate::settings`].
//!   - Named two-arm return alias `EvmChainFormsDeclarationReturn = Result<EvmChainFormsDeclaration, EvmChainFormsDeclarationError>` and named function type `ResolveEvmChainFormsDeclarationFn = fn(&EvmChainFormsDeclarationDeps, EvmChainFormsDeclarationParams, EvmChainFormsDeclarationPayload) -> EvmChainFormsDeclarationReturn`.
//!   - Standalone function `resolve_evm_chain_forms_declaration(deps: &EvmChainFormsDeclarationDeps, params: EvmChainFormsDeclarationParams, payload: EvmChainFormsDeclarationPayload) -> EvmChainFormsDeclarationReturn`, emitting secret-free direct `tracing` span and outcome events naming `ChainFormsIdentifier::name`, `ChainWordLayout::name`, `Caip2ChainNamespace::name`, and `EvmChainFormsDeclarationRefusalKind::name`.
//! - Test-support surface behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `Option`-override builders for every owned struct (`EvmChainFormsDeclarationConstructorParamsOverrides` / `build_evm_chain_forms_declaration_constructor_params`, `build_evm_chain_forms_declaration`, `EvmDeliveryTranscriptResolveParamsOverrides` / `build_evm_delivery_transcript_resolve_params`, `EvmPopTranscriptResolveParamsOverrides` / `build_evm_pop_transcript_resolve_params`, `EvmIntentSignerCheckParamsOverrides` / `build_evm_intent_signer_check_params`, `EvmStagePlanParamsOverrides` / `build_evm_stage_plan_params`, `EvmChainFormsDeclarationDepsOverrides` / `build_evm_chain_forms_declaration_deps`, `EvmChainFormsDeclarationParamsOverrides` / `build_evm_chain_forms_declaration_params`, `EvmChainFormsDeclarationPayloadOverrides` / `build_evm_chain_forms_declaration_payload`) and function mock `mock_resolve_evm_chain_forms_declaration` matching `ResolveEvmChainFormsDeclarationFn`.
//!
//! Branches (canonical closed-set ordering across closed enums, `EvmStagePlanCheck`, and static `const` tables):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set members of `EvmDeliveryTranscriptFamily`, `EvmPopTranscriptFamily`, `EvmIntentSignerAuthorityClass`, `EvmChainFormsDeclarationRefusalKind`, `EvmStagePlanCheck`, and the static `EVM_ADMITTED_*` / `EVM_PQ_ROTATION_AUTHORITY_SCHEMES` `const` tables are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` ranks every parameterless closed enum strictly in ascending `ALL` order, ranks `EvmStagePlanCheck` deterministically by variant then `ChainFormsPlanParams`, and keeps every static `const` table strictly ascending with zero repeated elements.
//!   Dependency: none.
//!   Outcome: every `ALL` slice and `const` table is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.
//!
//! Branches (`EvmDeliveryTranscriptFamily`, `EvmPopTranscriptFamily`, `EvmIntentSignerAuthorityClass`, and `EvmChainFormsDeclarationRefusalKind` spellings and projections):
//! - `BRANCH-CLOSED-ENUM-NAME-AND-PROJECTION`:
//!   Condition: any closed variant of `EvmDeliveryTranscriptFamily`, `EvmPopTranscriptFamily`, `EvmIntentSignerAuthorityClass`, or `EvmChainFormsDeclarationRefusalKind` is queried via `name(self)`, or `EvmDeliveryTranscriptFamily` / `EvmPopTranscriptFamily` is projected via `to_port_descriptor(self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and bijectively maps `EvmDeliveryTranscriptFamily` onto `ChainDeliveryTranscriptFormDescriptor::{EvmChainedSchnorr, EvmUnchainedLnp22, EvmAlternativeDConjunctive}` and `EvmPopTranscriptFamily` onto `ChainPopTranscriptFormDescriptor::{EvmClassicalSchnorr, EvmMlweT1ShortKey, EvmAlternativeDDual}`.
//!   Dependency: `ChainDeliveryTranscriptFormDescriptor` and `ChainPopTranscriptFormDescriptor` from [`chain_forms_port::declaration`].
//!   Outcome: returns the variant's exact `&'static str` spelling or Stage-1 `Base` EVM port descriptor.
//! - `BRANCH-DELIVERY-FAMILY-SHARED-T3-CONJUNCTIVE`:
//!   Condition: `EvmDeliveryTranscriptFamily::carries_shared_t3_context_digest(self)` is called on `EvmDeliveryTranscriptFamily::AlternativeDConjunctive`.
//!   Decision: exhaustive `match` identifies the `Alternative D` conjunctive delivery transcript form carrying a mandatory non-zero `64`-byte `shared_t3_context_digest` (`S32`).
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-DELIVERY-FAMILY-SHARED-T3-STANDARD`:
//!   Condition: `EvmDeliveryTranscriptFamily::carries_shared_t3_context_digest(self)` is called on `EvmDeliveryTranscriptFamily::ChainedSchnorr` or `EvmDeliveryTranscriptFamily::UnchainedLnp22`.
//!   Decision: exhaustive `match` identifies non-conjunctive single-algebra delivery transcript forms carrying zero `shared_t3_context_digest` field (`CR-09`, `S32`).
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`EvmChainFormsDeclaration::new`, static projections, closed-set predicates, and `plan_params_for_stage`):
//! - `BRANCH-EVM-DECLARATION-CONSTRUCT-AND-PROJECT`:
//!   Condition: `EvmChainFormsDeclaration::new(EvmChainFormsDeclarationConstructorParams { settings })` is called, or an admitted `EvmChainFormsDeclaration` is queried through any static projection (`settings`, `port_declaration`, `member_identifier`, `suite_chain_forms`, `word_layout`, `identity_form`, `principal_form`, `entitlement_form`, `caip2_namespace`, `intent_transcript_form`, `signed_intent_form`, `claim_voucher_form`, `required_pq_anchor_form`, `required_replay_keying_mode`, `requires_handshake_key_commitment_slot`, `effect_posture`, `crash_repetition`, `inner_selections`, `can_raise_post_admission_refusal`, `requires_secret_free_keyed_digest`, or `admitted_*` slice accessors).
//!   Decision: constructs the static Stage-1 `Base` EVM member declaration from admitted `EvmChainFormsSettings` (`ChainFormsIdentifier::Evm`, `ChainWordLayout::EvmWords256`) and `EVM_CHAIN_FORMS_DECLARATION` with zero runtime checks, `unwrap`, `expect`, or `panic!`, and returns the fixed Stage-1 `Base` EVM form descriptors, `PureStatelessTransform` effect posture, `PureDeterministicIdempotent` crash repetition, `ChainFormsInnerSelections::None` (`0` signature-concrete or `entropy-port` collaborators), and `InitialMlDsa87Anchor` / `IntentCounter` / `Eip155` invariants (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).
//!   Dependency: `EvmChainFormsSettings` from [`crate::settings`], `EVM_CHAIN_FORMS_DECLARATION` and descriptors from [`chain_forms_port::declaration`], `SecretWrapper` expectations from [`boundary_wrappers::secret_wrapper`], `PublicSingleUseMaterialKind` from [`boundary_wrappers::single_use_wrapper`], and upstream descriptors from [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!   Outcome: returns the constructed `EvmChainFormsDeclaration` or exact fixed descriptor, boolean invariant, or static slice.
//! - `BRANCH-EVM-DECLARATION-CAPABILITY-AND-COMMITMENT-ADMISSION`:
//!   Condition: `admits_capability_choice`, `admits_compatibility_statement_form`, `admits_commitment_scheme`, `admits_did_anchor_form`, or `admits_handshake_key_commitment_form` is evaluated on an admitted `EvmChainFormsDeclaration`.
//!   Decision: delegates capability, compatibility-statement, and DID-anchor predicates to `ChainFormsIdentifier::Evm` and `ChainIdentityFormDescriptor::EvmBytes20` and exhaustively matches `CommitmentSchemeId` (`CtMerkle512_4kV1`, `Blake3Bao1k`) and `HandshakeKeyCommitmentFormDescriptor` (`PostQuantumOrHybridHandshake`, `LaunchStageHandshake`, `AnySchemeSigner`) with zero wildcard arms (`CR-09`, `BS33`, `S32`).
//!   Dependency: `ChainFormsIdentifier::admits_capability_choice`, `ChainFormsIdentifier::admits_compatibility_statement_form`, and `ChainIdentityFormDescriptor::admits_did_anchor_form` from [`chain_forms_port::declaration`]; `CommitmentSchemeId` from [`protocol_products::merkle_commitment`]; `HandshakeKeyCommitmentFormDescriptor` and `DidDocumentAnchorFormDescriptor` from [`protocol_products::key_commitment`]; `AlgebraicCapabilityChoice` from [`protocol_products::credential_forms`]; and `CompatibilityStatementFormDescriptor` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `true` for every Stage-1 `Base` EVM admitted capability, statement, commitment-scheme, DID-anchor, and handshake-commitment form.
//! - `BRANCH-EVM-DECLARATION-SINGLE-USE-FORM-ADMITTED`:
//!   Condition: `admits_single_use_form(&self, form_descriptor)` is called with `SingleUseFormDescriptor::PublicUnscoped { material_kind, declared_byte_length }` where `material_kind` is `PublicSingleUseMaterialKind::DeploymentId`, `PublicSingleUseMaterialKind::SignedIntent`, or `PublicSingleUseMaterialKind::ClaimVoucher` and `declared_byte_length >= 1`.
//!   Decision: exhaustive `match` over `SingleUseFormDescriptor` and `PublicSingleUseMaterialKind` admits non-empty move-only public single-use deployment-allocation, signed-intent, and claim-voucher forms crossing `IChainFormsPort` slots (`CR-09`, `LC-13`, `X33`).
//!   Dependency: `SingleUseFormDescriptor` and `PublicSingleUseMaterialKind` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `true`.
//! - `BRANCH-EVM-DECLARATION-SINGLE-USE-FORM-REFUSED`:
//!   Condition: `admits_single_use_form(&self, form_descriptor)` is called with any secret-backed `SingleUseFormDescriptor` (`Unscoped`, `AssetScoped`, `EntitlementScoped`), with `PublicSingleUseMaterialKind::PayloadCipherIv` or `PublicSingleUseMaterialKind::PresenceConfirmationNonce`, or with `declared_byte_length == 0`.
//!   Decision: exhaustive `match` refuses secret-backed, zero-length, or non-chain-forms single-use descriptors so secrets never enter `IChainFormsPort` slots (`CR-09`, `LC-13`).
//!   Dependency: `SingleUseFormDescriptor` and `PublicSingleUseMaterialKind` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `false`.
//! - `BRANCH-EVM-DECLARATION-PLAN-PARAMS-FOR-STAGE`:
//!   Condition: `plan_params_for_stage(&self, params: EvmStagePlanParams)` is called with explicit `release_compatibility_form`, `expected_settlement_tier_floor`, `expected_hash_card_form`, `expected_content_terms_form`, and `expected_payment_asset_form`.
//!   Decision: delegates to `ChainFormsPlanParams::for_identifier` with fixed `identifier: ChainFormsIdentifier::Evm`, deriving `Caip2ChainNamespace::Eip155`, `ChainWordLayout::EvmWords256`, `PrincipalIdFormDescriptor::EvmBytes20`, `EntitlementIdFormDescriptor::EvmUint256`, and `ClaimVoucherFormDescriptor::BaseDualSigned` with zero hidden production defaults (`CR-09`, `LC-13`, `BS33`).
//!   Dependency: `ChainFormsPlanParams::for_identifier` and `ChainFormsPlanConstructorParams` from [`chain_forms_port::declaration`], `SettlementTierIdentifier` from [`protocol_products::deployment_identity`], and `ReleaseCompatibilitySetFormDescriptor` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns canonical validated-by-construction `ChainFormsPlanParams` for `ChainFormsIdentifier::Evm`.
//!
//! Branches (`EvmChainFormsDeclaration::intent_signer_authority_class`, `admits_intent_signer_scheme`, and `admit_intent_signer_scheme`):
//! - `BRANCH-INTENT-SIGNER-ROTATION-ML-DSA-87-ADMITTED`:
//!   Condition: `action_kind == IntentActionKind::RotatePqKeyCommitment` and `scheme_id == SignatureSchemeId::MlDsa87`.
//!   Decision: exhaustive `match` over `IntentActionKind` classifies `RotatePqKeyCommitment` as `EvmIntentSignerAuthorityClass::PostQuantumRotationAnchor` and delegates signer verification to `ChainFormsIdentifier::Evm.admits_intent_signer_scheme(scheme_id, action_kind)`, admitting `SignatureSchemeId::MlDsa87` alone for Stage-1 `Base` post-quantum anchor rotation (`X33`).
//!   Dependency: `ChainFormsIdentifier::admits_intent_signer_scheme` from [`chain_forms_port::declaration`], `SignatureSchemeId` from [`protocol_products::key_commitment`], and `IntentActionKind` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `EvmIntentSignerAuthorityClass::PostQuantumRotationAnchor`, `true`, or `Ok(EvmIntentSignerAuthorityClass::PostQuantumRotationAnchor)`.
//! - `BRANCH-INTENT-SIGNER-ROTATION-NON-ML-DSA-87-REFUSED`:
//!   Condition: `action_kind == IntentActionKind::RotatePqKeyCommitment` and `scheme_id != SignatureSchemeId::MlDsa87` (`MlDsa65`, `CompositeMlDsa87EcdsaP384Sha512`, `CompositeMlDsa65EcdsaP384Sha512`, `Ed25519`, `Secp256k1`, `EcdsaP256`, or `EcdsaP384`).
//!   Decision: exhaustive `match` classifies `RotatePqKeyCommitment` as `EvmIntentSignerAuthorityClass::PostQuantumRotationAnchor` and refuses `Secp256k1` and every non-`ML-DSA-87` scheme so classical or non-`ML-DSA-87` keys hold zero post-quantum rotation or `Chain_PQ` migration authority (`X33`).
//!   Dependency: `ChainFormsIdentifier::admits_intent_signer_scheme` from [`chain_forms_port::declaration`], `SignatureSchemeId` from [`protocol_products::key_commitment`], and `IntentActionKind` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `false` from `admits_intent_signer_scheme` or `Err(EvmChainFormsDeclarationError::IntentSignerSchemeRefused { scheme_id, action_kind })` from `admit_intent_signer_scheme`.
//! - `BRANCH-INTENT-SIGNER-DEVICE-REGISTRY-ADMITTED`:
//!   Condition: `action_kind` is any of the `25` non-`RotatePqKeyCommitment` `IntentActionKind` variants paired with any of the `8` `SignatureSchemeId` variants.
//!   Decision: exhaustive `match` over `IntentActionKind` classifies the action as `EvmIntentSignerAuthorityClass::DeviceRegistryAccount` and admits all `8` device-registry account signer schemes on Stage-1 `Base` `ERC-1271`/`EIP-712` intents (`LC-13`).
//!   Dependency: `ChainFormsIdentifier::admits_intent_signer_scheme` from [`chain_forms_port::declaration`], `SignatureSchemeId` from [`protocol_products::key_commitment`], and `IntentActionKind` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `EvmIntentSignerAuthorityClass::DeviceRegistryAccount`, `true`, or `Ok(EvmIntentSignerAuthorityClass::DeviceRegistryAccount)`.
//!
//! Branches (`EvmChainFormsDeclaration::resolve_delivery_transcript_family`):
//! - `BRANCH-DELIVERY-TRANSCRIPT-PURPOSE-REFUSED`:
//!   Condition: `params.statement_form.admits_purpose(params.purpose)` evaluates to `false` (including `DeliveryPurpose::Grant` on `IdentityScope::Entitlement` forms such as `AlternativeDConjunctive*` and `BonehBoyen*Entitlement*`, or `Mint`/`Replacement` on transfer-only forms).
//!   Decision: refuses disallowed `(statement_form, purpose)` combinations ahead of transcript-family selection (`CR-09`, `S32`).
//!   Dependency: `DeliveryStatementFormDescriptor::admits_purpose` and `DeliveryPurpose` from [`protocol_products::delivery_statements`].
//!   Outcome: returns `Err(EvmChainFormsDeclarationError::PurposeDisallowedForStatementForm { statement_form: params.statement_form, purpose: params.purpose })`.
//! - `BRANCH-DELIVERY-TRANSCRIPT-CHAINED-SCHNORR`:
//!   Condition: `params.statement_form.admits_purpose(params.purpose)` is `true` and `params.statement_form.statement_version()` is `DeliveryStatementVersion::ChainedSchnorr` (`BLS12-381` or `BN254` mint or transfer).
//!   Decision: exhaustive `match` over `DeliveryStatementVersion` selects the `256`-bit Stage-1 `Base` EVM chained-Schnorr transcript family (`CR-09`, `BS33`).
//!   Dependency: `DeliveryStatementFormDescriptor::statement_version` and `DeliveryStatementVersion` from [`protocol_products::delivery_statements`].
//!   Outcome: returns `Ok(EvmDeliveryTranscriptFamily::ChainedSchnorr)`.
//! - `BRANCH-DELIVERY-TRANSCRIPT-UNCHAINED-LNP22`:
//!   Condition: `params.statement_form.admits_purpose(params.purpose)` is `true` and `params.statement_form.statement_version()` is `DeliveryStatementVersion::UnchainedLnp22` (Category 5 or Category 3 `Module-LWE` `Regime B` or `Regime A`).
//!   Decision: exhaustive `match` over `DeliveryStatementVersion` selects the `256`-bit Stage-1 `Base` EVM unchained `LNP22` transcript family (`CR-09`, `BS33`).
//!   Dependency: `DeliveryStatementFormDescriptor::statement_version` and `DeliveryStatementVersion` from [`protocol_products::delivery_statements`].
//!   Outcome: returns `Ok(EvmDeliveryTranscriptFamily::UnchainedLnp22)`.
//! - `BRANCH-DELIVERY-TRANSCRIPT-ALTERNATIVE-D-CONJUNCTIVE`:
//!   Condition: `params.statement_form.admits_purpose(params.purpose)` is `true` and `params.statement_form.statement_version()` is `DeliveryStatementVersion::AlternativeDConjunctive` (`Regime B` or `Regime A`, `Mint`/`Replacement` or `Resale`, never `Grant`).
//!   Decision: exhaustive `match` over `DeliveryStatementVersion` selects the `256`-bit Stage-1 `Base` EVM `Alternative D` conjunctive transcript family carrying a mandatory non-zero `64`-byte `shared_t3_context_digest` (`CR-09`, `BS33`, `S32`).
//!   Dependency: `DeliveryStatementFormDescriptor::statement_version` and `DeliveryStatementVersion` from [`protocol_products::delivery_statements`].
//!   Outcome: returns `Ok(EvmDeliveryTranscriptFamily::AlternativeDConjunctive)`.
//!
//! Branches (`EvmChainFormsDeclaration::resolve_pop_transcript_family`):
//! - `BRANCH-POP-TRANSCRIPT-PAIRWISE-REFUSED`:
//!   Condition: `params.pop_form` is `PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding` or `PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding`.
//!   Decision: exhaustive `match` over `PopStatementFormDescriptor` refuses off-chain `Q17g` pairwise device-pairing PoPs from Stage-1 `Base` on-chain recipient registration transcripts (`CR-09`).
//!   Dependency: `PopStatementFormDescriptor` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Err(EvmChainFormsDeclarationError::PairwisePopDisallowedOnChain { pop_form: params.pop_form })`.
//! - `BRANCH-POP-TRANSCRIPT-CLASSICAL-SCHNORR`:
//!   Condition: `params.pop_form` is `PopStatementFormDescriptor::SchnorrBls12_381Pop` or `PopStatementFormDescriptor::SchnorrBn254Pop`.
//!   Decision: exhaustive `match` over `PopStatementFormDescriptor` selects the classical Schnorr recipient PoP transcript family on Stage-1 `Base` (`CR-09`, `BS33`).
//!   Dependency: `PopStatementFormDescriptor` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Ok(EvmPopTranscriptFamily::ClassicalSchnorr)`.
//! - `BRANCH-POP-TRANSCRIPT-MLWE-T1-SHORT-KEY`:
//!   Condition: `params.pop_form` is `PopStatementFormDescriptor::MlweCat5T1ShortKeyPop` or `PopStatementFormDescriptor::MlweCat3T1ShortKeyPop`.
//!   Decision: exhaustive `match` over `PopStatementFormDescriptor` selects the `Module-LWE` `T1` short-key recipient PoP transcript family on Stage-1 `Base` (`CR-09`, `BS33`).
//!   Dependency: `PopStatementFormDescriptor` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Ok(EvmPopTranscriptFamily::MlweT1ShortKey)`.
//! - `BRANCH-POP-TRANSCRIPT-ALTERNATIVE-D-DUAL`:
//!   Condition: `params.pop_form` is `PopStatementFormDescriptor::AlternativeDDualPop`.
//!   Decision: exhaustive `match` over `PopStatementFormDescriptor` selects the `Alternative D` dual recipient PoP transcript family on Stage-1 `Base` (`CR-09`, `BS33`, `S32`).
//!   Dependency: `PopStatementFormDescriptor` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Ok(EvmPopTranscriptFamily::AlternativeDDual)`.
//!
//! Branches (`EvmChainFormsDeclarationError::kind`, `expected_member`, `Display`, and `std::error::Error::source`):
//! - `BRANCH-EVM-DECLARATION-ERROR-CLASSIFY-AND-RENDER`:
//!   Condition: any variant of `EvmChainFormsDeclarationError` is queried via `kind(&self)`, `expected_member(&self)`, or formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` maps each refusal variant to its matching `EvmChainFormsDeclarationRefusalKind`, always returns `ChainFormsIdentifier::Evm` from `expected_member(&self)`, and formats secret-free diagnostic text carrying only typed `name()` spellings and scalar metadata (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).
//!   Dependency: `EvmChainFormsDeclarationRefusalKind::name`, `ChainFormsIdentifier::name` from [`chain_forms_port::declaration`], `DeliveryStatementFormDescriptor::name` and `DeliveryPurpose::name` from [`protocol_products::delivery_statements`], `PopStatementFormDescriptor::name` from [`protocol_products::envelope_and_pop_forms`], `SignatureSchemeId::name` from [`protocol_products::key_commitment`], and `IntentActionKind::name` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns the matching `EvmChainFormsDeclarationRefusalKind`, `ChainFormsIdentifier::Evm`, or secret-free `std::fmt::Result`.
//! - `BRANCH-EVM-DECLARATION-ERROR-SOURCE-NONE`:
//!   Condition: `std::error::Error::source(&self)` is queried on `NonEvmMemberRequested`, `NonEvmPlanParams`, `PurposeDisallowedForStatementForm`, `PairwisePopDisallowedOnChain`, or `IntentSignerSchemeRefused`.
//!   Decision: exhaustive `match` identifies member-local declaration refusals carrying no wrapped upstream error.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-EVM-DECLARATION-ERROR-SOURCE-PORT`:
//!   Condition: `std::error::Error::source(&self)` is queried on `EvmChainFormsDeclarationError::PortDeclaration(error)`.
//!   Decision: exhaustive `match` surfaces the wrapped `ChainFormsDeclarationError` reference intact without erasing error-chain type recovery.
//!   Dependency: `ChainFormsDeclarationError` from [`chain_forms_port::declaration`].
//!   Outcome: returns `Some(error)`.
//!
//! Branches (`resolve_evm_chain_forms_declaration`):
//! - `BRANCH-RESOLVE-DECLARATION-REFUSE-NON-EVM-MEMBER`:
//!   Condition: `params.expected_member` is not `ChainFormsIdentifier::Evm` (`ChainFormsIdentifier::Pq`, matched exhaustively over `ChainFormsIdentifier`).
//!   Decision: refuses mismatched member routing ahead of inspecting `stage_plan_check` or constructing `EvmChainFormsDeclaration`, emits a secret-free direct `tracing` outcome event naming `ChainFormsIdentifier::Evm.name()`, `params.expected_member.name()`, and `EvmChainFormsDeclarationRefusalKind::MemberMismatch.name()`, and fails closed (`CR-09`, `LC-13`).
//!   Dependency: `ChainFormsIdentifier` from [`chain_forms_port::declaration`] and direct `tracing` span/event emission.
//!   Outcome: returns `Err(EvmChainFormsDeclarationError::NonEvmMemberRequested { actual: params.expected_member })`.
//! - `BRANCH-RESOLVE-DECLARATION-REFUSE-NON-EVM-PLAN-PARAMS`:
//!   Condition: `params.expected_member == ChainFormsIdentifier::Evm` and `params.stage_plan_check` is `EvmStagePlanCheck::StagePlan(plan_params)` where `plan_params.expected_chain_forms` is not `ChainFormsIdentifier::Evm` (`ChainFormsIdentifier::Pq`, matched exhaustively over `ChainFormsIdentifier`).
//!   Decision: refuses cross-chain `Pq` stage plan parameters routed to Stage-1 `Base` EVM chain forms, emits a secret-free direct `tracing` outcome event naming `ChainFormsIdentifier::Evm.name()`, `plan_params.expected_chain_forms.name()`, and `EvmChainFormsDeclarationRefusalKind::PlanParamsMemberMismatch.name()`, and fails closed (`CR-09`, `LC-13`, `BS33`).
//!   Dependency: `ChainFormsIdentifier` and `ChainFormsPlanParams` from [`chain_forms_port::declaration`] and direct `tracing` span/event emission.
//!   Outcome: returns `Err(EvmChainFormsDeclarationError::NonEvmPlanParams { actual: plan_params.expected_chain_forms })`.
//! - `BRANCH-RESOLVE-DECLARATION-REFUSE-INCONSISTENT-PLAN-PARAMS`:
//!   Condition: `params.expected_member == ChainFormsIdentifier::Evm`, `params.stage_plan_check` is `EvmStagePlanCheck::StagePlan(plan_params)` with `plan_params.expected_chain_forms == ChainFormsIdentifier::Evm`, and `plan_params.validate()` returns `Err(error)`.
//!   Decision: delegates internal stage plan-parameter consistency verification to `ChainFormsPlanParams::validate`, preserves `ChainFormsDeclarationError` unchanged inside `EvmChainFormsDeclarationError::PortDeclaration(error)`, emits a secret-free direct `tracing` outcome event naming `ChainFormsIdentifier::Evm.name()` and `EvmChainFormsDeclarationRefusalKind::PortDeclarationFailure.name()`, and fails closed (`CR-09`, `LC-13`, `BS33`).
//!   Dependency: `ChainFormsPlanParams::validate` from [`chain_forms_port::declaration`] and direct `tracing` span/event emission.
//!   Outcome: returns `Err(EvmChainFormsDeclarationError::PortDeclaration(error))`.
//! - `BRANCH-RESOLVE-DECLARATION-ACCEPT-GRAPH-DISCOVERY`:
//!   Condition: `params.expected_member == ChainFormsIdentifier::Evm` and `params.stage_plan_check` is `EvmStagePlanCheck::GraphDiscoveryOnly`.
//!   Decision: constructs `EvmChainFormsDeclaration::new(EvmChainFormsDeclarationConstructorParams { settings: payload.settings })` exposing `EVM_CHAIN_FORMS_DECLARATION` (`ChainFormsInnerSelections::None`, zero signature-concrete or `entropy-port` dependency, `PureStatelessTransform`, `PureDeterministicIdempotent`, `can_raise_post_admission_refusal: true`) for declaration-graph cycle checking and emits a secret-free direct `tracing` admission event naming `ChainFormsIdentifier::Evm.name()`, `ChainWordLayout::EvmWords256.name()`, and `Caip2ChainNamespace::Eip155.name()` (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).
//!   Dependency: `EvmChainFormsDeclaration::new`, `EvmChainFormsSettings` from [`crate::settings`], `EVM_CHAIN_FORMS_DECLARATION` from [`chain_forms_port::declaration`], `Caip2ChainNamespace::Eip155` from [`protocol_products::intent_and_voucher_forms`], and direct `tracing` span/event emission.
//!   Outcome: returns `Ok(EvmChainFormsDeclaration)`.
//! - `BRANCH-RESOLVE-DECLARATION-ACCEPT-STAGE-PLAN`:
//!   Condition: `params.expected_member == ChainFormsIdentifier::Evm`, `params.stage_plan_check` is `EvmStagePlanCheck::StagePlan(plan_params)` with `plan_params.expected_chain_forms == ChainFormsIdentifier::Evm`, and `plan_params.validate()` succeeds.
//!   Decision: confirms stage plan-parameter consistency with `ChainFormsIdentifier::Evm` (`EvmWords256`, `EvmBytes20`, `EvmUint256`, `eip155`, `BaseDualSigned`), constructs `EvmChainFormsDeclaration::new(EvmChainFormsDeclarationConstructorParams { settings: payload.settings })`, and emits a secret-free direct `tracing` admission event naming `ChainFormsIdentifier::Evm.name()`, `ChainWordLayout::EvmWords256.name()`, and `Caip2ChainNamespace::Eip155.name()` (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).
//!   Dependency: `ChainFormsPlanParams::validate` from [`chain_forms_port::declaration`], `EvmChainFormsDeclaration::new`, `EvmChainFormsSettings` from [`crate::settings`], `Caip2ChainNamespace::Eip155` from [`protocol_products::intent_and_voucher_forms`], and direct `tracing` span/event emission.
//!   Outcome: returns `Ok(EvmChainFormsDeclaration)`.

mod closed_enums;
mod interface;
mod member_declaration;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod resolvers;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_predicates_and_plan;
#[cfg(test)]
mod test_resolve_entrypoint;
#[cfg(test)]
mod test_resolvers_and_errors;

use std::error::Error;
use std::fmt;

use chain_forms_port::declaration::ChainFormsIdentifier;

pub use interface::{
    EVM_ADMITTED_CAPABILITY_CHOICES, EVM_ADMITTED_COMMITMENT_SCHEMES,
    EVM_ADMITTED_COMPATIBILITY_STATEMENT_FORMS, EVM_ADMITTED_DELIVERY_TRANSCRIPT_FORMS,
    EVM_ADMITTED_DEVICE_REGISTRY_SIGNER_SCHEMES, EVM_ADMITTED_OPERATIONS,
    EVM_ADMITTED_POP_TRANSCRIPT_FORMS, EVM_ADMITTED_SINGLE_USE_MATERIAL_KINDS,
    EVM_ADMITTED_STATEMENT_TRANSCRIPT_FORMS, EVM_CHAIN_FORMS_MEMBER_DECLARATION,
    EVM_PQ_ROTATION_AUTHORITY_SCHEMES, EvmChainFormsDeclaration,
    EvmChainFormsDeclarationConstructorParams, EvmChainFormsDeclarationDeps,
    EvmChainFormsDeclarationError, EvmChainFormsDeclarationParams, EvmChainFormsDeclarationPayload,
    EvmChainFormsDeclarationRefusalKind, EvmChainFormsDeclarationReturn,
    EvmDeliveryTranscriptFamily, EvmDeliveryTranscriptResolveParams,
    EvmDeliveryTranscriptResolveReturn, EvmIntentSignerAdmissionReturn,
    EvmIntentSignerAuthorityClass, EvmIntentSignerCheckParams, EvmPopTranscriptFamily,
    EvmPopTranscriptResolveParams, EvmPopTranscriptResolveReturn, EvmStagePlanCheck,
    EvmStagePlanParams, ResolveEvmChainFormsDeclarationFn,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    EvmChainFormsDeclarationConstructorParamsOverrides, EvmChainFormsDeclarationDepsOverrides,
    EvmChainFormsDeclarationOverrides, EvmChainFormsDeclarationParamsOverrides,
    EvmChainFormsDeclarationPayloadOverrides, EvmDeliveryTranscriptResolveParamsOverrides,
    EvmIntentSignerCheckParamsOverrides, EvmPopTranscriptResolveParamsOverrides,
    EvmStagePlanParamsOverrides, build_evm_chain_forms_declaration,
    build_evm_chain_forms_declaration_constructor_params, build_evm_chain_forms_declaration_deps,
    build_evm_chain_forms_declaration_params, build_evm_chain_forms_declaration_payload,
    build_evm_delivery_transcript_resolve_params, build_evm_intent_signer_check_params,
    build_evm_pop_transcript_resolve_params, build_evm_stage_plan_params,
    mock_resolve_evm_chain_forms_declaration,
};

impl EvmChainFormsDeclarationError {
    /// Exhaustive classification of this pre-fold declaration refusal into [`EvmChainFormsDeclarationRefusalKind`].
    #[must_use]
    pub const fn kind(&self) -> EvmChainFormsDeclarationRefusalKind {
        match self {
            Self::NonEvmMemberRequested { .. } => {
                EvmChainFormsDeclarationRefusalKind::MemberMismatch
            }
            Self::NonEvmPlanParams { .. } => {
                EvmChainFormsDeclarationRefusalKind::PlanParamsMemberMismatch
            }
            Self::PurposeDisallowedForStatementForm { .. } => {
                EvmChainFormsDeclarationRefusalKind::DisallowedDeliveryPurpose
            }
            Self::PairwisePopDisallowedOnChain { .. } => {
                EvmChainFormsDeclarationRefusalKind::PairwisePopRefusal
            }
            Self::IntentSignerSchemeRefused { .. } => {
                EvmChainFormsDeclarationRefusalKind::SignerAuthorityRefusal
            }
            Self::PortDeclaration(_) => EvmChainFormsDeclarationRefusalKind::PortDeclarationFailure,
        }
    }

    /// Always returns [`ChainFormsIdentifier::Evm`], making a non-`Evm` expected identifier unrepresentable.
    #[must_use]
    pub const fn expected_member(&self) -> ChainFormsIdentifier {
        ChainFormsIdentifier::Evm
    }
}

impl fmt::Display for EvmChainFormsDeclarationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = self.kind().name();
        let expected = self.expected_member().name();
        match self {
            Self::NonEvmMemberRequested { actual } => write!(
                formatter,
                "Stage-1 Base EVM chain-forms declaration refusal `{kind}`: expected member `{expected}`, got `{}`",
                actual.name(),
            ),
            Self::NonEvmPlanParams { actual } => write!(
                formatter,
                "Stage-1 Base EVM chain-forms declaration refusal `{kind}`: expected stage plan member `{expected}`, got `{}`",
                actual.name(),
            ),
            Self::PurposeDisallowedForStatementForm {
                statement_form,
                purpose,
            } => write!(
                formatter,
                "Stage-1 Base EVM chain-forms declaration refusal `{kind}` for member `{expected}`: statement form `{}` disallows purpose `{}`",
                statement_form.name(),
                purpose.name(),
            ),
            Self::PairwisePopDisallowedOnChain { pop_form } => write!(
                formatter,
                "Stage-1 Base EVM chain-forms declaration refusal `{kind}` for member `{expected}`: off-chain pairwise PoP `{}` is disallowed on-chain",
                pop_form.name(),
            ),
            Self::IntentSignerSchemeRefused {
                scheme_id,
                action_kind,
            } => write!(
                formatter,
                "Stage-1 Base EVM chain-forms declaration refusal `{kind}` for member `{expected}`: scheme `{}` lacks authority for intent action `{}`",
                scheme_id.name(),
                action_kind.name(),
            ),
            Self::PortDeclaration(error) => write!(
                formatter,
                "Stage-1 Base EVM chain-forms declaration refusal `{kind}` for member `{expected}`: {error}",
            ),
        }
    }
}

impl Error for EvmChainFormsDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::PortDeclaration(error) => Some(error),
            Self::NonEvmMemberRequested { .. }
            | Self::NonEvmPlanParams { .. }
            | Self::PurposeDisallowedForStatementForm { .. }
            | Self::PairwisePopDisallowedOnChain { .. }
            | Self::IntentSignerSchemeRefused { .. } => None,
        }
    }
}

/// Trusted standalone four-slot pre-fold declaration entrypoint resolving [`EvmChainFormsDeclaration`] for declaration-graph discovery or validated Stage-1 `Base` EVM stage plans, emitting secret-free direct `tracing` spans and outcome events (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, LC-13, BS33, S32, X33, BRANCH-RESOLVE-DECLARATION-REFUSE-NON-EVM-MEMBER, BRANCH-RESOLVE-DECLARATION-REFUSE-NON-EVM-PLAN-PARAMS, BRANCH-RESOLVE-DECLARATION-REFUSE-INCONSISTENT-PLAN-PARAMS, BRANCH-RESOLVE-DECLARATION-ACCEPT-GRAPH-DISCOVERY, BRANCH-RESOLVE-DECLARATION-ACCEPT-STAGE-PLAN
/// // Contract: resolve_evm_chain_forms_declaration refuses Pq member routing, refuses Pq stage plans, surfaces ChainFormsDeclarationError on inconsistent Evm stage plans, and admits GraphDiscoveryOnly and validated Evm StagePlan requests.
/// // Arrange: fieldless deps, admitted EvmChainFormsSettings payload, one Pq plan, one inconsistent Evm plan, and one valid Evm plan.
/// // Act: call resolve_evm_chain_forms_declaration across all five resolution branches.
/// // Assert: Pq routing returns NonEvmMemberRequested, Pq plan returns NonEvmPlanParams, inconsistent Evm plan returns PortDeclaration(InconsistentPlanParams), and both GraphDiscoveryOnly and valid Evm StagePlan return Ok(EvmChainFormsDeclaration).
/// use chain_forms_port::declaration::{
///     ChainFormsDeclarationError, ChainFormsIdentifier, ChainFormsPlanConstructorParams,
///     ChainFormsPlanParams, ChainWordLayout, ContentTermsFormExpectation, HashCardFormExpectation,
///     PaymentAssetFormExpectation,
/// };
/// use concrete_chain_forms_evm::declaration::{
///     EvmChainFormsDeclarationDeps, EvmChainFormsDeclarationError, EvmChainFormsDeclarationParams,
///     EvmChainFormsDeclarationPayload, EvmStagePlanCheck, resolve_evm_chain_forms_declaration,
/// };
/// use concrete_chain_forms_evm::settings::{
///     EvmChainFormsSettings, EvmChainFormsSettingsConstructorParams,
/// };
/// use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
///
/// // Arrange
/// let deps = EvmChainFormsDeclarationDeps {};
/// let payload = EvmChainFormsDeclarationPayload {
///     settings: EvmChainFormsSettings::new(EvmChainFormsSettingsConstructorParams {}),
/// };
/// let valid_evm_plan = ChainFormsPlanParams::for_identifier(ChainFormsPlanConstructorParams {
///     identifier: ChainFormsIdentifier::Evm,
///     release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::DualStage,
///     expected_settlement_tier_floor: SettlementTierIdentifier::Soft,
///     expected_hash_card_form: HashCardFormExpectation::Unconstrained,
///     expected_content_terms_form: ContentTermsFormExpectation::Unconstrained,
///     expected_payment_asset_form: PaymentAssetFormExpectation::Unconstrained,
/// });
/// let pq_plan = ChainFormsPlanParams::for_identifier(ChainFormsPlanConstructorParams {
///     identifier: ChainFormsIdentifier::Pq,
///     release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///     expected_settlement_tier_floor: SettlementTierIdentifier::Soft,
///     expected_hash_card_form: HashCardFormExpectation::Unconstrained,
///     expected_content_terms_form: ContentTermsFormExpectation::Unconstrained,
///     expected_payment_asset_form: PaymentAssetFormExpectation::Unconstrained,
/// });
/// let mut inconsistent_evm_plan = valid_evm_plan;
/// inconsistent_evm_plan.expected_word_layout = ChainWordLayout::PqWords512;
///
/// // Act
/// let wrong_member = resolve_evm_chain_forms_declaration(
///     &deps,
///     EvmChainFormsDeclarationParams {
///         expected_member: ChainFormsIdentifier::Pq,
///         stage_plan_check: EvmStagePlanCheck::GraphDiscoveryOnly,
///     },
///     payload,
/// );
/// let wrong_plan_member = resolve_evm_chain_forms_declaration(
///     &deps,
///     EvmChainFormsDeclarationParams {
///         expected_member: ChainFormsIdentifier::Evm,
///         stage_plan_check: EvmStagePlanCheck::StagePlan(pq_plan),
///     },
///     payload,
/// );
/// let inconsistent = resolve_evm_chain_forms_declaration(
///     &deps,
///     EvmChainFormsDeclarationParams {
///         expected_member: ChainFormsIdentifier::Evm,
///         stage_plan_check: EvmStagePlanCheck::StagePlan(inconsistent_evm_plan),
///     },
///     payload,
/// );
/// let discovery = resolve_evm_chain_forms_declaration(
///     &deps,
///     EvmChainFormsDeclarationParams {
///         expected_member: ChainFormsIdentifier::Evm,
///         stage_plan_check: EvmStagePlanCheck::GraphDiscoveryOnly,
///     },
///     payload,
/// )?;
/// let stage_plan = resolve_evm_chain_forms_declaration(
///     &deps,
///     EvmChainFormsDeclarationParams {
///         expected_member: ChainFormsIdentifier::Evm,
///         stage_plan_check: EvmStagePlanCheck::StagePlan(valid_evm_plan),
///     },
///     payload,
/// )?;
///
/// // Assert
/// assert_eq!(
///     wrong_member,
///     Err(EvmChainFormsDeclarationError::NonEvmMemberRequested {
///         actual: ChainFormsIdentifier::Pq,
///     }),
/// );
/// assert_eq!(
///     wrong_plan_member,
///     Err(EvmChainFormsDeclarationError::NonEvmPlanParams {
///         actual: ChainFormsIdentifier::Pq,
///     }),
/// );
/// assert_eq!(
///     inconsistent,
///     Err(EvmChainFormsDeclarationError::PortDeclaration(
///         ChainFormsDeclarationError::InconsistentPlanParams {
///             identifier: ChainFormsIdentifier::Evm,
///         },
///     )),
/// );
/// assert_eq!(discovery, stage_plan);
/// assert_eq!(discovery.member_identifier(), ChainFormsIdentifier::Evm);
/// # Ok::<(), EvmChainFormsDeclarationError>(())
/// ```
pub fn resolve_evm_chain_forms_declaration(
    deps: &EvmChainFormsDeclarationDeps,
    params: EvmChainFormsDeclarationParams,
    payload: EvmChainFormsDeclarationPayload,
) -> EvmChainFormsDeclarationReturn {
    let EvmChainFormsDeclarationDeps {} = *deps;
    let span = tracing::debug_span!(
        "resolve_evm_chain_forms_declaration",
        expected_member = ChainFormsIdentifier::Evm.name(),
        routed_member = params.expected_member.name(),
    );
    let _entered = span.enter();

    match params.expected_member {
        ChainFormsIdentifier::Evm => {}
        ChainFormsIdentifier::Pq => {
            tracing::warn!(
                expected_member = ChainFormsIdentifier::Evm.name(),
                actual_member = ChainFormsIdentifier::Pq.name(),
                refusal_kind = EvmChainFormsDeclarationRefusalKind::MemberMismatch.name(),
                "refused non-evm chain-forms member routed to Stage-1 Base EVM declaration resolution",
            );
            return Err(EvmChainFormsDeclarationError::NonEvmMemberRequested {
                actual: ChainFormsIdentifier::Pq,
            });
        }
    }

    match params.stage_plan_check {
        EvmStagePlanCheck::GraphDiscoveryOnly => {
            let declaration =
                EvmChainFormsDeclaration::new(EvmChainFormsDeclarationConstructorParams {
                    settings: payload.settings,
                });
            tracing::debug!(
                member = declaration.member_identifier().name(),
                word_layout = declaration.word_layout().name(),
                caip2_namespace = declaration.caip2_namespace().name(),
                "resolved Stage-1 Base EVM chain-forms static member declaration for graph discovery",
            );
            Ok(declaration)
        }
        EvmStagePlanCheck::StagePlan(plan_params) => {
            match plan_params.expected_chain_forms {
                ChainFormsIdentifier::Evm => {}
                ChainFormsIdentifier::Pq => {
                    tracing::warn!(
                        expected_member = ChainFormsIdentifier::Evm.name(),
                        actual_member = ChainFormsIdentifier::Pq.name(),
                        refusal_kind =
                            EvmChainFormsDeclarationRefusalKind::PlanParamsMemberMismatch.name(),
                        "refused non-evm stage plan parameters routed to Stage-1 Base EVM declaration resolution",
                    );
                    return Err(EvmChainFormsDeclarationError::NonEvmPlanParams {
                        actual: ChainFormsIdentifier::Pq,
                    });
                }
            }

            if let Err(error) = plan_params.validate() {
                tracing::warn!(
                    expected_member = ChainFormsIdentifier::Evm.name(),
                    refusal_kind =
                        EvmChainFormsDeclarationRefusalKind::PortDeclarationFailure.name(),
                    "refused inconsistent Stage-1 Base EVM stage plan parameters",
                );
                return Err(EvmChainFormsDeclarationError::PortDeclaration(error));
            }

            let declaration =
                EvmChainFormsDeclaration::new(EvmChainFormsDeclarationConstructorParams {
                    settings: payload.settings,
                });
            tracing::debug!(
                member = declaration.member_identifier().name(),
                word_layout = declaration.word_layout().name(),
                caip2_namespace = declaration.caip2_namespace().name(),
                "resolved Stage-1 Base EVM chain-forms static member declaration for validated stage plan",
            );
            Ok(declaration)
        }
    }
}

const _: ResolveEvmChainFormsDeclarationFn = resolve_evm_chain_forms_declaration;
