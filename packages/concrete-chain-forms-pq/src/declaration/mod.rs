//! Static `PqChainFormsDeclaration` for `concrete-chain-forms-pq` over [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`], and [`chain_forms_port::declaration`].
//!
//! This concrete declaration folder binds pre-fold admitted zero-setting [`crate::settings`] witnesses (`PqChainFormsSettings`) to the canonical `Chain_PQ` static member declaration (`PQ_CHAIN_FORMS_DECLARATION` for `ChainFormsIdentifier::Pq`) from [`chain_forms_port::declaration`], with zero concrete I/O, vendor, or algebraic-capability types on its public surface, zero process-boundary dependencies, zero inner family selections (`ChainFormsInnerSelections::None`, zero dependency on signature concretes), and zero `tracing` or telemetry reporting.
//! It declares the `Chain_PQ` native `64`-byte `bytes64` principal and entitlement widths (`LC04`, [`protocol_products::deployment_identity`]), Option C1 `CT-MERKLE-512-4K-V1` `64`-byte asset-root commitment expectations ([`protocol_products::merkle_commitment`]), `512`-bit (`64`-byte) big-endian `QRVM` word alignment (`ChainWordLayout::PqWords512`, `BS33`), `CAIP-2` `chainpq:<chain_id>` `ct_signIntent` (`BS32`) explicit-`IntentNonce` (`ReplayKeyingModeIdentifier::IntentCounter`, `LC-13`, `X33`) unsigned and signed intent forms ([`protocol_products::intent_and_voucher_forms`]), and `ML-DSA-87`-only signing and rotation authority (`BS32`, `X33`, [`protocol_products::key_commitment`]).
//! It further binds `UnchainedLnp22` and `AlternativeDConjunctive` (carrying non-zero `64`-byte `shared_t3_context_digest`, `S32`) delivery-statement and `PqMlweT1ShortKey` / `PqAlternativeDDual` recipient-PoP transcript forms ([`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::compatibility_suite`]), alongside `KMAC256` fingerprinting and move-only single-use custody expectations ([`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`]).
//!
//! Requirements:
//! - `CR-09`
//! - `LC-13`
//! - `LC04`
//! - `BS32`
//! - `BS33`
//! - `S32`
//! - `X33`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across closed-enum variants):
//! - Reused `Chain_PQ` fixed-member constants projected from [`chain_forms_port::declaration`], [`protocol_products::deployment_identity`], and [`protocol_products::intent_and_voucher_forms`]:
//!   - `PQ_CHAIN_FORMS_MEMBER_IDENTIFIER: ChainFormsIdentifier` (`ChainFormsIdentifier::Pq`)
//!   - `PQ_CHAIN_FORMS_WORD_BYTES: usize` (`PQ_QRVM_WORD_BYTES = 64`, `512`-bit big-endian `QRVM` stack/ABI word width, `BS33`)
//!   - `PQ_CHAIN_FORMS_DIGEST_BYTES: usize` (`PQ_TRANSCRIPT_DIGEST_BYTES = 64`, `512`-bit `cSHAKE256-512` transcript, `unsigned_intent_digest`, `unsigned_txid`, and `Alternative D` `shared_t3_context_digest` width, `BS33`, `S32`, `X33`)
//!   - `PQ_CHAIN_FORMS_PRINCIPAL_BYTES: usize` (`BYTES64_IDENTIFIER_BYTES = 64`, `Chain_PQ` native `bytes64` principal width, `LC04`)
//!   - `PQ_CHAIN_FORMS_ENTITLEMENT_BYTES: usize` (`BYTES64_IDENTIFIER_BYTES = 64`, `Chain_PQ` native `bytes64` entitlement width, `LC04`)
//!   - `PQ_CHAIN_FORMS_CAIP2_NAMESPACE: Caip2ChainNamespace` (`Caip2ChainNamespace::ChainPq`, `chainpq:<chain_id>`, `BS32`)
//!   - `PQ_CHAIN_FORMS_WALLET_METHOD: &'static str` (`CHAIN_PQ_SIGN_INTENT_WALLET_METHOD = "ct_signIntent"`, `BS32`)
//! - Bound static declaration witness (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `PqChainFormsDeclaration`, keeping `settings: PqChainFormsSettings` (from [`crate::settings`]) and `port_declaration: ChainFormsDeclaration` (from [`chain_forms_port::declaration`]) private so every instance is constructed exclusively via `build_pq_chain_forms_declaration` after verifying `ChainFormsIdentifier::Pq` and `PQ_CHAIN_FORMS_DECLARATION.validate()`, guaranteeing pre-fold zero-setting admission and canonical static declaration consistency by construction.
//!   - Static projection methods: `settings`, `port_declaration`, `member_identifier` (`ChainFormsIdentifier::Pq`), `word_layout` (`ChainWordLayout::PqWords512`), `identity_form` (`ChainIdentityFormDescriptor::PqBytes64Native`), `principal_form` (`PrincipalIdFormDescriptor::ProtocolBytes64`), `entitlement_form` (`EntitlementIdFormDescriptor::ProtocolBytes64`), `caip2_namespace` (`Caip2ChainNamespace::ChainPq`), `signed_intent_form` (`SignedIntentFormDescriptor::PqNativeMlDsa87`), `intent_transcript_form` (`ChainIntentTranscriptFormDescriptor::PqMlDsa87`), `claim_voucher_form` (`ClaimVoucherFormDescriptor::PqPureMlDsa87`), `effect_posture` (`ChainFormsEffectPosture::PureStatelessTransform`), `crash_repetition` (`ChainFormsCrashRepetition::PureDeterministicIdempotent`), and `inner_selections` (`ChainFormsInnerSelections::None`).
//!   - Member-scoped static predicates and form resolvers (computable strictly from closed descriptors and plan parameters without reading runtime payload bytes):
//!     - `admits_capability_choice(&self, capability_choice: AlgebraicCapabilityChoice) -> bool`
//!     - `admits_compatibility_statement_form(&self, statement_form: CompatibilityStatementFormDescriptor) -> bool`
//!     - `admits_intent_signer_scheme(&self, scheme_id: SignatureSchemeId, action_kind: IntentActionKind) -> bool`
//!     - `admits_did_anchor_form(&self, anchor_form: DidDocumentAnchorFormDescriptor) -> bool`
//!     - `is_word_aligned(&self, byte_length: usize) -> bool`
//!     - `target_signed_intent_single_use_form(&self, declared_byte_length: usize) -> SingleUseFormDescriptor`
//!     - `resolve_delivery_transcript_form(&self, statement_form: DeliveryStatementFormDescriptor) -> PqDeliveryTranscriptFormResolveReturn` (`Result<ChainDeliveryTranscriptFormDescriptor, PqChainFormsDeclarationError>`)
//!     - `resolve_pop_transcript_form(&self, pop_form: PopStatementFormDescriptor) -> PqPopTranscriptFormResolveReturn` (`Result<ChainPopTranscriptFormDescriptor, PqChainFormsDeclarationError>`)
//!     - `admit_plan_params(&self, plan_params: &ChainFormsPlanParams) -> PqChainFormsPlanParamsAdmitReturn` (`Result<ChainFormsPlanParamsValidatedSuccessReturn, PqChainFormsDeclarationError>`)
//! - Standalone four-slot declaration builder and slot types (zero production `Default` on parameter/payload structs):
//!   - `BuildPqChainFormsDeclarationDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), fieldless because binding admitted settings to static `PQ_CHAIN_FORMS_DECLARATION` invokes zero runtime collaborators.
//!   - `BuildPqChainFormsDeclarationParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), carrying `expected_member_identifier: ChainFormsIdentifier` from [`chain_forms_port::declaration`].
//!   - `BuildPqChainFormsDeclarationPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), carrying `settings: PqChainFormsSettings` from [`crate::settings`].
//!   - `BuildPqChainFormsDeclarationSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), carrying `declaration: PqChainFormsDeclaration`.
//!   - `BuildPqChainFormsDeclarationReturn = Result<BuildPqChainFormsDeclarationSuccessReturn, PqChainFormsDeclarationError>`.
//!   - `BuildPqChainFormsDeclarationFn = fn(&BuildPqChainFormsDeclarationDeps, BuildPqChainFormsDeclarationParams, BuildPqChainFormsDeclarationPayload) -> BuildPqChainFormsDeclarationReturn`.
//!   - `pub fn build_pq_chain_forms_declaration(deps: &BuildPqChainFormsDeclarationDeps, params: BuildPqChainFormsDeclarationParams, payload: BuildPqChainFormsDeclarationPayload) -> BuildPqChainFormsDeclarationReturn`.
//! - Distinct secret-free uniquely owned error (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes, preserving `ChainFormsDeclarationError` unchanged via `Error::source`):
//!   - `PqChainFormsDeclarationError`:
//!     - `UnexpectedMemberIdentifier { expected_member: ChainFormsIdentifier, actual_member: ChainFormsIdentifier }`
//!     - `PlanParamsMemberMismatch { expected_member: ChainFormsIdentifier, actual_member: ChainFormsIdentifier }`
//!     - `PortDeclaration(ChainFormsDeclarationError)`
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, `Option`-override builders (`*Overrides`, `build_*`) for `BuildPqChainFormsDeclarationDeps`, `BuildPqChainFormsDeclarationParams`, `BuildPqChainFormsDeclarationPayload`, `BuildPqChainFormsDeclarationSuccessReturn`, and `PqChainFormsDeclaration`, plus standalone function mock `mock_build_pq_chain_forms_declaration` (`BuildPqChainFormsDeclarationFn`).
//!
//! Branches (`build_pq_chain_forms_declaration`):
//! - `BRANCH-DECLARATION-REFUSE-WRONG-EXPECTED-MEMBER`:
//!   Condition: `params.expected_member_identifier != ChainFormsIdentifier::Pq`.
//!   Decision: refuses binding when the caller requests a non-`Pq` chain-forms member (`ChainFormsIdentifier::Evm`) so `concrete-chain-forms-pq` never declares `evm` forms.
//!   Dependency: `ChainFormsIdentifier` from [`chain_forms_port::declaration`].
//!   Outcome: returns `Err(PqChainFormsDeclarationError::UnexpectedMemberIdentifier { expected_member: ChainFormsIdentifier::Pq, actual_member: params.expected_member_identifier })`.
//! - `BRANCH-DECLARATION-BUILD-VALID`:
//!   Condition: `params.expected_member_identifier == ChainFormsIdentifier::Pq` (with `payload.settings` guaranteeing `ChainFormsIdentifier::Pq` by construction from [`crate::settings`] and `ChainFormsDeclaration::for_identifier(ChainFormsIdentifier::Pq)` returning canonical `PQ_CHAIN_FORMS_DECLARATION`).
//!   Decision: verifies `payload.settings.member_identifier() == ChainFormsIdentifier::Pq` and `PQ_CHAIN_FORMS_DECLARATION.validate()` and binds `payload.settings` to verified `PQ_CHAIN_FORMS_DECLARATION` (`PureStatelessTransform`, `PureDeterministicIdempotent`, `ChainFormsInnerSelections::None`, `can_raise_post_admission_refusal: true`) with zero side effects.
//!   Dependency: `PqChainFormsSettings::member_identifier` from [`crate::settings`], `ChainFormsDeclaration::for_identifier` and `ChainFormsDeclaration::validate` from [`chain_forms_port::declaration`].
//!   Outcome: returns `Ok(BuildPqChainFormsDeclarationSuccessReturn { declaration })` where `declaration.member_identifier() == ChainFormsIdentifier::Pq`.
//!
//! Branches (`PqChainFormsDeclaration` static projections):
//! - `BRANCH-DECLARATION-PROJECTIONS`:
//!   Condition: `settings`, `port_declaration`, `member_identifier`, `word_layout`, `identity_form`, `principal_form`, `entitlement_form`, `caip2_namespace`, `signed_intent_form`, `intent_transcript_form`, `claim_voucher_form`, `effect_posture`, `crash_repetition`, or `inner_selections` is queried on a valid `PqChainFormsDeclaration`.
//!   Decision: projects the fixed `Chain_PQ` descriptors directly from the bound `PQ_CHAIN_FORMS_DECLARATION` and `ChainFormsIdentifier::Pq` without reading runtime payload bytes (`LC04`, `BS32`, `BS33`).
//!   Dependency: `ChainFormsIdentifier` and `ChainFormsDeclaration` from [`chain_forms_port::declaration`], `PrincipalIdFormDescriptor` and `EntitlementIdFormDescriptor` from [`protocol_products::deployment_identity`], and `Caip2ChainNamespace`, `SignedIntentFormDescriptor`, and `ClaimVoucherFormDescriptor` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns the exact `Chain_PQ` descriptor (`ChainFormsIdentifier::Pq`, `ChainWordLayout::PqWords512`, `ChainIdentityFormDescriptor::PqBytes64Native`, `PrincipalIdFormDescriptor::ProtocolBytes64`, `EntitlementIdFormDescriptor::ProtocolBytes64`, `Caip2ChainNamespace::ChainPq`, `SignedIntentFormDescriptor::PqNativeMlDsa87`, `ChainIntentTranscriptFormDescriptor::PqMlDsa87`, `ClaimVoucherFormDescriptor::PqPureMlDsa87`, `ChainFormsEffectPosture::PureStatelessTransform`, `ChainFormsCrashRepetition::PureDeterministicIdempotent`, `ChainFormsInnerSelections::None`).
//!
//! Branches (`PqChainFormsDeclaration::admits_capability_choice` and `PqChainFormsDeclaration::admits_compatibility_statement_form`):
//! - `BRANCH-DECLARATION-CAPABILITY-AND-STATEMENT-ADMISSION`:
//!   Condition: `admits_capability_choice(capability_choice)` or `admits_compatibility_statement_form(statement_form)` is evaluated on `PqChainFormsDeclaration`.
//!   Decision: delegates to `ChainFormsIdentifier::Pq.admits_capability_choice` and `ChainFormsIdentifier::Pq.admits_compatibility_statement_form`, admitting `ModuleLweCat5`, `ModuleLweCat3`, `DualModuleLweBls12_381`, `PurePostQuantumLattice`, and `HybridDualCombiner` (`S32`) while refusing standalone classical pairing (`Bls12_381`, `Bn254`, `ClassicalPairingLaunch`).
//!   Dependency: `ChainFormsIdentifier::admits_capability_choice` and `ChainFormsIdentifier::admits_compatibility_statement_form` from [`chain_forms_port::declaration`], `AlgebraicCapabilityChoice` from [`protocol_products::credential_forms`], and `CompatibilityStatementFormDescriptor` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `true` for post-quantum and `Alternative D` dual-combiner forms and `false` for standalone classical pairing forms.
//!
//! Branches (`PqChainFormsDeclaration::admits_intent_signer_scheme`):
//! - `BRANCH-DECLARATION-SIGNER-ML-DSA-87-ONLY`:
//!   Condition: `admits_intent_signer_scheme(scheme_id, action_kind)` is evaluated across any `SignatureSchemeId` and `IntentActionKind` on `PqChainFormsDeclaration`.
//!   Decision: delegates to `ChainFormsIdentifier::Pq.admits_intent_signer_scheme`, admitting `SignatureSchemeId::MlDsa87` alone across all `Chain_PQ` actions and refusing `Secp256k1`, `Ed25519`, `EcdsaP256`, `EcdsaP384`, `MlDsa65`, and both `RFC 10073` composites (`BS32`, `LC-13`, `X33`).
//!   Dependency: `ChainFormsIdentifier::admits_intent_signer_scheme` from [`chain_forms_port::declaration`], `SignatureSchemeId` from [`protocol_products::key_commitment`], and `IntentActionKind` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `true` solely for `SignatureSchemeId::MlDsa87` and `false` for all other `7` schemes.
//!
//! Branches (`PqChainFormsDeclaration::admits_did_anchor_form`, `is_word_aligned`, and `target_signed_intent_single_use_form`):
//! - `BRANCH-DECLARATION-DID-ANCHOR-WORD-ALIGNMENT-AND-SINGLE-USE-FORM`:
//!   Condition: `admits_did_anchor_form(anchor_form)`, `is_word_aligned(byte_length)`, or `target_signed_intent_single_use_form(declared_byte_length)` is queried on `PqChainFormsDeclaration`.
//!   Decision: delegates DID-anchor admission to `ChainIdentityFormDescriptor::PqBytes64Native.admits_did_anchor_form`, enforces positive `64`-byte `PqWords512` alignment via `ChainWordLayout::PqWords512.is_word_aligned` (`BS33`), and maps `declared_byte_length` onto `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::SignedIntent, declared_byte_length }` without allocating or reading payload bytes.
//!   Dependency: `ChainIdentityFormDescriptor::admits_did_anchor_form` and `ChainWordLayout::is_word_aligned` from [`chain_forms_port::declaration`], `DidDocumentAnchorFormDescriptor` from [`protocol_products::key_commitment`], and `SingleUseFormDescriptor` and `PublicSingleUseMaterialKind::SignedIntent` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns the exact `bool` predicate result or `SingleUseFormDescriptor`.
//!
//! Branches (`PqChainFormsDeclaration::resolve_delivery_transcript_form`):
//! - `BRANCH-DECLARATION-RESOLVE-DELIVERY-CLASSICAL-REFUSED`:
//!   Condition: `resolve_delivery_transcript_form(statement_form)` is called with a standalone classical pairing delivery-statement form (`ChainedSchnorrBls12_381*` or `ChainedSchnorrBn254*`).
//!   Decision: delegates to `ChainDeliveryTranscriptFormDescriptor::resolve(ChainFormsIdentifier::Pq, statement_form)` and refuses standalone classical pairing statements on `Chain_PQ` (`CR-09`, `S32`).
//!   Dependency: `ChainDeliveryTranscriptFormDescriptor::resolve` from [`chain_forms_port::declaration`] and `DeliveryStatementFormDescriptor` from [`protocol_products::delivery_statements`].
//!   Outcome: returns `Err(PqChainFormsDeclarationError::PortDeclaration(ChainFormsDeclarationError::UnsupportedStatementFormForChain { chain_forms: ChainFormsIdentifier::Pq, statement_form }))`.
//! - `BRANCH-DECLARATION-RESOLVE-DELIVERY-ADMITTED`:
//!   Condition: `resolve_delivery_transcript_form(statement_form)` is called with an `UnchainedLnp22Cat5*`, `UnchainedLnp22Cat3*`, or `AlternativeDConjunctive*` delivery-statement form.
//!   Decision: delegates to `ChainDeliveryTranscriptFormDescriptor::resolve(ChainFormsIdentifier::Pq, statement_form)` and selects `PqUnchainedLnp22` or `PqAlternativeDConjunctive` (`CR-09`, `BS33`, `S32`).
//!   Dependency: `ChainDeliveryTranscriptFormDescriptor::resolve` from [`chain_forms_port::declaration`] and `DeliveryStatementFormDescriptor` from [`protocol_products::delivery_statements`].
//!   Outcome: returns `Ok(ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22)` or `Ok(ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive)`.
//!
//! Branches (`PqChainFormsDeclaration::resolve_pop_transcript_form`):
//! - `BRANCH-DECLARATION-RESOLVE-POP-PAIRWISE-OR-CLASSICAL-REFUSED`:
//!   Condition: `resolve_pop_transcript_form(pop_form)` is called with an off-chain `Q17g` pairwise device-pairing PoP form (`MlKem1024PairwiseDeviceBinding`, `MlKem1024P384PairwiseDeviceBinding`) or a standalone classical pairing PoP form (`SchnorrBls12_381Pop`, `SchnorrBn254Pop`).
//!   Decision: delegates to `ChainPopTranscriptFormDescriptor::resolve(ChainFormsIdentifier::Pq, pop_form)` and refuses pairwise and standalone classical PoP forms on `Chain_PQ` (`CR-09`, `S32`).
//!   Dependency: `ChainPopTranscriptFormDescriptor::resolve` from [`chain_forms_port::declaration`] and `PopStatementFormDescriptor` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Err(PqChainFormsDeclarationError::PortDeclaration(ChainFormsDeclarationError::PairwisePopDisallowedOnChain { pop_form }))` or `Err(PqChainFormsDeclarationError::PortDeclaration(ChainFormsDeclarationError::UnsupportedPopFormForChain { chain_forms: ChainFormsIdentifier::Pq, pop_form }))`.
//! - `BRANCH-DECLARATION-RESOLVE-POP-ADMITTED`:
//!   Condition: `resolve_pop_transcript_form(pop_form)` is called with `MlweCat5T1ShortKeyPop`, `MlweCat3T1ShortKeyPop`, or `AlternativeDDualPop`.
//!   Decision: delegates to `ChainPopTranscriptFormDescriptor::resolve(ChainFormsIdentifier::Pq, pop_form)` and selects `PqMlweT1ShortKey` or `PqAlternativeDDual` (`CR-09`, `BS33`, `S32`).
//!   Dependency: `ChainPopTranscriptFormDescriptor::resolve` from [`chain_forms_port::declaration`] and `PopStatementFormDescriptor` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Ok(ChainPopTranscriptFormDescriptor::PqMlweT1ShortKey)` or `Ok(ChainPopTranscriptFormDescriptor::PqAlternativeDDual)`.
//!
//! Branches (`PqChainFormsDeclaration::admit_plan_params`):
//! - `BRANCH-DECLARATION-ADMIT-PLAN-PARAMS-WRONG-MEMBER`:
//!   Condition: `plan_params.expected_chain_forms != ChainFormsIdentifier::Pq`.
//!   Decision: refuses stage plan parameters targeted at `ChainFormsIdentifier::Evm` ahead of fold validation.
//!   Dependency: `ChainFormsPlanParams` and `ChainFormsIdentifier` from [`chain_forms_port::declaration`].
//!   Outcome: returns `Err(PqChainFormsDeclarationError::PlanParamsMemberMismatch { expected_member: ChainFormsIdentifier::Pq, actual_member: plan_params.expected_chain_forms })`.
//! - `BRANCH-DECLARATION-ADMIT-PLAN-PARAMS-INCONSISTENT`:
//!   Condition: `plan_params.expected_chain_forms == ChainFormsIdentifier::Pq` and `plan_params.validate()` fails because `expected_caip2_namespace`, `expected_word_layout`, `expected_principal_form`, `expected_entitlement_form`, or `expected_claim_voucher_form` disagrees with `ChainFormsIdentifier::Pq`.
//!   Decision: delegates consistency validation to `ChainFormsPlanParams::validate` and preserves the port refusal unchanged.
//!   Dependency: `ChainFormsPlanParams::validate` from [`chain_forms_port::declaration`].
//!   Outcome: returns `Err(PqChainFormsDeclarationError::PortDeclaration(ChainFormsDeclarationError::InconsistentPlanParams { identifier: ChainFormsIdentifier::Pq }))`.
//! - `BRANCH-DECLARATION-ADMIT-PLAN-PARAMS-VALID`:
//!   Condition: `plan_params.expected_chain_forms == ChainFormsIdentifier::Pq` and `plan_params.validate()` succeeds.
//!   Decision: admits the verified `Chain_PQ` stage plan parameters (`ChainPq` `CAIP-2` namespace, `PqWords512`, `ProtocolBytes64` principal and entitlement widths, `PqPureMlDsa87` claim vouchers).
//!   Dependency: `ChainFormsPlanParams::validate` from [`chain_forms_port::declaration`].
//!   Outcome: returns `Ok(ChainFormsPlanParamsValidatedSuccessReturn { identifier: ChainFormsIdentifier::Pq })`.
//!
//! Branches (`Display` and `std::error::Error::source` on `PqChainFormsDeclarationError`):
//! - `BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE-NONE`:
//!   Condition: `UnexpectedMemberIdentifier` or `PlanParamsMemberMismatch` is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` renders secret-free diagnostic details using `ChainFormsIdentifier::name` and returns `None` from `Error::source`.
//!   Dependency: `ChainFormsIdentifier::name` from [`chain_forms_port::declaration`] and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message (`std::fmt::Result`) or returns `None`.
//! - `BRANCH-DECLARATION-ERROR-SOURCE-PORT-DECLARATION`:
//!   Condition: `PqChainFormsDeclarationError::PortDeclaration(inner)` is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` renders the secret-free `ChainFormsDeclarationError` diagnostic and surfaces `Some(inner)` intact without erasing type recovery.
//!   Dependency: `ChainFormsDeclarationError` from [`chain_forms_port::declaration`] and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the secret-free diagnostic message (`std::fmt::Result`) or returns `Some(inner)`.
