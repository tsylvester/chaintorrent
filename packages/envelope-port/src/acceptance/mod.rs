//! Envelope algebra, credential-form compatibility, proof-of-possession, and `Q17g` pairwise form acceptance function over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::compatibility_suite`].
//!
//! Owns the single `envelope-port` family acceptance function (`accept_envelope`) and distinct pre-run/pre-decode composition-refusal surface (`EnvelopeCompositionRefusal`) checking validated `EnvelopeMemberDeclaration` records, `EnvelopeStagePlanParams`, and `EnvelopeInputForms` across recipient bearer-delivery (`Module-LWE` Category 5 and Category 3, `Alternative D` `DualModuleLweBls12_381`, and curve-instantiated `ElGamal`) and `Q17g` pairwise device-pairing (`ML-KEM-1024` `0x0042` and `MLKEM1024-P384` `0x0051`) operations.
//! Every decision depends exclusively on static member declarations, stage plan parameters, and closed form descriptors from [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::compatibility_suite`], never reading runtime payload bytes and never consuming move-only single-use wrappers.
//! Because `accept_envelope` takes `Copy` form descriptors rather than product wrappers, `plan-orchestrator` folds DAG stages ahead of member construction with zero side effects, and concrete `envelope-port` implementations inspect borrowed `.form_descriptor()` projections on receipt ahead of `decode_receipt` so any pre-decode form mismatch leaves single-use `WrapCoinsProduct` inputs unconsumed for move recovery inside the runtime family error.
//! `EnvelopeCompositionRefusal` is a standalone value error separate from `EnvelopeError` because DAG fold admission refuses incompatible stage compositions prior to member construction without family failure dispositions or runtime single-use payload custody.
//!
//! Requirements:
//! - `IC-05`
//! - `LC-08`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across closed enum variants):
//! - Four-slot family acceptance signature and deterministic evaluation rules:
//!   - `EnvelopeAcceptanceDeps` (`Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): fieldless collaborator struct preserving the four-slot standalone signature while holding zero unused handles because acceptance evaluates static declarations, plan parameters, and closed form descriptors deterministically in memory.
//!   - `EnvelopeAcceptanceParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub declaration: EnvelopeMemberDeclaration, pub plan_params: EnvelopeStagePlanParams }` over [`crate::declaration`], pairing the selected member's validated static declaration with the stage's pre-run plan parameters.
//!   - `EnvelopeAcceptancePayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub input_forms: EnvelopeInputForms }` over [`crate::declaration`], carrying the upstream-emitted or receipt-inspected closed slot form descriptors.
//!   - `EnvelopeAcceptanceReturn` (`Result<EnvelopeOutputForms, EnvelopeCompositionRefusal>`, returning `EnvelopeOutputForms` from [`crate::declaration`] or `EnvelopeCompositionRefusal` directly with zero per-function return wrapper), `EnvelopeAcceptanceFn` (`fn(&EnvelopeAcceptanceDeps, EnvelopeAcceptanceParams, EnvelopeAcceptancePayload) -> EnvelopeAcceptanceReturn`), and `accept_envelope(deps: &EnvelopeAcceptanceDeps, params: EnvelopeAcceptanceParams, payload: EnvelopeAcceptancePayload) -> EnvelopeAcceptanceReturn`.
//!   - Evaluation checks channel-role alignment (`declaration` vs `plan_params`), stage bundle alignment (`plan_params` vs `input_forms`), operation plan-parameter admission, and input slot descriptors in `EnvelopeInputForms` field order, matching single-variant `CompatibilitySuiteIdFormDescriptor::CanonicalBytes64` and `ParameterSetDigestFormDescriptor::CanonicalBytes64` from [`protocol_products::deployment_identity`] exhaustively without wildcard arms and verifying tag-inclusive `Q17g` pairwise ciphertext bounds via `usize::checked_add` over `AES_256_GCM_TAG_BYTES` from [`protocol_products::envelope_and_pop_forms`].
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `EnvelopeAcceptanceDepsOverrides` (`Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, `Hash`) and `build_envelope_acceptance_deps(overrides: EnvelopeAcceptanceDepsOverrides) -> EnvelopeAcceptanceDeps`.
//!   - `EnvelopeAcceptanceParamsOverrides` (`Clone`, `Debug`, `Default`, `PartialEq`, `Eq`, `Hash`; `{ pub declaration: Option<EnvelopeMemberDeclaration>, pub plan_params: Option<EnvelopeStagePlanParams> }`) and `build_envelope_acceptance_params(overrides: EnvelopeAcceptanceParamsOverrides) -> EnvelopeAcceptanceParams`, defaulting `declaration` via `build_envelope_member_declaration` and `plan_params` via `EnvelopeStagePlanParams::RecipientGenerateKeys(build_recipient_generate_keys_plan_params(Default::default()))` from [`crate::declaration`].
//!   - `EnvelopeAcceptancePayloadOverrides` (`Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, `Hash`; `{ pub input_forms: Option<EnvelopeInputForms> }`) and `build_envelope_acceptance_payload(overrides: EnvelopeAcceptancePayloadOverrides) -> EnvelopeAcceptancePayload`, defaulting `input_forms` matching `build_envelope_acceptance_params(Default::default())` via `build_recipient_generate_keys_input_forms` from [`crate::declaration`] so default built inputs pass `accept_envelope`.
//!   - `mock_accept_envelope(_deps: &EnvelopeAcceptanceDeps, _params: EnvelopeAcceptanceParams, _payload: EnvelopeAcceptancePayload) -> EnvelopeAcceptanceReturn` implementing `EnvelopeAcceptanceFn` with zero extra parameters and returning `Ok(EnvelopeOutputForms::RecipientGenerateKeys(build_recipient_generate_keys_output_forms(Default::default())))` from [`crate::declaration`].
//! - Uniquely owned secret-free thread-safe composition-refusal error `EnvelopeCompositionRefusal` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero closed-set text strings, and zero raw secret bytes):
//!   - Role, bundle, and stage plan-parameter variants:
//!     - `ChannelRoleMismatch { member: EnvelopeIdentifier, declared_role: EnvelopeChannelRole, attempted_role: EnvelopeChannelRole }`;
//!     - `StageBundleDisagreement { member: EnvelopeIdentifier, plan_role: EnvelopeChannelRole, plan_operation: EnvelopeOperation, input_role: EnvelopeChannelRole, input_operation: EnvelopeOperation }`;
//!     - `DisallowedChainForms { member: EnvelopeIdentifier, operation: EnvelopeOperation, attempted_chain_forms: SuiteChainFormsIdentifier }`;
//!     - `ClassicalSignerCommitmentOnPostQuantumChain { member: EnvelopeIdentifier, operation: EnvelopeOperation, relation: EnvelopeCrossSlotRelation, chain_forms: SuiteChainFormsIdentifier, attempted_signer_form: HandshakeKeyCommitmentFormDescriptor }`;
//!     - `PairwiseKemCodePointDisagreement { member: EnvelopeIdentifier, operation: EnvelopeOperation, declared_kem_id: Option<PairwiseHpkeKemId>, attempted_kem_id: PairwiseHpkeKemId }`;
//!     - `IncompatibleCredentialAlgebra { member: EnvelopeIdentifier, operation: EnvelopeOperation, relation: EnvelopeCrossSlotRelation, member_algebra: EnvelopeAlgebraIdentifier, attempted_credential_form: CredentialForm }`;
//!     - `DisallowedWrapCommitMode { member: EnvelopeIdentifier, operation: EnvelopeOperation, relation: EnvelopeCrossSlotRelation, wrap_coins_scope: SingleUseScope, attempted_commit_mode: SingleUseCommitMode }`.
//!   - Seed, principal, signer, key, and proof-of-possession input-slot variants:
//!     - `DisallowedSeedMaterialKind { member: EnvelopeIdentifier, operation: EnvelopeOperation, slot: EnvelopeInputSlot, attempted_material_kind: SecretMaterialKind }`;
//!     - `SeedByteLengthOutOfBounds { member: EnvelopeIdentifier, operation: EnvelopeOperation, slot: EnvelopeInputSlot, min_bytes: usize, max_bytes: usize, attempted_bytes: usize }`;
//!     - `PrincipalFormDisagreement { member: EnvelopeIdentifier, operation: EnvelopeOperation, slot: EnvelopeInputSlot, relation: EnvelopeCrossSlotRelation, chain_forms: SuiteChainFormsIdentifier, expected_form: PrincipalIdFormDescriptor, actual_form: PrincipalIdFormDescriptor }`;
//!     - `SignerKeyCommitmentFormDisagreement { member: EnvelopeIdentifier, operation: EnvelopeOperation, slot: EnvelopeInputSlot, relation: EnvelopeCrossSlotRelation, expected_form: HandshakeKeyCommitmentFormDescriptor, actual_form: HandshakeKeyCommitmentFormDescriptor }`;
//!     - `SecretKeyFormDisagreement { member: EnvelopeIdentifier, operation: EnvelopeOperation, slot: EnvelopeInputSlot, relation: EnvelopeCrossSlotRelation, expected_form: EnvelopeSecretKeyFormDescriptor, actual_form: EnvelopeSecretKeyFormDescriptor }`;
//!     - `PublicKeyFormDisagreement { member: EnvelopeIdentifier, operation: EnvelopeOperation, slot: EnvelopeInputSlot, relation: EnvelopeCrossSlotRelation, expected_form: EnvelopePublicKeyFormDescriptor, actual_form: EnvelopePublicKeyFormDescriptor }`;
//!     - `PopStatementFormDisagreement { member: EnvelopeIdentifier, operation: EnvelopeOperation, slot: EnvelopeInputSlot, relation: EnvelopeCrossSlotRelation, expected_form: PopStatementFormDescriptor, actual_form: PopStatementFormDescriptor }`.
//!   - Pairwise post-quantum anchor, credential, pairwise secrets, wrap-coins, and wrapped-envelope input-slot variants:
//!     - `NonInitialPairwisePqAnchor { member: EnvelopeIdentifier, operation: EnvelopeOperation, slot: EnvelopeInputSlot, relation: EnvelopeCrossSlotRelation, actual_form: PqKeyCommitmentFormDescriptor }`;
//!     - `CredentialPayloadFormDisagreement { member: EnvelopeIdentifier, operation: EnvelopeOperation, slot: EnvelopeInputSlot, relation: EnvelopeCrossSlotRelation, expected_form: CredentialProductFormDescriptor, actual_form: CredentialProductFormDescriptor }`;
//!     - `DisallowedPairwiseSecretsMaterialKind { member: EnvelopeIdentifier, operation: EnvelopeOperation, slot: EnvelopeInputSlot, relation: EnvelopeCrossSlotRelation, expected_material_kind: SecretMaterialKind, attempted_material_kind: SecretMaterialKind }`;
//!     - `PairwiseSecretsByteLengthOutOfBounds { member: EnvelopeIdentifier, operation: EnvelopeOperation, slot: EnvelopeInputSlot, relation: EnvelopeCrossSlotRelation, min_bytes: usize, max_bytes: usize, attempted_bytes: usize }`;
//!     - `WrapCoinsFormDisagreement { member: EnvelopeIdentifier, operation: EnvelopeOperation, slot: EnvelopeInputSlot, relation: EnvelopeCrossSlotRelation, expected_form: WrapCoinsFormDescriptor, actual_form: WrapCoinsFormDescriptor }`;
//!     - `WrappedEnvelopeFormDisagreement { member: EnvelopeIdentifier, operation: EnvelopeOperation, slot: EnvelopeInputSlot, relation: EnvelopeCrossSlotRelation, expected_form: EnvelopeProductFormDescriptor, actual_form: EnvelopeProductFormDescriptor }`.
//!
//! Branches (`accept_envelope`):
//! - `BRANCH-REFUSE-CHANNEL-ROLE-MISMATCH`:
//!   Condition: `params.plan_params.channel_role() != params.declaration.channel_role()`.
//!   Decision: rejects cross-role stage composition so persistent recipient bearer-delivery members never run `Q17g` pairwise device-pairing stages and ephemeral `ML-KEM-1024` pairwise members never run deployment PoP registration or bearer credential delivery.
//!   Dependency: `EnvelopeMemberDeclaration::identifier`, `EnvelopeMemberDeclaration::channel_role`, and `EnvelopeStagePlanParams::channel_role` from [`crate::declaration`].
//!   Outcome: returns `Err(EnvelopeCompositionRefusal::ChannelRoleMismatch { member: params.declaration.identifier(), declared_role: params.declaration.channel_role(), attempted_role: params.plan_params.channel_role() })`.
//! - `BRANCH-REFUSE-STAGE-BUNDLE-DISAGREEMENT`:
//!   Condition: `params.plan_params.channel_role() == params.declaration.channel_role()`, and `payload.input_forms.channel_role() != params.plan_params.channel_role()` or `payload.input_forms.operation() != params.plan_params.operation()`.
//!   Decision: rejects mismatched `(EnvelopeChannelRole, EnvelopeOperation)` variant pairing between `params.plan_params` and `payload.input_forms` ahead of slot-level inspection.
//!   Dependency: `EnvelopeMemberDeclaration::identifier`, `EnvelopeStagePlanParams::channel_role`, `EnvelopeStagePlanParams::operation`, `EnvelopeInputForms::channel_role`, and `EnvelopeInputForms::operation` from [`crate::declaration`].
//!   Outcome: returns `Err(EnvelopeCompositionRefusal::StageBundleDisagreement { member: params.declaration.identifier(), plan_role: params.plan_params.channel_role(), plan_operation: params.plan_params.operation(), input_role: payload.input_forms.channel_role(), input_operation: payload.input_forms.operation() })`.
//! - `BRANCH-REFUSE-DISALLOWED-CHAIN-FORMS`:
//!   Condition: `params.plan_params` and `payload.input_forms` match on `RecipientGenerateKeys` or `RecipientVerifyPop`, and `!params.declaration.admitted_chain_forms().contains(&plan.chain_forms)`.
//!   Decision: refuses stage chain-forms profiles excluded by `params.declaration.admitted_chain_forms()` so purely classical `ElgamalBls12_381*` and `ElgamalBn254*` recipient members cannot register keys or PoPs on post-quantum `Chain_PQ`.
//!   Dependency: `EnvelopeMemberDeclaration::identifier`, `EnvelopeMemberDeclaration::admitted_chain_forms`, and `EnvelopeStagePlanParams::operation` from [`crate::declaration`].
//!   Outcome: returns `Err(EnvelopeCompositionRefusal::DisallowedChainForms { member: params.declaration.identifier(), operation: params.plan_params.operation(), attempted_chain_forms: plan.chain_forms })`.
//! - `BRANCH-REFUSE-CLASSICAL-SIGNER-ON-PQ-CHAIN`:
//!   Condition: `params.plan_params` and `payload.input_forms` match on `RecipientGenerateKeys` or `RecipientVerifyPop` with `plan.chain_forms` admitted by `params.declaration`, `plan.chain_forms == SuiteChainFormsIdentifier::ChainPq`, and `plan.signer_commitment_form != HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake`.
//!   Decision: enforces `EnvelopeCrossSlotRelation::ChainFormsMatchesPrincipalAndHandshake` by refusing classical-inclusive handshake key-commitment descriptors (`LaunchStageHandshake` and `AnySchemeSigner`) on `Chain_PQ`, where registration PoP signers are exclusively post-quantum.
//!   Dependency: `EnvelopeMemberDeclaration::identifier` and `EnvelopeStagePlanParams::operation` from [`crate::declaration`].
//!   Outcome: returns `Err(EnvelopeCompositionRefusal::ClassicalSignerCommitmentOnPostQuantumChain { member: params.declaration.identifier(), operation: params.plan_params.operation(), relation: EnvelopeCrossSlotRelation::ChainFormsMatchesPrincipalAndHandshake, chain_forms: plan.chain_forms, attempted_signer_form: plan.signer_commitment_form })`.
//! - `BRANCH-REFUSE-PAIRWISE-KEM-CODE-POINT-DISAGREEMENT`:
//!   Condition: `params.plan_params` and `payload.input_forms` match on `PairwiseGenerateKeys`, `PairwiseVerifyPop`, `PairwiseWrap`, or `PairwiseUnwrap`, and `params.declaration.pairwise_hpke_kem_id() != Some(plan.hpke_kem_id)`.
//!   Decision: refuses `Q17g` HPKE KEM code-point disagreement between `MlKem1024` (`0x0042` `PureMlKem1024`) and `MlKem1024P384` (`0x0051` `HybridMlKem1024P384`).
//!   Dependency: `EnvelopeMemberDeclaration::identifier`, `EnvelopeMemberDeclaration::pairwise_hpke_kem_id`, and `EnvelopeStagePlanParams::operation` from [`crate::declaration`].
//!   Outcome: returns `Err(EnvelopeCompositionRefusal::PairwiseKemCodePointDisagreement { member: params.declaration.identifier(), operation: params.plan_params.operation(), declared_kem_id: params.declaration.pairwise_hpke_kem_id(), attempted_kem_id: plan.hpke_kem_id })`.
//! - `BRANCH-REFUSE-INCOMPATIBLE-CREDENTIAL-ALGEBRA`:
//!   Condition: `params.plan_params` and `payload.input_forms` match on `RecipientWrap` or `RecipientUnwrap`, and `!params.declaration.accepted_credential_forms().contains(&plan.credential_form)` or `!params.declaration.envelope_algebra().admits_credential_form(plan.credential_form)`.
//!   Decision: enforces `EnvelopeCrossSlotRelation::CredentialMatchesEnvelopeAlgebra` by refusing cross-category lattice pairs (`(MlweCat5, C12MpCat3Asset)` and `(MlweCat3, C12MpCat5Asset)`), cross-curve pairing pairs (`BLS12-381` vs `BN254`), and single-algebra vs `Alternative D` `AlternativeDDualEntitlement` mismatches ahead of slot inspection.
//!   Dependency: `EnvelopeMemberDeclaration::identifier`, `EnvelopeMemberDeclaration::accepted_credential_forms`, `EnvelopeMemberDeclaration::envelope_algebra`, and `EnvelopeStagePlanParams::operation` from [`crate::declaration`], and `EnvelopeAlgebraIdentifier::admits_credential_form` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Err(EnvelopeCompositionRefusal::IncompatibleCredentialAlgebra { member: params.declaration.identifier(), operation: params.plan_params.operation(), relation: EnvelopeCrossSlotRelation::CredentialMatchesEnvelopeAlgebra, member_algebra: params.declaration.envelope_algebra(), attempted_credential_form: plan.credential_form })`.
//! - `BRANCH-REFUSE-DISALLOWED-WRAP-COMMIT-MODE`:
//!   Condition: `params.plan_params` and `payload.input_forms` match on `RecipientWrap` (with `plan.credential_form` admitted by `params.declaration` and `wrap_coins_scope = plan.credential_form.identity_scope().to_single_use_scope()`) or `PairwiseWrap` (with `plan.hpke_kem_id` matching `params.declaration` and `wrap_coins_scope = SingleUseScope::Unscoped`), and `!params.declaration.accepted_wrap_commit_modes().contains(&plan.commit_mode)` or (`plan.commit_mode == SingleUseCommitMode::HolderAssistedGrantEmission` and `!wrap_coins_scope.admits_holder_assisted_grant()`).
//!   Decision: enforces `EnvelopeCrossSlotRelation::WrapCoinsMatchesEnvelopeAndCommitMode` by refusing `DurableStoreCustody` on stateless memory-only wrap coins and refusing `HolderAssistedGrantEmission` on `EntitlementScope` (`AlternativeDDualEntitlement`, `BonehBoyenBls12_381Entitlement`, and `BonehBoyenBn254Entitlement`) and `Unscoped` (`Q17g` pairwise) wrap coins, catching scope-disallowed holder-grant emission even on `Elgamal*` members whose member-wide `accepted_wrap_commit_modes` includes `HolderAssistedGrantEmission` for `Asset`-scoped credentials.
//!   Dependency: `EnvelopeMemberDeclaration::identifier`, `EnvelopeMemberDeclaration::accepted_wrap_commit_modes`, and `EnvelopeStagePlanParams::operation` from [`crate::declaration`], `CredentialForm::identity_scope` and `IdentityScope::to_single_use_scope` from [`protocol_products::credential_forms`], and `SingleUseScope::admits_holder_assisted_grant` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(EnvelopeCompositionRefusal::DisallowedWrapCommitMode { member: params.declaration.identifier(), operation: params.plan_params.operation(), relation: EnvelopeCrossSlotRelation::WrapCoinsMatchesEnvelopeAndCommitMode, wrap_coins_scope, attempted_commit_mode: plan.commit_mode })`.
//! - `BRANCH-REFUSE-DISALLOWED-SEED-MATERIAL-KIND`:
//!   Condition: plan parameters pass on `RecipientGenerateKeys` or `PairwiseGenerateKeys`, and `!params.declaration.accepted_seed_material_kinds().contains(&input.key_generation_seed_form.material_kind())` (including `SecretMaterialKind::HolderSeed` and any classification outside `[DerivedKeyMaterial, EntropyDraw]`).
//!   Decision: rejects non-seed or `root`-confined `HolderSeed` secret classifications on `EnvelopeInputSlot::KeyGenerationSeed` ahead of receipt decoding or key generation.
//!   Dependency: `EnvelopeMemberDeclaration::identifier`, `EnvelopeMemberDeclaration::accepted_seed_material_kinds`, and `EnvelopeStagePlanParams::operation` from [`crate::declaration`], and `SecretFormDescriptor::material_kind` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(EnvelopeCompositionRefusal::DisallowedSeedMaterialKind { member: params.declaration.identifier(), operation: params.plan_params.operation(), slot: EnvelopeInputSlot::KeyGenerationSeed, attempted_material_kind: input.key_generation_seed_form.material_kind() })`.
//! - `BRANCH-REFUSE-SEED-BYTE-LENGTH-OUT-OF-BOUNDS`:
//!   Condition: plan parameters and `key_generation_seed_form.material_kind()` pass on `RecipientGenerateKeys` or `PairwiseGenerateKeys`, and `input.key_generation_seed_form.declared_byte_length() < params.declaration.min_seed_bytes()` or `input.key_generation_seed_form.declared_byte_length() > params.declaration.max_seed_bytes()` (outside `32..=64`).
//!   Decision: rejects under-width (`< 256`-bit) or oversized (`> 512`-bit) key-generation seed descriptors on `EnvelopeInputSlot::KeyGenerationSeed`.
//!   Dependency: `EnvelopeMemberDeclaration::identifier`, `EnvelopeMemberDeclaration::min_seed_bytes`, `EnvelopeMemberDeclaration::max_seed_bytes`, and `EnvelopeStagePlanParams::operation` from [`crate::declaration`], and `SecretFormDescriptor::declared_byte_length` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(EnvelopeCompositionRefusal::SeedByteLengthOutOfBounds { member: params.declaration.identifier(), operation: params.plan_params.operation(), slot: EnvelopeInputSlot::KeyGenerationSeed, min_bytes: params.declaration.min_seed_bytes(), max_bytes: params.declaration.max_seed_bytes(), attempted_bytes: input.key_generation_seed_form.declared_byte_length() })`.
//! - `BRANCH-REFUSE-SECRET-KEY-FORM-DISAGREEMENT`:
//!   Condition: plan parameters pass on `RecipientUnwrap` or `PairwiseUnwrap`, and `input.recipient_secret_key_form != params.declaration.secret_key_form()`.
//!   Decision: enforces `EnvelopeCrossSlotRelation::SecretKeyMatchesMemberAlgebra` on `EnvelopeInputSlot::RecipientSecretKey` so wrong-category, wrong-curve, wrong-role, or misclassified-custody secret-key descriptors are refused ahead of receipt decoding.
//!   Dependency: `EnvelopeMemberDeclaration::identifier`, `EnvelopeMemberDeclaration::secret_key_form`, and `EnvelopeStagePlanParams::operation` from [`crate::declaration`].
//!   Outcome: returns `Err(EnvelopeCompositionRefusal::SecretKeyFormDisagreement { member: params.declaration.identifier(), operation: params.plan_params.operation(), slot: EnvelopeInputSlot::RecipientSecretKey, relation: EnvelopeCrossSlotRelation::SecretKeyMatchesMemberAlgebra, expected_form: params.declaration.secret_key_form(), actual_form: input.recipient_secret_key_form })`.
//! - `BRANCH-REFUSE-PUBLIC-KEY-FORM-DISAGREEMENT`:
//!   Condition: preceding plan-parameter (and `RecipientSecretKey` on `Unwrap`) checks pass on `RecipientVerifyPop`, `PairwiseVerifyPop`, `RecipientWrap`, `PairwiseWrap`, `RecipientUnwrap`, or `PairwiseUnwrap`, and `input.recipient_public_key_form != params.declaration.public_key_form()`.
//!   Decision: enforces `EnvelopeCrossSlotRelation::PublicKeyMatchesMemberAlgebra` on `EnvelopeInputSlot::RecipientPublicKey` across recipient and `Q17g` pairwise verification, wrap, and unwrap stages.
//!   Dependency: `EnvelopeMemberDeclaration::identifier`, `EnvelopeMemberDeclaration::public_key_form`, and `EnvelopeStagePlanParams::operation` from [`crate::declaration`].
//!   Outcome: returns `Err(EnvelopeCompositionRefusal::PublicKeyFormDisagreement { member: params.declaration.identifier(), operation: params.plan_params.operation(), slot: EnvelopeInputSlot::RecipientPublicKey, relation: EnvelopeCrossSlotRelation::PublicKeyMatchesMemberAlgebra, expected_form: params.declaration.public_key_form(), actual_form: input.recipient_public_key_form })`.
//! - `BRANCH-REFUSE-POP-STATEMENT-FORM-DISAGREEMENT`:
//!   Condition: plan-parameter and `RecipientPublicKey` checks pass on `RecipientVerifyPop` or `PairwiseVerifyPop`, and `input.pop_statement_form != params.declaration.pop_statement_form()`.
//!   Decision: enforces `EnvelopeCrossSlotRelation::PopMatchesPublicKeyAndCommitments` on `EnvelopeInputSlot::PopStatement`, requiring `MlweCat5T1ShortKeyPop`, `MlweCat3T1ShortKeyPop`, `AlternativeDDualPop`, `SchnorrBls12_381Pop`, `SchnorrBn254Pop`, `MlKem1024PairwiseDeviceBinding`, or `MlKem1024P384PairwiseDeviceBinding` matching the member's declared public-key algebra.
//!   Dependency: `EnvelopeMemberDeclaration::identifier`, `EnvelopeMemberDeclaration::pop_statement_form`, and `EnvelopeStagePlanParams::operation` from [`crate::declaration`].
//!   Outcome: returns `Err(EnvelopeCompositionRefusal::PopStatementFormDisagreement { member: params.declaration.identifier(), operation: params.plan_params.operation(), slot: EnvelopeInputSlot::PopStatement, relation: EnvelopeCrossSlotRelation::PopMatchesPublicKeyAndCommitments, expected_form: params.declaration.pop_statement_form(), actual_form: input.pop_statement_form })`.
//! - `BRANCH-REFUSE-PRINCIPAL-FORM-DISAGREEMENT`:
//!   Condition: preceding plan-parameter, seed or public-key/PoP, and `CompatibilitySuite` (`CompatibilitySuiteIdFormDescriptor::CanonicalBytes64`) checks pass on `RecipientGenerateKeys` or `RecipientVerifyPop`, and `input.recipient_principal_form != plan.chain_forms.principal_form()`.
//!   Decision: enforces `EnvelopeCrossSlotRelation::ChainFormsMatchesPrincipalAndHandshake` on `EnvelopeInputSlot::RecipientPrincipal`, requiring `PrincipalIdFormDescriptor::EvmBytes20` on `SuiteChainFormsIdentifier::Evm` and `PrincipalIdFormDescriptor::ProtocolBytes64` on `SuiteChainFormsIdentifier::ChainPq`.
//!   Dependency: `EnvelopeMemberDeclaration::identifier` and `EnvelopeStagePlanParams::operation` from [`crate::declaration`], and `SuiteChainFormsIdentifier::principal_form` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(EnvelopeCompositionRefusal::PrincipalFormDisagreement { member: params.declaration.identifier(), operation: params.plan_params.operation(), slot: EnvelopeInputSlot::RecipientPrincipal, relation: EnvelopeCrossSlotRelation::ChainFormsMatchesPrincipalAndHandshake, chain_forms: plan.chain_forms, expected_form: plan.chain_forms.principal_form(), actual_form: input.recipient_principal_form })`.
//! - `BRANCH-REFUSE-SIGNER-COMMITMENT-FORM-DISAGREEMENT`:
//!   Condition: preceding checks including `RecipientPrincipal` pass on `RecipientGenerateKeys` or `RecipientVerifyPop`, and `input.signer_key_commitment_form != plan.signer_commitment_form`.
//!   Decision: enforces `EnvelopeCrossSlotRelation::ChainFormsMatchesPrincipalAndHandshake` on `EnvelopeInputSlot::SignerKeyCommitment` so the input signer key-commitment descriptor matches the stage's admitted `plan.signer_commitment_form`.
//!   Dependency: `EnvelopeMemberDeclaration::identifier` and `EnvelopeStagePlanParams::operation` from [`crate::declaration`].
//!   Outcome: returns `Err(EnvelopeCompositionRefusal::SignerKeyCommitmentFormDisagreement { member: params.declaration.identifier(), operation: params.plan_params.operation(), slot: EnvelopeInputSlot::SignerKeyCommitment, relation: EnvelopeCrossSlotRelation::ChainFormsMatchesPrincipalAndHandshake, expected_form: plan.signer_commitment_form, actual_form: input.signer_key_commitment_form })`.
//! - `BRANCH-REFUSE-NON-INITIAL-PAIRWISE-PQ-ANCHOR`:
//!   Condition: preceding checks pass on `PairwiseGenerateKeys`, `PairwiseVerifyPop`, `PairwiseWrap`, or `PairwiseUnwrap`, and `input.root_pq_anchor_form != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor` (`EnvelopeInputSlot::RootPqAnchor`, checked ahead of `ReaderPqAnchor` on `PairwiseWrap` and `PairwiseUnwrap`) or `input.reader_pq_anchor_form != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor` (`EnvelopeInputSlot::ReaderPqAnchor`).
//!   Decision: enforces `EnvelopeCrossSlotRelation::PairwiseAnchorsRequireInitialMlDsa87` by refusing `PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87` on `Q17g` pairwise stages, because pairwise key, PoP, and secret-sync encodings bind compact `InitialMlDsa87Anchor` device commitments rather than `7_553`-byte rotation-calldata frames.
//!   Dependency: `EnvelopeMemberDeclaration::identifier` and `EnvelopeStagePlanParams::operation` from [`crate::declaration`].
//!   Outcome: returns `Err(EnvelopeCompositionRefusal::NonInitialPairwisePqAnchor { member: params.declaration.identifier(), operation: params.plan_params.operation(), slot, relation: EnvelopeCrossSlotRelation::PairwiseAnchorsRequireInitialMlDsa87, actual_form })`.
//! - `BRANCH-REFUSE-CREDENTIAL-PAYLOAD-FORM-DISAGREEMENT`:
//!   Condition: preceding plan-parameter, `RecipientPublicKey`, and `ParameterSetDigest` (`ParameterSetDigestFormDescriptor::CanonicalBytes64`) checks pass on `RecipientWrap`, and `input.credential_payload_form != CredentialProductFormDescriptor::from_credential_form(plan.credential_form)`.
//!   Decision: enforces `EnvelopeCrossSlotRelation::CredentialMatchesEnvelopeAlgebra` on `EnvelopeInputSlot::CredentialPayload` so the credential product descriptor agrees with `plan.credential_form`.
//!   Dependency: `EnvelopeMemberDeclaration::identifier` and `EnvelopeStagePlanParams::operation` from [`crate::declaration`], and `CredentialProductFormDescriptor::from_credential_form` from [`protocol_products::credential_forms`].
//!   Outcome: returns `Err(EnvelopeCompositionRefusal::CredentialPayloadFormDisagreement { member: params.declaration.identifier(), operation: params.plan_params.operation(), slot: EnvelopeInputSlot::CredentialPayload, relation: EnvelopeCrossSlotRelation::CredentialMatchesEnvelopeAlgebra, expected_form: CredentialProductFormDescriptor::from_credential_form(plan.credential_form), actual_form: input.credential_payload_form })`.
//! - `BRANCH-REFUSE-DISALLOWED-PAIRWISE-SECRETS-MATERIAL-KIND`:
//!   Condition: preceding plan-parameter, `RecipientPublicKey`, `RootPqAnchor`, and `ReaderPqAnchor` checks pass on `PairwiseWrap`, and `Some(input.pairwise_secrets_form.material_kind()) != params.declaration.pairwise_synced_secret_material_kind()` (`SecretMaterialKind::RecipientEnvelopeSecret`).
//!   Decision: enforces `EnvelopeCrossSlotRelation::PairwiseSecretsRequireRecipientEnvelopeMaterial` on `EnvelopeInputSlot::PairwiseSecretsPayload` so `root`-confined `HolderSeed`, signing keys, decrypted credentials, piece-group keys, and pairing ephemera are never synced over a `Q17g` reader-pairing envelope.
//!   Dependency: `EnvelopeMemberDeclaration::identifier`, `EnvelopeMemberDeclaration::pairwise_synced_secret_material_kind`, and `EnvelopeStagePlanParams::operation` from [`crate::declaration`], and `SecretFormDescriptor::material_kind` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(EnvelopeCompositionRefusal::DisallowedPairwiseSecretsMaterialKind { member: params.declaration.identifier(), operation: params.plan_params.operation(), slot: EnvelopeInputSlot::PairwiseSecretsPayload, relation: EnvelopeCrossSlotRelation::PairwiseSecretsRequireRecipientEnvelopeMaterial, expected_material_kind: SecretMaterialKind::RecipientEnvelopeSecret, attempted_material_kind: input.pairwise_secrets_form.material_kind() })`.
//! - `BRANCH-REFUSE-PAIRWISE-SECRETS-BYTE-LENGTH-OUT-OF-BOUNDS`:
//!   Condition: preceding checks including `pairwise_secrets_form.material_kind() == SecretMaterialKind::RecipientEnvelopeSecret` pass on `PairwiseWrap`, and `attempted_bytes = input.pairwise_secrets_form.declared_byte_length()` lies below `params.declaration.min_pairwise_plaintext_secrets_bytes()`, exceeds `params.declaration.max_pairwise_plaintext_secrets_bytes()`, or causes `attempted_bytes.checked_add(AES_256_GCM_TAG_BYTES)` to overflow or fall outside `MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES..=MAX_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES` (`32..=262_144`).
//!   Decision: enforces `EnvelopeCrossSlotRelation::PairwiseSecretsRequireRecipientEnvelopeMaterial` plaintext (`16..=262_128`) and checked `AES-256-GCM` tag-inclusive (`32..=262_144`) byte bounds on `EnvelopeInputSlot::PairwiseSecretsPayload` from `SecretFormDescriptor::declared_byte_length` alone without reading secret bytes.
//!   Dependency: `EnvelopeMemberDeclaration::identifier`, `EnvelopeMemberDeclaration::min_pairwise_plaintext_secrets_bytes`, `EnvelopeMemberDeclaration::max_pairwise_plaintext_secrets_bytes`, and `EnvelopeStagePlanParams::operation` from [`crate::declaration`], `SecretFormDescriptor::declared_byte_length` from [`boundary_wrappers::secret_wrapper`], `AES_256_GCM_TAG_BYTES`, `MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES`, and `MAX_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES` from [`protocol_products::envelope_and_pop_forms`], and `usize::checked_add`.
//!   Outcome: returns `Err(EnvelopeCompositionRefusal::PairwiseSecretsByteLengthOutOfBounds { member: params.declaration.identifier(), operation: params.plan_params.operation(), slot: EnvelopeInputSlot::PairwiseSecretsPayload, relation: EnvelopeCrossSlotRelation::PairwiseSecretsRequireRecipientEnvelopeMaterial, min_bytes: params.declaration.min_pairwise_plaintext_secrets_bytes(), max_bytes: params.declaration.max_pairwise_plaintext_secrets_bytes(), attempted_bytes })`.
//! - `BRANCH-REFUSE-WRAP-COINS-FORM-DISAGREEMENT`:
//!   Condition: preceding plan-parameter and non-single-use slot checks pass on `RecipientWrap` (with `expected_envelope_form = EnvelopeProductFormDescriptor::from_credential_form(plan.credential_form)`) or `PairwiseWrap` (with `expected_envelope_form` mapped from `plan.hpke_kem_id` to `MlKem1024PairwiseSecretSync` or `MlKem1024P384PairwiseSecretSync`), and `input.wrap_coins_form != WrapCoinsFormDescriptor::from_envelope_form(expected_envelope_form)` or `!params.declaration.accepted_wrap_coins_forms().contains(&input.wrap_coins_form)`.
//!   Decision: enforces `EnvelopeCrossSlotRelation::WrapCoinsMatchesEnvelopeAndCommitMode` on single-use `EnvelopeInputSlot::WrapCoins` without touching or consuming any runtime `WrapCoinsProduct`.
//!   Dependency: `EnvelopeMemberDeclaration::identifier`, `EnvelopeMemberDeclaration::accepted_wrap_coins_forms`, and `EnvelopeStagePlanParams::operation` from [`crate::declaration`], and `EnvelopeProductFormDescriptor::from_credential_form` and `WrapCoinsFormDescriptor::from_envelope_form` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Err(EnvelopeCompositionRefusal::WrapCoinsFormDisagreement { member: params.declaration.identifier(), operation: params.plan_params.operation(), slot: EnvelopeInputSlot::WrapCoins, relation: EnvelopeCrossSlotRelation::WrapCoinsMatchesEnvelopeAndCommitMode, expected_form: WrapCoinsFormDescriptor::from_envelope_form(expected_envelope_form), actual_form: input.wrap_coins_form })`.
//! - `BRANCH-REFUSE-WRAPPED-ENVELOPE-FORM-DISAGREEMENT`:
//!   Condition: preceding plan-parameter, `RecipientSecretKey`, `RecipientPublicKey`, and `ParameterSetDigest` (on `RecipientUnwrap`, with `expected_envelope_form = EnvelopeProductFormDescriptor::from_credential_form(plan.credential_form)`) or `RootPqAnchor` and `ReaderPqAnchor` (on `PairwiseUnwrap`, with `expected_envelope_form` mapped from `plan.hpke_kem_id` to `MlKem1024PairwiseSecretSync` or `MlKem1024P384PairwiseSecretSync`) checks pass, and `input.wrapped_envelope_form != expected_envelope_form` or `!params.declaration.accepted_envelope_forms().contains(&input.wrapped_envelope_form)`.
//!   Decision: enforces `EnvelopeCrossSlotRelation::UnwrapOutputInheritsEnvelopeForm` on `EnvelopeInputSlot::WrappedEnvelope` so mismatched category, curve, dual, or `Q17g` pairwise envelope descriptors are refused ahead of ciphertext decoding.
//!   Dependency: `EnvelopeMemberDeclaration::identifier`, `EnvelopeMemberDeclaration::accepted_envelope_forms`, and `EnvelopeStagePlanParams::operation` from [`crate::declaration`], and `EnvelopeProductFormDescriptor::from_credential_form` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Err(EnvelopeCompositionRefusal::WrappedEnvelopeFormDisagreement { member: params.declaration.identifier(), operation: params.plan_params.operation(), slot: EnvelopeInputSlot::WrappedEnvelope, relation: EnvelopeCrossSlotRelation::UnwrapOutputInheritsEnvelopeForm, expected_form: expected_envelope_form, actual_form: input.wrapped_envelope_form })`.
//! - `BRANCH-ACCEPT-RECIPIENT-GENERATE-KEYS`:
//!   Condition: `params.declaration` is a `RecipientDelivery` member, `params.plan_params` is `RecipientGenerateKeys(plan)`, `payload.input_forms` is `RecipientGenerateKeys(input)`, `plan.chain_forms` is admitted by `params.declaration` (with `plan.signer_commitment_form == PostQuantumOrHybridHandshake` on `ChainPq`), `input.key_generation_seed_form` carries `[DerivedKeyMaterial, EntropyDraw]` within `32..=64` bytes, `input.compatibility_suite_form` is `CompatibilitySuiteIdFormDescriptor::CanonicalBytes64`, `input.recipient_principal_form == plan.chain_forms.principal_form()`, and `input.signer_key_commitment_form == plan.signer_commitment_form`.
//!   Decision: projects the member's declared recipient public-key, `CustodyProtected` secret-key, and registration PoP statement (`T1` short-key PoP, `Alternative D` dual PoP, or Schnorr PoP) output form descriptors without reading payload bytes.
//!   Dependency: `EnvelopeMemberDeclaration::public_key_form`, `EnvelopeMemberDeclaration::secret_key_form`, and `EnvelopeMemberDeclaration::pop_statement_form` from [`crate::declaration`].
//!   Outcome: returns `Ok(EnvelopeOutputForms::RecipientGenerateKeys(RecipientGenerateKeysOutputForms { public_key_form: params.declaration.public_key_form(), secret_key_form: params.declaration.secret_key_form(), pop_statement_form: params.declaration.pop_statement_form() }))`.
//! - `BRANCH-ACCEPT-PAIRWISE-GENERATE-KEYS`:
//!   Condition: `params.declaration` is a `PairwiseDevicePairing` member, `params.plan_params` is `PairwiseGenerateKeys(plan)` with `params.declaration.pairwise_hpke_kem_id() == Some(plan.hpke_kem_id)`, `payload.input_forms` is `PairwiseGenerateKeys(input)`, `input.key_generation_seed_form` carries `[DerivedKeyMaterial, EntropyDraw]` within `32..=64` bytes, and `input.reader_pq_anchor_form == PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`.
//!   Decision: projects the member's `Q17g` pairwise ephemeral public-key and `MemoryOnly` `EphemeralPairingSecret` (`dk_pair`) secret-key output form descriptors (`0x0042` or `0x0051`) omitting `RegistrationPop`.
//!   Dependency: `EnvelopeMemberDeclaration::public_key_form` and `EnvelopeMemberDeclaration::secret_key_form` from [`crate::declaration`].
//!   Outcome: returns `Ok(EnvelopeOutputForms::PairwiseGenerateKeys(PairwiseGenerateKeysOutputForms { public_key_form: params.declaration.public_key_form(), secret_key_form: params.declaration.secret_key_form() }))`.
//! - `BRANCH-ACCEPT-RECIPIENT-VERIFY-POP`:
//!   Condition: `params.declaration` is a `RecipientDelivery` member, `params.plan_params` is `RecipientVerifyPop(plan)`, `payload.input_forms` is `RecipientVerifyPop(input)`, `plan.chain_forms` and `plan.signer_commitment_form` pass chain-forms and `ChainPq` post-quantum signer checks, `input.recipient_public_key_form == params.declaration.public_key_form()`, `input.pop_statement_form == params.declaration.pop_statement_form()`, `input.compatibility_suite_form` is `CompatibilitySuiteIdFormDescriptor::CanonicalBytes64`, `input.recipient_principal_form == plan.chain_forms.principal_form()`, and `input.signer_key_commitment_form == plan.signer_commitment_form`.
//!   Decision: projects `VerifiedPopFormDescriptor::RecipientRegistration` inheriting `algebra` from `params.declaration.envelope_algebra()`, `principal_form` from `input.recipient_principal_form`, and `signer_commitment_form` from `input.signer_key_commitment_form`.
//!   Dependency: `EnvelopeMemberDeclaration::envelope_algebra` from [`crate::declaration`].
//!   Outcome: returns `Ok(EnvelopeOutputForms::RecipientVerifyPop(RecipientVerifyPopOutputForms { verified_pop_form: VerifiedPopFormDescriptor::RecipientRegistration { algebra: params.declaration.envelope_algebra(), principal_form: input.recipient_principal_form, signer_commitment_form: input.signer_key_commitment_form } }))`.
//! - `BRANCH-ACCEPT-PAIRWISE-VERIFY-POP`:
//!   Condition: `params.declaration` is a `PairwiseDevicePairing` member, `params.plan_params` is `PairwiseVerifyPop(plan)` with `params.declaration.pairwise_hpke_kem_id() == Some(plan.hpke_kem_id)`, `payload.input_forms` is `PairwiseVerifyPop(input)`, `input.recipient_public_key_form == params.declaration.public_key_form()`, `input.pop_statement_form == params.declaration.pop_statement_form()`, and `input.reader_pq_anchor_form == PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`.
//!   Decision: projects `VerifiedPopFormDescriptor::PairwiseDeviceBinding` inheriting `hpke_kem_id` from `plan.hpke_kem_id` and `reader_anchor_form` from `input.reader_pq_anchor_form`.
//!   Dependency: none.
//!   Outcome: returns `Ok(EnvelopeOutputForms::PairwiseVerifyPop(PairwiseVerifyPopOutputForms { verified_pop_form: VerifiedPopFormDescriptor::PairwiseDeviceBinding { hpke_kem_id: plan.hpke_kem_id, reader_anchor_form: input.reader_pq_anchor_form } }))`.
//! - `BRANCH-ACCEPT-RECIPIENT-WRAP`:
//!   Condition: `params.declaration` is a `RecipientDelivery` member, `params.plan_params` is `RecipientWrap(plan)`, `payload.input_forms` is `RecipientWrap(input)`, `plan.credential_form` and `plan.commit_mode` pass algebra and scope-governed commit-mode checks, `input.recipient_public_key_form == params.declaration.public_key_form()`, `input.parameter_set_digest_form` is `ParameterSetDigestFormDescriptor::CanonicalBytes64`, `input.credential_payload_form == CredentialProductFormDescriptor::from_credential_form(plan.credential_form)`, and `input.wrap_coins_form == WrapCoinsFormDescriptor::from_envelope_form(EnvelopeProductFormDescriptor::from_credential_form(plan.credential_form))`.
//!   Decision: projects the emitted `EnvelopeProductFormDescriptor::from_credential_form(plan.credential_form)` and inherits `wrap_coins_commit_scope` (`AssetScope` or `EntitlementScope`) from `input.wrap_coins_form.single_use_scope()`.
//!   Dependency: `EnvelopeProductFormDescriptor::from_credential_form` and `WrapCoinsFormDescriptor::single_use_scope` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Ok(EnvelopeOutputForms::RecipientWrap(RecipientWrapOutputForms { envelope_form: EnvelopeProductFormDescriptor::from_credential_form(plan.credential_form), wrap_coins_commit_scope: input.wrap_coins_form.single_use_scope() }))`.
//! - `BRANCH-ACCEPT-PAIRWISE-WRAP`:
//!   Condition: `params.declaration` is a `PairwiseDevicePairing` member, `params.plan_params` is `PairwiseWrap(plan)` with `params.declaration.pairwise_hpke_kem_id() == Some(plan.hpke_kem_id)` and `plan.commit_mode == SingleUseCommitMode::OutputEmission`, `payload.input_forms` is `PairwiseWrap(input)`, `input.recipient_public_key_form == params.declaration.public_key_form()`, `input.root_pq_anchor_form` and `input.reader_pq_anchor_form` both equal `PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`, `input.pairwise_secrets_form` carries `SecretMaterialKind::RecipientEnvelopeSecret` within `16..=262_128` bytes (`32..=262_144` tag-inclusive), and `input.wrap_coins_form` matches `expected_envelope_form` (`MlKem1024PairwiseSecretSync` or `MlKem1024P384PairwiseSecretSync`).
//!   Decision: projects the emitted `Q17g` pairwise secret-sync `EnvelopeProductFormDescriptor` and inherits `wrap_coins_commit_scope` (`SingleUseScope::Unscoped`) from `input.wrap_coins_form.single_use_scope()`.
//!   Dependency: `WrapCoinsFormDescriptor::single_use_scope` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Ok(EnvelopeOutputForms::PairwiseWrap(PairwiseWrapOutputForms { envelope_form: expected_envelope_form, wrap_coins_commit_scope: input.wrap_coins_form.single_use_scope() }))`.
//! - `BRANCH-ACCEPT-RECIPIENT-UNWRAP`:
//!   Condition: `params.declaration` is a `RecipientDelivery` member, `params.plan_params` is `RecipientUnwrap(plan)` with `plan.credential_form` admitted by `params.declaration`, `payload.input_forms` is `RecipientUnwrap(input)`, `input.recipient_secret_key_form == params.declaration.secret_key_form()`, `input.recipient_public_key_form == params.declaration.public_key_form()`, `input.parameter_set_digest_form` is `ParameterSetDigestFormDescriptor::CanonicalBytes64`, and `input.wrapped_envelope_form == EnvelopeProductFormDescriptor::from_credential_form(plan.credential_form)`.
//!   Decision: enforces `EnvelopeCrossSlotRelation::UnwrapOutputInheritsEnvelopeForm` by projecting `CredentialProductFormDescriptor::from_credential_form(plan.credential_form)` inherited from `input.wrapped_envelope_form`.
//!   Dependency: `CredentialProductFormDescriptor::from_credential_form` from [`protocol_products::credential_forms`].
//!   Outcome: returns `Ok(EnvelopeOutputForms::RecipientUnwrap(RecipientUnwrapOutputForms { credential_form: CredentialProductFormDescriptor::from_credential_form(plan.credential_form) }))`.
//! - `BRANCH-ACCEPT-PAIRWISE-UNWRAP`:
//!   Condition: `params.declaration` is a `PairwiseDevicePairing` member, `params.plan_params` is `PairwiseUnwrap(plan)` with `params.declaration.pairwise_hpke_kem_id() == Some(plan.hpke_kem_id)`, `payload.input_forms` is `PairwiseUnwrap(input)`, `input.recipient_secret_key_form == params.declaration.secret_key_form()`, `input.recipient_public_key_form == params.declaration.public_key_form()`, `input.root_pq_anchor_form` and `input.reader_pq_anchor_form` both equal `PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`, and `input.wrapped_envelope_form` matches `expected_envelope_form` (`MlKem1024PairwiseSecretSync` or `MlKem1024P384PairwiseSecretSync`).
//!   Decision: enforces `EnvelopeCrossSlotRelation::UnwrapOutputInheritsEnvelopeForm` by projecting finite `PairwiseSyncedSecretsFormDescriptor::RecipientEnvelopeSecretBundle` without reading runtime ciphertext lengths.
//!   Dependency: none.
//!   Outcome: returns `Ok(EnvelopeOutputForms::PairwiseUnwrap(PairwiseUnwrapOutputForms { synced_secrets_form: PairwiseSyncedSecretsFormDescriptor::RecipientEnvelopeSecretBundle }))`.
//!
//! Branches (`EnvelopeCompositionRefusal::fmt` for `std::fmt::Display` and `std::error::Error::source` for `EnvelopeCompositionRefusal`):
//! - `BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE`:
//!   Condition: any closed `EnvelopeCompositionRefusal` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats a secret-free diagnostic rendering every closed identifier and form descriptor via its `name()` method (never `Debug` text or raw secret bytes) and returns `None` from `source()` because every composition refusal originates directly in `envelope-port/acceptance`.
//!   Dependency: `name()` on closed identifiers and form descriptors across [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::compatibility_suite`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: `fmt` writes the secret-free diagnostic message and returns `std::fmt::Result`, and `source` returns `None`.

mod error_fmt;
mod evaluation;
mod evaluation_stages;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_accept_and_display;
#[cfg(test)]
mod test_chain_and_signer_plan_refusals;
#[cfg(test)]
mod test_commitment_and_anchor_refusals;
#[cfg(test)]
mod test_error_fmt;
#[cfg(test)]
mod test_payload_and_envelope_refusals;
#[cfg(test)]
mod test_plan_param_refusals;
#[cfg(test)]
mod test_slot_refusals;
#[cfg(test)]
mod test_wrap_unwrap_and_pairwise_accept;

use crate::declaration::{EnvelopeIdentifier, EnvelopeInputForms, EnvelopeStagePlanParams};

use self::evaluation_stages::{
    accept_pairwise_generate_keys, accept_pairwise_unwrap, accept_pairwise_verify_pop,
    accept_pairwise_wrap, accept_recipient_generate_keys, accept_recipient_unwrap,
    accept_recipient_verify_pop, accept_recipient_wrap,
};
pub use self::interface::{
    EnvelopeAcceptanceDeps, EnvelopeAcceptanceFn, EnvelopeAcceptanceParams,
    EnvelopeAcceptancePayload, EnvelopeAcceptanceReturn, EnvelopeCompositionRefusal,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    EnvelopeAcceptanceDepsOverrides, EnvelopeAcceptanceParamsOverrides,
    EnvelopeAcceptancePayloadOverrides, build_envelope_acceptance_deps,
    build_envelope_acceptance_params, build_envelope_acceptance_payload, mock_accept_envelope,
};

const fn stage_bundle_disagreement(
    member: EnvelopeIdentifier,
    plan_params: &EnvelopeStagePlanParams,
    input_forms: &EnvelopeInputForms,
) -> EnvelopeCompositionRefusal {
    EnvelopeCompositionRefusal::StageBundleDisagreement {
        member,
        plan_role: plan_params.channel_role(),
        plan_operation: plan_params.operation(),
        input_role: input_forms.channel_role(),
        input_operation: input_forms.operation(),
    }
}

/// Evaluates `envelope-port` stage channel-role alignment, bundle alignment, stage plan parameters, and closed input-slot form descriptors ahead of member construction or receipt decoding.
///
/// # Examples
///
/// ```
/// // Covers: IC-05, LC-08, BRANCH-ACCEPT-RECIPIENT-GENERATE-KEYS, BRANCH-ACCEPT-PAIRWISE-WRAP, BRANCH-REFUSE-INCOMPATIBLE-CREDENTIAL-ALGEBRA
/// // Contract: accept_envelope computes recipient and Q17g pairwise output form descriptors from static declarations, plan parameters, and closed form descriptors alone while refusing cross-category lattice credential wrapping.
/// // Arrange: validated MlweCat5 and MlKem1024 declarations paired with RecipientGenerateKeys, PairwiseWrap, and cross-category C12MpCat3Asset RecipientWrap plan/input forms.
/// // Act: invoke accept_envelope on all three form-descriptor stage configurations.
/// // Assert: MlweCat5 generate_keys returns ModuleLweCat5Recipient/MlweCat5T1ShortKeyPop forms, MlKem1024 wrap returns MlKem1024PairwiseSecretSync with Unscoped commit scope, and cross-category wrap returns Err(IncompatibleCredentialAlgebra).
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
/// use envelope_port::acceptance::{
///     EnvelopeAcceptanceDeps, EnvelopeAcceptanceParams, EnvelopeAcceptancePayload,
///     EnvelopeCompositionRefusal, accept_envelope,
/// };
/// use envelope_port::declaration::{
///     EnvelopeCrossSlotRelation, EnvelopeDeclarationError, EnvelopeIdentifier,
///     EnvelopeInputForms, EnvelopeMemberDeclaration, EnvelopeOperation, EnvelopeOutputForms,
///     EnvelopeStagePlanParams, PairwiseHpkeKemId, PairwiseWrapInputForms,
///     PairwiseWrapOutputForms, PairwiseWrapPlanParams, RecipientGenerateKeysInputForms,
///     RecipientGenerateKeysOutputForms, RecipientGenerateKeysPlanParams,
///     RecipientWrapInputForms, RecipientWrapPlanParams,
/// };
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::credential_forms::{CredentialForm, CredentialProductFormDescriptor};
/// use protocol_products::deployment_identity::{
///     CompatibilitySuiteIdFormDescriptor, ParameterSetDigestFormDescriptor,
///     PrincipalIdFormDescriptor,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
///     EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
/// };
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
/// };
///
/// // Arrange
/// let deps = EnvelopeAcceptanceDeps;
/// let cat5_decl =
///     EnvelopeMemberDeclaration::try_new(EnvelopeIdentifier::MlweCat5.declaration_params())?;
/// let pairwise_decl =
///     EnvelopeMemberDeclaration::try_new(EnvelopeIdentifier::MlKem1024.declaration_params())?;
///
/// // Act
/// let cat5_gen = accept_envelope(
///     &deps,
///     EnvelopeAcceptanceParams {
///         declaration: cat5_decl.clone(),
///         plan_params: EnvelopeStagePlanParams::RecipientGenerateKeys(
///             RecipientGenerateKeysPlanParams {
///                 chain_forms: SuiteChainFormsIdentifier::ChainPq,
///                 signer_commitment_form:
///                     HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///             },
///         ),
///     },
///     EnvelopeAcceptancePayload {
///         input_forms: EnvelopeInputForms::RecipientGenerateKeys(
///             RecipientGenerateKeysInputForms {
///                 key_generation_seed_form: SecretFormDescriptor::DerivedKeyMaterial {
///                     declared_byte_length: 32,
///                 },
///                 compatibility_suite_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///                 recipient_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///                 signer_key_commitment_form:
///                     HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///             },
///         ),
///     },
/// );
/// let pairwise_wrap = accept_envelope(
///     &deps,
///     EnvelopeAcceptanceParams {
///         declaration: pairwise_decl,
///         plan_params: EnvelopeStagePlanParams::PairwiseWrap(PairwiseWrapPlanParams {
///             hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
///             commit_mode: SingleUseCommitMode::OutputEmission,
///         }),
///     },
///     EnvelopeAcceptancePayload {
///         input_forms: EnvelopeInputForms::PairwiseWrap(PairwiseWrapInputForms {
///             recipient_public_key_form:
///                 EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
///             root_pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///             reader_pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///             pairwise_secrets_form: SecretFormDescriptor::RecipientEnvelopeSecret {
///                 declared_byte_length: 64,
///             },
///             wrap_coins_form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
///         }),
///     },
/// );
/// let cross_category_refusal = accept_envelope(
///     &deps,
///     EnvelopeAcceptanceParams {
///         declaration: cat5_decl,
///         plan_params: EnvelopeStagePlanParams::RecipientWrap(RecipientWrapPlanParams {
///             credential_form: CredentialForm::C12MpCat3Asset,
///             commit_mode: SingleUseCommitMode::OutputEmission,
///         }),
///     },
///     EnvelopeAcceptancePayload {
///         input_forms: EnvelopeInputForms::RecipientWrap(RecipientWrapInputForms {
///             recipient_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
///             parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///             credential_payload_form: CredentialProductFormDescriptor::C12MpCat3Asset,
///             wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat3AssetMlwe,
///         }),
///     },
/// );
///
/// // Assert
/// assert_eq!(
///     cat5_gen,
///     Ok(EnvelopeOutputForms::RecipientGenerateKeys(
///         RecipientGenerateKeysOutputForms {
///             public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
///             secret_key_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
///             pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
///         }
///     ))
/// );
/// assert_eq!(
///     pairwise_wrap,
///     Ok(EnvelopeOutputForms::PairwiseWrap(PairwiseWrapOutputForms {
///         envelope_form: EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
///         wrap_coins_commit_scope: SingleUseScope::Unscoped,
///     }))
/// );
/// assert_eq!(
///     cross_category_refusal,
///     Err(EnvelopeCompositionRefusal::IncompatibleCredentialAlgebra {
///         member: EnvelopeIdentifier::MlweCat5,
///         operation: EnvelopeOperation::Wrap,
///         relation: EnvelopeCrossSlotRelation::CredentialMatchesEnvelopeAlgebra,
///         member_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
///         attempted_credential_form: CredentialForm::C12MpCat3Asset,
///     })
/// );
/// # Ok::<(), EnvelopeDeclarationError>(())
/// ```
pub fn accept_envelope(
    deps: &EnvelopeAcceptanceDeps,
    params: EnvelopeAcceptanceParams,
    payload: EnvelopeAcceptancePayload,
) -> EnvelopeAcceptanceReturn {
    let EnvelopeAcceptanceDeps = *deps;
    let member = params.declaration.identifier();
    let declared_role = params.declaration.channel_role();
    let attempted_role = params.plan_params.channel_role();
    if attempted_role != declared_role {
        return Err(EnvelopeCompositionRefusal::ChannelRoleMismatch {
            member,
            declared_role,
            attempted_role,
        });
    }
    match params.plan_params {
        EnvelopeStagePlanParams::RecipientGenerateKeys(plan) => match payload.input_forms {
            EnvelopeInputForms::RecipientGenerateKeys(input) => {
                accept_recipient_generate_keys(&params.declaration, plan, input)
            }
            EnvelopeInputForms::PairwiseGenerateKeys(_)
            | EnvelopeInputForms::RecipientVerifyPop(_)
            | EnvelopeInputForms::PairwiseVerifyPop(_)
            | EnvelopeInputForms::RecipientWrap(_)
            | EnvelopeInputForms::PairwiseWrap(_)
            | EnvelopeInputForms::RecipientUnwrap(_)
            | EnvelopeInputForms::PairwiseUnwrap(_) => Err(stage_bundle_disagreement(
                member,
                &params.plan_params,
                &payload.input_forms,
            )),
        },
        EnvelopeStagePlanParams::PairwiseGenerateKeys(plan) => match payload.input_forms {
            EnvelopeInputForms::PairwiseGenerateKeys(input) => {
                accept_pairwise_generate_keys(&params.declaration, plan, input)
            }
            EnvelopeInputForms::RecipientGenerateKeys(_)
            | EnvelopeInputForms::RecipientVerifyPop(_)
            | EnvelopeInputForms::PairwiseVerifyPop(_)
            | EnvelopeInputForms::RecipientWrap(_)
            | EnvelopeInputForms::PairwiseWrap(_)
            | EnvelopeInputForms::RecipientUnwrap(_)
            | EnvelopeInputForms::PairwiseUnwrap(_) => Err(stage_bundle_disagreement(
                member,
                &params.plan_params,
                &payload.input_forms,
            )),
        },
        EnvelopeStagePlanParams::RecipientVerifyPop(plan) => match payload.input_forms {
            EnvelopeInputForms::RecipientVerifyPop(input) => {
                accept_recipient_verify_pop(&params.declaration, plan, input)
            }
            EnvelopeInputForms::RecipientGenerateKeys(_)
            | EnvelopeInputForms::PairwiseGenerateKeys(_)
            | EnvelopeInputForms::PairwiseVerifyPop(_)
            | EnvelopeInputForms::RecipientWrap(_)
            | EnvelopeInputForms::PairwiseWrap(_)
            | EnvelopeInputForms::RecipientUnwrap(_)
            | EnvelopeInputForms::PairwiseUnwrap(_) => Err(stage_bundle_disagreement(
                member,
                &params.plan_params,
                &payload.input_forms,
            )),
        },
        EnvelopeStagePlanParams::PairwiseVerifyPop(plan) => match payload.input_forms {
            EnvelopeInputForms::PairwiseVerifyPop(input) => {
                accept_pairwise_verify_pop(&params.declaration, plan, input)
            }
            EnvelopeInputForms::RecipientGenerateKeys(_)
            | EnvelopeInputForms::PairwiseGenerateKeys(_)
            | EnvelopeInputForms::RecipientVerifyPop(_)
            | EnvelopeInputForms::RecipientWrap(_)
            | EnvelopeInputForms::PairwiseWrap(_)
            | EnvelopeInputForms::RecipientUnwrap(_)
            | EnvelopeInputForms::PairwiseUnwrap(_) => Err(stage_bundle_disagreement(
                member,
                &params.plan_params,
                &payload.input_forms,
            )),
        },
        EnvelopeStagePlanParams::RecipientWrap(plan) => match payload.input_forms {
            EnvelopeInputForms::RecipientWrap(input) => {
                accept_recipient_wrap(&params.declaration, plan, input)
            }
            EnvelopeInputForms::RecipientGenerateKeys(_)
            | EnvelopeInputForms::PairwiseGenerateKeys(_)
            | EnvelopeInputForms::RecipientVerifyPop(_)
            | EnvelopeInputForms::PairwiseVerifyPop(_)
            | EnvelopeInputForms::PairwiseWrap(_)
            | EnvelopeInputForms::RecipientUnwrap(_)
            | EnvelopeInputForms::PairwiseUnwrap(_) => Err(stage_bundle_disagreement(
                member,
                &params.plan_params,
                &payload.input_forms,
            )),
        },
        EnvelopeStagePlanParams::PairwiseWrap(plan) => match payload.input_forms {
            EnvelopeInputForms::PairwiseWrap(input) => {
                accept_pairwise_wrap(&params.declaration, plan, input)
            }
            EnvelopeInputForms::RecipientGenerateKeys(_)
            | EnvelopeInputForms::PairwiseGenerateKeys(_)
            | EnvelopeInputForms::RecipientVerifyPop(_)
            | EnvelopeInputForms::PairwiseVerifyPop(_)
            | EnvelopeInputForms::RecipientWrap(_)
            | EnvelopeInputForms::RecipientUnwrap(_)
            | EnvelopeInputForms::PairwiseUnwrap(_) => Err(stage_bundle_disagreement(
                member,
                &params.plan_params,
                &payload.input_forms,
            )),
        },
        EnvelopeStagePlanParams::RecipientUnwrap(plan) => match payload.input_forms {
            EnvelopeInputForms::RecipientUnwrap(input) => {
                accept_recipient_unwrap(&params.declaration, plan, input)
            }
            EnvelopeInputForms::RecipientGenerateKeys(_)
            | EnvelopeInputForms::PairwiseGenerateKeys(_)
            | EnvelopeInputForms::RecipientVerifyPop(_)
            | EnvelopeInputForms::PairwiseVerifyPop(_)
            | EnvelopeInputForms::RecipientWrap(_)
            | EnvelopeInputForms::PairwiseWrap(_)
            | EnvelopeInputForms::PairwiseUnwrap(_) => Err(stage_bundle_disagreement(
                member,
                &params.plan_params,
                &payload.input_forms,
            )),
        },
        EnvelopeStagePlanParams::PairwiseUnwrap(plan) => match payload.input_forms {
            EnvelopeInputForms::PairwiseUnwrap(input) => {
                accept_pairwise_unwrap(&params.declaration, plan, input)
            }
            EnvelopeInputForms::RecipientGenerateKeys(_)
            | EnvelopeInputForms::PairwiseGenerateKeys(_)
            | EnvelopeInputForms::RecipientVerifyPop(_)
            | EnvelopeInputForms::PairwiseVerifyPop(_)
            | EnvelopeInputForms::RecipientWrap(_)
            | EnvelopeInputForms::PairwiseWrap(_)
            | EnvelopeInputForms::RecipientUnwrap(_) => Err(stage_bundle_disagreement(
                member,
                &params.plan_params,
                &payload.input_forms,
            )),
        },
    }
}
