//! Pre-run fold and receipt KDF slot form, capability-suite posture, and output-width acceptance function over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-port folder owns the single pure deterministic acceptance function `accept_kdf` for `kdf-port`, holding zero concrete implementations, zero algebraic-capability or vendor types, zero runtime payload byte reads, and zero process-boundary dependencies.
//! Both pre-run DAG fold admission (`plan-orchestrator/fold`) and concrete receipt validation (`concrete-kdf-kmac256` and `concrete-kdf-blake3-keyed` prior to receipt decoding) invoke `accept_kdf` over a member's `KdfMemberDeclaration`, stage `KdfPlanParams`, optional deployment `KdfSuitePosture`, and input `KdfSlotForms` to verify slot descriptors, member capability sets and byte ceilings, output custody and single-use scope provenance, all six cross-slot KDF relations, and compatibility-suite lineage posture, returning computed `KdfAcceptedForms` or `KdfCompositionRefusal` directly with no per-function return wrapper.
//! Secret custody and material exclusions bind `SecretFormDescriptor`, `SecretMaterialKind`, and `SecretCustodyClass` from [`boundary_wrappers::secret_wrapper`] together with `SingleUseFormDescriptor` and `SingleUseScope` from [`boundary_wrappers::single_use_wrapper`].
//! Geometric, credential, sidecar, and suite relations bind `DeploymentIdFormDescriptor`, `ParameterSetDigestFormDescriptor`, and `VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES` from [`protocol_products::deployment_identity`], `GroupIndexForm`, `CounterLayout`, and `GROUP_INDEX_MAX_ENCODED_BYTES` from [`protocol_products::piece_geometry`], `CredentialForm`, `AlgebraicCapabilityChoice`, and `IdentityScope` from [`protocol_products::credential_forms`], `SidecarWrapSuiteIdentifier`, `CapsuleFormDescriptor`, `EncapsulatedKeyFormDescriptor`, `PieceGroupKeyFormDescriptor`, `C12_MP_ENCAPSULATED_KEY_BYTES`, `BLS12_381_GT_ENCAPSULATED_KEY_BYTES`, and `MAX_ALTERNATIVE_D_CAPSULE_ENCODED_BYTES` from [`protocol_products::capsule_and_key_forms`], and `SuiteKdfIdentifier`, `CompatibilityStatementFormDescriptor`, and `DeploymentAuthorityPosture` from [`protocol_products::compatibility_suite`].
//!
//! Requirements:
//! - `IC-05`
//! - `CR-05`
//! - `CR-11`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Deterministic descriptor-only context-capacity constants (computed strictly from upstream versioned product ceilings with checked constant arithmetic and zero runtime payload values, so member `max_context_bytes` ceilings are checked before execution):
//!   - `BOUNDED_PUBLIC_TRANSCRIPT_MIN_CONTEXT_BYTES` (`0`, admitting empty public transcripts such as `PublisherRoot`'s canonical empty derivation context), `PAIRWISE_SESSION_TRANSCRIPT_MIN_CONTEXT_BYTES` (`1`, reflecting `PairwiseSessionTranscript`'s non-empty session transcript invariant), `DEPLOYMENT_PIECE_GROUP_MIN_CONTEXT_BYTES` (`98`, `VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES` `65` B from [`protocol_products::deployment_identity`] plus `GROUP_INDEX_MAX_ENCODED_BYTES` `33` B from [`protocol_products::piece_geometry`]), `SIDECAR_PARAMETER_SET_GROUP_MIN_CONTEXT_BYTES` (`163`, two `VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES` products for `DeploymentId` and `ParameterSetDigest` plus `GROUP_INDEX_MAX_ENCODED_BYTES`), and `DUAL_KEM_CAPSULE_TRANSCRIPT_MIN_CONTEXT_BYTES` (`136_292`, `SIDECAR_PARAMETER_SET_GROUP_MIN_CONTEXT_BYTES` plus `MAX_ALTERNATIVE_D_CAPSULE_ENCODED_BYTES` `136_129` B from [`protocol_products::capsule_and_key_forms`]).
//! - Optional pre-run compatibility-suite and deployment-authority posture `KdfSuitePosture` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Public fields `pub statement_form: CompatibilityStatementFormDescriptor`, `pub suite_kdf: SuiteKdfIdentifier`, `pub capability_choice: AlgebraicCapabilityChoice`, `pub credential_form: CredentialForm`, `pub authority_posture: Option<DeploymentAuthorityPosture>`, and `pub counter_layout: Option<CounterLayout>` (`authority_posture` and `counter_layout` are declared nullable because pre-deployment `CompatibilityStatementProduct` admission carries neither hash-card authority posture nor stream-cipher counter layout, whereas hash-card, First Finder, and publisher deployment plans bind both).
//! - Four-slot acceptance input/output records and direct two-arm signature (`accept_kdf`, `KdfAcceptanceFn`, `KdfAcceptanceReturn`):
//!   - `KdfAcceptanceDeps` (`Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; fieldless `pub struct KdfAcceptanceDeps;` supplying the `deps` slot with zero unused collaborator handles).
//!   - `KdfAcceptanceParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub declaration: KdfMemberDeclaration`, `pub plan_params: KdfPlanParams`, `pub suite_posture: Option<KdfSuitePosture>`, where `suite_posture` is `None` on standalone receipt checks and pairwise device-pairing sessions and `Some(KdfSuitePosture)` on suite-bound deployment DAG fold checks).
//!   - `KdfAcceptancePayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub slot_forms: KdfSlotForms` from [`crate::declaration`]).
//!   - `KdfAcceptedForms` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub member: KdfIdentifier`, `pub operation_mode: KdfOperationMode`, `pub domain_profile: KdfDomainProfile`, `pub output_width: KdfOutputWidthDescriptor`, `pub output_form: KdfOutputFormDescriptor`, `pub output_custody_class: SecretCustodyClass`, `pub output_single_use_scope: Option<SingleUseScope>`, `pub inherited_slot_provenance: &'static [KdfOutputSlotInheritance]`, `pub bound_deployment_id_form: Option<DeploymentIdFormDescriptor>`, `pub bound_parameter_set_digest_form: Option<ParameterSetDigestFormDescriptor>`, `pub bound_group_index_form: Option<GroupIndexForm>`, `pub bound_counter_layout: Option<CounterLayout>`, `pub bound_credential_form: Option<CredentialForm>`, `pub bound_capability_choice: Option<AlgebraicCapabilityChoice>`, `pub bound_identity_scope: Option<IdentityScope>`, and `pub bound_wrap_suite: Option<SidecarWrapSuiteIdentifier>`).
//!   - `pub type KdfAcceptanceReturn = Result<KdfAcceptedForms, KdfCompositionRefusal>;`, `pub type KdfAcceptanceFn = fn(&KdfAcceptanceDeps, KdfAcceptanceParams, KdfAcceptancePayload) -> KdfAcceptanceReturn;`, and `pub fn accept_kdf(deps: &KdfAcceptanceDeps, params: KdfAcceptanceParams, payload: KdfAcceptancePayload) -> KdfAcceptanceReturn` returning `KdfAcceptedForms` or `KdfCompositionRefusal` directly with no per-function return wrapper.
//! - Uniquely owned secret-free thread-safe composition refusal `KdfCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero raw secret bytes, and zero shared prefix or suffix across variants, separate from `KdfError` runtime family errors in `kdf-port/error`):
//!   - Slot-descriptor and member capability-set admission variants: `Declaration(KdfDeclarationError)` (carrying `KdfDeclarationError` from [`crate::declaration`] intact and surfaced via `std::error::Error::source`), `DecryptedCredentialKeyInputForbidden { slot: KdfInputSlot }`, `OperationModeNotAdmitted { member: KdfIdentifier, operation_mode: KdfOperationMode }`, `DomainProfileNotAdmitted { member: KdfIdentifier, domain_profile: KdfDomainProfile }`, `SecondaryKeyPresenceMismatch { operation_mode: KdfOperationMode, secondary_key_present: bool }`, `KeyKindNotAdmitted { member: KdfIdentifier, slot: KdfInputSlot, key_kind: KdfKeyInputKind }`, and `ContextKindNotAdmitted { member: KdfIdentifier, context_kind: KdfContextKind }`.
//!   - Member byte-bound and context-ceiling variants: `CustomizationLengthOutOfMemberBounds { member: KdfIdentifier, actual_bytes: usize, min_bytes: usize, max_bytes: usize }`, `OutputWidthOutOfMemberBounds { member: KdfIdentifier, output_width: KdfOutputWidthDescriptor, min_bytes: usize, max_bytes: usize }`, `KeyLengthOutOfMemberBounds { member: KdfIdentifier, slot: KdfInputSlot, actual_bytes: usize, min_bytes: usize, max_bytes: usize }`, and `ContextFormExceedsMemberCeiling { member: KdfIdentifier, context_kind: KdfContextKind, required_capacity_bytes: usize, max_context_bytes: usize }`.
//!   - Profile context, output-kind, memory-only custody, and key-kind variants: `ProfileContextKindMismatch { domain_profile: KdfDomainProfile, expected_context_kind: Option<KdfContextKind>, actual_context_kind: KdfContextKind }`, `OutputKindDisallowedForProfile { domain_profile: KdfDomainProfile, output_kind: KdfOutputKind }`, `CustodyProtectedOutputForbiddenForProfile { domain_profile: KdfDomainProfile, material_kind: SecretMaterialKind }`, and `EncapsulatedKeyInputDisallowedForProfile { domain_profile: KdfDomainProfile, key_kind: KdfKeyInputKind }`.
//!   - Cross-slot-relation variants (single-key and sidecar): `ClassicalMemberPostQuantumCapabilityRefused { member: KdfIdentifier, capability_choice: AlgebraicCapabilityChoice }`, `SidecarWrapSuiteMismatch { member: KdfIdentifier, expected_wrap_suite: SidecarWrapSuiteIdentifier, actual_wrap_suite: SidecarWrapSuiteIdentifier }`, `SidecarCredentialFormMismatch { context_credential_form: CredentialForm, primary_key_credential_form: Option<CredentialForm> }`, `PieceGroupLayoutBindingViolation { domain_profile: KdfDomainProfile, piece_group_key_form: PieceGroupKeyFormDescriptor, context_counter_layout: Option<CounterLayout> }`, and `KemEncapsulatedLatticeRelationViolation { primary_key_kind: KdfKeyInputKind, primary_key_bytes: usize, primary_key_custody_class: Option<SecretCustodyClass>, primary_key_scope: Option<SingleUseScope>, output_encapsulated_key_form: Option<EncapsulatedKeyFormDescriptor>, context_credential_form: Option<CredentialForm> }`.
//!   - Dual-PRF combiner and slot-inheritance variants: `DualKemHalvesRelationViolation { primary_key: KdfKeyInputFormDescriptor, secondary_key: KdfKeyInputFormDescriptor, capsule_form: CapsuleFormDescriptor, output_scope: Option<SingleUseScope> }`, `Q17gHybridHalvesRelationViolation { primary_key_kind: KdfKeyInputKind, primary_key_bytes: usize, secondary_key_kind: KdfKeyInputKind, secondary_key_bytes: usize }`, `SingleUseScopeInheritanceMismatch { expected_output_scope: SingleUseScope, primary_key_scope: Option<SingleUseScope> }`, and `CustomDualPrfScopeConflict { primary_scope: IdentityScope, secondary_scope: IdentityScope }`.
//!   - Capability-suite and deployment-authority posture variants: `IncoherentSuitePosture { statement_form: CompatibilityStatementFormDescriptor, suite_kdf: SuiteKdfIdentifier, capability_choice: AlgebraicCapabilityChoice, credential_form: CredentialForm }`, `SuiteKdfMemberMismatch { member: KdfIdentifier, expected_suite_kdf: SuiteKdfIdentifier }`, `PairwiseProfileDisallowedInDeploymentSuite { domain_profile: KdfDomainProfile }`, `FirstFinderEscrowPolicyViolation { domain_profile: KdfDomainProfile, credential_form: CredentialForm, attempted_scope: Option<IdentityScope> }`, and `SuiteSlotBindingMismatch { posture_credential_form: CredentialForm, posture_counter_layout: Option<CounterLayout>, bound_credential_form: Option<CredentialForm>, bound_identity_scope: Option<IdentityScope>, bound_counter_layout: Option<CounterLayout> }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   Owned-object `*Overrides`, `build_*` builders, and standalone function mock (`KdfSuitePostureOverrides`, `build_kdf_suite_posture`, `KdfAcceptanceDepsOverrides`, `build_kdf_acceptance_deps`, `KdfAcceptanceParamsOverrides`, `build_kdf_acceptance_params`, `KdfAcceptancePayloadOverrides`, `build_kdf_acceptance_payload`, `KdfAcceptedFormsOverrides`, `build_kdf_accepted_forms`, and `mock_accept_kdf`).
//!
//! Branches (`accept_kdf`):
//! - `BRANCH-INVALID-SLOT-DESCRIPTOR`: Condition: `payload.slot_forms.primary_key.validate()` returns `Err(error)`, `payload.slot_forms.secondary_key` is `Some(secondary)` whose `secondary.validate()` returns `Err(error)`, or `payload.slot_forms.derivation_context.validate()` returns `Err(error)`.
//!   Decision: validates every unguarded slot form descriptor in `KdfSlotForms` (`PrimaryKey`, optional `SecondaryKey`, then `DerivationContext`) before capability-set or cross-slot evaluation and surfaces any `KdfDeclarationError` intact.
//!   Dependency: `KdfKeyInputFormDescriptor::validate` and `KdfContextFormDescriptor::validate` from [`crate::declaration`].
//!   Outcome: returns `Err(KdfCompositionRefusal::Declaration(error))`.
//! - `BRANCH-DECRYPTED-CREDENTIAL-KEY-FORBIDDEN`: Condition: slot form descriptors pass `validate`, and `payload.slot_forms.primary_key` or `payload.slot_forms.secondary_key` (`Some(secondary)`) carries `SecretMaterialKind::DecryptedCredential` (via `MultiUseSecret { secret_form }` or `SingleUseSecret { single_use_form }`).
//!   Decision: refuses raw decrypted credential material on symmetric KDF key slots (`PrimaryKey` evaluated ahead of `SecondaryKey`), because algebraic KEM credentials belong exclusively to `kem-port`, `envelope-port`, and `proof-port` rather than symmetric sponge key intake.
//!   Dependency: `SecretFormDescriptor::material_kind` from [`boundary_wrappers::secret_wrapper`] and `SingleUseFormDescriptor::material_kind` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(KdfCompositionRefusal::DecryptedCredentialKeyInputForbidden { slot })`.
//! - `BRANCH-UNACCEPTED-OPERATION-MODE`: Condition: slot descriptors are valid non-credential material, and `!params.declaration.accepted_operation_modes().contains(&params.plan_params.operation_mode())`.
//!   Decision: ordered-set membership check refuses an operation mode (such as `DualPrfCombine` on `Blake3Keyed`) outside the member's declared `accepted_operation_modes`.
//!   Dependency: `KdfMemberDeclaration::{member, accepted_operation_modes}` and `KdfPlanParams::operation_mode` from [`crate::declaration`], plus `BTreeSet::contains`.
//!   Outcome: returns `Err(KdfCompositionRefusal::OperationModeNotAdmitted { member: params.declaration.member(), operation_mode: params.plan_params.operation_mode() })`.
//! - `BRANCH-UNACCEPTED-DOMAIN-PROFILE`: Condition: operation mode is admitted, and `!params.declaration.accepted_domain_profiles().contains(&params.plan_params.domain_profile())`.
//!   Decision: ordered-set membership check refuses a `KdfDomainProfile` (including post-quantum-requiring profiles on `Blake3Keyed`) outside the member's declared `accepted_domain_profiles`.
//!   Dependency: `KdfMemberDeclaration::{member, accepted_domain_profiles}` and `KdfPlanParams::domain_profile` from [`crate::declaration`], plus `BTreeSet::contains`.
//!   Outcome: returns `Err(KdfCompositionRefusal::DomainProfileNotAdmitted { member: params.declaration.member(), domain_profile: params.plan_params.domain_profile() })`.
//! - `BRANCH-CUSTOMIZATION-LENGTH-OUT-OF-MEMBER-BOUNDS`: Condition: mode and domain profile are admitted, and `params.plan_params.effective_customization_bytes().len()` is `< params.declaration.min_customization_bytes()` or `> params.declaration.max_customization_bytes()`.
//!   Decision: range check enforces the selected member's declared customization-label byte window.
//!   Dependency: `KdfMemberDeclaration::{member, min_customization_bytes, max_customization_bytes}` and `KdfPlanParams::effective_customization_bytes` from [`crate::declaration`].
//!   Outcome: returns `Err(KdfCompositionRefusal::CustomizationLengthOutOfMemberBounds { member: params.declaration.member(), actual_bytes, min_bytes, max_bytes })`.
//! - `BRANCH-OUTPUT-WIDTH-OUT-OF-MEMBER-BOUNDS`: Condition: customization byte length lies within member bounds, and `params.plan_params.output_width().byte_length()` is `< params.declaration.min_output_bytes()` or `> params.declaration.max_output_bytes()`.
//!   Decision: range check enforces the selected member's declared derived-output byte window.
//!   Dependency: `KdfMemberDeclaration::{member, min_output_bytes, max_output_bytes}`, `KdfPlanParams::output_width`, and `KdfOutputWidthDescriptor::byte_length` from [`crate::declaration`].
//!   Outcome: returns `Err(KdfCompositionRefusal::OutputWidthOutOfMemberBounds { member: params.declaration.member(), output_width: params.plan_params.output_width(), min_bytes, max_bytes })`.
//! - `BRANCH-SECONDARY-KEY-PRESENCE-MISMATCH`: Condition: plan parameters satisfy member mode, profile, customization, and output-width bounds, and `params.plan_params.operation_mode().requires_secondary_key() != payload.slot_forms.secondary_key.is_some()`.
//!   Decision: refuses an unexpected `SecondaryKey` on `DomainSeparatedDerivation` or a missing `SecondaryKey` on `DualPrfCombine`.
//!   Dependency: `KdfPlanParams::operation_mode` and `KdfOperationMode::requires_secondary_key` from [`crate::declaration`].
//!   Outcome: returns `Err(KdfCompositionRefusal::SecondaryKeyPresenceMismatch { operation_mode: params.plan_params.operation_mode(), secondary_key_present: payload.slot_forms.secondary_key.is_some() })`.
//! - `BRANCH-UNACCEPTED-KEY-INPUT-KIND`: Condition: secondary-key presence aligns with operation mode, and `!params.declaration.accepted_primary_key_kinds().contains(&payload.slot_forms.primary_key.kind())` or `payload.slot_forms.secondary_key` is `Some(secondary)` with `!params.declaration.accepted_secondary_key_kinds().contains(&secondary.kind())`.
//!   Decision: ordered-set membership check (`PrimaryKey` ahead of `SecondaryKey`) refuses a `KdfKeyInputKind` outside the member's declared key-kind set for that slot.
//!   Dependency: `KdfMemberDeclaration::{member, accepted_primary_key_kinds, accepted_secondary_key_kinds}` and `KdfKeyInputFormDescriptor::kind` from [`crate::declaration`], plus `BTreeSet::contains`.
//!   Outcome: returns `Err(KdfCompositionRefusal::KeyKindNotAdmitted { member: params.declaration.member(), slot, key_kind })`.
//! - `BRANCH-KEY-LENGTH-OUT-OF-MEMBER-BOUNDS`: Condition: key kinds are admitted, and `payload.slot_forms.primary_key.declared_key_byte_length()` or `payload.slot_forms.secondary_key` (`Some(secondary)`) `secondary.declared_key_byte_length()` lies outside `params.declaration.min_key_bytes()..=params.declaration.max_key_bytes()`.
//!   Decision: range check (`PrimaryKey` ahead of `SecondaryKey`) enforces the selected member's declared input-key byte window.
//!   Dependency: `KdfMemberDeclaration::{member, min_key_bytes, max_key_bytes}` and `KdfKeyInputFormDescriptor::declared_key_byte_length` from [`crate::declaration`].
//!   Outcome: returns `Err(KdfCompositionRefusal::KeyLengthOutOfMemberBounds { member: params.declaration.member(), slot, actual_bytes, min_bytes, max_bytes })`.
//! - `BRANCH-UNACCEPTED-CONTEXT-KIND`: Condition: input key slots satisfy member kind and length rules, and `!params.declaration.accepted_context_kinds().contains(&payload.slot_forms.derivation_context.kind())`.
//!   Decision: ordered-set membership check refuses a `KdfContextKind` outside the member's declared `accepted_context_kinds`.
//!   Dependency: `KdfMemberDeclaration::{member, accepted_context_kinds}` and `KdfContextFormDescriptor::kind` from [`crate::declaration`], plus `BTreeSet::contains`.
//!   Outcome: returns `Err(KdfCompositionRefusal::ContextKindNotAdmitted { member: params.declaration.member(), context_kind: payload.slot_forms.derivation_context.kind() })`.
//! - `BRANCH-CONTEXT-EXCEEDS-MEMBER-CAPACITY`: Condition: context kind is admitted by the member, and the context form's deterministic minimum encoded byte capacity (`0` on `BoundedPublicTranscript`, `1` on `PairwiseSessionTranscript`, `DEPLOYMENT_PIECE_GROUP_MIN_CONTEXT_BYTES` `98` on `DeploymentPieceGroup`, `SIDECAR_PARAMETER_SET_GROUP_MIN_CONTEXT_BYTES` `163` on `SidecarParameterSetGroup`, or `DUAL_KEM_CAPSULE_TRANSCRIPT_MIN_CONTEXT_BYTES` `136_292` on `DualKemCapsuleTranscript`) exceeds `params.declaration.max_context_bytes()`.
//!   Decision: exhaustive `match` over `KdfContextKind` compares the descriptor's deterministic encoded capacity ceiling against `params.declaration.max_context_bytes()` without reading runtime payload bytes.
//!   Dependency: `KdfMemberDeclaration::{member, max_context_bytes}` and `KdfContextFormDescriptor::kind` from [`crate::declaration`].
//!   Outcome: returns `Err(KdfCompositionRefusal::ContextFormExceedsMemberCeiling { member: params.declaration.member(), context_kind, required_capacity_bytes, max_context_bytes: params.declaration.max_context_bytes() })`.
//! - `BRANCH-DOMAIN-PROFILE-CONTEXT-MISMATCH`: Condition: context kind and capacity satisfy member bounds, and `params.plan_params.domain_profile().required_context_kind()` is `Some(expected)` unequal to `derivation_context.kind()`, or `domain_profile != KdfDomainProfile::AlternativeDDualKem` with `derivation_context.kind() == KdfContextKind::DualKemCapsuleTranscript`, or `domain_profile == KdfDomainProfile::KemEncapsulatedKey` with `derivation_context.kind()` outside `{KdfContextKind::BoundedPublicTranscript, KdfContextKind::SidecarParameterSetGroup}`.
//!   Decision: enforces profile-specific derivation-context domain separation so `DualKemCapsuleTranscript` is confined to `AlternativeDDualKem`, `KemEncapsulatedKey` binds only public or sidecar parameter-set transcripts, and profiles with mandatory structured or session contexts receive their exact `KdfContextKind`.
//!   Dependency: `KdfPlanParams::domain_profile`, `KdfDomainProfile::required_context_kind`, and `KdfContextFormDescriptor::kind` from [`crate::declaration`].
//!   Outcome: returns `Err(KdfCompositionRefusal::ProfileContextKindMismatch { domain_profile, expected_context_kind: domain_profile.required_context_kind(), actual_context_kind: derivation_context.kind() })`.
//! - `BRANCH-PROFILE-OUTPUT-KIND-DISALLOWED`: Condition: context aligns with domain profile, and `params.plan_params.target_output_form().kind()` is `MultiUseEncapsulatedKey` or `SingleUseEncapsulatedKey` on a `domain_profile` outside `{KdfDomainProfile::KemEncapsulatedKey, KdfDomainProfile::AlternativeDDualKem}`, or is `MultiUsePieceGroupKey` or `SingleUsePieceGroupKey` on a `domain_profile` outside `{KdfDomainProfile::PublisherPieceGroupKey, KdfDomainProfile::CustomDerivationLabel}`.
//!   Decision: confines `EncapsulatedKeyFormDescriptor` emission to `KemEncapsulatedKey` and `AlternativeDDualKem` and confines `PieceGroupKeyFormDescriptor` emission to `PublisherPieceGroupKey` and geometry-bound `CustomDerivationLabel` (so `SidecarWrappingMask` and seed/session profiles never emit unwrapped `PieceGroupKeyProduct` or forged `EncapsulatedKeyProduct` outputs).
//!   Dependency: `KdfPlanParams::{domain_profile, target_output_form}` and `KdfOutputFormDescriptor::kind` from [`crate::declaration`].
//!   Outcome: returns `Err(KdfCompositionRefusal::OutputKindDisallowedForProfile { domain_profile, output_kind })`.
//! - `BRANCH-EPHEMERAL-PROFILE-CUSTODY-PROTECTED-OUTPUT-FORBIDDEN`: Condition: output kind is allowed for `domain_profile`, `domain_profile` is one of the ephemeral encryption, KEM, mask, or pairwise-session profiles (`PieceGroupCapsuleCoins`, `PublisherPieceGroupKey`, `KemEncapsulatedKey`, `AlternativeDDualKem`, `SidecarWrappingMask`, `PairingKemHedgeSeed`, `Q17gHybridKem`, `Q17gEnvelopeWrapKey`, or `EnvelopeStreamMask`), and `target_output_form` carries `SecretCustodyClass::CustodyProtected` (via `MultiUseSecret { secret_form }` or `SingleUseSecret { single_use_form }`).
//!   Decision: enforces `CR-05` memory-only lifecycle discipline by refusing `CustodyProtected` `SecretMaterialKind` classifications on derived capsule coins, piece-group keys, KEM shared secrets, sidecar wrapping masks, envelope masks, and pairwise pairing keys.
//!   Dependency: `SecretFormDescriptor::{material_kind, custody_class}` from [`boundary_wrappers::secret_wrapper`] and `SingleUseFormDescriptor::{material_kind, custody_class}` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(KdfCompositionRefusal::CustodyProtectedOutputForbiddenForProfile { domain_profile, material_kind })`.
//! - `BRANCH-ENCAPSULATED-KEY-INPUT-DISALLOWED-FOR-PROFILE`: Condition: output kind and custody class satisfy profile rules, `domain_profile` lies outside `{KdfDomainProfile::SidecarWrappingMask, KdfDomainProfile::AlternativeDDualKem, KdfDomainProfile::CustomDerivationLabel, KdfDomainProfile::CustomDualPrfLabel}`, and `payload.slot_forms.primary_key.kind()` (or `secondary_key` on `Q17gHybridKem`) is `MultiUseEncapsulatedKey` or `SingleUseEncapsulatedKey`.
//!   Decision: refuses feeding deployment credential-KEM `EncapsulatedKeyFormDescriptor` wrappers into publisher-seed, FO-message (`KemEncapsulatedKey`), holder-custody, plaintext-root, envelope-mask, or `Q17g` pairwise-pairing key slots.
//!   Dependency: `KdfPlanParams::domain_profile` and `KdfKeyInputFormDescriptor::kind` from [`crate::declaration`].
//!   Outcome: returns `Err(KdfCompositionRefusal::EncapsulatedKeyInputDisallowedForProfile { domain_profile, key_kind })`.
//! - `BRANCH-CLASSICAL-KDF-POST-QUANTUM-CAPABILITY-REFUSED`: Condition: `params.declaration.required_cross_slot_relations().contains(&KdfCrossSlotRelation::ClassicalBlake3ExcludesPostQuantumForms)` or `!params.declaration.member().is_post_quantum_capable()`, and `primary_key.capability_choice()`, `secondary_key` (`Some(s)` `s.capability_choice()`), `derivation_context.capability_choice()`, or `target_output_form.capability_choice()` yields `Some(capability_choice)` where `!params.declaration.member().admits_capability_choice(capability_choice)`.
//!   Decision: enforces `CR-05` and `CR-11` classical confinement (`KdfCrossSlotRelation::ClassicalBlake3ExcludesPostQuantumForms`) by refusing `ModuleLweCat5`, `ModuleLweCat3`, and `DualModuleLweBls12_381` slot or output forms on classical `Blake3Keyed`.
//!   Dependency: `KdfMemberDeclaration::{member, required_cross_slot_relations}`, `KdfIdentifier::{is_post_quantum_capable, admits_capability_choice}`, `KdfKeyInputFormDescriptor::capability_choice`, `KdfContextFormDescriptor::capability_choice`, and `KdfOutputFormDescriptor::capability_choice` from [`crate::declaration`].
//!   Outcome: returns `Err(KdfCompositionRefusal::ClassicalMemberPostQuantumCapabilityRefused { member: params.declaration.member(), capability_choice })`.
//! - `BRANCH-SIDECAR-WRAP-SUITE-MISMATCH`: Condition: `payload.slot_forms.derivation_context` is `KdfContextFormDescriptor::SidecarParameterSetGroup { wrap_suite, .. }` and `wrap_suite != params.declaration.member().to_sidecar_wrap_suite()`.
//!   Decision: enforces `KdfCrossSlotRelation::SidecarWrapSuiteAndCredentialAgreement` so `Kmac256` pairs exclusively with `SidecarWrapSuiteIdentifier::Kmac256OptionH1` and `Blake3Keyed` pairs exclusively with `SidecarWrapSuiteIdentifier::Blake3KeyedClassical`.
//!   Dependency: `KdfMemberDeclaration::member` and `KdfIdentifier::to_sidecar_wrap_suite` from [`crate::declaration`].
//!   Outcome: returns `Err(KdfCompositionRefusal::SidecarWrapSuiteMismatch { member: params.declaration.member(), expected_wrap_suite: params.declaration.member().to_sidecar_wrap_suite(), actual_wrap_suite: wrap_suite })`.
//! - `BRANCH-SIDECAR-PRIMARY-KEY-CREDENTIAL-MISMATCH`: Condition: `domain_profile == KdfDomainProfile::SidecarWrappingMask` (over `SidecarParameterSetGroup { credential_form, .. }` with matching `wrap_suite`) and `payload.slot_forms.primary_key.credential_form() != Some(credential_form)`.
//!   Decision: enforces `KdfCrossSlotRelation::SidecarWrapSuiteAndCredentialAgreement` so per-parameter-set sidecar key wrapping consumes an `EncapsulatedKeyFormDescriptor` (`MultiUseEncapsulatedKey` or `SingleUseEncapsulatedKey`) matching the sidecar context's exact `CredentialForm`.
//!   Dependency: `KdfKeyInputFormDescriptor::credential_form` from [`crate::declaration`].
//!   Outcome: returns `Err(KdfCompositionRefusal::SidecarCredentialFormMismatch { context_credential_form: credential_form, primary_key_credential_form: payload.slot_forms.primary_key.credential_form() })`.
//! - `BRANCH-PIECE-GROUP-DEPLOYMENT-AND-LAYOUT-MISMATCH`: Condition: `params.plan_params.target_output_form()` is `MultiUsePieceGroupKey { piece_group_key_form }` or `SingleUsePieceGroupKey { piece_group_key_form }` and `payload.slot_forms.derivation_context.counter_layout() != Some(piece_group_key_form.counter_layout())`.
//!   Decision: enforces `KdfCrossSlotRelation::PieceGroupDeploymentAndLayoutBinding` and `KdfInheritedSlotProperty::PieceGroupCounterLayoutAndIdentity` so every derived `PieceGroupKeyFormDescriptor` inherits a bound `DeploymentIdFormDescriptor`, `GroupIndexForm`, and matching `CounterLayout` from `DerivationContext` (`CR-05`).
//!   Dependency: `KdfContextFormDescriptor::counter_layout` from [`crate::declaration`] and `PieceGroupKeyFormDescriptor::counter_layout` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Err(KdfCompositionRefusal::PieceGroupLayoutBindingViolation { domain_profile, piece_group_key_form, context_counter_layout: payload.slot_forms.derivation_context.counter_layout() })`.
//! - `BRANCH-KEM-ENCAPSULATED-LATTICE-SLOT-MISMATCH`: Condition: `domain_profile == KdfDomainProfile::KemEncapsulatedKey` (at `KDF_OUTPUT_512_BYTES`, where `output_encapsulated_key_form` is `Some(enc_form)` on `MultiUseEncapsulatedKey`/`SingleUseEncapsulatedKey` targeting `C12MpCat5Asset` or `C12MpCat3Asset` and `None` on `MultiUseSecret`/`SingleUseSecret`) and `primary_key` carries `SecretCustodyClass::CustodyProtected`, carries `SingleUseScope::EntitlementScope`, has `declared_key_byte_length()` outside `{KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES}`, or `derivation_context` is `SidecarParameterSetGroup { credential_form, .. }` whose `credential_form` disagrees with `output_encapsulated_key_form` (`Some(enc_form)` with `credential_form != enc_form.credential_form()`, or `None` with `credential_form` outside `{CredentialForm::C12MpCat5Asset, CredentialForm::C12MpCat3Asset}`).
//!   Decision: enforces `KdfCrossSlotRelation::KemEncapsulatedLatticeWidthAndForm` and `KdfInheritedSlotProperty::ParameterSetDigestBinding` for `C12-MP` Fujisaki–Okamoto `512`-bit shared-secret derivation (`CR-11`).
//!   Dependency: `KdfKeyInputFormDescriptor::declared_key_byte_length` from [`crate::declaration`], `SecretFormDescriptor::custody_class` from [`boundary_wrappers::secret_wrapper`], `SingleUseFormDescriptor::{scope, custody_class}` from [`boundary_wrappers::single_use_wrapper`], and `EncapsulatedKeyFormDescriptor::credential_form` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Err(KdfCompositionRefusal::KemEncapsulatedLatticeRelationViolation { primary_key_kind, primary_key_bytes, primary_key_custody_class, primary_key_scope, output_encapsulated_key_form, context_credential_form })`.
//! - `BRANCH-DUAL-KEM-HALVES-MISMATCH`: Condition: `domain_profile == KdfDomainProfile::AlternativeDDualKem` (with `secondary_key == Some(secondary)` and `derivation_context == DualKemCapsuleTranscript { capsule_form, .. }`) and `primary_key` is not `MultiUseEncapsulatedKey` or `SingleUseEncapsulatedKey` carrying `EncapsulatedKeyFormDescriptor::C12MpCat5Asset` (`64` B) or `EncapsulatedKeyFormDescriptor::C12MpCat3Asset` (`64` B, `C12_MP_ENCAPSULATED_KEY_BYTES`), `secondary` is not `MultiUseEncapsulatedKey` or `SingleUseEncapsulatedKey` carrying `EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement` (`576` B, `BLS12_381_GT_ENCAPSULATED_KEY_BYTES`), or `target_output_form` is `SingleUseSecret { single_use_form }` with `single_use_form.scope() == SingleUseScope::AssetScope`.
//!   Decision: enforces `KdfCrossSlotRelation::DualKemLatticeAndBls12_381Halves` and `KdfInheritedSlotProperty::DualKemEntitlementScopeAndCapability` in canonical `(C12-MP lattice half, Boneh–Boyen BLS12-381 entitlement half)` slot order (`PrimaryKey` ahead of `SecondaryKey` so swapped dual-PRF inputs cannot invert key derivation) and refuses `AssetScope` outputs under `Alternative D` (`CR-11`).
//!   Dependency: `SingleUseFormDescriptor::scope` from [`boundary_wrappers::single_use_wrapper`] and `EncapsulatedKeyFormDescriptor::key_byte_length` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Err(KdfCompositionRefusal::DualKemHalvesRelationViolation { primary_key, secondary_key: secondary, capsule_form, output_scope })`.
//! - `BRANCH-Q17G-HYBRID-HALVES-MISMATCH`: Condition: `domain_profile == KdfDomainProfile::Q17gHybridKem` (with `secondary_key == Some(secondary)` over `PairwiseSessionTranscript`) and `primary_key` is not an unscoped `MemoryOnly` secret of width `KDF_OUTPUT_256_BYTES` (`32` B `ML-KEM-1024` shared secret) or `secondary` is not an unscoped `MemoryOnly` secret of width `KDF_OUTPUT_384_BYTES` (`48` B `P-384` ECDH shared secret).
//!   Decision: enforces `KdfCrossSlotRelation::Q17gHybridMlKem1024AndP384Halves` so `0x0051` `MLKEM1024-P384` hybrid combiner calls fix `(32 B ML-KEM-1024, 48 B P-384)` memory-only unscoped halves and refuse `32`-byte ~256-bit classical ECDH curves.
//!   Dependency: `KdfKeyInputFormDescriptor::{kind, declared_key_byte_length, identity_scope}` from [`crate::declaration`], `SecretFormDescriptor::custody_class` from [`boundary_wrappers::secret_wrapper`], and `SingleUseFormDescriptor::custody_class` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(KdfCompositionRefusal::Q17gHybridHalvesRelationViolation { primary_key_kind: primary_key.kind(), primary_key_bytes: primary_key.declared_key_byte_length(), secondary_key_kind: secondary.kind(), secondary_key_bytes: secondary.declared_key_byte_length() })`.
//! - `BRANCH-SINGLE-USE-SCOPE-INHERITANCE-MISMATCH`: Condition: `domain_profile != KdfDomainProfile::AlternativeDDualKem`, `target_output_form.inherited_slot_provenance(domain_profile)` contains `KdfOutputSlotInheritance { source_slot: KdfInputSlot::PrimaryKey, property: KdfInheritedSlotProperty::SingleUseIdentityScope }`, and `payload.slot_forms.primary_key.identity_scope().map(IdentityScope::to_single_use_scope)` does not equal the output `SingleUseFormDescriptor::scope()` (`AssetScope` or `EntitlementScope`).
//!   Decision: enforces `KdfInheritedSlotProperty::SingleUseIdentityScope` so an `AssetScoped` or `EntitlementScoped` single-use derived secret cannot fabricate or switch credential-KEM grant scope from an `Unscoped` or differently scoped `PrimaryKey`.
//!   Dependency: `KdfOutputFormDescriptor::inherited_slot_provenance` and `KdfKeyInputFormDescriptor::identity_scope` from [`crate::declaration`], `SingleUseFormDescriptor::scope` from [`boundary_wrappers::single_use_wrapper`], and `IdentityScope::to_single_use_scope` from [`protocol_products::credential_forms`].
//!   Outcome: returns `Err(KdfCompositionRefusal::SingleUseScopeInheritanceMismatch { expected_output_scope, primary_key_scope })`.
//! - `BRANCH-CUSTOM-DUAL-PRF-SCOPE-CONFLICT`: Condition: `domain_profile == KdfDomainProfile::CustomDualPrfLabel`, `payload.slot_forms.primary_key.identity_scope()` is `Some(primary_scope)`, and `payload.slot_forms.secondary_key` (`Some(secondary)`) has `secondary.identity_scope() == Some(secondary_scope)` with `primary_scope != secondary_scope`.
//!   Decision: refuses combining `Asset` and `Entitlement` KEM halves under an unreserved `CustomDualPrfLabel` session profile, confining cross-scope dual-KEM combining strictly to `AlternativeDDualKem` over `DualKemCapsuleTranscript`.
//!   Dependency: `KdfKeyInputFormDescriptor::identity_scope` from [`crate::declaration`].
//!   Outcome: returns `Err(KdfCompositionRefusal::CustomDualPrfScopeConflict { primary_scope, secondary_scope })`.
//! - `BRANCH-SUITE-POSTURE-INCOHERENT`: Condition: `params.suite_posture` is `Some(posture)` where `CompatibilityStatementFormDescriptor::from_capability_choice(posture.capability_choice) != posture.statement_form`, `posture.credential_form.capability_choice() != posture.capability_choice`, or `!posture.suite_kdf.admits_capability_choice(posture.capability_choice)`.
//!   Decision: verifies internal compatibility-statement coherence across `statement_form`, `suite_kdf`, `capability_choice`, and `credential_form` before comparing `posture` against the stage (`IC-05`, `CR-11`).
//!   Dependency: `CredentialForm::capability_choice` from [`protocol_products::credential_forms`] and `CompatibilityStatementFormDescriptor::from_capability_choice` plus `SuiteKdfIdentifier::admits_capability_choice` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(KdfCompositionRefusal::IncoherentSuitePosture { statement_form: posture.statement_form, suite_kdf: posture.suite_kdf, capability_choice: posture.capability_choice, credential_form: posture.credential_form })`.
//! - `BRANCH-SUITE-KDF-MEMBER-MISMATCH`: Condition: `params.suite_posture` is `Some(posture)` (internally coherent) and `params.declaration.member().to_suite_kdf_identifier() != posture.suite_kdf`.
//!   Decision: refuses composing a KDF member (`Kmac256` vs `Blake3Keyed`) that disagrees with the compatibility statement's declared `SuiteKdfIdentifier` (`IC-05`).
//!   Dependency: `KdfMemberDeclaration::member` and `KdfIdentifier::to_suite_kdf_identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(KdfCompositionRefusal::SuiteKdfMemberMismatch { member: params.declaration.member(), expected_suite_kdf: posture.suite_kdf })`.
//! - `BRANCH-PAIRWISE-PROFILE-DISALLOWED-IN-DEPLOYMENT-SUITE`: Condition: `params.suite_posture` is `Some(_)` (coherent and matching `member`) and `domain_profile` is `PairingKemHedgeSeed`, `Q17gHybridKem`, or `Q17gEnvelopeWrapKey`.
//!   Decision: refuses binding a `Q17g` pairwise reader device-pairing session profile to a deployment compatibility statement (`IC-05`).
//!   Dependency: `KdfPlanParams::domain_profile` from [`crate::declaration`].
//!   Outcome: returns `Err(KdfCompositionRefusal::PairwiseProfileDisallowedInDeploymentSuite { domain_profile })`.
//! - `BRANCH-FIRST-FINDER-ESCROW-POLICY-VIOLATION`: Condition: `params.suite_posture` is `Some(posture)` (coherent, matching `member`, non-pairwise profile) with `posture.authority_posture == Some(DeploymentAuthorityPosture::FirstFinderEscrow)`, and `domain_profile` is one of the six deterministic publisher-hierarchy profiles (`PublisherRoot`, `AssetSeed`, `ParameterSetIssuanceSeed`, `ParameterSetPublicCoins`, `PieceGroupCapsuleCoins`, or `PublisherPieceGroupKey`), `posture.credential_form.identity_scope() != IdentityScope::Asset`, or any input slot or `target_output_form` carries `IdentityScope::Entitlement`.
//!   Decision: enforces `CR-05` First Finder random-source lineage (forbidding deterministic publisher-seed KDF hierarchy profiles on `FirstFinderEscrow` deployments) and asset-scope escrow discipline (`IC-05`, `CR-05`).
//!   Dependency: `CredentialForm::identity_scope` from [`protocol_products::credential_forms`], `KdfKeyInputFormDescriptor::identity_scope`, and `KdfOutputFormDescriptor::identity_scope` from [`crate::declaration`].
//!   Outcome: returns `Err(KdfCompositionRefusal::FirstFinderEscrowPolicyViolation { domain_profile, credential_form: posture.credential_form, attempted_scope })`.
//! - `BRANCH-SUITE-SLOT-OR-LAYOUT-MISMATCH`: Condition: `params.suite_posture` is `Some(posture)` (passing coherence, member, non-pairwise, and authority-posture checks) and on `AlternativeDDualKem` `posture.credential_form != CredentialForm::AlternativeDDualEntitlement`, or on any other `domain_profile` an input slot (`primary_key`, `secondary_key`, `derivation_context`) or `target_output_form` carries `Some(cred_form)` unequal to `posture.credential_form` or `Some(scope)` unequal to `posture.credential_form.identity_scope()`, or `posture.counter_layout` is `Some(expected_layout)` while `derivation_context.counter_layout()` or `target_output_form.counter_layout()` yields `Some(actual_layout)` unequal to `expected_layout`.
//!   Decision: refuses cross-suite `CredentialForm`, `IdentityScope`, or stream-cipher `CounterLayout` drift between the stage's slot/output descriptors and the bound deployment `KdfSuitePosture` (`IC-05`).
//!   Dependency: `CredentialForm::identity_scope` from [`protocol_products::credential_forms`], `KdfKeyInputFormDescriptor::{credential_form, identity_scope}`, `KdfContextFormDescriptor::{counter_layout, credential_form}`, and `KdfOutputFormDescriptor::{counter_layout, identity_scope}` from [`crate::declaration`], plus `EncapsulatedKeyFormDescriptor::credential_form` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Err(KdfCompositionRefusal::SuiteSlotBindingMismatch { posture_credential_form: posture.credential_form, posture_counter_layout: posture.counter_layout, bound_credential_form, bound_identity_scope, bound_counter_layout })`.
//! - `BRANCH-ACCEPT-KDF-VALID`: Condition: all slot-descriptor validations, decrypted-credential exclusions, member capability-set and byte-bound checks, secondary-key presence rules, profile context/output/custody/key-kind rules, all six cross-slot relations, single-use scope inheritance, and optional `KdfSuitePosture` checks pass.
//!   Decision: projects `output_custody_class`, `output_single_use_scope`, `inherited_slot_provenance` (`target_output_form.inherited_slot_provenance(domain_profile)`), and the agreed `bound_deployment_id_form`, `bound_parameter_set_digest_form`, `bound_group_index_form`, `bound_counter_layout`, `bound_credential_form`, `bound_capability_choice`, `bound_identity_scope`, and `bound_wrap_suite` descriptors into `KdfAcceptedForms` without reading runtime payload values.
//!   Dependency: `KdfOutputFormDescriptor::inherited_slot_provenance` from [`crate::declaration`], `SecretFormDescriptor::custody_class` from [`boundary_wrappers::secret_wrapper`], `SingleUseFormDescriptor::scope` from [`boundary_wrappers::single_use_wrapper`], `CredentialForm::{capability_choice, identity_scope}` and `IdentityScope::to_single_use_scope` from [`protocol_products::credential_forms`], and `EncapsulatedKeyFormDescriptor::{credential_form, capability_choice, identity_scope}` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Ok(KdfAcceptedForms)` directly.
//!
//! Branches (`KdfCompositionRefusal::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DECLARATION`: Condition: `self` is `KdfCompositionRefusal::Declaration(inner)` formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: formats `inner` without secret bytes and surfaces `&KdfDeclarationError` intact as the underlying cause.
//!   Dependency: `KdfDeclarationError::fmt` from [`crate::declaration`] and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the secret-free diagnostic message (`std::fmt::Result`) and returns `Some(inner)` from `Error::source`.
//! - `BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT`: Condition: `self` is any direct `KdfCompositionRefusal` variant formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats a secret-free diagnostic message from typed identifier `name()` spellings and non-secret byte bounds alone, with zero wrapped inner error source.
//!   Dependency: closed-set `<Identifier>::name` across [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::piece_geometry`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], and [`protocol_products::compatibility_suite`], plus `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the secret-free diagnostic message (`std::fmt::Result`) and returns `None` from `Error::source`.
//!
//! Branches (canonical closed-set and record `Ord` ordering across `KdfSuitePosture`, `KdfAcceptanceDeps`, `KdfAcceptanceParams`, `KdfAcceptancePayload`, and `KdfAcceptedForms`):
//! - `BRANCH-ORDERED-ACCEPTANCE-RECORDS`: Condition: values of `KdfSuitePosture`, `KdfAcceptanceDeps`, `KdfAcceptanceParams`, `KdfAcceptancePayload`, and `KdfAcceptedForms` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every record deterministically by its declared fields in ascending closed-set order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: returns deterministic `std::cmp::Ordering` consistent with `BTreeSet` iteration order.

mod evaluate;
mod evaluate_relations;
mod evaluate_suite;
mod interface;
mod interface_refusal;
mod refusal_fmt;

pub use interface::{
    BOUNDED_PUBLIC_TRANSCRIPT_MIN_CONTEXT_BYTES, DEPLOYMENT_PIECE_GROUP_MIN_CONTEXT_BYTES,
    DUAL_KEM_CAPSULE_TRANSCRIPT_MIN_CONTEXT_BYTES, KdfAcceptanceDeps, KdfAcceptanceFn,
    KdfAcceptanceParams, KdfAcceptancePayload, KdfAcceptanceReturn, KdfAcceptedForms,
    KdfCompositionRefusal, KdfSuitePosture, PAIRWISE_SESSION_TRANSCRIPT_MIN_CONTEXT_BYTES,
    SIDECAR_PARAMETER_SET_GROUP_MIN_CONTEXT_BYTES,
};

/// Pure deterministic pre-run DAG fold and receipt KDF slot-form, capability-suite posture, and output-width acceptance function.
///
/// # Examples
///
/// ```
/// // Covers: IC-05, CR-05, CR-11, BRANCH-ACCEPT-KDF-VALID
/// // Contract: accept_kdf admits a coherent ExplicitPublisher Category 5 KemEncapsulatedKey stage and projects MemoryOnly output custody, ParameterSetDigestBinding provenance, and agreed suite bindings.
/// // Arrange: canonical Kmac256 declaration, 512-bit KemEncapsulatedKey plan emitting C12MpCat5Asset EncapsulatedKey, coherent PurePostQuantumLattice ExplicitPublisher posture, and 256-bit MemoryOnly PrimaryKey over SidecarParameterSetGroup.
/// // Act: invoke accept_kdf over KdfAcceptanceDeps, KdfAcceptanceParams, and KdfAcceptancePayload.
/// // Assert: returns Ok(KdfAcceptedForms) with MemoryOnly custody, ParameterSetDigestBinding provenance, and bound C12MpCat5Asset / ModuleLweCat5 / Asset / Kmac256OptionH1 descriptors.
/// use std::error::Error;
/// use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
/// use kdf_port::acceptance::{
///     KdfAcceptanceDeps, KdfAcceptanceParams, KdfAcceptancePayload, KdfSuitePosture, accept_kdf,
/// };
/// use kdf_port::declaration::{
///     KDF_OUTPUT_256_BYTES, KdfContextFormDescriptor, KdfCustomizationPolicy, KdfDomainProfile,
///     KdfIdentifier, KdfInheritedSlotProperty, KdfInputSlot, KdfKeyInputFormDescriptor,
///     KdfOperationMode, KdfOutputFormDescriptor, KdfOutputSlotInheritance,
///     KdfOutputWidthDescriptor, KdfPlanParams, KdfPlanParamsConstructorParams, KdfSlotForms,
/// };
/// use protocol_products::capsule_and_key_forms::{
///     EncapsulatedKeyFormDescriptor, SidecarWrapSuiteIdentifier,
/// };
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture, SuiteKdfIdentifier,
/// };
/// use protocol_products::credential_forms::{
///     AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
/// };
/// use protocol_products::deployment_identity::{
///     DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
/// };
/// use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};
///
/// // Arrange
/// let declaration = KdfIdentifier::Kmac256.canonical_declaration()?;
/// let plan_params = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
///     operation_mode: KdfOperationMode::DomainSeparatedDerivation,
///     domain_profile: KdfDomainProfile::KemEncapsulatedKey,
///     customization_policy: KdfCustomizationPolicy::ProtocolDefault,
///     output_width: KdfOutputWidthDescriptor::Bits512,
///     target_output_form: KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
///         encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
///     },
/// })?;
/// let posture = KdfSuitePosture {
///     statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///     suite_kdf: SuiteKdfIdentifier::Kmac256,
///     capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
///     credential_form: CredentialForm::C12MpCat5Asset,
///     authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
///     counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
/// };
/// let payload = KdfAcceptancePayload {
///     slot_forms: KdfSlotForms {
///         primary_key: KdfKeyInputFormDescriptor::MultiUseSecret {
///             secret_form: SecretFormDescriptor::DerivedKeyMaterial {
///                 declared_byte_length: KDF_OUTPUT_256_BYTES,
///             },
///         },
///         secondary_key: None,
///         derivation_context: KdfContextFormDescriptor::SidecarParameterSetGroup {
///             deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///             parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///             group_index_form: GroupIndexForm::EvmAbi,
///             counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///             credential_form: CredentialForm::C12MpCat5Asset,
///             wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///         },
///     },
/// };
///
/// // Act
/// let accepted = accept_kdf(
///     &KdfAcceptanceDeps,
///     KdfAcceptanceParams {
///         declaration,
///         plan_params,
///         suite_posture: Some(posture),
///     },
///     payload,
/// )?;
///
/// // Assert
/// assert_eq!(accepted.output_custody_class, SecretCustodyClass::MemoryOnly);
/// assert_eq!(
///     accepted.inherited_slot_provenance,
///     &[KdfOutputSlotInheritance {
///         source_slot: KdfInputSlot::DerivationContext,
///         property: KdfInheritedSlotProperty::ParameterSetDigestBinding,
///     }]
/// );
/// assert_eq!(accepted.bound_credential_form, Some(CredentialForm::C12MpCat5Asset));
/// assert_eq!(accepted.bound_capability_choice, Some(AlgebraicCapabilityChoice::ModuleLweCat5));
/// assert_eq!(accepted.bound_identity_scope, Some(IdentityScope::Asset));
/// assert_eq!(accepted.bound_wrap_suite, Some(SidecarWrapSuiteIdentifier::Kmac256OptionH1));
/// Ok::<(), Box<dyn Error>>(())
/// ```
pub fn accept_kdf(
    _deps: &KdfAcceptanceDeps,
    params: KdfAcceptanceParams,
    payload: KdfAcceptancePayload,
) -> KdfAcceptanceReturn {
    evaluate::check_slots_and_member_bounds(&params, payload.slot_forms)?;
    evaluate::check_profile_rules(
        params.plan_params.domain_profile(),
        params.plan_params.target_output_form(),
        payload.slot_forms,
    )?;
    evaluate_relations::check_cross_slot_relations(&params, payload.slot_forms)?;
    evaluate_suite::check_suite_posture(&params, payload.slot_forms)?;
    Ok(evaluate_suite::project_accepted_forms(
        &params,
        payload.slot_forms,
    ))
}

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    KdfAcceptanceDepsOverrides, KdfAcceptanceParamsOverrides, KdfAcceptancePayloadOverrides,
    KdfAcceptedFormsOverrides, KdfSuitePostureOverrides, build_kdf_acceptance_deps,
    build_kdf_acceptance_params, build_kdf_acceptance_payload, build_kdf_accepted_forms,
    build_kdf_suite_posture, mock_accept_kdf,
};

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_cross_slot_relations;
#[cfg(test)]
mod test_display_and_ordering;
#[cfg(test)]
mod test_member_bounds;
#[cfg(test)]
mod test_profile_rules;
#[cfg(test)]
mod test_scope_provenance;
#[cfg(test)]
mod test_sidecar_and_piece_group;
#[cfg(test)]
mod test_suite_and_valid;
#[cfg(test)]
mod test_suite_posture;
