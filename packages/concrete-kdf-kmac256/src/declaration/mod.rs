//! Static `NIST SP 800-185` `KMAC256` member declaration for domain-separated off-chain key derivation and dual-PRF combiner forms over [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::compatibility_suite`], and [`kdf_port::declaration`].
//!
//! This concrete-package folder owns the pre-fold static member declaration, `Keccak-f[1600]` sponge and byte-width bound constants, Option H1 capability-set projections, and cross-slot form validation for the selectable `KdfIdentifier::Kmac256` member in `concrete-kdf-kmac256`, carrying zero vendor types, zero algebraic-capability dependencies, and zero process-boundary effects.
//! Rationale: `NIST SP 800-185` `KMAC256` is an in-process deterministic sponge transform with zero operational settings and zero inner family selections; exposing its static `KdfMemberDeclaration` from [`kdf_port::declaration`] alongside optional pre-admitted `Kmac256Settings` from [`crate::settings`] and closed Option H1 capability projections lets composition roots verify declaration-graph acyclicity, publisher key-hierarchy forms, sidecar piece-group key-wrapping forms, and `Alternative D` or `Q17g` dual-PRF combiner forms ahead of the DAG fold without constructing the runtime concrete or touching secret payloads, while giving sibling `error` and `concrete` folders one authoritative source of `KMAC256` bounds.
//!
//! Requirements:
//! - `CR-05`
//! - `CR-11`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Member, suite, sponge, and byte/bit bound constants:
//!   - Identity and zero-inner-selection constants: `KMAC256_DECLARATION_MEMBER` (`KMAC256_MEMBER_IDENTIFIER` = `KdfIdentifier::Kmac256` from [`crate::settings`] and [`kdf_port::declaration`]), `KMAC256_SUITE_KDF` (`SuiteKdfIdentifier::Kmac256` from [`protocol_products::compatibility_suite`]), `KMAC256_SIDECAR_WRAP_SUITE` (`SidecarWrapSuiteIdentifier::Kmac256OptionH1` from [`protocol_products::capsule_and_key_forms`]), and `KMAC256_DECLARED_INNER_FAMILY_COUNT` (`0_usize`).
//!   - `NIST SP 800-185` `KMAC256` (`Keccak-f[1600]` / `cSHAKE256`) sponge constants: `KMAC256_SECURITY_STRENGTH_BITS` (`256_usize`, Option H1 post-quantum collision and preimage security strength), `KMAC256_KECCAK_CAPACITY_BITS` (`512_usize`), and `KMAC256_KECCAK_RATE_BYTES` (`136_usize`, `1,088`-bit `Keccak[512]` `bytepad` block rate).
//!   - Input-key and domain-customization bounds: `KMAC256_MIN_KEY_BYTES` (`MIN_KDF_KEY_BYTES` = `16_usize` from [`kdf_port::declaration`], admitting `16`-byte `NIST` CAVP `KMAC256` keys through `32`-byte `AES_256_PIECE_GROUP_KEY_BYTES`, `48`-byte `P-384` shared secrets, `64`-byte `C12_MP_ENCAPSULATED_KEY_BYTES` and Option H1 seeds, and `384`/`576`-byte `Fp12` encapsulated keys while refusing degenerate short keys), `KMAC256_MAX_KEY_BYTES` (`MAX_KDF_KEY_BYTES` = `1_024_usize`, aligned with `MAX_DIGEST_KEY_BYTE_LENGTH` in [`boundary_wrappers::secret_wrapper`]), `KMAC256_MIN_CUSTOMIZATION_BYTES` (`MIN_KDF_CUSTOMIZATION_BYTES` = `1_usize`, requiring explicit non-empty domain customization on `kdf-port` calls), and `KMAC256_MAX_CUSTOMIZATION_BYTES` (`MAX_KDF_CUSTOMIZATION_BYTES` = `256_usize`, aligned with `MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH` in [`boundary_wrappers::secret_wrapper`]).
//!   - Transcript-context and output-width bounds: `KMAC256_MAX_CONTEXT_BYTES` (`MAX_KDF_CONTEXT_BYTES` = `262_144_usize`, enclosing `MAX_ALTERNATIVE_D_CAPSULE_ENCODED_BYTES` `136_129` B in [`protocol_products::capsule_and_key_forms`]), `KMAC256_MIN_OUTPUT_BYTES` (`MIN_KDF_OUTPUT_BYTES` = `32_usize`, aligned with `KDF_OUTPUT_256_BYTES` and `AES_256_PIECE_GROUP_KEY_BYTES` in [`protocol_products::capsule_and_key_forms`]), `KMAC256_MAX_OUTPUT_BYTES` (`MAX_KDF_OUTPUT_BYTES` = `262_144_usize`, enclosing `MAX_C12_MP_TRAPDOOR_T0_BYTES` in [`protocol_products::credential_forms`]), and `KMAC256_MAX_OUTPUT_BITS` (`2_097_152_usize`, `KMAC256_MAX_OUTPUT_BYTES * 8` for `NIST SP 800-185` `right_encode(L)` bit-length framing).
//! - Owned static declaration and validated invocation-form value objects (private fields, zero production `Default` implementations):
//!   - `Kmac256StaticDeclaration` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, holding private `admitted_settings: Option<Kmac256Settings>` from [`crate::settings`] and exposing associated constants `MEMBER: KdfIdentifier = KMAC256_DECLARATION_MEMBER`, `SUITE_KDF: SuiteKdfIdentifier = KMAC256_SUITE_KDF`, `SIDECAR_WRAP_SUITE: SidecarWrapSuiteIdentifier = KMAC256_SIDECAR_WRAP_SUITE`, `DECLARED_SETTING_COUNT: usize = KMAC256_DECLARED_SETTING_COUNT`, and `DECLARED_INNER_FAMILY_COUNT: usize = KMAC256_DECLARED_INNER_FAMILY_COUNT`):
//!     - Constructed at an unvalidated caller boundary via `Kmac256StaticDeclaration::try_new(params: Kmac256StaticDeclarationConstructorParams) -> Kmac256StaticDeclarationTryNewReturn` (`Result<Kmac256StaticDeclaration, Kmac256DeclarationError>`) over `Kmac256StaticDeclarationConstructorParams { pub member: KdfIdentifier, pub suite_kdf: SuiteKdfIdentifier, pub sidecar_wrap_suite: SidecarWrapSuiteIdentifier, pub admitted_settings: Option<Kmac256Settings> }`, and from already-typed state via infallible `Kmac256StaticDeclaration::from_admitted_settings(params: Kmac256StaticDeclarationAdmittedParams) -> Self` over `Kmac256StaticDeclarationAdmittedParams { pub admitted_settings: Option<Kmac256Settings> }`.
//!     - Exposes scalar and effect-policy accessors `const fn member(self) -> KdfIdentifier`, `const fn suite_kdf(self) -> SuiteKdfIdentifier`, `const fn sidecar_wrap_suite(self) -> SidecarWrapSuiteIdentifier`, `const fn admitted_settings(self) -> Option<Kmac256Settings>`, `const fn has_admitted_settings(self) -> bool`, `const fn declared_setting_count(self) -> usize`, `const fn declared_inner_family_count(self) -> usize`, `const fn finality(self) -> KdfFinalityDeclaration`, and `const fn crash_repetition(self) -> KdfCrashRepetition`.
//!     - Exposes canonical Option H1 ordered `BTreeSet` capability projections:
//!       - Suite, capability, scope, and credential-form sets: `admitted_statement_forms(self) -> BTreeSet<CompatibilityStatementFormDescriptor>` from [`protocol_products::compatibility_suite`], plus `admitted_capability_choices(self) -> BTreeSet<AlgebraicCapabilityChoice>`, `admitted_identity_scopes(self) -> BTreeSet<IdentityScope>`, and `admitted_credential_forms(self) -> BTreeSet<CredentialForm>` from [`protocol_products::credential_forms`].
//!       - Geometric and identity-product sets: `admitted_counter_layouts(self) -> BTreeSet<CounterLayout>` and `admitted_group_index_forms(self) -> BTreeSet<GroupIndexForm>` from [`protocol_products::piece_geometry`], plus `admitted_deployment_id_forms(self) -> BTreeSet<DeploymentIdFormDescriptor>` and `admitted_parameter_set_digest_forms(self) -> BTreeSet<ParameterSetDigestFormDescriptor>` from [`protocol_products::deployment_identity`].
//!       - Secret-wrapper, single-use-wrapper, and capsule/key-product sets: `admitted_secret_custody_classes(self) -> BTreeSet<SecretCustodyClass>`, `admitted_key_material_kinds(self) -> BTreeSet<SecretMaterialKind>`, and `admitted_output_material_kinds(self) -> BTreeSet<SecretMaterialKind>` from [`boundary_wrappers::secret_wrapper`], `admitted_single_use_payload_kinds(self) -> BTreeSet<SingleUsePayloadKind>` and `admitted_single_use_scopes(self) -> BTreeSet<SingleUseScope>` from [`boundary_wrappers::single_use_wrapper`], and `admitted_encapsulated_key_forms(self) -> BTreeSet<EncapsulatedKeyFormDescriptor>`, `admitted_piece_group_key_forms(self) -> BTreeSet<PieceGroupKeyFormDescriptor>`, and `admitted_dual_kem_capsule_forms(self) -> BTreeSet<CapsuleFormDescriptor>` from [`protocol_products::capsule_and_key_forms`].
//!     - Delegates Option H1 cross-slot form validation via `validate_declared_invocation_forms(self, params: Kmac256ValidateInvocationFormsParams) -> Kmac256ValidateInvocationFormsReturn`.
//!   - `Kmac256ValidatedInvocationForms` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, holding private validated fields `plan_params: KdfPlanParams`, `slot_forms: KdfSlotForms`, `inherited_provenance: &'static [KdfOutputSlotInheritance]`, and `compatible_statement_forms: BTreeSet<CompatibilityStatementFormDescriptor>`):
//!     - Constructed exclusively via `Kmac256ValidatedInvocationForms::try_new(params: Kmac256ValidateInvocationFormsParams) -> Kmac256ValidateInvocationFormsReturn` (`Result<Kmac256ValidatedInvocationForms, Kmac256DeclarationError>`) over `Kmac256ValidateInvocationFormsParams { pub plan_params: KdfPlanParams, pub slot_forms: KdfSlotForms }`, and exposing `plan_params(&self) -> &KdfPlanParams`, `const fn slot_forms(&self) -> KdfSlotForms`, `const fn inherited_provenance(&self) -> &'static [KdfOutputSlotInheritance]`, and `compatible_statement_forms(&self) -> &BTreeSet<CompatibilityStatementFormDescriptor>`.
//! - Standalone four-slot static-declaration function signature and slot types:
//!   - `Kmac256DeclarationDeps {}` (fieldless `deps` struct holding zero unused handles), `Kmac256DeclarationParams { pub member: KdfIdentifier }`, `Kmac256DeclarationPayload { pub admitted_settings: Option<Kmac256Settings> }`, `Kmac256DeclarationSuccessReturn { pub member_declaration: KdfMemberDeclaration, pub static_declaration: Kmac256StaticDeclaration }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), `Kmac256DeclarationErrorReturn` (`Kmac256DeclarationError`), `Kmac256DeclarationReturn` (`Result<Kmac256DeclarationSuccessReturn, Kmac256DeclarationErrorReturn>`), `Kmac256DeclarationFn` (`fn(&Kmac256DeclarationDeps, Kmac256DeclarationParams, Kmac256DeclarationPayload) -> Kmac256DeclarationReturn`), and `kmac256_declaration(deps: &Kmac256DeclarationDeps, params: Kmac256DeclarationParams, payload: Kmac256DeclarationPayload) -> Kmac256DeclarationReturn`.
//! - Uniquely owned secret-free thread-safe error `Kmac256DeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - Member, suite, and wrap-suite identity variants: `MemberMismatch { expected_member: KdfIdentifier, actual_member: KdfIdentifier }`, `SuiteIdentifierMismatch { expected_suite_kdf: SuiteKdfIdentifier, actual_suite_kdf: SuiteKdfIdentifier }`, and `WrapSuiteMismatch { expected_wrap_suite: SidecarWrapSuiteIdentifier, actual_wrap_suite: SidecarWrapSuiteIdentifier }`.
//!   - Slot-presence, context-kind, and geometric or sidecar alignment variants: `UnexpectedSecondaryKeySlot { domain_profile: KdfDomainProfile, secondary_key_form: KdfKeyInputFormDescriptor }`, `MissingSecondaryKeySlot { domain_profile: KdfDomainProfile }`, `ContextKindMismatch { domain_profile: KdfDomainProfile, expected_context_kind: KdfContextKind, actual_context_kind: KdfContextKind }`, `CounterLayoutMismatch { context_layout: CounterLayout, output_layout: CounterLayout }`, and `SidecarCredentialFormMismatch { primary_key_credential_form: Option<CredentialForm>, context_credential_form: CredentialForm }`.
//!   - Post-quantum KEM, dual-PRF combiner, scope-inheritance, and port-declaration variants: `LatticeFoSeedWidthMismatch { expected_bytes: usize, actual_bytes: usize }`, `DualKemHalfFormMismatch { primary_credential_form: Option<CredentialForm>, secondary_credential_form: Option<CredentialForm> }`, `Q17gHybridHalfWidthMismatch { primary_bytes: usize, secondary_bytes: usize }`, `InheritedIdentityScopeMismatch { primary_scope: Option<IdentityScope>, output_scope: IdentityScope }`, and `PortDeclaration(KdfDeclarationError)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `*Overrides` and `build_*` builders (`Kmac256StaticDeclarationAdmittedParamsOverrides`, `build_kmac256_static_declaration_admitted_params`, `Kmac256StaticDeclarationConstructorParamsOverrides`, `build_kmac256_static_declaration_constructor_params`, `build_kmac256_static_declaration`, `Kmac256ValidateInvocationFormsParamsOverrides`, `build_kmac256_validate_invocation_forms_params`, `build_kmac256_validated_invocation_forms`, `Kmac256DeclarationDepsOverrides`, `build_kmac256_declaration_deps`, `Kmac256DeclarationParamsOverrides`, `build_kmac256_declaration_params`, `Kmac256DeclarationPayloadOverrides`, `build_kmac256_declaration_payload`, `Kmac256DeclarationSuccessReturnOverrides`, and `build_kmac256_declaration_success_return`) and standalone function mock `mock_kmac256_declaration` (`Kmac256DeclarationFn`).
//!
//! Branches (`Kmac256StaticDeclaration::try_new`, `Kmac256StaticDeclaration::from_admitted_settings`, scalar accessors, and Option H1 capability-set projections):
//! - `BRANCH-STATIC-DECLARATION-TRY-NEW-MEMBER-MISMATCH`: Condition: `params.member` in `Kmac256StaticDeclaration::try_new` is `KdfIdentifier::Blake3Keyed` (`params.member != KdfIdentifier::Kmac256`).
//!   Decision: exhaustive `match` over `KdfIdentifier` refuses constructing a `KMAC256` static declaration under a non-`Kmac256` family member identifier. Dependency: none.
//!   Outcome: returns `Err(Kmac256DeclarationError::MemberMismatch { expected_member: KdfIdentifier::Kmac256, actual_member: KdfIdentifier::Blake3Keyed })`.
//! - `BRANCH-STATIC-DECLARATION-TRY-NEW-SUITE-MISMATCH`: Condition: `params.member` equals `KdfIdentifier::Kmac256` and `params.suite_kdf` is `SuiteKdfIdentifier::Blake3Keyed` (`params.suite_kdf != SuiteKdfIdentifier::Kmac256`).
//!   Decision: exhaustive `match` over `SuiteKdfIdentifier` refuses pairing `KMAC256` with classical `SuiteKdfIdentifier::Blake3Keyed`. Dependency: none.
//!   Outcome: returns `Err(Kmac256DeclarationError::SuiteIdentifierMismatch { expected_suite_kdf: SuiteKdfIdentifier::Kmac256, actual_suite_kdf: SuiteKdfIdentifier::Blake3Keyed })`.
//! - `BRANCH-STATIC-DECLARATION-TRY-NEW-WRAP-SUITE-MISMATCH`: Condition: `params.member` equals `KdfIdentifier::Kmac256`, `params.suite_kdf` equals `SuiteKdfIdentifier::Kmac256`, and `params.sidecar_wrap_suite` is `SidecarWrapSuiteIdentifier::Blake3KeyedClassical` (`params.sidecar_wrap_suite != SidecarWrapSuiteIdentifier::Kmac256OptionH1`).
//!   Decision: exhaustive `match` over `SidecarWrapSuiteIdentifier` refuses pairing `KMAC256` with classical `SidecarWrapSuiteIdentifier::Blake3KeyedClassical`. Dependency: none.
//!   Outcome: returns `Err(Kmac256DeclarationError::WrapSuiteMismatch { expected_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1, actual_wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical })`.
//! - `BRANCH-STATIC-DECLARATION-ADMITTED-NO-SETTINGS`: Condition: `Kmac256StaticDeclaration::try_new` receives `(KdfIdentifier::Kmac256, SuiteKdfIdentifier::Kmac256, SidecarWrapSuiteIdentifier::Kmac256OptionH1)` with `admitted_settings == None`, or `Kmac256StaticDeclaration::from_admitted_settings` receives `Kmac256StaticDeclarationAdmittedParams { admitted_settings: None }`.
//!   Decision: constructs `Kmac256StaticDeclaration` holding `admitted_settings: None` for pre-settings declaration-graph inspection; exhaustive `match` on `self.admitted_settings` projects `has_admitted_settings() == false` and `declared_setting_count() == KMAC256_DECLARED_SETTING_COUNT` (`0_usize`).
//!   Dependency: `Kmac256StaticDeclaration::from_admitted_settings`.
//!   Outcome: returns `Ok(Kmac256StaticDeclaration)` from `try_new` (or `Kmac256StaticDeclaration` from `from_admitted_settings`) projecting `member() == KdfIdentifier::Kmac256`, `suite_kdf() == SuiteKdfIdentifier::Kmac256`, `sidecar_wrap_suite() == SidecarWrapSuiteIdentifier::Kmac256OptionH1`, `admitted_settings() == None`, `has_admitted_settings() == false`, `declared_setting_count() == 0`, `declared_inner_family_count() == 0`, `finality() == KdfFinalityDeclaration::NoIrreversibleEffect`, and `crash_repetition() == KdfCrashRepetition::StatelessDeterministic`.
//! - `BRANCH-STATIC-DECLARATION-ADMITTED-WITH-SETTINGS`: Condition: `Kmac256StaticDeclaration::try_new` receives `(KdfIdentifier::Kmac256, SuiteKdfIdentifier::Kmac256, SidecarWrapSuiteIdentifier::Kmac256OptionH1)` with `admitted_settings == Some(settings)`, or `Kmac256StaticDeclaration::from_admitted_settings` receives `Kmac256StaticDeclarationAdmittedParams { admitted_settings: Some(settings) }`.
//!   Decision: constructs `Kmac256StaticDeclaration` binding `Some(settings)`; exhaustive `match` on `self.admitted_settings` projects `has_admitted_settings() == true` and delegates `declared_setting_count()` to `Kmac256Settings::declared_setting_count` from [`crate::settings`].
//!   Dependency: `Kmac256StaticDeclaration::from_admitted_settings` and `Kmac256Settings::declared_setting_count` from [`crate::settings`].
//!   Outcome: returns `Ok(Kmac256StaticDeclaration)` from `try_new` (or `Kmac256StaticDeclaration` from `from_admitted_settings`) projecting `admitted_settings() == Some(settings)`, `has_admitted_settings() == true`, and `declared_setting_count() == 0`.
//! - `BRANCH-STATIC-DECLARATION-OPTION-H1-CAPABILITY-SETS`: Condition: any `Kmac256StaticDeclaration` instance is queried across its sixteen Option H1 capability-set projection methods.
//!   Decision: populates ordered `BTreeSet` collections from the closed `ALL` slices of the cross-referenced product and wrapper domains, filtering `AlgebraicCapabilityChoice::ALL` through `SuiteKdfIdentifier::Kmac256.admits_capability_choice` from [`protocol_products::compatibility_suite`], `CredentialForm::ALL` through `SidecarWrapSuiteIdentifier::Kmac256OptionH1.admits_credential_form` from [`protocol_products::capsule_and_key_forms`], `SecretMaterialKind::ALL` for output material to exclude `SecretMaterialKind::DecryptedCredential` via exhaustive `match`, `SingleUsePayloadKind::ALL` to retain solely `SingleUsePayloadKind::Secret` via exhaustive `match`, and `CapsuleFormDescriptor::ALL` for dual-KEM transcripts to retain solely `CapsuleFormDescriptor::AlternativeDDualEntitlement` via exhaustive `match`.
//!   Dependency: `SuiteKdfIdentifier::admits_capability_choice` from [`protocol_products::compatibility_suite`] and `SidecarWrapSuiteIdentifier::admits_credential_form` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns canonically ordered `BTreeSet` values admitting all `3` `CompatibilityStatementFormDescriptor` variants, all `5` `AlgebraicCapabilityChoice` variants, both `IdentityScope` variants, all `7` `CredentialForm` variants, both `CounterLayout` and both `GroupIndexForm` variants, `CanonicalBytes64` deployment and parameter-set digest forms, both `SecretCustodyClass` variants, all `16` input `SecretMaterialKind` variants, the `15` non-`DecryptedCredential` output `SecretMaterialKind` variants, `{SingleUsePayloadKind::Secret}`, all `3` `SingleUseScope` variants, all `7` `EncapsulatedKeyFormDescriptor` variants, both `PieceGroupKeyFormDescriptor` variants, and `{CapsuleFormDescriptor::AlternativeDDualEntitlement}`.
//!
//! Branches (`Kmac256ValidatedInvocationForms::try_new`, `Kmac256StaticDeclaration::validate_declared_invocation_forms`, and validated-form accessors):
//! - `BRANCH-VALIDATE-INVOCATION-PRIMARY-OR-CONTEXT-FORM-INVALID`: Condition: `params.slot_forms.primary_key.validate()` returns `Err(error)`, or `params.slot_forms.secondary_key == Some(secondary_form)` under `KdfOperationMode::DualPrfCombine` and `secondary_form.validate()` returns `Err(error)`, or `params.slot_forms.derivation_context.validate()` returns `Err(error)`.
//!   Decision: delegates per-slot validation to `KdfKeyInputFormDescriptor::validate` and `KdfContextFormDescriptor::validate` from [`kdf_port::declaration`], surfacing the underlying `KdfDeclarationError` intact before cross-slot comparisons.
//!   Dependency: `KdfKeyInputFormDescriptor::validate` and `KdfContextFormDescriptor::validate` from [`kdf_port::declaration`].
//!   Outcome: returns `Err(Kmac256DeclarationError::PortDeclaration(error))`.
//! - `BRANCH-VALIDATE-INVOCATION-UNEXPECTED-SECONDARY-KEY`: Condition: `params.slot_forms.primary_key.validate()` succeeds, `params.plan_params.operation_mode()` is `KdfOperationMode::DomainSeparatedDerivation` (`!requires_secondary_key()`), and `params.slot_forms.secondary_key` is `Some(secondary_key_form)`.
//!   Decision: exhaustive `match` over `(params.plan_params.operation_mode().requires_secondary_key(), params.slot_forms.secondary_key)` refuses single-key derivation forms supplying a secondary key slot.
//!   Dependency: `KdfKeyInputFormDescriptor::validate` and `KdfOperationMode::requires_secondary_key` from [`kdf_port::declaration`].
//!   Outcome: returns `Err(Kmac256DeclarationError::UnexpectedSecondaryKeySlot { domain_profile: params.plan_params.domain_profile(), secondary_key_form })`.
//! - `BRANCH-VALIDATE-INVOCATION-MISSING-SECONDARY-KEY`: Condition: `params.slot_forms.primary_key.validate()` succeeds, `params.plan_params.operation_mode()` is `KdfOperationMode::DualPrfCombine` (`requires_secondary_key()`), and `params.slot_forms.secondary_key` is `None`.
//!   Decision: exhaustive `match` over `(params.plan_params.operation_mode().requires_secondary_key(), params.slot_forms.secondary_key)` refuses dual-PRF combiner forms lacking a secondary key slot.
//!   Dependency: `KdfKeyInputFormDescriptor::validate` and `KdfOperationMode::requires_secondary_key` from [`kdf_port::declaration`].
//!   Outcome: returns `Err(Kmac256DeclarationError::MissingSecondaryKeySlot { domain_profile: params.plan_params.domain_profile() })`.
//! - `BRANCH-VALIDATE-INVOCATION-CONTEXT-KIND-MISMATCH`: Condition: key and context slot forms pass individual validation with mode-aligned secondary-key presence, `params.plan_params.domain_profile().required_context_kind()` is `Some(expected_context_kind)`, and `params.slot_forms.derivation_context.kind() != expected_context_kind`.
//!   Decision: compares the profile's required `KdfContextKind` against `params.slot_forms.derivation_context.kind()` and refuses mismatched transcript context shapes.
//!   Dependency: `KdfDomainProfile::required_context_kind` and `KdfContextFormDescriptor::kind` from [`kdf_port::declaration`].
//!   Outcome: returns `Err(Kmac256DeclarationError::ContextKindMismatch { domain_profile: params.plan_params.domain_profile(), expected_context_kind, actual_context_kind: params.slot_forms.derivation_context.kind() })`.
//! - `BRANCH-VALIDATE-INVOCATION-CLASSICAL-WRAP-SUITE-REFUSED`: Condition: slot forms and context kind align, and `params.slot_forms.derivation_context.wrap_suite()` is `Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical)`.
//!   Decision: exhaustive `match` over `SidecarWrapSuiteIdentifier` refuses classical `Blake3KeyedClassical` sidecar contexts on the `KMAC256` member even when paired with a classical `BonehBoyen*` `CredentialForm`.
//!   Dependency: `KdfContextFormDescriptor::wrap_suite` from [`kdf_port::declaration`].
//!   Outcome: returns `Err(Kmac256DeclarationError::WrapSuiteMismatch { expected_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1, actual_wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical })`.
//! - `BRANCH-VALIDATE-INVOCATION-COUNTER-LAYOUT-MISMATCH`: Condition: `params.plan_params.domain_profile()` is `KdfDomainProfile::PublisherPieceGroupKey` (`KdfCrossSlotRelation::PieceGroupDeploymentAndLayoutBinding`), and `params.slot_forms.derivation_context.counter_layout()` (`Some(context_layout)`) disagrees with `params.plan_params.target_output_form().counter_layout()` (`Some(output_layout)`).
//!   Decision: enforces `CounterLayout` agreement between the `DeploymentPieceGroup` context from [`protocol_products::piece_geometry`] and the target `PieceGroupKeyFormDescriptor` from [`protocol_products::capsule_and_key_forms`].
//!   Dependency: `KdfContextFormDescriptor::counter_layout` and `KdfOutputFormDescriptor::counter_layout` from [`kdf_port::declaration`].
//!   Outcome: returns `Err(Kmac256DeclarationError::CounterLayoutMismatch { context_layout, output_layout })`.
//! - `BRANCH-VALIDATE-INVOCATION-SIDECAR-CREDENTIAL-MISMATCH`: Condition: `params.plan_params.domain_profile()` is `KdfDomainProfile::SidecarWrappingMask` (`KdfCrossSlotRelation::SidecarWrapSuiteAndCredentialAgreement`), and `params.slot_forms.primary_key.credential_form()` disagrees with `params.slot_forms.derivation_context.credential_form()` (`Some(context_credential_form)`).
//!   Decision: requires the primary encapsulated key slot to carry the identical `CredentialForm` from [`protocol_products::credential_forms`] as the `SidecarParameterSetGroup` context.
//!   Dependency: `KdfKeyInputFormDescriptor::credential_form` and `KdfContextFormDescriptor::credential_form` from [`kdf_port::declaration`].
//!   Outcome: returns `Err(Kmac256DeclarationError::SidecarCredentialFormMismatch { primary_key_credential_form: params.slot_forms.primary_key.credential_form(), context_credential_form })`.
//! - `BRANCH-VALIDATE-INVOCATION-LATTICE-FO-SEED-WIDTH-MISMATCH`: Condition: `params.plan_params.domain_profile()` is `KdfDomainProfile::KemEncapsulatedKey` (`KdfCrossSlotRelation::KemEncapsulatedLatticeWidthAndForm`), and `params.slot_forms.primary_key.declared_key_byte_length() != C12_MP_ENCAPSULATED_KEY_BYTES` (`64`).
//!   Decision: enforces the `64`-byte (`512`-bit) Fujisaki–Okamoto pre-key seed width required for `C12-MP` lattice KEM key derivation.
//!   Dependency: `KdfKeyInputFormDescriptor::declared_key_byte_length` from [`kdf_port::declaration`].
//!   Outcome: returns `Err(Kmac256DeclarationError::LatticeFoSeedWidthMismatch { expected_bytes: C12_MP_ENCAPSULATED_KEY_BYTES, actual_bytes: params.slot_forms.primary_key.declared_key_byte_length() })`.
//! - `BRANCH-VALIDATE-INVOCATION-DUAL-KEM-HALF-FORM-MISMATCH`: Condition: `params.plan_params.domain_profile()` is `KdfDomainProfile::AlternativeDDualKem` (`KdfCrossSlotRelation::DualKemLatticeAndBls12_381Halves`), and `(params.slot_forms.primary_key.credential_form(), secondary_form.credential_form())` is neither `(Some(CredentialForm::C12MpCat5Asset), Some(CredentialForm::BonehBoyenBls12_381Entitlement))` nor `(Some(CredentialForm::C12MpCat3Asset), Some(CredentialForm::BonehBoyenBls12_381Entitlement))`.
//!   Decision: enforces that `Alternative D` dual-KEM combining pairs a `C12-MP` (`Cat5` or `Cat3`) lattice primary encapsulated key (`64 B`) with a `BonehBoyenBls12_381Entitlement` pairing secondary encapsulated key (`576 B`).
//!   Dependency: `KdfKeyInputFormDescriptor::credential_form` from [`kdf_port::declaration`].
//!   Outcome: returns `Err(Kmac256DeclarationError::DualKemHalfFormMismatch { primary_credential_form: params.slot_forms.primary_key.credential_form(), secondary_credential_form: secondary_form.credential_form() })`.
//! - `BRANCH-VALIDATE-INVOCATION-Q17G-HALF-WIDTH-MISMATCH`: Condition: `params.plan_params.domain_profile()` is `KdfDomainProfile::Q17gHybridKem` (`KdfCrossSlotRelation::Q17gHybridMlKem1024AndP384Halves`), and `(params.slot_forms.primary_key.declared_key_byte_length(), secondary_form.declared_key_byte_length()) != (KDF_OUTPUT_256_BYTES, KDF_OUTPUT_384_BYTES)` (`(32, 48)`).
//!   Decision: enforces that `Q17g` pairwise hybrid combining pairs a `32`-byte `ML-KEM-1024` primary shared secret with a `48`-byte `P-384` secondary ECDH shared secret.
//!   Dependency: `KdfKeyInputFormDescriptor::declared_key_byte_length` from [`kdf_port::declaration`].
//!   Outcome: returns `Err(Kmac256DeclarationError::Q17gHybridHalfWidthMismatch { primary_bytes: params.slot_forms.primary_key.declared_key_byte_length(), secondary_bytes: secondary_form.declared_key_byte_length() })`.
//! - `BRANCH-VALIDATE-INVOCATION-INHERITED-SCOPE-MISMATCH`: Condition: profile-specific slot checks pass, `params.plan_params.target_output_form()` is `KdfOutputFormDescriptor::SingleUseSecret { .. }` carrying `Some(output_scope)` (`IdentityScope::Asset` or `IdentityScope::Entitlement`), and `params.slot_forms.primary_key.identity_scope() != Some(output_scope)`.
//!   Decision: enforces `KdfInheritedSlotProperty::SingleUseIdentityScope` so scoped single-use secret outputs inherit the exact `IdentityScope` of `PrimaryKey` without escalating `Unscoped` or cross-scope inputs.
//!   Dependency: `KdfOutputFormDescriptor::identity_scope` and `KdfKeyInputFormDescriptor::identity_scope` from [`kdf_port::declaration`].
//!   Outcome: returns `Err(Kmac256DeclarationError::InheritedIdentityScopeMismatch { primary_scope: params.slot_forms.primary_key.identity_scope(), output_scope })`.
//! - `BRANCH-VALIDATE-INVOCATION-ADMITTED`: Condition: `params.plan_params` and `params.slot_forms` satisfy all slot-form, secondary-key-presence, context-kind, Option H1 wrap-suite, cross-slot relation, and single-use `IdentityScope` inheritance invariants.
//!   Decision: resolves `inherited_provenance` via `KdfOutputFormDescriptor::inherited_slot_provenance` from [`kdf_port::declaration`], maps the effective `AlgebraicCapabilityChoice` (from output, context, or primary key, or `CompatibilityStatementFormDescriptor::ALL` when capability-agnostic) onto `compatible_statement_forms: BTreeSet<CompatibilityStatementFormDescriptor>` via `CompatibilityStatementFormDescriptor::from_capability_choice` from [`protocol_products::compatibility_suite`], and constructs `Kmac256ValidatedInvocationForms`.
//!   Dependency: `KdfOutputFormDescriptor::inherited_slot_provenance` from [`kdf_port::declaration`] and `CompatibilityStatementFormDescriptor::from_capability_choice` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Ok(Kmac256ValidatedInvocationForms)` exposing `plan_params`, `slot_forms`, `inherited_provenance`, and `compatible_statement_forms`.
//!
//! Branches (`kmac256_declaration`):
//! - `BRANCH-DECLARATION-MEMBER-MISMATCH`: Condition: `params.member` is `KdfIdentifier::Blake3Keyed` (`params.member != KdfIdentifier::Kmac256`).
//!   Decision: exhaustive `match` over `KdfIdentifier` refuses collecting the `concrete-kdf-kmac256` static declaration for a non-`Kmac256` family member selection, emitting a secret-free `tracing` refusal event carrying `expected_member.name()` and `actual_member.name()`.
//!   Dependency: `KdfIdentifier::name` from [`kdf_port::declaration`].
//!   Outcome: returns `Err(Kmac256DeclarationError::MemberMismatch { expected_member: KdfIdentifier::Kmac256, actual_member: KdfIdentifier::Blake3Keyed })`.
//! - `BRANCH-DECLARATION-COLLECT-PRE-SETTINGS`: Condition: `params.member` is `KdfIdentifier::Kmac256` and `payload.admitted_settings` is `None`.
//!   Decision: exhaustive `match` over `KdfIdentifier` confirms `KdfIdentifier::Kmac256`, collects the canonical `KdfMemberDeclaration` via `KdfIdentifier::Kmac256.canonical_declaration()`, constructs `Kmac256StaticDeclaration` infallibly via `Kmac256StaticDeclaration::from_admitted_settings` with `admitted_settings: None`, and emits a secret-free `tracing` declaration event carrying `KdfIdentifier::Kmac256.name()`, `has_admitted_settings = false`, and `declared_inner_family_count = 0`.
//!   Dependency: `KdfIdentifier::canonical_declaration` and `KdfIdentifier::name` from [`kdf_port::declaration`], plus `Kmac256StaticDeclaration::from_admitted_settings`.
//!   Outcome: returns `Ok(Kmac256DeclarationSuccessReturn { member_declaration, static_declaration })` with `static_declaration.admitted_settings() == None` and `member_declaration.member() == KdfIdentifier::Kmac256`.
//! - `BRANCH-DECLARATION-COLLECT-WITH-ADMITTED-SETTINGS`: Condition: `params.member` is `KdfIdentifier::Kmac256` and `payload.admitted_settings` is `Some(settings)`.
//!   Decision: exhaustive `match` over `KdfIdentifier` confirms `KdfIdentifier::Kmac256`, collects the canonical `KdfMemberDeclaration` via `KdfIdentifier::Kmac256.canonical_declaration()`, constructs `Kmac256StaticDeclaration` infallibly via `Kmac256StaticDeclaration::from_admitted_settings` binding `Some(settings)`, and emits a secret-free `tracing` declaration event carrying `KdfIdentifier::Kmac256.name()`, `has_admitted_settings = true`, `declared_setting_count = settings.declared_setting_count()`, and `declared_inner_family_count = 0`.
//!   Dependency: `KdfIdentifier::canonical_declaration` and `KdfIdentifier::name` from [`kdf_port::declaration`], `Kmac256Settings::declared_setting_count` from [`crate::settings`], and `Kmac256StaticDeclaration::from_admitted_settings`.
//!   Outcome: returns `Ok(Kmac256DeclarationSuccessReturn { member_declaration, static_declaration })` with `static_declaration.admitted_settings() == Some(settings)` and `member_declaration.member() == KdfIdentifier::Kmac256`.
//!
//! Branches (`Kmac256DeclarationError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE`: Condition: any of the thirteen `Kmac256DeclarationError` variants is formatted via `std::fmt::Display`.
//!   Decision: exhaustive thirteen-arm `match` renders a deterministic secret-free diagnostic message from canonical `<Identifier>::name()` spellings, non-secret byte bounds, or inner `KdfDeclarationError` `Display` output alone (never formatting `Debug` identifier text or raw secret bytes).
//!   Dependency: `KdfIdentifier::name`, `KdfDomainProfile::name`, `KdfKeyInputKind::name`, `KdfContextKind::name`, and `KdfDeclarationError::fmt` from [`kdf_port::declaration`], `SuiteKdfIdentifier::name` from [`protocol_products::compatibility_suite`], `SidecarWrapSuiteIdentifier::name` from [`protocol_products::capsule_and_key_forms`], `CounterLayout::name` from [`protocol_products::piece_geometry`], `CredentialForm::name` and `IdentityScope::name` from [`protocol_products::credential_forms`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-DECLARATION-ERROR-SOURCE-DELEGATE`: Condition: `self` is `Kmac256DeclarationError::PortDeclaration(inner)` queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` surfaces the carried `&KdfDeclarationError` reference intact as the underlying error source. Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-DECLARATION-ERROR-SOURCE-NONE`: Condition: `self` is any of the twelve direct `Kmac256DeclarationError` variants originating in `declaration` queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` identifies zero underlying callee error source. Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (canonical closed-set ordering across `Kmac256StaticDeclaration`, `Kmac256ValidatedInvocationForms`, `Kmac256DeclarationDeps`, `Kmac256DeclarationParams`, `Kmac256DeclarationPayload`, and `Kmac256DeclarationSuccessReturn`):
//! - `BRANCH-DECLARATION-CLOSED-SET-ORDER`: Condition: values of `Kmac256StaticDeclaration`, `Kmac256ValidatedInvocationForms`, `Kmac256DeclarationDeps`, `Kmac256DeclarationParams`, `Kmac256DeclarationPayload`, or `Kmac256DeclarationSuccessReturn` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every owned struct and value type deterministically by declared field order (`None` before `Some(settings)` on `Option<Kmac256Settings>`, and ascending `Ord` and `wire_code` order across every carried closed-set identifier and `BTreeSet` field).
//!   Dependency: none.
//!   Outcome: returns deterministic `std::cmp::Ordering` and reproducible `BTreeSet` iteration order.

mod error_fmt;
mod interface;
mod invocation_forms;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod static_declaration;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error_and_order;
#[cfg(test)]
mod test_invocation_forms;
#[cfg(test)]
mod test_invocation_pq_and_scope;

use kdf_port::declaration::KdfIdentifier;

pub use self::interface::{
    KMAC256_DECLARATION_MEMBER, KMAC256_DECLARED_INNER_FAMILY_COUNT, KMAC256_KECCAK_CAPACITY_BITS,
    KMAC256_KECCAK_RATE_BYTES, KMAC256_MAX_CONTEXT_BYTES, KMAC256_MAX_CUSTOMIZATION_BYTES,
    KMAC256_MAX_KEY_BYTES, KMAC256_MAX_OUTPUT_BITS, KMAC256_MAX_OUTPUT_BYTES,
    KMAC256_MIN_CUSTOMIZATION_BYTES, KMAC256_MIN_KEY_BYTES, KMAC256_MIN_OUTPUT_BYTES,
    KMAC256_SECURITY_STRENGTH_BITS, KMAC256_SIDECAR_WRAP_SUITE, KMAC256_SUITE_KDF,
    Kmac256DeclarationDeps, Kmac256DeclarationError, Kmac256DeclarationErrorReturn,
    Kmac256DeclarationFn, Kmac256DeclarationParams, Kmac256DeclarationPayload,
    Kmac256DeclarationReturn, Kmac256DeclarationSuccessReturn, Kmac256StaticDeclaration,
    Kmac256StaticDeclarationAdmittedParams, Kmac256StaticDeclarationConstructorParams,
    Kmac256StaticDeclarationTryNewReturn, Kmac256ValidateInvocationFormsParams,
    Kmac256ValidateInvocationFormsReturn, Kmac256ValidatedInvocationForms,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    Kmac256DeclarationDepsOverrides, Kmac256DeclarationParamsOverrides,
    Kmac256DeclarationPayloadOverrides, Kmac256DeclarationSuccessReturnOverrides,
    Kmac256StaticDeclarationAdmittedParamsOverrides,
    Kmac256StaticDeclarationConstructorParamsOverrides,
    Kmac256ValidateInvocationFormsParamsOverrides, build_kmac256_declaration_deps,
    build_kmac256_declaration_params, build_kmac256_declaration_payload,
    build_kmac256_declaration_success_return, build_kmac256_static_declaration,
    build_kmac256_static_declaration_admitted_params,
    build_kmac256_static_declaration_constructor_params,
    build_kmac256_validate_invocation_forms_params, build_kmac256_validated_invocation_forms,
    mock_kmac256_declaration,
};

/// Collects the pre-fold static [`kdf_port::declaration::KdfMemberDeclaration`] and Option H1 [`Kmac256StaticDeclaration`] for [`KdfIdentifier::Kmac256`], optionally binding pre-admitted [`crate::settings::Kmac256Settings`] (`CR-05`, `CR-11`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05, CR-11, BRANCH-DECLARATION-MEMBER-MISMATCH, BRANCH-DECLARATION-COLLECT-PRE-SETTINGS, BRANCH-DECLARATION-COLLECT-WITH-ADMITTED-SETTINGS
/// // Contract: kmac256_declaration collects the canonical Kmac256 KdfMemberDeclaration and Kmac256StaticDeclaration both before and after settings admission and refuses KdfIdentifier::Blake3Keyed with MemberMismatch.
/// // Arrange: fieldless Kmac256DeclarationDeps, KdfIdentifier::Kmac256 and KdfIdentifier::Blake3Keyed params, and None vs Some(settings) payloads.
/// // Act: invoke kmac256_declaration across pre-settings, settings-bound, and mismatched member calls.
/// // Assert: pre-settings and settings-bound calls return Ok with Kmac256 member declaration and expected admitted_settings bindings, while Blake3Keyed returns Err(MemberMismatch).
/// use concrete_kdf_kmac256::declaration::{
///     Kmac256DeclarationDeps, Kmac256DeclarationError, Kmac256DeclarationParams,
///     Kmac256DeclarationPayload, kmac256_declaration,
/// };
/// use concrete_kdf_kmac256::settings::{Kmac256Settings, Kmac256SettingsConstructorParams};
/// use kdf_port::declaration::KdfIdentifier;
///
/// // Arrange
/// let deps = Kmac256DeclarationDeps {};
/// let kmac_params = Kmac256DeclarationParams {
///     member: KdfIdentifier::Kmac256,
/// };
/// let blake3_params = Kmac256DeclarationParams {
///     member: KdfIdentifier::Blake3Keyed,
/// };
/// let settings = Kmac256Settings::try_new(Kmac256SettingsConstructorParams {
///     document: serde_json::Value::Object(serde_json::Map::new()),
/// })
/// .unwrap();
///
/// // Act
/// let pre_settings = kmac256_declaration(
///     &deps,
///     kmac_params,
///     Kmac256DeclarationPayload {
///         admitted_settings: None,
///     },
/// )
/// .unwrap();
/// let with_settings = kmac256_declaration(
///     &deps,
///     kmac_params,
///     Kmac256DeclarationPayload {
///         admitted_settings: Some(settings),
///     },
/// )
/// .unwrap();
/// let mismatched = kmac256_declaration(
///     &deps,
///     blake3_params,
///     Kmac256DeclarationPayload {
///         admitted_settings: None,
///     },
/// );
///
/// // Assert
/// assert_eq!(pre_settings.member_declaration.member(), KdfIdentifier::Kmac256);
/// assert_eq!(pre_settings.static_declaration.admitted_settings(), None);
/// assert_eq!(
///     with_settings.static_declaration.admitted_settings(),
///     Some(settings)
/// );
/// assert_eq!(
///     mismatched,
///     Err(Kmac256DeclarationError::MemberMismatch {
///         expected_member: KdfIdentifier::Kmac256,
///         actual_member: KdfIdentifier::Blake3Keyed,
///     })
/// );
/// ```
pub fn kmac256_declaration(
    deps: &Kmac256DeclarationDeps,
    params: Kmac256DeclarationParams,
    payload: Kmac256DeclarationPayload,
) -> Kmac256DeclarationReturn {
    let Kmac256DeclarationDeps {} = *deps;
    let _span = tracing::debug_span!(
        "kmac256_declaration",
        stage = "member_declaration",
        member = params.member.name()
    )
    .entered();

    match params.member {
        KdfIdentifier::Blake3Keyed => {
            let expected_member = KMAC256_DECLARATION_MEMBER;
            let actual_member = KdfIdentifier::Blake3Keyed;
            tracing::warn!(
                expected_member = expected_member.name(),
                actual_member = actual_member.name(),
                disposition = "composition_refusal",
                "refused kmac256 static member declaration for mismatched kdf member"
            );
            Err(Kmac256DeclarationError::MemberMismatch {
                expected_member,
                actual_member,
            })
        }
        KdfIdentifier::Kmac256 => {
            let member_declaration = KdfIdentifier::Kmac256
                .canonical_declaration()
                .map_err(Kmac256DeclarationError::PortDeclaration)?;
            match payload.admitted_settings {
                None => {
                    let static_declaration = Kmac256StaticDeclaration::from_admitted_settings(
                        Kmac256StaticDeclarationAdmittedParams {
                            admitted_settings: None,
                        },
                    );
                    tracing::debug!(
                        member = KdfIdentifier::Kmac256.name(),
                        has_admitted_settings = false,
                        declared_inner_family_count =
                            static_declaration.declared_inner_family_count(),
                        "collected pre-settings kmac256 static member declaration"
                    );
                    Ok(Kmac256DeclarationSuccessReturn {
                        member_declaration,
                        static_declaration,
                    })
                }
                Some(settings) => {
                    let static_declaration = Kmac256StaticDeclaration::from_admitted_settings(
                        Kmac256StaticDeclarationAdmittedParams {
                            admitted_settings: Some(settings),
                        },
                    );
                    tracing::debug!(
                        member = KdfIdentifier::Kmac256.name(),
                        has_admitted_settings = true,
                        declared_setting_count = settings.declared_setting_count(),
                        declared_inner_family_count =
                            static_declaration.declared_inner_family_count(),
                        "collected kmac256 static member declaration with admitted settings"
                    );
                    Ok(Kmac256DeclarationSuccessReturn {
                        member_declaration,
                        static_declaration,
                    })
                }
            }
        }
    }
}
