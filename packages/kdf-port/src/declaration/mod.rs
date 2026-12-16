//! Closed `KdfIdentifier` member identifier, domain-separated derivation and dual-PRF combiner form descriptors, and static member declarations for `KMAC256` and classical `BLAKE3` derivation forms over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This leaf family-port folder sits at the base of `kdf-port` with zero concrete implementations, zero algebraic-capability or vendor types, and zero process-boundary dependencies.
//! It owns the closed `KdfIdentifier` member set (`Kmac256` for `NIST SP 800-185` Option H1 post-quantum and hybrid suites; `Blake3Keyed` confined strictly to classical `Base` pairing suites), closed operation-mode, input-slot, and protocol domain-customization profiles, closed bounded input-key, derivation-context, output-width, and output-product form descriptors computable strictly from declarations and plan parameters without reading runtime payload values, explicit output-to-input slot inheritance descriptors, validated `KdfPlanParams` and `KdfMemberDeclaration` value types, and canonical static declaration tables for `KMAC256` and classical `BLAKE3`.
//! Secret and move-only single-use key forms bind `SecretFormDescriptor`, `SecretMaterialKind`, and `SecretCustodyClass` from [`boundary_wrappers::secret_wrapper`] alongside `SingleUseFormDescriptor`, `SingleUsePayloadKind`, and `SingleUseScope` from [`boundary_wrappers::single_use_wrapper`]; geometric, credential, sidecar, and suite compatibility relations bind `DeploymentIdFormDescriptor` and `ParameterSetDigestFormDescriptor` from [`protocol_products::deployment_identity`], `GroupIndexForm` and `CounterLayout` from [`protocol_products::piece_geometry`], `CredentialForm`, `AlgebraicCapabilityChoice`, and `IdentityScope` from [`protocol_products::credential_forms`], `SidecarWrapSuiteIdentifier`, `CapsuleFormDescriptor`, `EncapsulatedKeyFormDescriptor`, and `PieceGroupKeyFormDescriptor` from [`protocol_products::capsule_and_key_forms`], and `SuiteKdfIdentifier` from [`protocol_products::compatibility_suite`].
//!
//! Requirements:
//! - `CR-05`
//! - `CR-11`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Key, customization, context, output-width, and canonical protocol domain constants:
//!   - Input-key and customization byte bounds: `MIN_KDF_KEY_BYTES` (`16`, `128`-bit floor refusing degenerate short keys while admitting `16`-byte `NIST` CAVP `KMAC256` vectors, `32`-byte `AES-256`/`BLAKE3`/`ML-KEM-1024` keys, `48`-byte `P-384` shared secrets, `64`-byte Option H1 seeds and `C12-MP` encapsulated keys, and `384`/`576`-byte `BN254`/`BLS12-381` `Fp12` encapsulated keys), `MAX_KDF_KEY_BYTES` (`1_024`, aligning with `MAX_DIGEST_KEY_BYTE_LENGTH` in [`boundary_wrappers::secret_wrapper`] to bound sponge key intake), `MIN_KDF_CUSTOMIZATION_BYTES` (`1`, requiring explicit non-empty domain customization so unseparated key mappings are unrepresentable), `MAX_KDF_CUSTOMIZATION_BYTES` (`256`, aligning with `MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH` in [`boundary_wrappers::secret_wrapper`]), and `RESERVED_PROTOCOL_DOMAIN_PREFIX` (`"ct."`).
//!   - Transcript-context and output-width byte bounds: `MAX_KDF_CONTEXT_BYTES` (`262_144`, `256 KiB` ceiling enclosing `Alternative D` dual-capsule transcripts up to `MAX_ALTERNATIVE_D_CAPSULE_ENCODED_BYTES` `136_129` B from [`protocol_products::capsule_and_key_forms`] alongside `bytes64` digests while bounding per-call public sponge absorption), `KDF_OUTPUT_256_BYTES` (`32`, matching `AES_256_PIECE_GROUP_KEY_BYTES` in [`protocol_products::capsule_and_key_forms`]), `KDF_OUTPUT_384_BYTES` (`48`, Category 5 hybrid `P-384` intermediate width), `KDF_OUTPUT_512_BYTES` (`64`, Option H1 `512`-bit seed and `C12_MP_ENCAPSULATED_KEY_BYTES` / `ALTERNATIVE_D_ENCAPSULATED_KEY_BYTES` width), `MIN_KDF_OUTPUT_BYTES` (`32`, refusing sub-`256`-bit key outputs across `KMAC256` and classical `BLAKE3`), and `MAX_KDF_OUTPUT_BYTES` (`262_144`, enclosing deterministic `[MP12]` lattice setup and envelope stream-mask outputs up to `MAX_C12_MP_TRAPDOOR_T0_BYTES` in [`protocol_products::credential_forms`]).
//!   - Canonical domain customization strings: `PUBLISHER_ROOT_CUSTOMIZATION` (`"ct.publisher-root.v1"`), `ASSET_SEED_CUSTOMIZATION` (`"ct.asset-seed.v1"`), `PARAMETER_SET_ISSUANCE_CUSTOMIZATION` (`"ct.parameter-set-issuance.v1"`), `PARAMETER_SET_PUBLIC_CUSTOMIZATION` (`"ct.parameter-set-public.v1"`), `CAPSULE_COINS_CUSTOMIZATION` (`"ct.capsule-coins.v1"`), `PIECE_GROUP_KEY_CUSTOMIZATION` (`"ct.piece-group-key.v1"`), `KEM_ENCAPS_CUSTOMIZATION` (`"ct.kem.encaps.v1"`), `DUAL_KEM_COMBINER_CUSTOMIZATION` (`"ct.dual-kem.v1"`), `SIDECAR_WRAP_CUSTOMIZATION` (`"ct.sidecar-wrap.v1"`), `PLAINTEXT_ROOT_KEY_CUSTOMIZATION` (`"plaintext-root-v1"`), `HOLDER_CUSTODY_CUSTOMIZATION` (`"ct.holder-custody.v1"`), `PAIRING_KEM_HEDGE_CUSTOMIZATION` (`"ct.kem-hedge.v1"`), `Q17G_HYBRID_KEM_COMBINER_CUSTOMIZATION` (`"ct.q17g-hybrid-kem.v1"`), `Q17G_ENVELOPE_WRAP_CUSTOMIZATION` (`"ct.q17g-envelope-wrap.v1"`), and `ENVELOPE_STREAM_MASK_CUSTOMIZATION` (`"ct.envelope-mask.v1"`).
//! - Closed unit-variant domain, member, mode, slot, profile, kind, finality, crash-repetition, cross-slot-relation, and slot-inheritance identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (starting at `1_u8` with `0_u8` reserved and refused so zero-initialized or cleared memory never aliases a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its named two-arm `Result<Self, KdfDeclarationError>` alias:
//!   - `KdfDeclarationDomain` (`KdfDeclarationDomainAdmissionReturn`; `Domain`, `Member`, `OperationMode`, `InputSlot`, `DomainProfile`, `OutputWidthKind`, `KeyInputKind`, `ContextKind`, `OutputKind`, `Finality`, `CrashRepetition`, `CrossSlotRelation`, `InheritedProperty`, spellings `"domain"`, `"member"`, `"operation_mode"`, `"input_slot"`, `"domain_profile"`, `"output_width_kind"`, `"key_input_kind"`, `"context_kind"`, `"output_kind"`, `"finality"`, `"crash_repetition"`, `"cross_slot_relation"`, `"inherited_property"`, wire codes `1_u8..=13_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set names as text.
//!   - `KdfIdentifier` (`KdfIdentifierAdmissionReturn`; `Kmac256`, `Blake3Keyed`, spellings `"kmac256"` and `"blake3_keyed"`, wire codes `1_u8` and `2_u8`):
//!     Exposes `const fn to_suite_kdf_identifier(self) -> SuiteKdfIdentifier` and `const fn from_suite_kdf_identifier(suite_kdf: SuiteKdfIdentifier) -> Self` bridging [`protocol_products::compatibility_suite`], `const fn to_sidecar_wrap_suite(self) -> SidecarWrapSuiteIdentifier` and `const fn from_sidecar_wrap_suite(wrap_suite: SidecarWrapSuiteIdentifier) -> Self` bridging [`protocol_products::capsule_and_key_forms`], `const fn is_post_quantum_capable(self) -> bool`, `const fn admits_operation_mode(self, mode: KdfOperationMode) -> bool` (confining `DualPrfCombine` strictly to `Kmac256`), `const fn admits_capability_choice(self, capability_choice: AlgebraicCapabilityChoice) -> bool`, `const fn admits_credential_form(self, credential_form: CredentialForm) -> bool`, `fn declaration_params(self) -> KdfMemberDeclarationConstructorParams`, and `canonical_declaration(self) -> KdfMemberDeclarationTryNewReturn`.
//!   - `KdfOperationMode` (`KdfOperationModeAdmissionReturn`; `DomainSeparatedDerivation`, `DualPrfCombine`, spellings `"domain_separated_derivation"` and `"dual_prf_combine"`, wire codes `1_u8` and `2_u8`, `const fn requires_secondary_key(self) -> bool`) and `KdfInputSlot` (`KdfInputSlotAdmissionReturn`; `PrimaryKey`, `SecondaryKey`, `DerivationContext`, spellings `"primary_key"`, `"secondary_key"`, `"derivation_context"`, wire codes `1_u8..=3_u8`).
//!   - `KdfDomainProfile` (`KdfDomainProfileAdmissionReturn`; `PublisherRoot`, `AssetSeed`, `ParameterSetIssuanceSeed`, `ParameterSetPublicCoins`, `PieceGroupCapsuleCoins`, `PublisherPieceGroupKey`, `KemEncapsulatedKey`, `AlternativeDDualKem`, `SidecarWrappingMask`, `PlaintextRootVerificationKey`, `HolderCustodySubkey`, `PairingKemHedgeSeed`, `Q17gHybridKem`, `Q17gEnvelopeWrapKey`, `EnvelopeStreamMask`, `CustomDerivationLabel`, `CustomDualPrfLabel`, snake-case spellings, wire codes `1_u8..=17_u8`):
//!     Exposes total `const fn operation_mode(self) -> KdfOperationMode` (`DualPrfCombine` on `AlternativeDDualKem`, `Q17gHybridKem`, and `CustomDualPrfLabel`; `DomainSeparatedDerivation` on the remaining fourteen profiles), `const fn requires_post_quantum_kdf(self) -> bool` (`true` on `KemEncapsulatedKey`, `AlternativeDDualKem`, `HolderCustodySubkey`, `PairingKemHedgeSeed`, `Q17gHybridKem`, `Q17gEnvelopeWrapKey`, `EnvelopeStreamMask`, and `CustomDualPrfLabel`; `false` on the nine classical-eligible single-key profiles), `const fn fixed_customization_label(self) -> Option<&'static str>`, `const fn required_context_kind(self) -> Option<KdfContextKind>`, and `const fn required_fixed_output_bytes(self) -> Option<usize>`.
//!   - Output-width and key-input form-kind classifiers: `KdfOutputWidthKind` (`KdfOutputWidthKindAdmissionReturn`; `Bits256`, `Bits384`, `Bits512`, `BoundedStream`, spellings `"output_bits_256"`, `"output_bits_384"`, `"output_bits_512"`, `"output_bounded_stream"`, wire codes `1_u8..=4_u8`) and `KdfKeyInputKind` (`KdfKeyInputKindAdmissionReturn`; `MultiUseSecret`, `SingleUseSecret`, `MultiUseEncapsulatedKey`, `SingleUseEncapsulatedKey`, spellings `"multi_use_secret"`, `"single_use_secret"`, `"multi_use_encapsulated_key"`, `"single_use_encapsulated_key"`, wire codes `1_u8..=4_u8`).
//!   - Context and output form-kind classifiers: `KdfContextKind` (`KdfContextKindAdmissionReturn`; `BoundedPublicTranscript`, `DeploymentPieceGroup`, `SidecarParameterSetGroup`, `DualKemCapsuleTranscript`, `PairwiseSessionTranscript`, snake-case spellings, wire codes `1_u8..=5_u8`) and `KdfOutputKind` (`KdfOutputKindAdmissionReturn`; `MultiUseSecret`, `SingleUseSecret`, `MultiUsePieceGroupKey`, `SingleUsePieceGroupKey`, `MultiUseEncapsulatedKey`, `SingleUseEncapsulatedKey`, spellings `"output_*"`, wire codes `1_u8..=6_u8`).
//!   - Effect-finality and crash-repetition identifiers: `KdfFinalityDeclaration` (`KdfFinalityDeclarationAdmissionReturn`; `NoIrreversibleEffect`, `Compensable`, `Resumable`, `Terminal`, snake-case spellings, wire codes `1_u8..=4_u8`) and `KdfCrashRepetition` (`KdfCrashRepetitionAdmissionReturn`; `StatelessDeterministic`, `KeyedIdempotentCustody`, snake-case spellings, wire codes `1_u8` and `2_u8`).
//!   - Cross-slot-relation and slot-inheritance identifiers: `KdfCrossSlotRelation` (`KdfCrossSlotRelationAdmissionReturn`; `DualKemLatticeAndBls12_381Halves`, `Q17gHybridMlKem1024AndP384Halves`, `PieceGroupDeploymentAndLayoutBinding`, `SidecarWrapSuiteAndCredentialAgreement`, `KemEncapsulatedLatticeWidthAndForm`, `ClassicalBlake3ExcludesPostQuantumForms`, snake-case spellings, wire codes `1_u8..=6_u8`) and `KdfInheritedSlotProperty` (`KdfInheritedSlotPropertyAdmissionReturn`; `SingleUseIdentityScope`, `PieceGroupCounterLayoutAndIdentity`, `ParameterSetDigestBinding`, `DualKemEntitlementScopeAndCapability`, snake-case spellings, wire codes `1_u8..=4_u8`).
//! - Validated domain-label and output-width value objects (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each constructed exclusively through its fallible `try_new` constructor:
//!   - `CustomDomainLabel` (private `label: String`, constructed via `CustomDomainLabel::try_new(params: CustomDomainLabelConstructorParams) -> CustomDomainLabelTryNewReturn` over `CustomDomainLabelConstructorParams { pub label: String }` enforcing `MIN_KDF_CUSTOMIZATION_BYTES..=MAX_KDF_CUSTOMIZATION_BYTES`, printable ASCII `0x20..=0x7E` with non-whitespace boundary bytes, and non-collision with `RESERVED_PROTOCOL_DOMAIN_PREFIX` or `PLAINTEXT_ROOT_KEY_CUSTOMIZATION` so reserved protocol profiles cannot be spoofed; exposing `as_str(&self) -> &str` and `as_bytes(&self) -> &[u8]`), paired with `KdfCustomizationPolicy` (`ProtocolDefault`, `Custom(CustomDomainLabel)`).
//!   - `BoundedStreamWidth` (`Copy`, private `byte_length: usize` and `bit_length: usize`, constructed via `BoundedStreamWidth::try_new(params: BoundedStreamWidthConstructorParams) -> BoundedStreamWidthTryNewReturn` over `BoundedStreamWidthConstructorParams { pub byte_length: usize }` enforcing `MIN_KDF_OUTPUT_BYTES..=MAX_KDF_OUTPUT_BYTES` and `byte_length.checked_mul(8)`; exposing `const fn byte_length(self) -> usize` and `const fn bit_length(self) -> usize`), paired with closed `KdfOutputWidthDescriptor` (`Copy`; `Bits256`, `Bits384`, `Bits512`, `BoundedStream(BoundedStreamWidth)`, exposing `const fn kind(self) -> KdfOutputWidthKind`, `const fn byte_length(self) -> usize`, and `const fn bit_length(self) -> usize`).
//! - Closed bounded slot and output form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), computable strictly from declarations and plan parameters without reading runtime payload values:
//!   - `KdfKeyInputFormDescriptor` (`MultiUseSecret { secret_form: SecretFormDescriptor }`, `SingleUseSecret { single_use_form: SingleUseFormDescriptor }`, `MultiUseEncapsulatedKey { encapsulated_key_form: EncapsulatedKeyFormDescriptor }`, `SingleUseEncapsulatedKey { encapsulated_key_form: EncapsulatedKeyFormDescriptor }`), exposing `const fn kind(self) -> KdfKeyInputKind`, `const fn is_single_use(self) -> bool`, `declared_key_byte_length(self) -> usize`, `const fn credential_form(self) -> Option<CredentialForm>`, `const fn capability_choice(self) -> Option<AlgebraicCapabilityChoice>`, `identity_scope(self) -> Option<IdentityScope>`, and `validate(self) -> KdfKeyInputFormValidationReturn` (`Result<KdfKeyInputFormDescriptor, KdfDeclarationError>`).
//!   - `KdfContextFormDescriptor` (`BoundedPublicTranscript`, `DeploymentPieceGroup { deployment_id_form: DeploymentIdFormDescriptor, group_index_form: GroupIndexForm, counter_layout: CounterLayout }`, `SidecarParameterSetGroup { deployment_id_form: DeploymentIdFormDescriptor, parameter_set_digest_form: ParameterSetDigestFormDescriptor, group_index_form: GroupIndexForm, counter_layout: CounterLayout, credential_form: CredentialForm, wrap_suite: SidecarWrapSuiteIdentifier }`, `DualKemCapsuleTranscript { deployment_id_form: DeploymentIdFormDescriptor, parameter_set_digest_form: ParameterSetDigestFormDescriptor, group_index_form: GroupIndexForm, capsule_form: CapsuleFormDescriptor }`, `PairwiseSessionTranscript`):
//!     Exposes `const fn kind(self) -> KdfContextKind`, `const fn requires_non_empty_bytes(self) -> bool`, `const fn counter_layout(self) -> Option<CounterLayout>`, `const fn credential_form(self) -> Option<CredentialForm>`, `const fn capability_choice(self) -> Option<AlgebraicCapabilityChoice>`, `const fn wrap_suite(self) -> Option<SidecarWrapSuiteIdentifier>`, and `validate(self) -> KdfContextFormValidationReturn` (`Result<KdfContextFormDescriptor, KdfDeclarationError>`).
//!   - `KdfOutputSlotInheritance` (`Copy`, `pub source_slot: KdfInputSlot`, `pub property: KdfInheritedSlotProperty`) and `KdfSlotForms` (`Copy`, `pub primary_key: KdfKeyInputFormDescriptor`, `pub secondary_key: Option<KdfKeyInputFormDescriptor>`, `pub derivation_context: KdfContextFormDescriptor`), modelling explicit nullable `SecondaryKey` presence across single-key derivation vs dual-PRF combining.
//!   - `KdfOutputFormDescriptor` (`MultiUseSecret { secret_form: SecretFormDescriptor }`, `SingleUseSecret { single_use_form: SingleUseFormDescriptor }`, `MultiUsePieceGroupKey { piece_group_key_form: PieceGroupKeyFormDescriptor }`, `SingleUsePieceGroupKey { piece_group_key_form: PieceGroupKeyFormDescriptor }`, `MultiUseEncapsulatedKey { encapsulated_key_form: EncapsulatedKeyFormDescriptor }`, `SingleUseEncapsulatedKey { encapsulated_key_form: EncapsulatedKeyFormDescriptor }`):
//!     Exposes `const fn kind(self) -> KdfOutputKind`, `const fn is_single_use(self) -> bool`, `declared_output_byte_length(self) -> usize`, `const fn capability_choice(self) -> Option<AlgebraicCapabilityChoice>`, `identity_scope(self) -> Option<IdentityScope>`, `const fn counter_layout(self) -> Option<CounterLayout>`, `inherited_slot_provenance(self, domain_profile: KdfDomainProfile) -> &'static [KdfOutputSlotInheritance]` (static constant slice ordered strictly in ascending `Ord` order with zero repeated entries), and `validate(self) -> KdfOutputFormValidationReturn` (`Result<KdfOutputFormDescriptor, KdfDeclarationError>`).
//! - Pre-fold plan parameters, member declaration, and canonical `KMAC256` / classical `BLAKE3` declaration sets:
//!   - `KdfPlanParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private validated fields `operation_mode`, `domain_profile`, `customization_policy`, `output_width`, and `target_output_form`, constructed exclusively via `KdfPlanParams::try_new(params: KdfPlanParamsConstructorParams) -> KdfPlanParamsTryNewReturn`), exposing `operation_mode(&self) -> KdfOperationMode`, `domain_profile(&self) -> KdfDomainProfile`, `customization_policy(&self) -> &KdfCustomizationPolicy`, `effective_customization_label(&self) -> &str`, `effective_customization_bytes(&self) -> &[u8]`, `output_width(&self) -> KdfOutputWidthDescriptor`, and `target_output_form(&self) -> KdfOutputFormDescriptor`.
//!   - `KdfMemberDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private validated fields `member`, `accepted_operation_modes: BTreeSet<KdfOperationMode>`, `accepted_domain_profiles: BTreeSet<KdfDomainProfile>`, `accepted_primary_key_kinds: BTreeSet<KdfKeyInputKind>`, `accepted_secondary_key_kinds: BTreeSet<KdfKeyInputKind>`, `accepted_context_kinds: BTreeSet<KdfContextKind>`, `required_cross_slot_relations: BTreeSet<KdfCrossSlotRelation>`, `min_key_bytes`, `max_key_bytes`, `min_customization_bytes`, `max_customization_bytes`, `max_context_bytes`, `min_output_bytes`, `max_output_bytes`, `finality`, `crash_repetition`, `can_raise_post_admission_refusal`, and `post_effect_refusal_possible`, constructed exclusively via `KdfMemberDeclaration::try_new(params: KdfMemberDeclarationConstructorParams) -> KdfMemberDeclarationTryNewReturn`, holding zero inner family selections and zero process-boundary effects).
//!   - Canonical static capability slices (`KMAC256_ACCEPTED_OPERATION_MODES`, `BLAKE3_KEYED_ACCEPTED_OPERATION_MODES`, `KMAC256_ACCEPTED_DOMAIN_PROFILES`, `BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES`, `ALL_KEY_INPUT_KINDS`, `KMAC256_ACCEPTED_CONTEXT_KINDS`, `BLAKE3_KEYED_ACCEPTED_CONTEXT_KINDS`, `KMAC256_CROSS_SLOT_RELATIONS`, and `BLAKE3_KEYED_CROSS_SLOT_RELATIONS`, each ordered strictly in ascending `Ord` and `wire_code` order with zero repeated entries) projected into `BTreeSet` fields by `KdfIdentifier::declaration_params`.
//! - Uniquely owned secret-free thread-safe error `KdfDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - Boundary-identifier, custom-domain-label, and output-width variants: `UnknownIdentifierName { domain: KdfDeclarationDomain, unrecognized_name: String }`, `UnknownWireCode { domain: KdfDeclarationDomain, wire_code: u8 }`, `EmptyCustomDomainLabel`, `CustomDomainLabelExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `InvalidCustomDomainLabelAscii`, `ReservedProtocolDomainLabel { attempted_label: String }`, `OutputWidthBelowMinimum { actual_bytes: usize, min_bytes: usize }`, `OutputWidthExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, and `OutputBitLengthOverflow { actual_bytes: usize }`.
//!   - Input-key, derivation-context, and output-form validation variants: `PublicSingleUseKeyMaterialForbidden { slot_kind: KdfKeyInputKind }`, `KeyLengthOutOfBounds { actual_bytes: usize, min_bytes: usize, max_bytes: usize }`, `InvalidDualKemCapsuleForm { actual_form: CapsuleFormDescriptor }`, `IncompatibleSidecarWrapSuite { credential_form: CredentialForm, wrap_suite: SidecarWrapSuiteIdentifier }`, `PublicSingleUseOutputForbidden`, `DecryptedCredentialOutputForbidden`, and `OutputFormByteLengthOutOfBounds { actual_bytes: usize, min_bytes: usize, max_bytes: usize }`.
//!   - Plan-parameter alignment variants: `OperationModeProfileMismatch { operation_mode: KdfOperationMode, domain_profile: KdfDomainProfile }`, `CustomizationPolicyProfileMismatch { domain_profile: KdfDomainProfile }`, `OutputWidthFormLengthMismatch { declared_width_bytes: usize, output_form_bytes: usize }`, and `ProfileOutputFormIncompatible { domain_profile: KdfDomainProfile, output_kind: KdfOutputKind, output_bytes: usize }`.
//!   - Member-declaration invariant variants: `EmptyDeclarationCapabilitySet { domain: KdfDeclarationDomain }`, `UnsupportedMemberOperationMode { member: KdfIdentifier, operation_mode: KdfOperationMode }`, `SecondaryKeySetInconsistentWithMode { member: KdfIdentifier }`, `UnsupportedMemberDomainProfile { member: KdfIdentifier, domain_profile: KdfDomainProfile }`, `InvalidDeclarationByteBounds { min_bytes: usize, max_bytes: usize, ceiling_bytes: usize }`, `IrreversibleEffectForbiddenOnKdfPort { finality: KdfFinalityDeclaration }`, `InvalidCrashRepetitionForPureKdf { crash_repetition: KdfCrashRepetition }`, and `InvalidPostAdmissionRefusalFlags { can_raise_post_admission_refusal: bool, post_effect_refusal_possible: bool }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   Owned-object `*Overrides` and `build_*` builders for every owned struct (`CustomDomainLabelConstructorParamsOverrides`, `build_custom_domain_label_constructor_params`, `build_custom_domain_label`, `BoundedStreamWidthConstructorParamsOverrides`, `build_bounded_stream_width_constructor_params`, `build_bounded_stream_width`, `KdfOutputSlotInheritanceOverrides`, `build_kdf_output_slot_inheritance`, `KdfSlotFormsOverrides`, `build_kdf_slot_forms`, `KdfPlanParamsConstructorParamsOverrides`, `build_kdf_plan_params_constructor_params`, `build_kdf_plan_params`, `KdfMemberDeclarationConstructorParamsOverrides`, `build_kdf_member_declaration_constructor_params`, and `build_kdf_member_declaration`).
//!
//! Branches (closed unit-variant identifier `name`, `wire_code`, `try_from_name`, and `try_from_wire_code` across `KdfDeclarationDomain`, `KdfIdentifier`, `KdfOperationMode`, `KdfInputSlot`, `KdfDomainProfile`, `KdfOutputWidthKind`, `KdfKeyInputKind`, `KdfContextKind`, `KdfOutputKind`, `KdfFinalityDeclaration`, `KdfCrashRepetition`, `KdfCrossSlotRelation`, and `KdfInheritedSlotProperty`):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of one of the thirteen identifier sets is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//! - `BRANCH-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of one of the thirteen identifier sets is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct nonzero `u8` wire code (`0_u8` reserved outside `ALL`). Dependency: none.
//!   Outcome: returns the variant's nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling scan across `ALL` matches the unique variant owning `name`. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed at the boundary. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(KdfDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: total wire-code scan across `ALL` matches the unique variant owning `wire_code`. Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: wire-code scan exhausts `ALL` without match and refuses zero or unrecognized codes. Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(KdfDeclarationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`KdfIdentifier` suite, wrap-suite, capability, and credential-form projections):
//! - `BRANCH-MEMBER-SUITE-AND-WRAP-PROJECTIONS`: Condition: `KdfIdentifier::Kmac256` or `KdfIdentifier::Blake3Keyed` is converted to or from `SuiteKdfIdentifier` or `SidecarWrapSuiteIdentifier`, or queried via `is_post_quantum_capable`.
//!   Decision: exhaustive `match` pairs `Kmac256` with `SuiteKdfIdentifier::Kmac256` and `SidecarWrapSuiteIdentifier::Kmac256OptionH1` (`is_post_quantum_capable == true`) and `Blake3Keyed` with `SuiteKdfIdentifier::Blake3Keyed` and `SidecarWrapSuiteIdentifier::Blake3KeyedClassical` (`is_post_quantum_capable == false`).
//!   Dependency: `SuiteKdfIdentifier::is_option_h1_post_quantum_capable` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns the bijective `SuiteKdfIdentifier`, `SidecarWrapSuiteIdentifier`, `KdfIdentifier`, or post-quantum capability `bool`.
//! - `BRANCH-MEMBER-ADMITS-MODE-AND-CAPABILITY-KMAC256`: Condition: `self == KdfIdentifier::Kmac256` is queried via `admits_operation_mode`, `admits_capability_choice`, or `admits_credential_form`.
//!   Decision: exhaustive `match` admits both `DomainSeparatedDerivation` and `DualPrfCombine` on `Kmac256` and delegates algebraic-capability and credential-form eligibility to Option H1 post-quantum suite rules.
//!   Dependency: `SuiteKdfIdentifier::admits_capability_choice` from [`protocol_products::compatibility_suite`] and `SidecarWrapSuiteIdentifier::admits_credential_form` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `true` for every `KdfOperationMode`, every `AlgebraicCapabilityChoice`, and every `CredentialForm`.
//! - `BRANCH-MEMBER-CONFINE-CLASSICAL-BLAKE3`: Condition: `self == KdfIdentifier::Blake3Keyed` is queried via `admits_operation_mode`, `admits_capability_choice`, or `admits_credential_form`.
//!   Decision: exhaustive `match` admits `DomainSeparatedDerivation` while refusing `DualPrfCombine`, and delegates capability/credential checks to confine `Blake3Keyed` strictly to classical `Bls12_381` and `Bn254` (`BonehBoyen*`) pairing forms.
//!   Dependency: `SuiteKdfIdentifier::admits_capability_choice` from [`protocol_products::compatibility_suite`] and `SidecarWrapSuiteIdentifier::admits_credential_form` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `true` solely on `DomainSeparatedDerivation` and classical `Bls12_381`/`Bn254` forms, and `false` on `DualPrfCombine`, `ModuleLweCat5`, `ModuleLweCat3`, and `DualModuleLweBls12_381` (`AlternativeDDualEntitlement`) forms.
//!
//! Branches (`KdfOperationMode::requires_secondary_key` and `KdfDomainProfile` projections):
//! - `BRANCH-OPERATION-MODE-SECONDARY-KEY`: Condition: `self` is `KdfOperationMode::DomainSeparatedDerivation` or `KdfOperationMode::DualPrfCombine`.
//!   Decision: exhaustive `match` identifies whether the `SecondaryKey` input slot is mandatory. Dependency: none.
//!   Outcome: returns `false` on `DomainSeparatedDerivation` and `true` on `DualPrfCombine`.
//! - `BRANCH-DOMAIN-PROFILE-SINGLE-KEY-PROTOCOL`: Condition: `self` is one of the thirteen fixed single-key protocol `KdfDomainProfile` variants (`PublisherRoot`, `AssetSeed`, `ParameterSetIssuanceSeed`, `ParameterSetPublicCoins`, `PieceGroupCapsuleCoins`, `PublisherPieceGroupKey`, `KemEncapsulatedKey`, `SidecarWrappingMask`, `PlaintextRootVerificationKey`, `HolderCustodySubkey`, `PairingKemHedgeSeed`, `Q17gEnvelopeWrapKey`, or `EnvelopeStreamMask`).
//!   Decision: exhaustive `match` maps `self` onto `KdfOperationMode::DomainSeparatedDerivation`, `Some(<canonical customization string>)`, and its post-quantum requirement flag (`true` on `KemEncapsulatedKey`, `HolderCustodySubkey`, `PairingKemHedgeSeed`, `Q17gEnvelopeWrapKey`, and `EnvelopeStreamMask`; `false` on the eight classical-eligible profiles).
//!   Projects mandatory context kind (`Some(DeploymentPieceGroup)` on `PieceGroupCapsuleCoins` and `PublisherPieceGroupKey`, `Some(SidecarParameterSetGroup)` on `SidecarWrappingMask`, `Some(PairwiseSessionTranscript)` on `PairingKemHedgeSeed` and `Q17gEnvelopeWrapKey`, `None` otherwise) and fixed output width (`Some(64)` on `PublisherRoot`, `AssetSeed`, `ParameterSetIssuanceSeed`, `ParameterSetPublicCoins`, `PieceGroupCapsuleCoins`, and `KemEncapsulatedKey`; `Some(32)` on `PublisherPieceGroupKey`, `SidecarWrappingMask`, `PairingKemHedgeSeed`, and `Q17gEnvelopeWrapKey`; `None` otherwise).
//!   Dependency: none.
//!   Outcome: returns the profile's deterministic mode, post-quantum requirement flag, canonical customization label, required context kind, and fixed output byte width.
//! - `BRANCH-DOMAIN-PROFILE-DUAL-PRF-PROTOCOL`: Condition: `self` is `KdfDomainProfile::AlternativeDDualKem` or `KdfDomainProfile::Q17gHybridKem`.
//!   Decision: exhaustive `match` maps `self` onto `KdfOperationMode::DualPrfCombine`, `requires_post_quantum_kdf == true`, `Some(DUAL_KEM_COMBINER_CUSTOMIZATION)` or `Some(Q17G_HYBRID_KEM_COMBINER_CUSTOMIZATION)`, `Some(DualKemCapsuleTranscript)` or `Some(PairwiseSessionTranscript)`, and `required_fixed_output_bytes == None` (admitting `32`-byte and `64`-byte combined key forms per plan parameters).
//!   Dependency: none.
//!   Outcome: returns the dual-PRF profile's deterministic mode, post-quantum requirement, customization label, and required context kind.
//! - `BRANCH-DOMAIN-PROFILE-CUSTOM-LABEL`: Condition: `self` is `KdfDomainProfile::CustomDerivationLabel` or `KdfDomainProfile::CustomDualPrfLabel`.
//!   Decision: exhaustive `match` returns `fixed_customization_label == None`, `required_fixed_output_bytes == None`, `DomainSeparatedDerivation` with `requires_post_quantum_kdf == false` and `required_context_kind == None` on `CustomDerivationLabel`, and `DualPrfCombine` with `requires_post_quantum_kdf == true` and `required_context_kind == Some(PairwiseSessionTranscript)` on `CustomDualPrfLabel`.
//!   Dependency: none.
//!   Outcome: returns the custom-label profile's mode, post-quantum requirement, and context/width projections.
//!
//! Branches (`CustomDomainLabel::try_new`, `as_str`, and `as_bytes`):
//! - `BRANCH-CUSTOM-DOMAIN-EMPTY`: Condition: `params.label.len() < MIN_KDF_CUSTOMIZATION_BYTES` (`1`).
//!   Decision: refuses un-domain-separated empty customization strings before plan admission. Dependency: none.
//!   Outcome: returns `Err(KdfDeclarationError::EmptyCustomDomainLabel)`.
//! - `BRANCH-CUSTOM-DOMAIN-EXCEEDS-MAXIMUM`: Condition: `params.label.len() > MAX_KDF_CUSTOMIZATION_BYTES` (`256`).
//!   Decision: refuses oversized customization strings exceeding the `256`-byte `NIST SP 800-185` ceiling. Dependency: none.
//!   Outcome: returns `Err(KdfDeclarationError::CustomDomainLabelExceedsMaximum { actual_bytes: params.label.len(), max_bytes: MAX_KDF_CUSTOMIZATION_BYTES })`.
//! - `BRANCH-CUSTOM-DOMAIN-INVALID-ASCII`: Condition: `params.label.len()` lies within `MIN_KDF_CUSTOMIZATION_BYTES..=MAX_KDF_CUSTOMIZATION_BYTES` and contains any byte outside printable ASCII `0x20..=0x7E` or a leading or trailing ASCII space (`0x20`).
//!   Decision: byte scan refuses control characters, non-ASCII bytes, and whitespace-padded domain labels. Dependency: none.
//!   Outcome: returns `Err(KdfDeclarationError::InvalidCustomDomainLabelAscii)`.
//! - `BRANCH-CUSTOM-DOMAIN-RESERVED-PROTOCOL`: Condition: `params.label` is valid non-padded printable ASCII within `1..=256` bytes and starts with `RESERVED_PROTOCOL_DOMAIN_PREFIX` (`"ct."`) or equals `PLAINTEXT_ROOT_KEY_CUSTOMIZATION` (`"plaintext-root-v1"`).
//!   Decision: prefix and exact-label guard prevents custom labels from spoofing reserved protocol profiles without their geometric and scope constraints. Dependency: none.
//!   Outcome: returns `Err(KdfDeclarationError::ReservedProtocolDomainLabel { attempted_label: params.label })`.
//! - `BRANCH-CUSTOM-DOMAIN-VALID`: Condition: `params.label` is valid non-padded printable ASCII within `1..=256` bytes and matches no reserved protocol prefix or label.
//!   Decision: moves `params.label` into `CustomDomainLabel` without extra allocation. Dependency: none.
//!   Outcome: returns `Ok(CustomDomainLabel)` exposing `as_str` and `as_bytes`.
//!
//! Branches (`BoundedStreamWidth::try_new` and `KdfOutputWidthDescriptor` projections):
//! - `BRANCH-STREAM-WIDTH-BELOW-MINIMUM`: Condition: `params.byte_length < MIN_KDF_OUTPUT_BYTES` (`32`).
//!   Decision: refuses sub-`256`-bit output widths below the symmetric key security floor. Dependency: none.
//!   Outcome: returns `Err(KdfDeclarationError::OutputWidthBelowMinimum { actual_bytes: params.byte_length, min_bytes: MIN_KDF_OUTPUT_BYTES })`.
//! - `BRANCH-STREAM-WIDTH-BIT-OVERFLOW`: Condition: `params.byte_length >= MIN_KDF_OUTPUT_BYTES` (`32`) and `params.byte_length.checked_mul(8) == None`.
//!   Decision: checked bit-length multiplication refuses arithmetic overflow on `NIST SP 800-185` bit-length framing before the ceiling comparison. Dependency: `usize::checked_mul`.
//!   Outcome: returns `Err(KdfDeclarationError::OutputBitLengthOverflow { actual_bytes: params.byte_length })`.
//! - `BRANCH-STREAM-WIDTH-EXCEEDS-MAXIMUM`: Condition: `params.byte_length.checked_mul(8).is_some()` and `params.byte_length > MAX_KDF_OUTPUT_BYTES` (`262_144`).
//!   Decision: refuses single-call output widths exceeding the `256 KiB` bounded derivation ceiling. Dependency: `usize::checked_mul`.
//!   Outcome: returns `Err(KdfDeclarationError::OutputWidthExceedsMaximum { actual_bytes: params.byte_length, max_bytes: MAX_KDF_OUTPUT_BYTES })`.
//! - `BRANCH-STREAM-WIDTH-VALID-AND-DESCRIPTOR-PROJECTIONS`: Condition: `params.byte_length` lies in `MIN_KDF_OUTPUT_BYTES..=MAX_KDF_OUTPUT_BYTES` and `params.byte_length.checked_mul(8)` succeeds.
//!   Decision: constructs `BoundedStreamWidth`, and exhaustive `match` on `KdfOutputWidthDescriptor` projects `kind`, `byte_length` (`32`, `48`, `64`, or `width.byte_length()`), and `bit_length` (`256`, `384`, `512`, or `width.bit_length()`). Dependency: `usize::checked_mul`.
//!   Outcome: returns `Ok(BoundedStreamWidth)` and deterministic width projections.
//!
//! Branches (`KdfKeyInputFormDescriptor` projections and `validate`):
//! - `BRANCH-KEY-INPUT-PUBLIC-SINGLE-USE-FORBIDDEN`: Condition: `self` is `KdfKeyInputFormDescriptor::SingleUseSecret { single_use_form }` with `single_use_form.payload_kind() == SingleUsePayloadKind::Public`.
//!   Decision: refuses non-secret `PublicUnscoped` single-use artifacts as cryptographic KDF keys. Dependency: `SingleUseFormDescriptor::payload_kind` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(KdfDeclarationError::PublicSingleUseKeyMaterialForbidden { slot_kind: KdfKeyInputKind::SingleUseSecret })`.
//! - `BRANCH-KEY-INPUT-LENGTH-OUT-OF-BOUNDS`: Condition: `self` carries secret material whose `declared_key_byte_length()` is `< MIN_KDF_KEY_BYTES` (`16`) or `> MAX_KDF_KEY_BYTES` (`1_024`).
//!   Decision: key-width check refuses degenerate short keys and oversized sponge key inputs. Dependency: `SecretFormDescriptor::declared_byte_length` from [`boundary_wrappers::secret_wrapper`], `SingleUseFormDescriptor::declared_byte_length` from [`boundary_wrappers::single_use_wrapper`], and `EncapsulatedKeyFormDescriptor::key_byte_length` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Err(KdfDeclarationError::KeyLengthOutOfBounds { actual_bytes, min_bytes: MIN_KDF_KEY_BYTES, max_bytes: MAX_KDF_KEY_BYTES })`.
//! - `BRANCH-KEY-INPUT-VALID-AND-PROJECTIONS`: Condition: `self` carries secret material within `MIN_KDF_KEY_BYTES..=MAX_KDF_KEY_BYTES`.
//!   Decision: exhaustive `match` validates `self` and projects `kind`, `is_single_use`, `declared_key_byte_length`, `credential_form`, `capability_choice`, and `identity_scope`.
//!   Dependency: `SecretFormDescriptor::declared_byte_length`, `SingleUseFormDescriptor::{payload_kind, scope, declared_byte_length}`, `IdentityScope::try_from_single_use_scope` from [`protocol_products::credential_forms`], and `EncapsulatedKeyFormDescriptor::{credential_form, capability_choice, identity_scope, key_byte_length}`.
//!   Outcome: returns `Ok(self)` and exact key-slot descriptor metadata.
//!
//! Branches (`KdfContextFormDescriptor` projections and `validate`):
//! - `BRANCH-CONTEXT-INVALID-DUAL-KEM-CAPSULE`: Condition: `self` is `KdfContextFormDescriptor::DualKemCapsuleTranscript { capsule_form, .. }` where `capsule_form != CapsuleFormDescriptor::AlternativeDDualEntitlement`.
//!   Decision: refuses non-dual capsule forms on an `Alternative D` dual-KEM transcript slot. Dependency: none.
//!   Outcome: returns `Err(KdfDeclarationError::InvalidDualKemCapsuleForm { actual_form: capsule_form })`.
//! - `BRANCH-CONTEXT-INCOMPATIBLE-SIDECAR-WRAP-SUITE`: Condition: `self` is `KdfContextFormDescriptor::SidecarParameterSetGroup { credential_form, wrap_suite, .. }` where `!wrap_suite.admits_credential_form(credential_form)`.
//!   Decision: refuses pairing a post-quantum or hybrid `CredentialForm` with classical `Blake3KeyedClassical` sidecar wrapping. Dependency: `SidecarWrapSuiteIdentifier::admits_credential_form` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Err(KdfDeclarationError::IncompatibleSidecarWrapSuite { credential_form, wrap_suite })`.
//! - `BRANCH-CONTEXT-VALID-AND-PROJECTIONS`: Condition: `self` is `BoundedPublicTranscript`, `DeploymentPieceGroup`, `PairwiseSessionTranscript`, or a compatible `SidecarParameterSetGroup` or `DualKemCapsuleTranscript`.
//!   Decision: exhaustive `match` admits `self` and projects `kind`, `requires_non_empty_bytes` (`false` on `BoundedPublicTranscript`, `true` on the four structured/session context forms), `counter_layout`, `credential_form`, `capability_choice`, and `wrap_suite`.
//!   Dependency: `CredentialForm::capability_choice` from [`protocol_products::credential_forms`] and `CapsuleFormDescriptor::{credential_form, capability_choice}` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Ok(self)` and exact context-slot metadata.
//!
//! Branches (`KdfOutputFormDescriptor` projections, `validate`, and `inherited_slot_provenance`):
//! - `BRANCH-OUTPUT-PUBLIC-SINGLE-USE-FORBIDDEN`: Condition: `self` is `KdfOutputFormDescriptor::SingleUseSecret { single_use_form }` with `single_use_form.payload_kind() == SingleUsePayloadKind::Public`.
//!   Decision: refuses emitting secret KDF output inside a non-secret `PublicUnscoped` single-use wrapper. Dependency: `SingleUseFormDescriptor::payload_kind` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(KdfDeclarationError::PublicSingleUseOutputForbidden)`.
//! - `BRANCH-OUTPUT-DECRYPTED-CREDENTIAL-FORBIDDEN`: Condition: `self` is `MultiUseSecret { secret_form }` with `secret_form.material_kind() == SecretMaterialKind::DecryptedCredential` or `SingleUseSecret { single_use_form }` with `single_use_form.material_kind() == Some(SecretMaterialKind::DecryptedCredential)`.
//!   Decision: refuses classifying derived symmetric/seed material as a `DecryptedCredential`, which belongs exclusively to `kem-port` and `envelope-port` credential flows. Dependency: `SecretFormDescriptor::material_kind` from [`boundary_wrappers::secret_wrapper`] and `SingleUseFormDescriptor::material_kind` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(KdfDeclarationError::DecryptedCredentialOutputForbidden)`.
//! - `BRANCH-OUTPUT-BYTE-LENGTH-OUT-OF-BOUNDS`: Condition: `self` is a secret-backed non-`DecryptedCredential` output form whose `declared_output_byte_length()` is `< MIN_KDF_OUTPUT_BYTES` (`32`) or `> MAX_KDF_OUTPUT_BYTES` (`262_144`).
//!   Decision: refuses derived key forms below the `256`-bit security floor or above the `256 KiB` single-call ceiling. Dependency: `SecretFormDescriptor::declared_byte_length`, `SingleUseFormDescriptor::declared_byte_length`, `PieceGroupKeyFormDescriptor::key_byte_length`, and `EncapsulatedKeyFormDescriptor::key_byte_length`.
//!   Outcome: returns `Err(KdfDeclarationError::OutputFormByteLengthOutOfBounds { actual_bytes, min_bytes: MIN_KDF_OUTPUT_BYTES, max_bytes: MAX_KDF_OUTPUT_BYTES })`.
//! - `BRANCH-OUTPUT-VALID-AND-SLOT-PROVENANCE`: Condition: `self` is a valid secret-backed output form within `MIN_KDF_OUTPUT_BYTES..=MAX_KDF_OUTPUT_BYTES` (never `DecryptedCredential`).
//!   Decision: admits `self` and maps `(self, domain_profile)` onto static `KdfOutputSlotInheritance` provenance slices (`PieceGroupCounterLayoutAndIdentity` from `DerivationContext` on `MultiUsePieceGroupKey`/`SingleUsePieceGroupKey`; `DualKemEntitlementScopeAndCapability` from `PrimaryKey`, `SecondaryKey`, and `DerivationContext` on `AlternativeDDualEntitlement` encapsulated keys; `ParameterSetDigestBinding` from `DerivationContext` on `C12MpCat5Asset`/`C12MpCat3Asset`/`BonehBoyen*` encapsulated keys; `SingleUseIdentityScope` from `PrimaryKey` on `AssetScoped`/`EntitlementScoped` `SingleUseSecret` outputs; empty `&[]` on unscoped plan-fixed secret outputs).
//!   Dependency: `SingleUseFormDescriptor::scope` from [`boundary_wrappers::single_use_wrapper`], `PieceGroupKeyFormDescriptor::counter_layout`, and `EncapsulatedKeyFormDescriptor::{capability_choice, identity_scope}` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Ok(self)` from `validate` and the deterministic `&'static [KdfOutputSlotInheritance]` provenance slice from `inherited_slot_provenance`.
//!
//! Branches (`KdfPlanParams::try_new` and plan-parameter accessors):
//! - `BRANCH-PLAN-PARAMS-MODE-PROFILE-MISMATCH`: Condition: `params.domain_profile.operation_mode() != params.operation_mode`.
//!   Decision: refuses pairing a single-key `KdfDomainProfile` with `DualPrfCombine` or a dual-PRF profile with `DomainSeparatedDerivation`. Dependency: `KdfDomainProfile::operation_mode`.
//!   Outcome: returns `Err(KdfDeclarationError::OperationModeProfileMismatch { operation_mode: params.operation_mode, domain_profile: params.domain_profile })`.
//! - `BRANCH-PLAN-PARAMS-CUSTOMIZATION-POLICY-MISMATCH`: Condition: `params.domain_profile.fixed_customization_label().is_some()` with `KdfCustomizationPolicy::Custom(_)`, or `params.domain_profile.fixed_customization_label().is_none()` with `KdfCustomizationPolicy::ProtocolDefault`.
//!   Decision: refuses overriding a fixed protocol profile's canonical customization label or omitting a custom label on `CustomDerivationLabel` / `CustomDualPrfLabel`. Dependency: `KdfDomainProfile::fixed_customization_label`.
//!   Outcome: returns `Err(KdfDeclarationError::CustomizationPolicyProfileMismatch { domain_profile: params.domain_profile })`.
//! - `BRANCH-PLAN-PARAMS-INVALID-OUTPUT-FORM`: Condition: mode and customization policy align, and `params.target_output_form.validate()` returns `Err(error)`.
//!   Decision: surfaces output-form validation failure intact before width comparison. Dependency: `KdfOutputFormDescriptor::validate`.
//!   Outcome: returns `Err(error)` unchanged.
//! - `BRANCH-PLAN-PARAMS-WIDTH-FORM-LENGTH-MISMATCH`: Condition: `params.target_output_form.validate()` succeeds and `params.output_width.byte_length() != params.target_output_form.declared_output_byte_length()`.
//!   Decision: refuses plan parameters whose requested sponge/KDF output byte width disagrees with the target output wrapper's declared byte length. Dependency: `KdfOutputWidthDescriptor::byte_length` and `KdfOutputFormDescriptor::declared_output_byte_length`.
//!   Outcome: returns `Err(KdfDeclarationError::OutputWidthFormLengthMismatch { declared_width_bytes: params.output_width.byte_length(), output_form_bytes: params.target_output_form.declared_output_byte_length() })`.
//! - `BRANCH-PLAN-PARAMS-PROFILE-OUTPUT-INCOMPATIBLE`: Condition: output form and width match each other, and `params.domain_profile` requires a fixed byte width unequal to `params.output_width.byte_length()`, or `PublisherPieceGroupKey` targets a non-piece-group-key output form, or `KemEncapsulatedKey` targets an encapsulated-key form outside `C12MpCat5Asset`/`C12MpCat3Asset`, or `AlternativeDDualKem` targets an encapsulated-key form other than `AlternativeDDualEntitlement` or a width outside `{KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES}`.
//!   Decision: refuses profile-to-output-form mismatches so protocol profiles emit only their normative secret or product forms. Dependency: `KdfDomainProfile::required_fixed_output_bytes` and `KdfOutputFormDescriptor::kind`.
//!   Outcome: returns `Err(KdfDeclarationError::ProfileOutputFormIncompatible { domain_profile: params.domain_profile, output_kind: params.target_output_form.kind(), output_bytes: params.output_width.byte_length() })`.
//! - `BRANCH-PLAN-PARAMS-VALID`: Condition: operation mode, customization policy, target output form, output width, and profile-specific output constraints all align.
//!   Decision: constructs `KdfPlanParams` with private validated fields and resolves `effective_customization_label` / `effective_customization_bytes` from either the fixed protocol constant or `CustomDomainLabel`. Dependency: `KdfDomainProfile::fixed_customization_label` and `CustomDomainLabel::{as_str, as_bytes}`.
//!   Outcome: returns `Ok(KdfPlanParams)` exposing deterministic plan-parameter accessors.
//!
//! Branches (`KdfMemberDeclaration::try_new`, `KdfIdentifier::declaration_params`, and `KdfIdentifier::canonical_declaration`):
//! - `BRANCH-MEMBER-DECLARATION-EMPTY-SET`: Condition: any mandatory capability `BTreeSet` (`accepted_operation_modes`, `accepted_domain_profiles`, `accepted_primary_key_kinds`, `accepted_context_kinds`, or `required_cross_slot_relations`) is empty.
//!   Decision: set validation refuses empty capability declarations (`BTreeSet` fields make duplicate closed-set entries unrepresentable by type). Dependency: none.
//!   Outcome: returns `Err(KdfDeclarationError::EmptyDeclarationCapabilitySet { domain })`.
//! - `BRANCH-MEMBER-DECLARATION-UNSUPPORTED-MODE-OR-SECONDARY-KEY`: Condition: mandatory capability `BTreeSet`s are non-empty, and `params.accepted_operation_modes` includes an operation mode rejected by `params.member.admits_operation_mode(mode)`, or `params.accepted_secondary_key_kinds.is_empty()` disagrees with the absence of `KdfOperationMode::DualPrfCombine`.
//!   Decision: enforces that `Blake3Keyed` never declares `DualPrfCombine` or `SecondaryKey` forms and that `DualPrfCombine`-capable declarations populate `accepted_secondary_key_kinds`. Dependency: `KdfIdentifier::admits_operation_mode`.
//!   Outcome: returns `Err(KdfDeclarationError::UnsupportedMemberOperationMode { member: params.member, operation_mode: mode })` or `Err(KdfDeclarationError::SecondaryKeySetInconsistentWithMode { member: params.member })`.
//! - `BRANCH-MEMBER-DECLARATION-UNSUPPORTED-DOMAIN-PROFILE`: Condition: operation modes and secondary-key presence are consistent, and `params.accepted_domain_profiles` includes any `profile` whose `profile.operation_mode()` is not in `params.accepted_operation_modes` or where `!params.member.is_post_quantum_capable() && profile.requires_post_quantum_kdf()`.
//!   Decision: confines `Blake3Keyed` strictly to classical-eligible single-key derivation profiles and requires every declared profile's operation mode to be admitted by the declaration. Dependency: `KdfDomainProfile::{operation_mode, requires_post_quantum_kdf}` and `KdfIdentifier::is_post_quantum_capable`.
//!   Outcome: returns `Err(KdfDeclarationError::UnsupportedMemberDomainProfile { member: params.member, domain_profile: profile })`.
//! - `BRANCH-MEMBER-DECLARATION-INVALID-BYTE-BOUNDS`: Condition: capability and profile sets are valid, and key, customization, context, or output byte bounds invert `min > max`, fall below `MIN_KDF_*` (`1` for `max_context_bytes`), or exceed `MAX_KDF_*`.
//!   Decision: range check refuses inverted, under-minimum, or over-ceiling member byte bounds. Dependency: none.
//!   Outcome: returns `Err(KdfDeclarationError::InvalidDeclarationByteBounds { min_bytes, max_bytes, ceiling_bytes })`.
//! - `BRANCH-MEMBER-DECLARATION-INVALID-EFFECT-OR-REFUSAL-POLICY`: Condition: byte bounds are valid, and `params.finality != KdfFinalityDeclaration::NoIrreversibleEffect`, `params.crash_repetition != KdfCrashRepetition::StatelessDeterministic`, `!params.can_raise_post_admission_refusal`, or `params.post_effect_refusal_possible`.
//!   Decision: enforces that `kdf-port` members are pure stateless in-memory transforms capable of pre-effect `ValueRefusal` with zero irreversible effects and zero post-effect refusals. Dependency: none.
//!   Outcome: returns `Err(KdfDeclarationError::IrreversibleEffectForbiddenOnKdfPort { finality: params.finality })`, `Err(KdfDeclarationError::InvalidCrashRepetitionForPureKdf { crash_repetition: params.crash_repetition })`, or `Err(KdfDeclarationError::InvalidPostAdmissionRefusalFlags { can_raise_post_admission_refusal: params.can_raise_post_admission_refusal, post_effect_refusal_possible: params.post_effect_refusal_possible })`.
//! - `BRANCH-MEMBER-DECLARATION-VALID-AND-CANONICAL`: Condition: all capability-set, mode, domain-profile, byte-bound, finality, crash-repetition, and refusal-policy invariants hold (including `KdfIdentifier::Kmac256.canonical_declaration()` and `KdfIdentifier::Blake3Keyed.canonical_declaration()`).
//!   Decision: constructs `KdfMemberDeclaration` with private validated `BTreeSet` and scalar fields. Dependency: `KdfIdentifier::declaration_params` and `KdfMemberDeclaration::try_new`.
//!   Outcome: returns `Ok(KdfMemberDeclaration)` exposing every declared `&BTreeSet<...>` slot set, bound, cross-slot relation set, and effect-policy accessor.
//!
//! Branches (`KdfDeclarationError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE`: Condition: any `KdfDeclarationError` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats a secret-free diagnostic message from typed identifier `name()` spellings and non-secret byte bounds alone, with zero wrapped inner error source. Dependency: `<Identifier>::name` and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the secret-free diagnostic message (`std::fmt::Result`) and returns `None` from `Error::source`.
//!
//! Branches (canonical closed-set ordering across all 13 closed identifier sets, `KdfOutputWidthDescriptor`, `KdfKeyInputFormDescriptor`, `KdfContextFormDescriptor`, `KdfOutputSlotInheritance`, `KdfSlotForms`, `KdfOutputFormDescriptor`, `KdfPlanParams`, and `KdfMemberDeclaration`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set values in `declaration` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in declaration and ascending `wire_code` order matching its `ALL` slice.
//!   Dependency: none.
//!   Outcome: returns `std::cmp::Ordering` with every `ALL` slice strictly ascending.

mod descriptors;
mod error_fmt;
mod identifiers;
mod identifiers_kinds_and_policies;
mod interface;
mod interface_error;
mod interface_forms_and_error;
mod plan_and_declaration;
mod profiles_and_values;

pub use interface::{
    ALL_KEY_INPUT_KINDS, ASSET_SEED_CUSTOMIZATION, BLAKE3_KEYED_ACCEPTED_CONTEXT_KINDS,
    BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES, BLAKE3_KEYED_ACCEPTED_OPERATION_MODES,
    BLAKE3_KEYED_CROSS_SLOT_RELATIONS, BoundedStreamWidth, BoundedStreamWidthConstructorParams,
    BoundedStreamWidthTryNewReturn, CAPSULE_COINS_CUSTOMIZATION, CustomDomainLabel,
    CustomDomainLabelConstructorParams, CustomDomainLabelTryNewReturn,
    DUAL_KEM_COMBINER_CUSTOMIZATION, ENVELOPE_STREAM_MASK_CUSTOMIZATION,
    HOLDER_CUSTODY_CUSTOMIZATION, KDF_OUTPUT_256_BYTES, KDF_OUTPUT_384_BYTES, KDF_OUTPUT_512_BYTES,
    KEM_ENCAPS_CUSTOMIZATION, KMAC256_ACCEPTED_CONTEXT_KINDS, KMAC256_ACCEPTED_DOMAIN_PROFILES,
    KMAC256_ACCEPTED_OPERATION_MODES, KMAC256_CROSS_SLOT_RELATIONS, KdfContextFormDescriptor,
    KdfContextFormValidationReturn, KdfContextKind, KdfContextKindAdmissionReturn,
    KdfCrashRepetition, KdfCrashRepetitionAdmissionReturn, KdfCrossSlotRelation,
    KdfCrossSlotRelationAdmissionReturn, KdfCustomizationPolicy, KdfDeclarationDomain,
    KdfDeclarationDomainAdmissionReturn, KdfDeclarationError, KdfDomainProfile,
    KdfDomainProfileAdmissionReturn, KdfFinalityDeclaration, KdfFinalityDeclarationAdmissionReturn,
    KdfIdentifier, KdfIdentifierAdmissionReturn, KdfInheritedSlotProperty,
    KdfInheritedSlotPropertyAdmissionReturn, KdfInputSlot, KdfInputSlotAdmissionReturn,
    KdfKeyInputFormDescriptor, KdfKeyInputFormValidationReturn, KdfKeyInputKind,
    KdfKeyInputKindAdmissionReturn, KdfMemberDeclaration, KdfMemberDeclarationConstructorParams,
    KdfMemberDeclarationTryNewReturn, KdfOperationMode, KdfOperationModeAdmissionReturn,
    KdfOutputFormDescriptor, KdfOutputFormValidationReturn, KdfOutputKind,
    KdfOutputKindAdmissionReturn, KdfOutputSlotInheritance, KdfOutputWidthDescriptor,
    KdfOutputWidthKind, KdfOutputWidthKindAdmissionReturn, KdfPlanParams,
    KdfPlanParamsConstructorParams, KdfPlanParamsTryNewReturn, KdfSlotForms, MAX_KDF_CONTEXT_BYTES,
    MAX_KDF_CUSTOMIZATION_BYTES, MAX_KDF_KEY_BYTES, MAX_KDF_OUTPUT_BYTES,
    MIN_KDF_CUSTOMIZATION_BYTES, MIN_KDF_KEY_BYTES, MIN_KDF_OUTPUT_BYTES,
    PAIRING_KEM_HEDGE_CUSTOMIZATION, PARAMETER_SET_ISSUANCE_CUSTOMIZATION,
    PARAMETER_SET_PUBLIC_CUSTOMIZATION, PIECE_GROUP_KEY_CUSTOMIZATION,
    PLAINTEXT_ROOT_KEY_CUSTOMIZATION, PUBLISHER_ROOT_CUSTOMIZATION,
    Q17G_ENVELOPE_WRAP_CUSTOMIZATION, Q17G_HYBRID_KEM_COMBINER_CUSTOMIZATION,
    RESERVED_PROTOCOL_DOMAIN_PREFIX, SIDECAR_WRAP_CUSTOMIZATION,
};

#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_fuzz;

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    BoundedStreamWidthConstructorParamsOverrides, CustomDomainLabelConstructorParamsOverrides,
    KdfMemberDeclarationConstructorParamsOverrides, KdfOutputSlotInheritanceOverrides,
    KdfPlanParamsConstructorParamsOverrides, KdfSlotFormsOverrides, build_bounded_stream_width,
    build_bounded_stream_width_constructor_params, build_custom_domain_label,
    build_custom_domain_label_constructor_params, build_kdf_member_declaration,
    build_kdf_member_declaration_constructor_params, build_kdf_output_slot_inheritance,
    build_kdf_plan_params, build_kdf_plan_params_constructor_params, build_kdf_slot_forms,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock_fuzz::{
    arb_malformed_custom_domain_label, arb_malformed_identifier_name,
    arb_malformed_stream_width_bytes, arb_malformed_wire_code,
    malformed_custom_domain_label_regression_fixtures,
    malformed_identifier_name_regression_fixtures, malformed_stream_width_regression_fixtures,
    malformed_wire_code_regression_fixtures,
};

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_context_and_output_forms;
#[cfg(test)]
mod test_error_display;
#[cfg(test)]
mod test_member_declaration;
#[cfg(test)]
mod test_ordering_and_fuzz;
#[cfg(test)]
mod test_plan_and_declaration;
#[cfg(test)]
mod test_values_and_forms;
