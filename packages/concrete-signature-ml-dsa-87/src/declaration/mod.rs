//! Static Category 5 `FIPS 204` `ML-DSA-87` member declaration (`uint16` scheme identifier, domain-separation context bounded to `255 B` without address derivation or subset-only public-key recovery, and fixed inner entropy selection) over [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::intent_and_voucher_forms`], [`entropy_port::declaration`], and [`signature_port::declaration`].
//!
//! This concrete-declaration folder defines the static member declaration, fixed inner [`entropy_port::declaration`] collaborator selection, least-authority `32`-byte hedged randomness handle-scoping rules, domain-separation context bounds, and boundary form projections for `SignatureIdentifier::MlDsa87` (`ML_DSA_87_MEMBER_IDENTIFIER` from [`crate::settings`]) consumed by `concrete-signature-ml-dsa-87` error and port implementations and by composition-root pre-fold declaration collection, cycle checking, DAG fold admission, and post-fold collaborator wiring (`CR-03`).
//! Because `FIPS 204` Category 5 `ML-DSA-87` fixes its `u16` scheme code (`SignatureSchemeId::MlDsa87`, `0x0001_u16`), discrete seed/expanded signing-key (`32 B` / `4,896 B`), verifying-key (`2,592 B`), and signature (`4,627 B`) byte widths, `bytes64` key-commitment width (`64 B`), single-octet domain-separation context ceiling (`0..=255 B`), and `32`-byte hedged signing randomness draw (`rnd`), every accepted and emitted form is computable from declarations and stage plan parameters alone without pre-fold service queries or runtime payload inspection.
//! Address derivation over `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`] belongs exclusively to `chain-forms-port` and subset-only public-key recovery is absent (`exposes_address_derivation == false`, `exposes_public_key_recovery == false`) so `concrete-signature-ml-dsa-87` implements the cohesive `ISignaturePort` surface whole across handshake, `W3C CID v1.0` / `RFC 9964` `AKP` DID, `CT-CLAIM-VOUCHER-V1` attestation, Stage-1 `Base` explicit-context and Day-1 `pq_key_commitment` rotation-guard, and Stage-2 `Chain_PQ` native `0x03` and contract-signer layers (`CR-03`).
//!
//! Requirements:
//! - `CR-03@v2`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants and zero `Default` derives on production types):
//! - Scheme, collaborator, isolation, effect-profile, and single-use transition constants:
//!   - `pub const ML_DSA_87_SCHEME_ID: SignatureSchemeId = SignatureSchemeId::MlDsa87` and `pub const ML_DSA_87_SCHEME_WIRE_CODE: u16 = SignatureSchemeId::MlDsa87.wire_code()` (`0x0001_u16`) from [`protocol_products::key_commitment`], paired with `ML_DSA_87_MEMBER_IDENTIFIER` (`SignatureIdentifier::MlDsa87`) from [`crate::settings`] and [`signature_port::declaration`].
//!   - `pub const ML_DSA_87_COLLABORATOR_SET: SignatureCollaboratorSet = SignatureCollaboratorSet::RandomSource`, `pub const ML_DSA_87_KEY_USAGE_ISOLATION: SignatureKeyUsageIsolation = SignatureKeyUsageIsolation::SingleSchemeIsolated`, and `pub const ML_DSA_87_EFFECT_PROFILE: SignatureEffectProfile = SignatureEffectProfile::PureInProcessTransform` from [`signature_port::declaration`].
//!   - `pub const ML_DSA_87_SINGLE_USE_COMMIT_MODE: SingleUseCommitMode = SingleUseCommitMode::OutputEmission` from [`boundary_wrappers::single_use_wrapper`], committing move-only single-use signing material solely upon signature output emission because `PureInProcessTransform` performs zero irreversible side effects and transfers zero signing keys into `DurableStoreCustody` or `HolderAssistedGrantEmission`.
//! - Fixed inner [`entropy_port::declaration`] member selection and `FIPS 204` hedged signing randomness form constants (`CR-03`):
//!   - `pub const ML_DSA_87_INNER_ENTROPY_IDENTIFIER: EntropyIdentifier = EntropyIdentifier::Os` and `pub const ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES: usize = 32` (`FIPS 204` Algorithm 2 `rnd` byte width within `MIN_ENTROPY_DRAW_BYTE_LENGTH..=MAX_ENTROPY_DRAW_BYTE_LENGTH` `1..=4_096` from [`entropy_port::declaration`]).
//!   - `pub const ML_DSA_87_INNER_ENTROPY_PLAN_PARAMS: EntropyPlanParams = EntropyPlanParams { draw_byte_length: ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES }`, `pub const ML_DSA_87_INNER_ENTROPY_REQUEST_FORM: EntropyRequestFormDescriptor = EntropyRequestFormDescriptor::FreshDraw { draw_byte_length: ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES }`, and `pub const ML_DSA_87_INNER_ENTROPY_INPUT_FORMS: EntropyInputForms = EntropyInputForms { request: ML_DSA_87_INNER_ENTROPY_REQUEST_FORM }`.
//!   - `pub const ML_DSA_87_INNER_ENTROPY_DRAW_FORM: EntropyDrawFormDescriptor = EntropyDrawFormDescriptor::SecretRandomBytes { draw_byte_length: ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES }`, `pub const ML_DSA_87_INNER_ENTROPY_OUTPUT_FORMS: EntropyOutputForms = EntropyOutputForms { random_bytes: ML_DSA_87_INNER_ENTROPY_DRAW_FORM }`, and `pub const ML_DSA_87_INNER_ENTROPY_SECRET_FORM: SecretFormDescriptor = SecretFormDescriptor::EntropyDraw { declared_byte_length: ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES }` (`SecretMaterialKind::EntropyDraw` under `SecretCustodyClass::MemoryOnly` from [`boundary_wrappers::secret_wrapper`]).
//! - Canonical key, signature, commitment, domain-context, and transcript width constants sourced from [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::intent_and_voucher_forms`], and [`signature_port::declaration`]:
//!   - `pub const ML_DSA_87_SEED_SIGNING_KEY_BYTES: usize = ML_DSA_SEED_SIGNING_KEY_BYTES` (`32`), `pub const ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES: usize = ML_DSA_87_EXPANDED_SIGNING_KEY_BYTES` (`4_896`), `pub const ML_DSA_87_VERIFYING_KEY_BYTES: usize = ML_DSA_87_PUBLIC_KEY_BYTES` (`2_592`), `pub const ML_DSA_87_SIGNATURE_BYTE_LENGTH: usize = ML_DSA_87_SIGNATURE_BYTES` (`4_627`), and `pub const ML_DSA_87_KEY_COMMITMENT_BYTES: usize = BYTES64_IDENTIFIER_BYTES` (`64`, framed under `KEY_COMMITMENT_DOMAIN_TAG` `b"CT-KEY-COMMIT-V1"`).
//!   - `pub const ML_DSA_87_EMPTY_DOMAIN_CONTEXT_BYTES: usize = 0` (admitted exclusively for external-standard `W3C CID v1.0` / `RFC 9964` JOSE/COSE profiles under `SignatureContextPolicy::EmptyExternalStandard`), `pub const ML_DSA_87_MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES: usize = MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES` (`1`), `pub const ML_DSA_87_MAX_DOMAIN_CONTEXT_BYTES: usize = MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES` (`255`, exact `FIPS 204` single-octet `|ctx|` ceiling), `pub const ML_DSA_87_CLAIM_VOUCHER_SIGNING_CONTEXT: &[u8] = CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT` (`b"chaintorrent.claim-voucher.v1"`), `pub const ML_DSA_87_MIN_MESSAGE_BYTES: usize = MIN_SIGNATURE_MESSAGE_BYTES` (`1`), and `pub const ML_DSA_87_MAX_MESSAGE_BYTES: usize = MAX_SIGNATURE_MESSAGE_BYTES` (`2_097_152`).
//! - Closed per-operation inner-entropy demand sum `MlDsa87OperationEntropyRequirement` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `DeterministicVerification` for `SignatureOperationKind::Verify`, which executes `FIPS 204` Algorithm 3 verification deterministically with zero inner [`entropy_port::declaration`] calls;
//!   - `HedgedRandomnessDraw { inner_identifier: EntropyIdentifier, plan_params: EntropyPlanParams, expected_input_forms: EntropyInputForms, expected_output_forms: EntropyOutputForms, secret_form: SecretFormDescriptor }` for `SignatureOperationKind::Sign`, declaring the fixed `EntropyIdentifier::Os` inner selection and `32`-byte `MemoryOnly` hedged randomness draw forms.
//! - Owned static member declaration `MlDsa87Declaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private `settings: MlDsa87Settings`, `family_declaration: SignatureMemberDeclaration`, `inner_entropy_identifier: EntropyIdentifier`, `inner_entropy_plan_params: EntropyPlanParams`, `inner_entropy_input_forms: EntropyInputForms`, `inner_entropy_output_forms: EntropyOutputForms`, and `inner_entropy_secret_form: SecretFormDescriptor`):
//!   - Pre-fold and post-intake infallible constructors (executing with zero runtime checks, `unwrap`, `expect`, or `panic!`):
//!     - `pub fn new(params: MlDsa87DeclarationParams) -> Self` over `MlDsa87DeclarationParams {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), sealing `MlDsa87Settings::new(MlDsa87SettingsParams {})` for pre-fold declaration collection before runtime settings delivery and delegating to `Self::from_settings`;
//!     - `pub fn from_settings(params: MlDsa87DeclarationFromSettingsParams) -> Self` over `MlDsa87DeclarationFromSettingsParams { pub settings: MlDsa87Settings }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), building `SignatureMemberDeclaration::new(SignatureMemberDeclarationFromSchemeParams { member_identifier: params.settings.member_identifier(), scheme_forms: SignatureSchemeDeclarationForms::MlDsa87 { .. } })` across all four `MlDsa87SigningKeyForm::ALL` variants and all seven `MlDsa87AcceptedMessageForm::ALL` variants from [`signature_port::declaration`].
//!   - Exposes identity and capability projections `pub const fn settings(&self) -> MlDsa87Settings`, `pub const fn family_declaration(&self) -> &SignatureMemberDeclaration`, `pub fn into_family_declaration(self) -> SignatureMemberDeclaration`, `pub fn member_identifier(&self) -> SignatureIdentifier`, `pub fn scheme_id(&self) -> SignatureSchemeId`, `pub fn scheme_wire_code(&self) -> u16`, `pub fn collaborator_set(&self) -> SignatureCollaboratorSet`, `pub fn key_usage_isolation(&self) -> SignatureKeyUsageIsolation`, `pub fn effect_profile(&self) -> SignatureEffectProfile`, `pub fn has_pq_rotation_and_migration_authority(&self) -> bool`, `pub fn exposes_address_derivation(&self) -> bool`, and `pub fn exposes_public_key_recovery(&self) -> bool`.
//!   - Exposes emitted-form and signature-bound projections `pub const fn emitted_verifying_key_form(&self) -> VerifyingKeyFormDescriptor`, `pub fn emitted_signature_form(&self) -> DigitalSignatureFormDescriptor`, `pub fn emitted_verification_form(&self) -> SignatureVerificationFormDescriptor`, and `pub fn signature_byte_bounds(&self) -> SignatureByteWidthBounds`.
//!   - Exposes fixed inner-entropy and least-authority handle-scoping operations `pub const fn inner_entropy_identifier(&self) -> EntropyIdentifier`, `pub const fn inner_entropy_plan_params(&self) -> EntropyPlanParams`, `pub const fn inner_entropy_input_forms(&self) -> EntropyInputForms`, `pub const fn inner_entropy_output_forms(&self) -> EntropyOutputForms`, `pub const fn inner_entropy_secret_form(&self) -> SecretFormDescriptor`, `pub const fn operation_entropy_requirement(&self, operation: SignatureOperationKind) -> MlDsa87OperationEntropyRequirement`, `pub fn holder_entropy_draw_bounds(&self) -> EntropyDrawBoundsReturn`, and `pub fn scope_inner_entropy_declaration(&self, inner_declaration: &EntropyDeclaration) -> EntropyDeclarationReturn`.
//!   - Exposes domain-context, layer-admission, and wrapper-descriptor projections `pub const fn context_byte_bounds(&self, context_policy: SignatureContextPolicy) -> SignatureByteWidthBounds`, `pub const fn admits_layer_role(&self, layer_role: SignatureLayerRole) -> bool`, `pub const fn admits_message_form(&self, message_form: SignatureMessageFormDescriptor) -> bool`, `pub const fn signing_key_raw_secret_form(&self, key_form: MlDsa87SigningKeyForm) -> SecretFormDescriptor`, `pub const fn signing_key_single_use_form(&self, key_form: MlDsa87SigningKeyForm) -> SingleUseFormDescriptor`, and `pub const fn admits_single_use_commit_mode(&self, mode: SingleUseCommitMode) -> bool`.
//!   - Exposes commitment-preimage and chain intent/voucher form projections `pub fn frame_verifying_key_commitment_preimage(&self, public_key_bytes: &[u8]) -> KeyCommitmentPreimageReturn`, `pub const fn intent_message_form(&self, intent_form: SignedIntentFormDescriptor) -> SignatureMessageFormDescriptor`, `pub const fn intent_principal_form(&self, intent_form: SignedIntentFormDescriptor) -> PrincipalIdFormDescriptor`, and `pub const fn voucher_principal_form(&self, voucher_form: ClaimVoucherFormDescriptor) -> PrincipalIdFormDescriptor`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders `MlDsa87DeclarationParamsOverrides` + `build_ml_dsa_87_declaration_params`, `MlDsa87DeclarationFromSettingsParamsOverrides` (`{ pub settings: Option<MlDsa87Settings> }`) + `build_ml_dsa_87_declaration_from_settings_params` (defaulting `settings` via `build_ml_dsa_87_settings(Default::default())` from [`crate::settings`]), and real-instance builder `build_ml_dsa_87_declaration(overrides: MlDsa87DeclarationFromSettingsParamsOverrides) -> MlDsa87Declaration`.
//!
//! Branches (`MlDsa87Declaration::new`, `MlDsa87Declaration::from_settings`, `MlDsa87Declaration::settings`, `MlDsa87Declaration::family_declaration`, `MlDsa87Declaration::into_family_declaration`):
//! - `BRANCH-DECLARATION-CONSTRUCT-AND-FAMILY-PROJECTION@v2`: Condition: `MlDsa87Declaration::new(params)` is evaluated over `MlDsa87DeclarationParams {}`, `MlDsa87Declaration::from_settings(params)` is evaluated over `MlDsa87DeclarationFromSettingsParams { settings }`, or `settings(&self)`, `family_declaration(&self)`, or `into_family_declaration(self)` is evaluated on `MlDsa87Declaration`.
//!   Decision: `new` constructs `MlDsa87Settings::new(MlDsa87SettingsParams {})` so pre-fold declaration collection needs no runtime configuration payload and delegates to `from_settings`; `from_settings` seals `params.settings`, constructs `SignatureMemberDeclaration::new(SignatureMemberDeclarationFromSchemeParams { member_identifier: params.settings.member_identifier(), scheme_forms: SignatureSchemeDeclarationForms::MlDsa87 { .. } })` across all four `MlDsa87SigningKeyForm::ALL` variants (`IdentitySeed`, `IdentityExpanded`, `PqAnchorSeed`, `PqAnchorExpanded`) and all seven `MlDsa87AcceptedMessageForm::ALL` variants with zero runtime checks, `unwrap`, `expect`, or `panic!`, and binds fixed `ML_DSA_87_INNER_ENTROPY_IDENTIFIER` (`EntropyIdentifier::Os`) and `32`-byte hedged randomness forms (`CR-03`); `settings`, `family_declaration`, and `into_family_declaration` project or move the stored values.
//!   Dependency: `MlDsa87Settings::new`, `MlDsa87Settings::member_identifier`, and `SignatureMemberDeclaration::new`.
//!   Outcome: `new` and `from_settings` return `MlDsa87Declaration`, `settings` returns `MlDsa87Settings` (`member_identifier() == SignatureIdentifier::MlDsa87`), `family_declaration` borrows `&SignatureMemberDeclaration` carrying `BTreeSet::from(SignatureSlotRelation::ALL)` and all scheme-scoped `ML-DSA-87` accepted and emitted slot forms, and `into_family_declaration` moves `SignatureMemberDeclaration`.
//!
//! Branches (`MlDsa87Declaration::member_identifier`, `MlDsa87Declaration::scheme_id`, `MlDsa87Declaration::scheme_wire_code`, `MlDsa87Declaration::collaborator_set`, `MlDsa87Declaration::key_usage_isolation`, `MlDsa87Declaration::effect_profile`, `MlDsa87Declaration::has_pq_rotation_and_migration_authority`, `MlDsa87Declaration::exposes_address_derivation`, `MlDsa87Declaration::exposes_public_key_recovery`, `MlDsa87Declaration::emitted_verifying_key_form`, `MlDsa87Declaration::emitted_signature_form`, `MlDsa87Declaration::emitted_verification_form`, `MlDsa87Declaration::signature_byte_bounds`):
//! - `BRANCH-DECLARATION-STATIC-METADATA-AND-FORMS`: Condition: `MlDsa87Declaration` is queried for member or scheme identity, `u16` scheme wire code, collaborator set, key-usage isolation, effect profile, post-quantum rotation and migration authority, cohesive port capability flags, emitted boundary product forms, or signature byte-width bounds.
//!   Decision: projects static Category 5 `FIPS 204` `ML-DSA-87` metadata from `self.family_declaration` and `ML_DSA_87_SCHEME_ID` without reading runtime payload values, keeping `exposes_address_derivation` and `exposes_public_key_recovery` `false` so chain principal derivation stays inside `chain-forms-port` and every concrete implements `ISignaturePort` whole (`CR-03`).
//!   Dependency: `SignatureMemberDeclaration` accessors, `SignatureSchemeId::wire_code`, and `DigitalSignatureFormDescriptor::signature_byte_bounds`.
//!   Outcome: returns `SignatureIdentifier::MlDsa87`, `SignatureSchemeId::MlDsa87`, `0x0001_u16`, `SignatureCollaboratorSet::RandomSource`, `SignatureKeyUsageIsolation::SingleSchemeIsolated`, `SignatureEffectProfile::PureInProcessTransform`, `true` for `has_pq_rotation_and_migration_authority`, `false` for `exposes_address_derivation` and `exposes_public_key_recovery`, `VerifyingKeyFormDescriptor::MlDsa87`, `DigitalSignatureFormDescriptor::MlDsa87`, `SignatureVerificationFormDescriptor::MlDsa87`, and `SignatureByteWidthBounds` spanning `4_627..=4_627`.
//!
//! Branches (`MlDsa87Declaration::inner_entropy_identifier`, `MlDsa87Declaration::inner_entropy_plan_params`, `MlDsa87Declaration::inner_entropy_input_forms`, `MlDsa87Declaration::inner_entropy_output_forms`, `MlDsa87Declaration::inner_entropy_secret_form`, `MlDsa87Declaration::operation_entropy_requirement`):
//! - `BRANCH-OPERATION-ENTROPY-SIGN-HEDGED`: Condition: `operation_entropy_requirement(&self, SignatureOperationKind::Sign)` is evaluated, or `inner_entropy_identifier`, `inner_entropy_plan_params`, `inner_entropy_input_forms`, `inner_entropy_output_forms`, or `inner_entropy_secret_form` is queried on `MlDsa87Declaration`.
//!   Decision: exhaustive `match` on `SignatureOperationKind` selects the fixed `FIPS 204` Algorithm 2 hedged signing randomness draw (`32`-byte `rnd`) from `EntropyIdentifier::Os` under `SecretMaterialKind::EntropyDraw` and `SecretCustodyClass::MemoryOnly` (`CR-03`), while the inner-entropy accessors project the stored static selection and `32`-byte form descriptors.
//!   Dependency: none.
//!   Outcome: `operation_entropy_requirement` returns `MlDsa87OperationEntropyRequirement::HedgedRandomnessDraw { inner_identifier: EntropyIdentifier::Os, plan_params: ML_DSA_87_INNER_ENTROPY_PLAN_PARAMS, expected_input_forms: ML_DSA_87_INNER_ENTROPY_INPUT_FORMS, expected_output_forms: ML_DSA_87_INNER_ENTROPY_OUTPUT_FORMS, secret_form: ML_DSA_87_INNER_ENTROPY_SECRET_FORM }`, and the inner-entropy accessors return those exact values.
//! - `BRANCH-OPERATION-ENTROPY-VERIFY-DETERMINISTIC`: Condition: `operation_entropy_requirement(&self, SignatureOperationKind::Verify)` is evaluated on `MlDsa87Declaration`.
//!   Decision: exhaustive `match` on `SignatureOperationKind` classifies `FIPS 204` Algorithm 3 signature verification as purely deterministic with zero inner [`entropy_port::declaration`] calls (`CR-03`).
//!   Dependency: none.
//!   Outcome: returns `MlDsa87OperationEntropyRequirement::DeterministicVerification`.
//!
//! Branches (`MlDsa87Declaration::holder_entropy_draw_bounds`, `MlDsa87Declaration::scope_inner_entropy_declaration`):
//! - `BRANCH-HOLDER-ENTROPY-DRAW-BOUNDS`: Condition: `holder_entropy_draw_bounds(&self)` is evaluated on `MlDsa87Declaration`.
//!   Decision: constructs the exact `32..=32` (`ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES..=ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES`) holder draw-width interval inside `MIN_ENTROPY_DRAW_BYTE_LENGTH..=MAX_ENTROPY_DRAW_BYTE_LENGTH` (`1..=4_096`) via `EntropyDrawBounds::try_new` so the concrete's `IEntropyPort` handle grants least authority for `32`-byte `FIPS 204` `rnd` draws alone (`CR-03`).
//!   Dependency: `EntropyDrawBounds::try_new`.
//!   Outcome: returns `Ok(EntropyDrawBounds)` with `min_draw_byte_length() == 32` and `max_draw_byte_length() == 32`.
//! - `BRANCH-SCOPE-INNER-ENTROPY-ADMITTED`: Condition: `inner_declaration` in `scope_inner_entropy_declaration(&self, inner_declaration)` carries `draw_bounds()` enclosing `32..=32` (`min_draw_byte_length() <= 32` and `max_draw_byte_length() >= 32`).
//!   Decision: obtains `holder_draw_bounds` (`32..=32`), builds `EntropyHandleScope` against `inner_declaration.draw_bounds()` without widening, and narrows `inner_declaration` to `32..=32` via `EntropyDeclaration::try_with_handle_scope`.
//!   Dependency: `MlDsa87Declaration::holder_entropy_draw_bounds`, `EntropyDeclaration::draw_bounds`, `EntropyHandleScope::try_new`, and `EntropyDeclaration::try_with_handle_scope`.
//!   Outcome: returns `Ok(EntropyDeclaration)` preserving `inner_declaration`'s metadata with `draw_bounds()` narrowed strictly to `32..=32`.
//! - `BRANCH-SCOPE-INNER-ENTROPY-EXCEEDS-BOUNDS@v2`: Condition: `inner_declaration` in `scope_inner_entropy_declaration(&self, inner_declaration)` carries `draw_bounds()` that does not enclose `32..=32` (`min_draw_byte_length() > 32` or `max_draw_byte_length() < 32`).
//!   Decision: `EntropyHandleScope::try_new` refuses widening beyond `inner_declaration.draw_bounds()` and surfaces the `EntropyDeclarationError` intact.
//!   Dependency: `MlDsa87Declaration::holder_entropy_draw_bounds`, `EntropyDeclaration::draw_bounds`, and `EntropyHandleScope::try_new`.
//!   Outcome: returns `Err(EntropyDeclarationError::HandleScopeExceedsBounds { allowed_bounds: inner_declaration.draw_bounds(), requested_bounds: holder_draw_bounds })`.
//!
//! Branches (`MlDsa87Declaration::context_byte_bounds`, `MlDsa87Declaration::admits_layer_role`, `MlDsa87Declaration::admits_message_form`):
//! - `BRANCH-CONTEXT-BOUNDS-REQUIRED-NON-EMPTY`: Condition: `context_byte_bounds(&self, SignatureContextPolicy::RequiredNonEmpty)` is evaluated on `MlDsa87Declaration`.
//!   Decision: exhaustive `match` on `SignatureContextPolicy` projects the full non-empty `FIPS 204` single-octet domain-separation context range `1..=255` (`ML_DSA_87_MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES..=ML_DSA_87_MAX_DOMAIN_CONTEXT_BYTES`, encompassing `ML_DSA_87_CLAIM_VOUCHER_SIGNING_CONTEXT` `b"chaintorrent.claim-voucher.v1"`, `CR-03`).
//!   Dependency: `NonEmptyDomainContextBounds::full_policy_range` and `NonEmptyDomainContextBounds::into_byte_width_bounds`.
//!   Outcome: returns `SignatureByteWidthBounds` with `min_bytes() == 1` and `max_bytes() == 255`.
//! - `BRANCH-CONTEXT-BOUNDS-EMPTY-EXTERNAL-STANDARD`: Condition: `context_byte_bounds(&self, SignatureContextPolicy::EmptyExternalStandard)` is evaluated on `MlDsa87Declaration`.
//!   Decision: exhaustive `match` on `SignatureContextPolicy` projects exact `0..=0` domain-context bounds for external-standard `W3C CID v1.0` / `RFC 9964` `AKP` JOSE/COSE profiles (`SignatureMessageFormDescriptor::DidRfc9964EmptyContext`, `CR-03`).
//!   Dependency: `SignatureByteWidthBounds::exact`.
//!   Outcome: returns `SignatureByteWidthBounds` with `min_bytes() == 0` and `max_bytes() == 0`.
//! - `BRANCH-LAYER-AND-MESSAGE-FORM-ADMITTED`: Condition: `layer_role` in `admits_layer_role(&self, layer_role)` is one of the seven `ML-DSA-87`-admitted layers (`HandshakeAndContent`, `DidRfc9964Profile`, `ClaimVoucherAttestation`, `BaseChainAccountAndIntent`, `ChainPqNativeIntent`, `ChainPqContractSigner`, `PqAnchorRotationAndMigration`), or `message_form` in `admits_message_form(&self, message_form)` is one of the seven `MlDsa87AcceptedMessageForm` descriptors (`HandshakeAndContentNonEmptyContext`, `DidRfc9964EmptyContext`, `ClaimVoucherNonEmptyContext`, `BaseChainExplicitContextIntent`, `ChainPqNativeIntentNonEmptyContext`, `ChainPqContractIntentNonEmptyContext`, `PqAnchorRotationNonEmptyContext`).
//!   Decision: delegates scheme admission to `SignatureLayerRole::admits_scheme` or `SignatureMessageFormDescriptor::admits_scheme` for `ML_DSA_87_SCHEME_ID` (`CR-03`).
//!   Dependency: `SignatureLayerRole::admits_scheme` or `SignatureMessageFormDescriptor::admits_scheme`.
//!   Outcome: returns `true`.
//! - `BRANCH-LAYER-AND-MESSAGE-FORM-REFUSED`: Condition: `layer_role` in `admits_layer_role(&self, layer_role)` is `SignatureLayerRole::UpstreamIngestAttestation`, or `message_form` in `admits_message_form(&self, message_form)` is `BaseChainEip712DigestIntent`, `UpstreamIngestEmptyContext`, or `UpstreamIngestNonEmptyContext`.
//!   Decision: refuses `EcdsaP256` and `EcdsaP384`-isolated upstream ingest layers and `Secp256k1`-only raw `EIP-712` digest forms on `ML-DSA-87` (`CR-03`).
//!   Dependency: `SignatureLayerRole::admits_scheme` or `SignatureMessageFormDescriptor::admits_scheme`.
//!   Outcome: returns `false`.
//!
//! Branches (`MlDsa87Declaration::signing_key_raw_secret_form`, `MlDsa87Declaration::signing_key_single_use_form`, `MlDsa87Declaration::admits_single_use_commit_mode`):
//! - `BRANCH-SIGNING-KEY-WRAPPER-DESCRIPTORS`: Condition: `signing_key_raw_secret_form(&self, key_form)` or `signing_key_single_use_form(&self, key_form)` is evaluated for any closed `MlDsa87SigningKeyForm` variant (`IdentitySeed`, `IdentityExpanded`, `PqAnchorSeed`, `PqAnchorExpanded`).
//!   Decision: widens `key_form` via `MlDsa87SigningKeyForm::into_form_descriptor` and projects its raw-key `SecretFormDescriptor` (`IdentitySigningKey` on `IdentitySeed` and `IdentityExpanded`, `PostQuantumAnchorKey` on `PqAnchorSeed` and `PqAnchorExpanded`, `32` or `4_896` bytes under `SecretCustodyClass::CustodyProtected` from [`boundary_wrappers::secret_wrapper`]) or its `SingleUseFormDescriptor::Unscoped` (`SingleUseScope::Unscoped`, `SingleUsePayloadKind::Secret` from [`boundary_wrappers::single_use_wrapper`]).
//!   Dependency: `MlDsa87SigningKeyForm::into_form_descriptor`, `SigningKeyFormDescriptor::raw_key_secret_form_descriptor`, and `SigningKeyFormDescriptor::single_use_form_descriptor`.
//!   Outcome: returns the exact `SecretFormDescriptor` or `SingleUseFormDescriptor`.
//! - `BRANCH-SINGLE-USE-COMMIT-MODE-OUTPUT-EMISSION`: Condition: `admits_single_use_commit_mode(&self, SingleUseCommitMode::OutputEmission)` is evaluated on `MlDsa87Declaration`.
//!   Decision: exhaustive `match` on `SingleUseCommitMode` admits `OutputEmission` because `SignatureEffectProfile::PureInProcessTransform` performs zero irreversible side effects and commits `SingleUseSigningMaterial` only when emitting `DigitalSignatureProduct`, leaving single-use inputs unconsumed for move recovery on every `ValueRefusal` or `PreEffectFailure` (`CR-03`).
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-SINGLE-USE-COMMIT-MODE-REFUSED`: Condition: `admits_single_use_commit_mode(&self, mode)` is evaluated with `SingleUseCommitMode::DurableStoreCustody` or `SingleUseCommitMode::HolderAssistedGrantEmission`.
//!   Decision: exhaustive `match` on `SingleUseCommitMode` refuses durable idempotency-store custody transfer inside a stateless in-process transform and refuses holder-assisted KEM grant consumption on `SingleUseScope::Unscoped` signing keys.
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`MlDsa87Declaration::frame_verifying_key_commitment_preimage`, `MlDsa87Declaration::intent_message_form`, `MlDsa87Declaration::intent_principal_form`, `MlDsa87Declaration::voucher_principal_form`):
//! - `BRANCH-COMMITMENT-PREIMAGE-VALID`: Condition: `public_key_bytes.len() == ML_DSA_87_VERIFYING_KEY_BYTES` (`2_592`) in `frame_verifying_key_commitment_preimage(&self, public_key_bytes)`.
//!   Decision: delegates injective `b"CT-KEY-COMMIT-V1" || u16be(0x0001) || u32be(2592) || pk` commitment preimage framing to `SignatureSchemeId::frame_commitment_preimage` on `ML_DSA_87_SCHEME_ID` (`CR-03`).
//!   Dependency: `SignatureSchemeId::frame_commitment_preimage`.
//!   Outcome: returns `Ok(Vec<u8>)` of exact length `2_614` bytes.
//! - `BRANCH-COMMITMENT-PREIMAGE-LENGTH-REFUSED@v2`: Condition: `public_key_bytes.len() != ML_DSA_87_VERIFYING_KEY_BYTES` (`2_592`) in `frame_verifying_key_commitment_preimage(&self, public_key_bytes)`.
//!   Decision: `SignatureSchemeId::frame_commitment_preimage` rejects out-of-bounds verifying-key byte length ahead of preimage buffer allocation and surfaces `KeyCommitmentError` unchanged.
//!   Dependency: `SignatureSchemeId::frame_commitment_preimage`.
//!   Outcome: returns `Err(KeyCommitmentError::PublicKeyLengthOutOfBounds { scheme_id: SignatureSchemeId::MlDsa87, min_bytes: ML_DSA_87_VERIFYING_KEY_BYTES, max_bytes: ML_DSA_87_VERIFYING_KEY_BYTES, actual_bytes: public_key_bytes.len() })`.
//! - `BRANCH-INTENT-AND-VOUCHER-FORM-MAPPING`: Condition: `intent_message_form(&self, intent_form)` or `intent_principal_form(&self, intent_form)` is evaluated for any `SignedIntentFormDescriptor` (`EvmEip712`, `PqNativeMlDsa87`), or `voucher_principal_form(&self, voucher_form)` is evaluated for any `ClaimVoucherFormDescriptor` (`BaseDualSigned`, `PqPureMlDsa87`).
//!   Decision: exhaustive `match` on `SignedIntentFormDescriptor` maps `EvmEip712` (`Caip2ChainNamespace::Eip155`) to `SignatureMessageFormDescriptor::BaseChainExplicitContextIntent` (never `Secp256k1`-only `BaseChainEip712DigestIntent`) and `PqNativeMlDsa87` (`Caip2ChainNamespace::ChainPq`) to `SignatureMessageFormDescriptor::ChainPqNativeIntentNonEmptyContext` (`CR-03`), while delegating target-chain principal-width metadata (`PrincipalIdFormDescriptor::EvmBytes20` vs `PrincipalIdFormDescriptor::ProtocolBytes64` from [`protocol_products::deployment_identity`]) to `SignedIntentFormDescriptor::principal_form` and `ClaimVoucherFormDescriptor::principal_form` without exposing address derivation on `signature-port`.
//!   Dependency: `SignedIntentFormDescriptor::principal_form` and `ClaimVoucherFormDescriptor::principal_form`.
//!   Outcome: returns `SignatureMessageFormDescriptor::BaseChainExplicitContextIntent` or `SignatureMessageFormDescriptor::ChainPqNativeIntentNonEmptyContext` from `intent_message_form`, and `PrincipalIdFormDescriptor::EvmBytes20` or `PrincipalIdFormDescriptor::ProtocolBytes64` from `intent_principal_form` and `voucher_principal_form`.
//!
//! Branches (canonical closed-set and value ordering across `MlDsa87OperationEntropyRequirement`, `MlDsa87DeclarationParams`, `MlDsa87DeclarationFromSettingsParams`, and `MlDsa87Declaration`):
//! - `BRANCH-CLOSED-SET-AND-VALUE-ORDER`: Condition: values of `MlDsa87OperationEntropyRequirement`, `MlDsa87DeclarationParams`, `MlDsa87DeclarationFromSettingsParams`, or `MlDsa87Declaration` are compared through `PartialOrd` or `Ord` across distinct variants and single-field variations or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders `MlDsa87OperationEntropyRequirement::DeterministicVerification` strictly before `MlDsa87OperationEntropyRequirement::HedgedRandomnessDraw { .. }`, orders parameterized `HedgedRandomnessDraw` values by their declared fields in declared order, and orders `MlDsa87DeclarationParams`, `MlDsa87DeclarationFromSettingsParams`, and `MlDsa87Declaration` deterministically by their declared fields.
//!   Dependency: none.
//!   Outcome: returns deterministic `std::cmp::Ordering` with `BTreeSet` iteration strictly ascending.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_ordering;
#[cfg(test)]
mod test_policies;

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseFormDescriptor};
use entropy_port::declaration::{
    EntropyDeclaration, EntropyDeclarationReturn, EntropyDrawBounds,
    EntropyDrawBoundsConstructorParams, EntropyDrawBoundsReturn, EntropyHandleScope,
    EntropyHandleScopeConstructorParams, EntropyIdentifier, EntropyInputForms, EntropyOutputForms,
    EntropyPlanParams,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{KeyCommitmentPreimageReturn, SignatureSchemeId};
use signature_port::declaration::{
    DigitalSignatureFormDescriptor, FullNonEmptyDomainContextBoundsParams,
    MlDsa87AcceptedMessageForm, MlDsa87SigningKeyForm, NonEmptyDomainContextBounds,
    SignatureByteWidthBounds, SignatureCollaboratorSet, SignatureContextPolicy,
    SignatureEffectProfile, SignatureExactByteWidthParams, SignatureIdentifier,
    SignatureKeyUsageIsolation, SignatureLayerRole, SignatureMemberDeclaration,
    SignatureMemberDeclarationFromSchemeParams, SignatureMessageFormDescriptor,
    SignatureOperationKind, SignatureSchemeDeclarationForms, SignatureVerificationFormDescriptor,
    VerifyingKeyFormDescriptor,
};

use crate::settings::{MlDsa87Settings, MlDsa87SettingsParams};

pub use self::interface::{
    ML_DSA_87_CLAIM_VOUCHER_SIGNING_CONTEXT, ML_DSA_87_COLLABORATOR_SET, ML_DSA_87_EFFECT_PROFILE,
    ML_DSA_87_EMPTY_DOMAIN_CONTEXT_BYTES, ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES,
    ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES, ML_DSA_87_INNER_ENTROPY_DRAW_FORM,
    ML_DSA_87_INNER_ENTROPY_IDENTIFIER, ML_DSA_87_INNER_ENTROPY_INPUT_FORMS,
    ML_DSA_87_INNER_ENTROPY_OUTPUT_FORMS, ML_DSA_87_INNER_ENTROPY_PLAN_PARAMS,
    ML_DSA_87_INNER_ENTROPY_REQUEST_FORM, ML_DSA_87_INNER_ENTROPY_SECRET_FORM,
    ML_DSA_87_KEY_COMMITMENT_BYTES, ML_DSA_87_KEY_USAGE_ISOLATION,
    ML_DSA_87_MAX_DOMAIN_CONTEXT_BYTES, ML_DSA_87_MAX_MESSAGE_BYTES, ML_DSA_87_MIN_MESSAGE_BYTES,
    ML_DSA_87_MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES, ML_DSA_87_SCHEME_ID, ML_DSA_87_SCHEME_WIRE_CODE,
    ML_DSA_87_SEED_SIGNING_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTE_LENGTH,
    ML_DSA_87_SINGLE_USE_COMMIT_MODE, ML_DSA_87_VERIFYING_KEY_BYTES, MlDsa87Declaration,
    MlDsa87DeclarationFromSettingsParams, MlDsa87DeclarationParams,
    MlDsa87OperationEntropyRequirement,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    MlDsa87DeclarationFromSettingsParamsOverrides, MlDsa87DeclarationParamsOverrides,
    build_ml_dsa_87_declaration, build_ml_dsa_87_declaration_from_settings_params,
    build_ml_dsa_87_declaration_params,
};

impl MlDsa87Declaration {
    /// Constructs the static [`MlDsa87Declaration`] infallibly for pre-fold declaration collection before runtime settings delivery (`CR-03`).
    #[must_use]
    pub fn new(params: MlDsa87DeclarationParams) -> Self {
        let MlDsa87DeclarationParams {} = params;
        Self::from_settings(MlDsa87DeclarationFromSettingsParams {
            settings: MlDsa87Settings::new(MlDsa87SettingsParams {}),
        })
    }

    /// Constructs the static [`MlDsa87Declaration`] infallibly from admitted [`MlDsa87Settings`] across all four `MlDsa87SigningKeyForm::ALL` and all seven `MlDsa87AcceptedMessageForm::ALL` variants (`CR-03`).
    #[must_use]
    pub fn from_settings(params: MlDsa87DeclarationFromSettingsParams) -> Self {
        let family_declaration =
            SignatureMemberDeclaration::new(SignatureMemberDeclarationFromSchemeParams {
                member_identifier: params.settings.member_identifier(),
                scheme_forms: SignatureSchemeDeclarationForms::MlDsa87 {
                    primary_signing_key_form: MlDsa87SigningKeyForm::IdentitySeed,
                    additional_signing_key_forms: BTreeSet::from(MlDsa87SigningKeyForm::ALL),
                    primary_message_form:
                        MlDsa87AcceptedMessageForm::HandshakeAndContentNonEmptyContext,
                    additional_message_forms: BTreeSet::from(MlDsa87AcceptedMessageForm::ALL),
                },
            });
        tracing::debug!(
            member_identifier = params.settings.member_identifier().name(),
            inner_entropy_identifier = ML_DSA_87_INNER_ENTROPY_IDENTIFIER.name(),
            hedged_entropy_bytes = ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES,
            "constructed static ml_dsa_87 member declaration"
        );
        Self {
            settings: params.settings,
            family_declaration,
            inner_entropy_identifier: ML_DSA_87_INNER_ENTROPY_IDENTIFIER,
            inner_entropy_plan_params: ML_DSA_87_INNER_ENTROPY_PLAN_PARAMS,
            inner_entropy_input_forms: ML_DSA_87_INNER_ENTROPY_INPUT_FORMS,
            inner_entropy_output_forms: ML_DSA_87_INNER_ENTROPY_OUTPUT_FORMS,
            inner_entropy_secret_form: ML_DSA_87_INNER_ENTROPY_SECRET_FORM,
        }
    }

    /// Projects the sealed zero-setting [`MlDsa87Settings`] bound to `self`.
    #[must_use]
    pub const fn settings(&self) -> MlDsa87Settings {
        self.settings
    }

    /// Borrows the underlying `signature-port` [`SignatureMemberDeclaration`].
    #[must_use]
    pub const fn family_declaration(&self) -> &SignatureMemberDeclaration {
        &self.family_declaration
    }

    /// Consumes `self` and moves out the underlying [`SignatureMemberDeclaration`].
    #[must_use]
    pub fn into_family_declaration(self) -> SignatureMemberDeclaration {
        self.family_declaration
    }

    /// Projects [`SignatureIdentifier::MlDsa87`] from `self.family_declaration`.
    #[must_use]
    pub fn member_identifier(&self) -> SignatureIdentifier {
        self.family_declaration.member_identifier()
    }

    /// Projects [`SignatureSchemeId::MlDsa87`] from `self.family_declaration`.
    #[must_use]
    pub fn scheme_id(&self) -> SignatureSchemeId {
        self.family_declaration.scheme_id()
    }

    /// Projects the `u16` wire code (`0x0001_u16`) of `self.scheme_id()`.
    #[must_use]
    pub fn scheme_wire_code(&self) -> u16 {
        self.family_declaration.scheme_id().wire_code()
    }

    /// Projects [`SignatureCollaboratorSet::RandomSource`] from `self.family_declaration`.
    #[must_use]
    pub fn collaborator_set(&self) -> SignatureCollaboratorSet {
        self.family_declaration.collaborator_set()
    }

    /// Projects [`SignatureKeyUsageIsolation::SingleSchemeIsolated`] from `self.family_declaration`.
    #[must_use]
    pub fn key_usage_isolation(&self) -> SignatureKeyUsageIsolation {
        self.family_declaration.key_usage_isolation()
    }

    /// Projects [`SignatureEffectProfile::PureInProcessTransform`] from `self.family_declaration`.
    #[must_use]
    pub fn effect_profile(&self) -> SignatureEffectProfile {
        self.family_declaration.effect_profile()
    }

    /// Returns `true`, reflecting exclusive `ML-DSA-87` post-quantum rotation and migration authority (`CR-03`).
    #[must_use]
    pub fn has_pq_rotation_and_migration_authority(&self) -> bool {
        self.family_declaration
            .has_pq_rotation_and_migration_authority()
    }

    /// Always returns `false` because address derivation belongs exclusively to `chain-forms-port` (`CR-03`).
    #[must_use]
    pub fn exposes_address_derivation(&self) -> bool {
        self.family_declaration.exposes_address_derivation()
    }

    /// Always returns `false` so every concrete implements `ISignaturePort` whole without subset-only public-key recovery (`CR-03`).
    #[must_use]
    pub fn exposes_public_key_recovery(&self) -> bool {
        self.family_declaration.exposes_public_key_recovery()
    }

    /// Projects [`VerifyingKeyFormDescriptor::MlDsa87`] for `self.family_declaration.scheme_id()`.
    #[must_use]
    pub const fn emitted_verifying_key_form(&self) -> VerifyingKeyFormDescriptor {
        VerifyingKeyFormDescriptor::for_scheme(self.family_declaration.scheme_id())
    }

    /// Projects [`DigitalSignatureFormDescriptor::MlDsa87`] emitted by `sign`.
    #[must_use]
    pub fn emitted_signature_form(&self) -> DigitalSignatureFormDescriptor {
        self.family_declaration.emitted_signature_form()
    }

    /// Projects [`SignatureVerificationFormDescriptor::MlDsa87`] emitted by `verify`.
    #[must_use]
    pub fn emitted_verification_form(&self) -> SignatureVerificationFormDescriptor {
        self.family_declaration.emitted_verification_form()
    }

    /// Projects exact `4_627..=4_627` byte-width bounds for `ML-DSA-87` signatures.
    #[must_use]
    pub fn signature_byte_bounds(&self) -> SignatureByteWidthBounds {
        self.emitted_signature_form().signature_byte_bounds()
    }

    /// Projects the fixed inner `entropy-port` member selection (`EntropyIdentifier::Os`).
    #[must_use]
    pub const fn inner_entropy_identifier(&self) -> EntropyIdentifier {
        self.inner_entropy_identifier
    }

    /// Projects the fixed `32`-byte [`EntropyPlanParams`] for hedged `ML-DSA-87` signing.
    #[must_use]
    pub const fn inner_entropy_plan_params(&self) -> EntropyPlanParams {
        self.inner_entropy_plan_params
    }

    /// Projects the fixed `32`-byte [`EntropyInputForms`] (`FreshDraw { draw_byte_length: 32 }`) for hedged signing.
    #[must_use]
    pub const fn inner_entropy_input_forms(&self) -> EntropyInputForms {
        self.inner_entropy_input_forms
    }

    /// Projects the fixed `32`-byte [`EntropyOutputForms`] (`SecretRandomBytes { draw_byte_length: 32 }`) for hedged signing.
    #[must_use]
    pub const fn inner_entropy_output_forms(&self) -> EntropyOutputForms {
        self.inner_entropy_output_forms
    }

    /// Projects the fixed `32`-byte memory-only [`SecretFormDescriptor`] (`EntropyDraw { declared_byte_length: 32 }`).
    #[must_use]
    pub const fn inner_entropy_secret_form(&self) -> SecretFormDescriptor {
        self.inner_entropy_secret_form
    }

    /// Selects the per-operation inner `entropy-port` requirement (`HedgedRandomnessDraw` for `Sign`, `DeterministicVerification` for `Verify`, `CR-03`).
    #[must_use]
    pub const fn operation_entropy_requirement(
        &self,
        operation: SignatureOperationKind,
    ) -> MlDsa87OperationEntropyRequirement {
        match operation {
            SignatureOperationKind::Sign => {
                MlDsa87OperationEntropyRequirement::HedgedRandomnessDraw {
                    inner_identifier: self.inner_entropy_identifier,
                    plan_params: self.inner_entropy_plan_params,
                    expected_input_forms: self.inner_entropy_input_forms,
                    expected_output_forms: self.inner_entropy_output_forms,
                    secret_form: self.inner_entropy_secret_form,
                }
            }
            SignatureOperationKind::Verify => {
                MlDsa87OperationEntropyRequirement::DeterministicVerification
            }
        }
    }

    /// Constructs the exact `32..=32` least-authority holder [`EntropyDrawBounds`] for hedged `ML-DSA-87` signing (`CR-03`).
    pub fn holder_entropy_draw_bounds(&self) -> EntropyDrawBoundsReturn {
        let draw_byte_length = self.inner_entropy_plan_params.draw_byte_length;
        EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
            min_draw_byte_length: draw_byte_length,
            max_draw_byte_length: draw_byte_length,
        })
    }

    /// Narrows `inner_declaration` strictly to `32..=32` bytes without permitting widening (`CR-03`).
    pub fn scope_inner_entropy_declaration(
        &self,
        inner_declaration: &EntropyDeclaration,
    ) -> EntropyDeclarationReturn {
        let holder_draw_bounds = self.holder_entropy_draw_bounds()?;
        let handle_scope = match EntropyHandleScope::try_new(EntropyHandleScopeConstructorParams {
            member_draw_bounds: inner_declaration.draw_bounds(),
            holder_draw_bounds,
        }) {
            Ok(scope) => scope,
            Err(error) => {
                tracing::warn!(
                    member_identifier = self.member_identifier().name(),
                    inner_entropy_identifier = inner_declaration.identifier().name(),
                    allowed_min_bytes = inner_declaration.draw_bounds().min_draw_byte_length(),
                    allowed_max_bytes = inner_declaration.draw_bounds().max_draw_byte_length(),
                    requested_bytes = holder_draw_bounds.min_draw_byte_length(),
                    disposition = "handle_scope_exceeds_bounds",
                    "refused widening inner entropy declaration beyond member draw bounds"
                );
                return Err(error);
            }
        };
        inner_declaration.try_with_handle_scope(handle_scope)
    }

    /// Projects `1..=255` domain-context bounds for [`SignatureContextPolicy::RequiredNonEmpty`] and `0..=0` for [`SignatureContextPolicy::EmptyExternalStandard`] (`CR-03`).
    #[must_use]
    pub const fn context_byte_bounds(
        &self,
        context_policy: SignatureContextPolicy,
    ) -> SignatureByteWidthBounds {
        match context_policy {
            SignatureContextPolicy::RequiredNonEmpty => {
                NonEmptyDomainContextBounds::full_policy_range(
                    FullNonEmptyDomainContextBoundsParams {},
                )
                .into_byte_width_bounds()
            }
            SignatureContextPolicy::EmptyExternalStandard => {
                SignatureByteWidthBounds::exact(SignatureExactByteWidthParams {
                    exact_bytes: ML_DSA_87_EMPTY_DOMAIN_CONTEXT_BYTES,
                })
            }
        }
    }

    /// Returns `true` when `layer_role` admits `self.family_declaration.scheme_id()` (`CR-03`).
    #[must_use]
    pub const fn admits_layer_role(&self, layer_role: SignatureLayerRole) -> bool {
        layer_role.admits_scheme(self.family_declaration.scheme_id())
    }

    /// Returns `true` when `message_form` admits `self.family_declaration.scheme_id()` (`CR-03`).
    #[must_use]
    pub const fn admits_message_form(&self, message_form: SignatureMessageFormDescriptor) -> bool {
        message_form.admits_scheme(self.family_declaration.scheme_id())
    }

    /// Projects the raw-key [`SecretFormDescriptor`] (`IdentitySigningKey` or `PostQuantumAnchorKey`, `32` or `4_896` bytes) for `key_form`.
    #[must_use]
    pub const fn signing_key_raw_secret_form(
        &self,
        key_form: MlDsa87SigningKeyForm,
    ) -> SecretFormDescriptor {
        key_form
            .into_form_descriptor()
            .raw_key_secret_form_descriptor()
    }

    /// Projects the `SingleUseFormDescriptor::Unscoped` descriptor governing `SingleUseSigningMaterial` for `key_form`.
    #[must_use]
    pub const fn signing_key_single_use_form(
        &self,
        key_form: MlDsa87SigningKeyForm,
    ) -> SingleUseFormDescriptor {
        key_form.into_form_descriptor().single_use_form_descriptor()
    }

    /// Admits [`SingleUseCommitMode::OutputEmission`] alone and refuses [`SingleUseCommitMode::DurableStoreCustody`] and [`SingleUseCommitMode::HolderAssistedGrantEmission`] (`CR-03`).
    #[must_use]
    pub const fn admits_single_use_commit_mode(&self, mode: SingleUseCommitMode) -> bool {
        match mode {
            SingleUseCommitMode::OutputEmission => true,
            SingleUseCommitMode::DurableStoreCustody
            | SingleUseCommitMode::HolderAssistedGrantEmission => false,
        }
    }

    /// Frames the injective `b"CT-KEY-COMMIT-V1" || u16be(0x0001) || u32be(2592) || pk` commitment preimage for an exact `2,592`-byte `ML-DSA-87` public key (`CR-03`).
    pub fn frame_verifying_key_commitment_preimage(
        &self,
        public_key_bytes: &[u8],
    ) -> KeyCommitmentPreimageReturn {
        let outcome = self
            .family_declaration
            .scheme_id()
            .frame_commitment_preimage(public_key_bytes);
        if outcome.is_err() {
            tracing::warn!(
                member_identifier = self.member_identifier().name(),
                expected_bytes = ML_DSA_87_VERIFYING_KEY_BYTES,
                actual_bytes = public_key_bytes.len(),
                disposition = "public_key_length_out_of_bounds",
                "refused verifying-key commitment preimage with out-of-bounds ml_dsa_87 public-key length"
            );
        }
        outcome
    }

    /// Maps `intent_form` onto its `ML-DSA-87`-admitted explicit-context [`SignatureMessageFormDescriptor`] (`CR-03`).
    #[must_use]
    pub const fn intent_message_form(
        &self,
        intent_form: SignedIntentFormDescriptor,
    ) -> SignatureMessageFormDescriptor {
        match intent_form {
            SignedIntentFormDescriptor::EvmEip712 => {
                SignatureMessageFormDescriptor::BaseChainExplicitContextIntent
            }
            SignedIntentFormDescriptor::PqNativeMlDsa87 => {
                SignatureMessageFormDescriptor::ChainPqNativeIntentNonEmptyContext
            }
        }
    }

    /// Projects the target-chain [`PrincipalIdFormDescriptor`] (`EvmBytes20` vs `ProtocolBytes64`) for `intent_form` without exposing address derivation.
    #[must_use]
    pub const fn intent_principal_form(
        &self,
        intent_form: SignedIntentFormDescriptor,
    ) -> PrincipalIdFormDescriptor {
        intent_form.principal_form()
    }

    /// Projects the target-chain [`PrincipalIdFormDescriptor`] (`EvmBytes20` vs `ProtocolBytes64`) for `voucher_form` without exposing address derivation.
    #[must_use]
    pub const fn voucher_principal_form(
        &self,
        voucher_form: ClaimVoucherFormDescriptor,
    ) -> PrincipalIdFormDescriptor {
        voucher_form.principal_form()
    }
}
