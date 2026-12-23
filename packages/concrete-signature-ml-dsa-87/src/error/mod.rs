//! Uniquely owned thread-safe `MlDsa87Error` preserving inner collaborator, idempotency-primitive, declaration, and acceptance errors unchanged and confining `fips204` and `CT-KEY-COMMIT-V1` key, context, commitment, signing, and verification refusals with zero vendor type leakage over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`entropy_port::declaration`], [`entropy_port::error`], [`entropy_port::acceptance`], [`signature_port::declaration`], [`signature_port::error`], and [`signature_port::acceptance`].
//!
//! This concrete-error folder sits immediately above [`crate::declaration`] and owns the typed member error, closed failure-kind identifiers, signing-key encoding-form narrowings, inner collaborator error custody, and [`signature_port::error`] family-error conversions for `SignatureIdentifier::MlDsa87` (`CR-03`).
//! Because `EntropyError` from [`entropy_port::error`] is uniquely owned and move-only (`!Clone`, `!Copy`, zero `Arc` or `Rc`) while implementing outer `PartialEq` and `Eq`, and because `IdempotencyPrimitiveError` from [`boundary_wrappers::idempotency_primitives`], `EntropyDeclarationError` from [`entropy_port::declaration`], `EntropyCompositionRefusal` from [`entropy_port::acceptance`], `SignatureDeclarationError` from [`signature_port::declaration`], and `SignatureCompositionRefusal` from [`signature_port::acceptance`] all implement `PartialEq` and `Eq`, `MlDsa87Error` implements `PartialEq` and `Eq` unconditionally across all build configurations.
//! Confining `fips204` key, context, hedged-signing, and verification refusals into owned vendor-free facts keeps `MlDsa87Error` move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`) without vendor error types, so callers downcasting `SignatureError::downcast_member_source::<MlDsa87Error>()` can assert whole-member error equality directly and inspect nested callee sources by reference.
//! Raw secret signing-key bytes and `32`-byte hedged randomness draws never enter any error value, address-derivation and subset-only public-key-recovery variants are excluded so `concrete-signature-ml-dsa-87` implements the cohesive `ISignaturePort` surface whole (`CR-03`), and every `MlDsa87Error` maps into `SignaturePreEffectDisposition` (`ValueRefusal` or `PreEffectFailure`) because `MlDsa87Declaration` in [`crate::declaration`] fixes `SignatureEffectProfile::PureInProcessTransform` with zero irreversible side effects, returning any unconsumed `SingleUseSigningMaterial` from [`signature_port::declaration`] by move on every `Sign` refusal.
//!
//! Requirements:
//! - `CR-03@v2`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants and zero `Default` derives on production types):
//! - Closed identifier domain, narrowed signing-key form identifiers, signing-key descriptor narrowing, error-kind identifier, and boundary text-admission refusal:
//!   - `MlDsa87IdentifierDomain` (`MlDsa87IdentifierDomainAdmissionReturn = Result<MlDsa87IdentifierDomain, MlDsa87IdentifierAdmissionError>`; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; variants `Domain`, `SeedSigningKeyForm`, `ExpandedSigningKeyForm`, `ErrorKind`, `ALL: [Self; 4]` in strictly ascending `Ord` order, `pub const fn name(self) -> &'static str` mapping to `"domain"`, `"seed_signing_key_form"`, `"expanded_signing_key_form"`, `"error_kind"`, `pub fn try_from_name(name: &str) -> MlDsa87IdentifierDomainAdmissionReturn`, `TryFrom<&str>`, and `Display` delegating to `self.name()`) typing unknown-spelling boundary refusals without holding closed-set domain names as text.
//!   - `MlDsa87SeedSigningKeyForm` (`MlDsa87SeedSigningKeyFormAdmissionReturn = Result<MlDsa87SeedSigningKeyForm, MlDsa87IdentifierAdmissionError>`; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; variants `Identity`, `PqAnchor`, `ALL: [Self; 2]` in strictly ascending `Ord` order, `pub const fn name(self) -> &'static str` mapping to `"ml_dsa_87_identity_seed"` and `"ml_dsa_87_pq_anchor_seed"`, `pub fn try_from_name(name: &str) -> MlDsa87SeedSigningKeyFormAdmissionReturn`, `TryFrom<&str>`, `Display`, `pub const fn into_signing_key_form(self) -> MlDsa87SigningKeyForm`, and `pub const fn into_form_descriptor(self) -> SigningKeyFormDescriptor` over [`signature_port::declaration`]).
//!   - `MlDsa87ExpandedSigningKeyForm` (`MlDsa87ExpandedSigningKeyFormAdmissionReturn = Result<MlDsa87ExpandedSigningKeyForm, MlDsa87IdentifierAdmissionError>`; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; variants `Identity`, `PqAnchor`, `ALL: [Self; 2]` in strictly ascending `Ord` order, `pub const fn name(self) -> &'static str` mapping to `"ml_dsa_87_identity_expanded"` and `"ml_dsa_87_pq_anchor_expanded"`, `pub fn try_from_name(name: &str) -> MlDsa87ExpandedSigningKeyFormAdmissionReturn`, `TryFrom<&str>`, `Display`, `pub const fn into_signing_key_form(self) -> MlDsa87SigningKeyForm`, and `pub const fn into_form_descriptor(self) -> SigningKeyFormDescriptor`), narrowing `MlDsa87SigningKeyForm` so `32`-byte seed forms are unrepresentable on expanded `4,896`-byte `FIPS 204` private-key deserialization failures.
//!   - `MlDsa87SigningKeyEncoding` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; variants `Seed(MlDsa87SeedSigningKeyForm)` and `Expanded(MlDsa87ExpandedSigningKeyForm)`) and `MlDsa87SigningKeyDescriptorNarrowing` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; variants `Admitted(MlDsa87SigningKeyEncoding)` and `Disallowed(SigningKeyFormDescriptor)`):
//!     Exposes `pub const fn from_signing_key_form(key_form: MlDsa87SigningKeyForm) -> Self`, `pub const fn into_signing_key_form(self) -> MlDsa87SigningKeyForm`, `pub const fn into_form_descriptor(self) -> SigningKeyFormDescriptor`, `pub const fn expected_key_bytes(self) -> usize` (returning `ML_DSA_87_SEED_SIGNING_KEY_BYTES` `32` for `Seed` and `ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES` `4_896` for `Expanded` from [`crate::declaration`]), and `pub const fn narrow_descriptor(form_descriptor: SigningKeyFormDescriptor) -> MlDsa87SigningKeyDescriptorNarrowing` via one exhaustive consuming `match` over every `SigningKeyFormDescriptor` variant in [`signature_port::declaration`] with zero wildcard arm.
//!   - `MlDsa87ErrorKind` (`MlDsa87ErrorKindAdmissionReturn = Result<MlDsa87ErrorKind, MlDsa87IdentifierAdmissionError>`; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `ALL: [Self; 22]` in strictly ascending `Ord` order across `Entropy`, `IdempotencyPrimitive`, `EntropyDeclaration`, `EntropyAcceptance`, `SignatureDeclaration`, `SignatureAcceptance`, `UnexpectedEntropyDrawForm`, `EntropyDrawByteWidth`, `DisallowedLayerRole`, `DisallowedMessageForm`, `DisallowedSigningKeyForm`, `DisallowedVerifyingKeyForm`, `DisallowedDigitalSignatureForm`, `SigningKeyByteWidth`, `MalformedExpandedSigningKey`, `VerifyingKeyByteWidth`, `MalformedVerifyingKey`, `DomainContextLengthOutOfBounds`, `HedgedSigningRejected`, `SignatureByteWidth`, `CryptographicVerificationFailed`, `KeyCommitmentMismatch`; `pub const fn name(self) -> &'static str`, `pub fn try_from_name(name: &str) -> MlDsa87ErrorKindAdmissionReturn`, `TryFrom<&str>`, and `Display` delegating to `self.name()`).
//!   - `MlDsa87IdentifierAdmissionError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; private `domain: MlDsa87IdentifierDomain` and `unrecognized_name: String`), constructed infallibly via `pub fn new(params: MlDsa87IdentifierAdmissionErrorParams) -> Self` over `MlDsa87IdentifierAdmissionErrorParams { pub domain: MlDsa87IdentifierDomain, pub unrecognized_name: String }` (`Clone`, `Debug`, `PartialEq`, `Eq`) with zero runtime checks, `unwrap`, `expect`, or `panic!`, and exposing `pub const fn domain(&self) -> MlDsa87IdentifierDomain` and `pub fn unrecognized_name(&self) -> &str`.
//! - Closed move-only concrete failure reason sum `MlDsa87ErrorReason` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles, zero raw secret bytes, and zero `fips204` vendor types, exposing `pub const fn kind(&self) -> MlDsa87ErrorKind` and `pub fn pre_effect_disposition(&self) -> SignaturePreEffectDisposition` over [`signature_port::error`]):
//!   - Collaborator, idempotency-primitive, declaration, and acceptance variants preserving callee errors unchanged (`CR-03`):
//!     - `Entropy(EntropyError)` over [`entropy_port::error`] and `IdempotencyPrimitive(IdempotencyPrimitiveError)` over [`boundary_wrappers::idempotency_primitives`] (deterministic `IdempotencyScopeKind::InnerFamilyCall` child-key derivation via `StageIdempotencyKey::derive_child`);
//!     - `EntropyDeclaration(EntropyDeclarationError)` over [`entropy_port::declaration`] (holder `32..=32` `EntropyHandleScope` narrowing in `MlDsa87Declaration::scope_inner_entropy_declaration`, `EntropyRequestProduct::encode`, or `EntropyDrawProduct::decode_receipt`) and `EntropyAcceptance(EntropyCompositionRefusal)` over [`entropy_port::acceptance`] (inner `accept_entropy` form-acceptance refusal);
//!     - `SignatureDeclaration(SignatureDeclarationError)` over [`signature_port::declaration`] (boundary product `decode_receipt`, output product `try_new`, or `SingleUseSigningMaterialCommitError::reason`) and `SignatureAcceptance(SignatureCompositionRefusal)` over [`signature_port::acceptance`] (carrying post-decode `accept_signature_forms` `SignatureKeyProvenance` refusals `CompositeComponentKeyReuseForbidden` and `ProvenanceSignerCommitmentMismatch` unchanged).
//!   - Inner `entropy-port` draw-output validation variants (deriving expected form `ML_DSA_87_INNER_ENTROPY_DRAW_FORM` and expected width `ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES` `32` from [`crate::declaration`] so callers cannot supply contradictory expected bounds):
//!     `UnexpectedEntropyDrawForm { actual_form: EntropyDrawFormDescriptor }` and `EntropyDrawByteWidth { actual_bytes: usize }`.
//!   - `ML-DSA-87` layer and boundary-form admission variants over [`signature_port::declaration`]:
//!     `DisallowedLayerRole { layer_role: SignatureLayerRole }`, `DisallowedMessageForm { message_form: SignatureMessageFormDescriptor }`, `DisallowedSigningKeyForm { key_form: SigningKeyFormDescriptor }`, `DisallowedVerifyingKeyForm { key_form: VerifyingKeyFormDescriptor }`, and `DisallowedDigitalSignatureForm { signature_form: DigitalSignatureFormDescriptor }`.
//!   - Confined `FIPS 204` (`fips204`) and `CT-KEY-COMMIT-V1` (`cSHAKE256-512`) key, commitment, domain-context, hedged-signing, and verification refusal variants (deriving expected key, signature, and context widths from [`crate::declaration`] and [`signature_port::declaration`] without retaining raw secret bytes, raw commitment bytes, signature bytes, or `fips204`/`tiny-keccak` vendor error types):
//!     `SigningKeyByteWidth { key_form: MlDsa87SigningKeyForm, actual_bytes: usize }`, `MalformedExpandedSigningKey { key_form: MlDsa87ExpandedSigningKeyForm }`, `VerifyingKeyByteWidth { actual_bytes: usize }`, `MalformedVerifyingKey`, `DomainContextLengthOutOfBounds { context_policy: SignatureContextPolicy, actual_bytes: usize }`, `HedgedSigningRejected { key_form: MlDsa87SigningKeyForm, context_policy: SignatureContextPolicy, context_bytes: usize }`, `SignatureByteWidth { actual_bytes: usize }`, `CryptographicVerificationFailed { layer_role: SignatureLayerRole, context_policy: SignatureContextPolicy }`, and `KeyCommitmentMismatch { operation: SignatureOperationKind }`.
//! - Uniquely owned thread-safe member error `MlDsa87Error` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; private `reason: MlDsa87ErrorReason`, zero `Arc` or `Rc`, zero raw secret bytes, zero vendor types):
//!   - Constructed infallibly via `pub fn new(params: MlDsa87ErrorParams) -> Self` over `MlDsa87ErrorParams { pub reason: MlDsa87ErrorReason }` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`) with zero runtime checks, `unwrap`, `expect`, or `panic!`.
//!   - Exposes identity, reason, and disposition projections `pub const fn member_identifier(&self) -> SignatureIdentifier`, `pub const fn inner_entropy_identifier(&self) -> EntropyIdentifier`, `pub const fn reason(&self) -> &MlDsa87ErrorReason`, `pub const fn kind(&self) -> MlDsa87ErrorKind`, `pub fn pre_effect_disposition(&self) -> SignaturePreEffectDisposition`, `pub fn disposition(&self) -> SignatureDisposition`, and consuming `pub fn into_reason(self) -> MlDsa87ErrorReason`.
//!   - Exposes callee-error reference accessors `pub const fn entropy_error(&self) -> Option<&EntropyError>`, `pub const fn idempotency_primitive_error(&self) -> Option<&IdempotencyPrimitiveError>`, `pub const fn entropy_declaration_error(&self) -> Option<&EntropyDeclarationError>`, `pub const fn entropy_composition_refusal(&self) -> Option<&EntropyCompositionRefusal>`, `pub const fn signature_declaration_error(&self) -> Option<&SignatureDeclarationError>`, and `pub const fn signature_composition_refusal(&self) -> Option<&SignatureCompositionRefusal>`.
//!   - Exposes [`signature_port::error`] family-error conversions over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], and [`signature_port::declaration`]:
//!     - `pub fn into_sign_signature_error(self, params: MlDsa87SignErrorConversionParams<'_>) -> SignatureError` over move-only `MlDsa87SignErrorConversionParams<'a> { pub declaration: &'a MlDsa87Declaration, pub stage_idempotency_key: Option<StageIdempotencyKey>, pub unconsumed_signing_material: Option<SingleUseSigningMaterial> }` (`!Clone`, `!Copy`, `Debug`), setting `member_identifier: params.declaration.member_identifier()`, forwarding `stage_idempotency_key: params.stage_idempotency_key`, boxing `self` into `OpaqueSignatureMemberError`, and preserving `params.unconsumed_signing_material` by move inside `SignatureErrorClassification::SignPreEffect` (`CR-03`);
//!     - `pub fn into_verify_signature_error(self, params: MlDsa87VerifyErrorConversionParams<'_>) -> SignatureError` over `MlDsa87VerifyErrorConversionParams<'a> { pub declaration: &'a MlDsa87Declaration, pub stage_idempotency_key: Option<StageIdempotencyKey> }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), setting `member_identifier: params.declaration.member_identifier()`, forwarding `stage_idempotency_key: params.stage_idempotency_key`, and boxing `self` into `OpaqueSignatureMemberError` inside `SignatureErrorClassification::Verify` (`CR-03`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders `MlDsa87IdentifierAdmissionErrorParamsOverrides` + `build_ml_dsa_87_identifier_admission_error_params` + `build_ml_dsa_87_identifier_admission_error`, `MlDsa87ErrorParamsOverrides` (`{ pub reason: Option<MlDsa87ErrorReason> }`) + `build_ml_dsa_87_error_params` (defaulting `reason` via `MlDsa87ErrorReason::Entropy(build_entropy_error(Default::default()))` from [`entropy_port::error`]) + `build_ml_dsa_87_error`.
//!   - Handed-borrow conversion builders `MlDsa87SignErrorConversionParamsOverrides` (`{ pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>, pub unconsumed_signing_material: Option<Option<SingleUseSigningMaterial>> }`) + `build_ml_dsa_87_sign_error_conversion_params` and `MlDsa87VerifyErrorConversionParamsOverrides` (`{ pub stage_idempotency_key: Option<Option<StageIdempotencyKey>> }`) + `build_ml_dsa_87_verify_error_conversion_params` taking leading `declaration: &'a MlDsa87Declaration` from [`crate::declaration`] (defaulting `stage_idempotency_key` via `Some(build_stage_idempotency_key(Default::default()))` from [`boundary_wrappers::idempotency_primitives`]).
//!
//! Branches (`MlDsa87IdentifierDomain::name`, `MlDsa87SeedSigningKeyForm::name`, `MlDsa87ExpandedSigningKeyForm::name`, `MlDsa87ErrorKind::name`, and `std::fmt::Display::fmt` across those four closed identifier types):
//! - `BRANCH-ERROR-IDENTIFIER-SPELLING-AND-DISPLAY@v2`: Condition: `name(self)` or `std::fmt::Display::fmt(&self, f)` is evaluated on any closed variant of `MlDsa87IdentifierDomain`, `MlDsa87SeedSigningKeyForm`, `MlDsa87ExpandedSigningKeyForm`, or `MlDsa87ErrorKind` (including `MlDsa87ErrorKind::KeyCommitmentMismatch` -> `"key_commitment_mismatch"`).
//!   Decision: exhaustive `match` with zero wildcard arm maps each closed variant to its distinct static lowercase snake-case `&'static str` spelling, and `Display::fmt` writes `self.name()` directly without formatting `Debug` text.
//!   Dependency: `<Identifier>::name` and `std::fmt::Formatter::write_str`.
//!   Outcome: `name(self)` returns the variant's distinct `&'static str` spelling, and `Display::fmt` writes that exact spelling and returns `std::fmt::Result`.
//!
//! Branches (`MlDsa87IdentifierDomain::try_from_name`, `MlDsa87SeedSigningKeyForm::try_from_name`, `MlDsa87ExpandedSigningKeyForm::try_from_name`, `MlDsa87ErrorKind::try_from_name`, and `TryFrom<&str>` across those four closed identifier types):
//! - `BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME@v2`: Condition: boundary `name` (also delegated by `TryFrom<&str>`) equals the canonical `name()` spelling of one variant in the target identifier's `ALL` slice (including `"key_commitment_mismatch"` in `MlDsa87ErrorKind::ALL` of length `22`).
//!   Decision: total spelling scan across `ALL` locates the unique closed variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no variant's `name()` spelling in the target identifier's `ALL` slice (empty text, non-canonical casing, surrounding whitespace, or unrecognized identifier text).
//!   Decision: boundary admission fails closed without fallback defaults and constructs `MlDsa87IdentifierAdmissionError::new(MlDsa87IdentifierAdmissionErrorParams { domain, unrecognized_name: name.to_owned() })` under the target identifier's `MlDsa87IdentifierDomain`.
//!   Dependency: `<Identifier>::name` and `MlDsa87IdentifierAdmissionError::new`.
//!   Outcome: returns `Err(MlDsa87IdentifierAdmissionError)` carrying the target `MlDsa87IdentifierDomain` and `name.to_owned()`.
//!
//! Branches (`MlDsa87IdentifierAdmissionError::new`, `MlDsa87IdentifierAdmissionError::domain`, `MlDsa87IdentifierAdmissionError::unrecognized_name`, `MlDsa87IdentifierAdmissionError::fmt`, `MlDsa87IdentifierAdmissionError::source`):
//! - `BRANCH-IDENTIFIER-ADMISSION-ERROR-CONSTRUCT-AND-INSPECT`: Condition: `MlDsa87IdentifierAdmissionError::new(params)` is evaluated over `MlDsa87IdentifierAdmissionErrorParams { domain, unrecognized_name }`, or `domain(&self)`, `unrecognized_name(&self)`, `std::fmt::Display::fmt(&self, f)`, or `std::error::Error::source(&self)` is evaluated on `MlDsa87IdentifierAdmissionError`.
//!   Decision: `new` seals `params.domain` and `params.unrecognized_name` into private fields with zero runtime checks, `unwrap`, `expect`, or `panic!`; `domain` and `unrecognized_name` project the stored values; `Display::fmt` formats `self.domain.name()` and `self.unrecognized_name` without `Debug` formatting; and `Error::source` reports no lower error source.
//!   Dependency: `MlDsa87IdentifierDomain::name` and `std::fmt::Formatter::write_fmt`.
//!   Outcome: `new` returns `MlDsa87IdentifierAdmissionError`, `domain` returns `MlDsa87IdentifierDomain`, `unrecognized_name` borrows `&str`, `Display::fmt` writes the secret-free boundary refusal diagnostic and returns `std::fmt::Result`, and `Error::source` returns `None`.
//!
//! Branches (`MlDsa87SeedSigningKeyForm::into_signing_key_form`, `MlDsa87SeedSigningKeyForm::into_form_descriptor`, `MlDsa87ExpandedSigningKeyForm::into_signing_key_form`, `MlDsa87ExpandedSigningKeyForm::into_form_descriptor`, `MlDsa87SigningKeyEncoding::from_signing_key_form`, `MlDsa87SigningKeyEncoding::into_signing_key_form`, `MlDsa87SigningKeyEncoding::into_form_descriptor`, `MlDsa87SigningKeyEncoding::expected_key_bytes`, `MlDsa87SigningKeyEncoding::narrow_descriptor`):
//! - `BRANCH-SIGNING-KEY-ENCODING-SEED-NARROW-AND-PROJECT`: Condition: `MlDsa87SigningKeyEncoding::from_signing_key_form` is evaluated on `MlDsa87SigningKeyForm::IdentitySeed` or `MlDsa87SigningKeyForm::PqAnchorSeed`, `MlDsa87SigningKeyEncoding::narrow_descriptor` is evaluated on `SigningKeyFormDescriptor::MlDsa87IdentitySeed` or `SigningKeyFormDescriptor::MlDsa87PqAnchorSeed`, or `into_signing_key_form`, `into_form_descriptor`, or `expected_key_bytes` is evaluated on a `Seed` form.
//!   Decision: exhaustive `match` with zero wildcard arm classifies `32`-byte `FIPS 204` seed signing-key forms into `MlDsa87SigningKeyEncoding::Seed(MlDsa87SeedSigningKeyForm::{Identity, PqAnchor})`, projects `ML_DSA_87_SEED_SIGNING_KEY_BYTES` (`32`) from [`crate::declaration`], and widens back to `MlDsa87SigningKeyForm` and `SigningKeyFormDescriptor` (`CR-03`).
//!   Dependency: `MlDsa87SigningKeyForm::into_form_descriptor`.
//!   Outcome: `from_signing_key_form` returns `MlDsa87SigningKeyEncoding::Seed(...)`, `narrow_descriptor` returns `MlDsa87SigningKeyDescriptorNarrowing::Admitted(MlDsa87SigningKeyEncoding::Seed(...))`, `expected_key_bytes` returns `32`, and `into_signing_key_form` and `into_form_descriptor` return the matching `ML-DSA-87` seed key form.
//! - `BRANCH-SIGNING-KEY-ENCODING-EXPANDED-NARROW-AND-PROJECT`: Condition: `MlDsa87SigningKeyEncoding::from_signing_key_form` is evaluated on `MlDsa87SigningKeyForm::IdentityExpanded` or `MlDsa87SigningKeyForm::PqAnchorExpanded`, `MlDsa87SigningKeyEncoding::narrow_descriptor` is evaluated on `SigningKeyFormDescriptor::MlDsa87IdentityExpanded` or `SigningKeyFormDescriptor::MlDsa87PqAnchorExpanded`, or `into_signing_key_form`, `into_form_descriptor`, or `expected_key_bytes` is evaluated on an `Expanded` form.
//!   Decision: exhaustive `match` with zero wildcard arm classifies `4,896`-byte `FIPS 204` expanded signing-key forms into `MlDsa87SigningKeyEncoding::Expanded(MlDsa87ExpandedSigningKeyForm::{Identity, PqAnchor})`, projects `ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES` (`4_896`) from [`crate::declaration`], and widens back to `MlDsa87SigningKeyForm` and `SigningKeyFormDescriptor` (`CR-03`).
//!   Dependency: `MlDsa87SigningKeyForm::into_form_descriptor`.
//!   Outcome: `from_signing_key_form` returns `MlDsa87SigningKeyEncoding::Expanded(...)`, `narrow_descriptor` returns `MlDsa87SigningKeyDescriptorNarrowing::Admitted(MlDsa87SigningKeyEncoding::Expanded(...))`, `expected_key_bytes` returns `4_896`, and `into_signing_key_form` and `into_form_descriptor` return the matching `ML-DSA-87` expanded key form.
//! - `BRANCH-SIGNING-KEY-DESCRIPTOR-DISALLOWED-FOREIGN-SCHEME`: Condition: `MlDsa87SigningKeyEncoding::narrow_descriptor(form_descriptor)` is evaluated on any of the ten non-`ML-DSA-87` `SigningKeyFormDescriptor` variants (`MlDsa65IdentitySeed`, `MlDsa65IdentityExpanded`, `CompositeMlDsa87P384Seed`, `CompositeMlDsa87P384Expanded`, `CompositeMlDsa65P384Seed`, `CompositeMlDsa65P384Expanded`, `Ed25519IdentitySeed`, `Secp256k1IdentityScalar`, `EcdsaP256IdentityScalar`, `EcdsaP384IdentityScalar`).
//!   Decision: exhaustive `match` naming every non-`ML-DSA-87` variant explicitly with zero wildcard arm refuses foreign-scheme signing-key forms without altering `form_descriptor` (`CR-03`).
//!   Dependency: none.
//!   Outcome: returns `MlDsa87SigningKeyDescriptorNarrowing::Disallowed(form_descriptor)`.
//!
//! Branches (`MlDsa87Error::new`, `MlDsa87Error::member_identifier`, `MlDsa87Error::inner_entropy_identifier`, `MlDsa87Error::reason`, `MlDsa87Error::kind`, `MlDsa87ErrorReason::kind`, `MlDsa87Error::into_reason`):
//! - `BRANCH-ERROR-CONSTRUCT-KIND-AND-REASON-PROJECTIONS@v2`: Condition: `MlDsa87Error::new(params)` is evaluated over `MlDsa87ErrorParams { reason }` for any of the twenty-two closed `MlDsa87ErrorReason` variants (including `KeyCommitmentMismatch { operation }`), or `member_identifier(&self)`, `inner_entropy_identifier(&self)`, `reason(&self)`, `kind(&self)`, `MlDsa87ErrorReason::kind(&self)`, or `into_reason(self)` is evaluated.
//!   Decision: `new` moves `params.reason` into private `MlDsa87Error` custody with zero runtime checks, `unwrap`, `expect`, or `panic!` and zero `Arc` or `Rc` sharing; `member_identifier` and `inner_entropy_identifier` return `SignatureIdentifier::MlDsa87` and `ML_DSA_87_INNER_ENTROPY_IDENTIFIER` (`EntropyIdentifier::Os` from [`crate::declaration`]); `MlDsa87ErrorReason::kind` and `MlDsa87Error::kind` map each `MlDsa87ErrorReason` variant via exhaustive `match` to its matching `MlDsa87ErrorKind` without touching any inner error; `reason` borrows `&MlDsa87ErrorReason`; and `into_reason` moves out `MlDsa87ErrorReason` (`CR-03`).
//!   Dependency: `MlDsa87ErrorReason::kind`.
//!   Outcome: `new` returns `MlDsa87Error`, `member_identifier` returns `SignatureIdentifier::MlDsa87`, `inner_entropy_identifier` returns `EntropyIdentifier::Os`, `kind` returns the matching `MlDsa87ErrorKind`, `reason` borrows `&MlDsa87ErrorReason`, and `into_reason` moves `MlDsa87ErrorReason`.
//!
//! Branches (`MlDsa87Error::entropy_error`, `MlDsa87Error::idempotency_primitive_error`, `MlDsa87Error::entropy_declaration_error`, `MlDsa87Error::entropy_composition_refusal`, `MlDsa87Error::signature_declaration_error`, `MlDsa87Error::signature_composition_refusal`, `MlDsa87Error::source` for `std::error::Error`):
//! - `BRANCH-ERROR-PRESERVE-INNER-ENTROPY-ERROR`: Condition: `self` holds `MlDsa87ErrorReason::Entropy(inner)` and `entropy_error(&self)`, `idempotency_primitive_error(&self)`, `entropy_declaration_error(&self)`, `entropy_composition_refusal(&self)`, `signature_declaration_error(&self)`, `signature_composition_refusal(&self)`, or `std::error::Error::source(&self)` is evaluated.
//!   Decision: borrows `inner` intact without altering its `EntropyDisposition`, cause arm, or nested opaque member source (`CR-03`), returning `Some(inner)` from `entropy_error` and `Error::source` via implicit unsized coercion (`&(dyn std::error::Error + 'static)`, zero `as` casts) and `None` from the other five callee-error accessors.
//!   Dependency: none.
//!   Outcome: `entropy_error` returns `Some(&EntropyError)`, `Error::source` returns `Some(&(dyn std::error::Error + 'static))`, and `idempotency_primitive_error`, `entropy_declaration_error`, `entropy_composition_refusal`, `signature_declaration_error`, and `signature_composition_refusal` return `None`.
//! - `BRANCH-ERROR-PRESERVE-IDEMPOTENCY-PRIMITIVE-ERROR`: Condition: `self` holds `MlDsa87ErrorReason::IdempotencyPrimitive(inner)` and `entropy_error(&self)`, `idempotency_primitive_error(&self)`, `entropy_declaration_error(&self)`, `entropy_composition_refusal(&self)`, `signature_declaration_error(&self)`, `signature_composition_refusal(&self)`, or `std::error::Error::source(&self)` is evaluated.
//!   Decision: borrows `inner` intact from [`boundary_wrappers::idempotency_primitives`] (`CR-03`), returning `Some(inner)` from `idempotency_primitive_error` and `Error::source` via implicit unsized coercion (zero `as` casts) and `None` from the other five callee-error accessors.
//!   Dependency: none.
//!   Outcome: `idempotency_primitive_error` returns `Some(&IdempotencyPrimitiveError)`, `Error::source` returns `Some(&(dyn std::error::Error + 'static))`, and `entropy_error`, `entropy_declaration_error`, `entropy_composition_refusal`, `signature_declaration_error`, and `signature_composition_refusal` return `None`.
//! - `BRANCH-ERROR-PRESERVE-INNER-ENTROPY-DECLARATION-ERROR`: Condition: `self` holds `MlDsa87ErrorReason::EntropyDeclaration(inner)` and `entropy_error(&self)`, `idempotency_primitive_error(&self)`, `entropy_declaration_error(&self)`, `entropy_composition_refusal(&self)`, `signature_declaration_error(&self)`, `signature_composition_refusal(&self)`, or `std::error::Error::source(&self)` is evaluated.
//!   Decision: borrows `inner` intact from [`entropy_port::declaration`] (`CR-03`), returning `Some(inner)` from `entropy_declaration_error` and `Error::source` via implicit unsized coercion (zero `as` casts) and `None` from the other five callee-error accessors.
//!   Dependency: none.
//!   Outcome: `entropy_declaration_error` returns `Some(&EntropyDeclarationError)`, `Error::source` returns `Some(&(dyn std::error::Error + 'static))`, and `entropy_error`, `idempotency_primitive_error`, `entropy_composition_refusal`, `signature_declaration_error`, and `signature_composition_refusal` return `None`.
//! - `BRANCH-ERROR-PRESERVE-INNER-ENTROPY-ACCEPTANCE-REFUSAL`: Condition: `self` holds `MlDsa87ErrorReason::EntropyAcceptance(inner)` and `entropy_error(&self)`, `idempotency_primitive_error(&self)`, `entropy_declaration_error(&self)`, `entropy_composition_refusal(&self)`, `signature_declaration_error(&self)`, `signature_composition_refusal(&self)`, or `std::error::Error::source(&self)` is evaluated.
//!   Decision: borrows `inner` intact from [`entropy_port::acceptance`] (`CR-03`), returning `Some(inner)` from `entropy_composition_refusal` and `Error::source` via implicit unsized coercion (zero `as` casts) and `None` from the other five callee-error accessors.
//!   Dependency: none.
//!   Outcome: `entropy_composition_refusal` returns `Some(&EntropyCompositionRefusal)`, `Error::source` returns `Some(&(dyn std::error::Error + 'static))`, and `entropy_error`, `idempotency_primitive_error`, `entropy_declaration_error`, `signature_declaration_error`, and `signature_composition_refusal` return `None`.
//! - `BRANCH-ERROR-PRESERVE-SIGNATURE-DECLARATION-ERROR`: Condition: `self` holds `MlDsa87ErrorReason::SignatureDeclaration(inner)` and `entropy_error(&self)`, `idempotency_primitive_error(&self)`, `entropy_declaration_error(&self)`, `entropy_composition_refusal(&self)`, `signature_declaration_error(&self)`, `signature_composition_refusal(&self)`, or `std::error::Error::source(&self)` is evaluated.
//!   Decision: borrows `inner` intact from [`signature_port::declaration`] (`CR-03`), returning `Some(inner)` from `signature_declaration_error` and `Error::source` via implicit unsized coercion (zero `as` casts) and `None` from the other five callee-error accessors.
//!   Dependency: none.
//!   Outcome: `signature_declaration_error` returns `Some(&SignatureDeclarationError)`, `Error::source` returns `Some(&(dyn std::error::Error + 'static))`, and `entropy_error`, `idempotency_primitive_error`, `entropy_declaration_error`, `entropy_composition_refusal`, and `signature_composition_refusal` return `None`.
//! - `BRANCH-ERROR-PRESERVE-SIGNATURE-ACCEPTANCE-REFUSAL`: Condition: `self` holds `MlDsa87ErrorReason::SignatureAcceptance(inner)` and `entropy_error(&self)`, `idempotency_primitive_error(&self)`, `entropy_declaration_error(&self)`, `entropy_composition_refusal(&self)`, `signature_declaration_error(&self)`, `signature_composition_refusal(&self)`, or `std::error::Error::source(&self)` is evaluated.
//!   Decision: borrows `inner` intact from [`signature_port::acceptance`] (carrying post-decode `accept_signature_forms` `SignatureKeyProvenance` refusals `CompositeComponentKeyReuseForbidden` and `ProvenanceSignerCommitmentMismatch` unchanged, `CR-03`), returning `Some(inner)` from `signature_composition_refusal` and `Error::source` via implicit unsized coercion (zero `as` casts) and `None` from the other five callee-error accessors.
//!   Dependency: none.
//!   Outcome: `signature_composition_refusal` returns `Some(&SignatureCompositionRefusal)`, `Error::source` returns `Some(&(dyn std::error::Error + 'static))`, and `entropy_error`, `idempotency_primitive_error`, `entropy_declaration_error`, `entropy_composition_refusal`, and `signature_declaration_error` return `None`.
//! - `BRANCH-ERROR-CONFINED-LOCAL-REFUSAL-NO-SOURCE@v2`: Condition: `self` holds any of the sixteen concrete-originated `MlDsa87ErrorReason` variants (`UnexpectedEntropyDrawForm`, `EntropyDrawByteWidth`, `DisallowedLayerRole`, `DisallowedMessageForm`, `DisallowedSigningKeyForm`, `DisallowedVerifyingKeyForm`, `DisallowedDigitalSignatureForm`, `SigningKeyByteWidth`, `MalformedExpandedSigningKey`, `VerifyingKeyByteWidth`, `MalformedVerifyingKey`, `DomainContextLengthOutOfBounds`, `HedgedSigningRejected`, `SignatureByteWidth`, `CryptographicVerificationFailed`, or `KeyCommitmentMismatch`).
//!   Decision: confines `fips204`, `CT-KEY-COMMIT-V1` `tiny-keccak`, and concrete validation refusals locally with zero vendor error source and zero delegated `std::error::Error::source` (`CR-03@v2`).
//!   Dependency: none.
//!   Outcome: `entropy_error`, `idempotency_primitive_error`, `entropy_declaration_error`, `entropy_composition_refusal`, `signature_declaration_error`, `signature_composition_refusal`, and `Error::source` all return `None`.
//!
//! Branches (`MlDsa87ErrorReason::pre_effect_disposition`, `MlDsa87Error::pre_effect_disposition`, `MlDsa87Error::disposition`):
//! - `BRANCH-DISPOSITION-INNER-ENTROPY-VALUE-REFUSAL`: Condition: `self` holds `MlDsa87ErrorReason::Entropy(inner)` where `inner.disposition() == EntropyDisposition::ValueRefusal`.
//!   Decision: exhaustive `match` on `EntropyDisposition` preserves `ValueRefusal` across the inner `entropy-port` boundary, and `MlDsa87Error::disposition` widens via `SignaturePreEffectDisposition::into_disposition` (`CR-03`).
//!   Dependency: `EntropyError::disposition` and `SignaturePreEffectDisposition::into_disposition`.
//!   Outcome: `pre_effect_disposition` returns `SignaturePreEffectDisposition::ValueRefusal` and `disposition` returns `SignatureDisposition::ValueRefusal`.
//! - `BRANCH-DISPOSITION-COLLABORATOR-PRE-EFFECT-FAILURE`: Condition: `self` holds `MlDsa87ErrorReason::Entropy(inner)` where `inner.disposition()` is `EntropyDisposition::PreEffectFailure`, `EntropyDisposition::SettledPostEffectFailure`, or `EntropyDisposition::AmbiguousInFlightFailure`, or `self` holds `MlDsa87ErrorReason::IdempotencyPrimitive(_)`, `MlDsa87ErrorReason::EntropyDeclaration(_)`, `MlDsa87ErrorReason::EntropyAcceptance(_)`, `MlDsa87ErrorReason::UnexpectedEntropyDrawForm { .. }`, or `MlDsa87ErrorReason::EntropyDrawByteWidth { .. }`.
//!   Decision: exhaustive `match` classifies inner `entropy-port` collaborator infrastructure, child stage-idempotency-key derivation, handle-scope, inner entropy acceptance, request-encoding, and draw-receipt failures occurring ahead of `FIPS 204` signature emission under `SignatureEffectProfile::PureInProcessTransform` as `SignaturePreEffectDisposition::PreEffectFailure`, preserving single-use signing-material recovery (`CR-03`).
//!   Dependency: `EntropyError::disposition` and `SignaturePreEffectDisposition::into_disposition`.
//!   Outcome: `pre_effect_disposition` returns `SignaturePreEffectDisposition::PreEffectFailure` and `disposition` returns `SignatureDisposition::PreEffectFailure`.
//! - `BRANCH-DISPOSITION-SIGNATURE-AND-FIPS204-VALUE-REFUSAL@v2`: Condition: `self` holds `MlDsa87ErrorReason::SignatureDeclaration(_)`, `MlDsa87ErrorReason::SignatureAcceptance(_)`, `DisallowedLayerRole`, `DisallowedMessageForm`, `DisallowedSigningKeyForm`, `DisallowedVerifyingKeyForm`, `DisallowedDigitalSignatureForm`, `SigningKeyByteWidth`, `MalformedExpandedSigningKey`, `VerifyingKeyByteWidth`, `MalformedVerifyingKey`, `DomainContextLengthOutOfBounds`, `HedgedSigningRejected`, `SignatureByteWidth`, `CryptographicVerificationFailed`, or `KeyCommitmentMismatch`.
//!   Decision: exhaustive `match` classifies signature boundary-product, post-decode `accept_signature_forms` provenance and component-key-isolation, layer/form-admission, key/context/signature-width, `CT-KEY-COMMIT-V1` key-commitment mismatch, and confined `fips204` deserialization, hedged-signing, and verification refusals as `SignaturePreEffectDisposition::ValueRefusal` (`CR-03@v2`).
//!   Dependency: `SignaturePreEffectDisposition::into_disposition`.
//!   Outcome: `pre_effect_disposition` returns `SignaturePreEffectDisposition::ValueRefusal` and `disposition` returns `SignatureDisposition::ValueRefusal`.
//!
//! Branches (`MlDsa87Error::into_sign_signature_error`, `MlDsa87Error::into_verify_signature_error`):
//! - `BRANCH-INTO-SIGN-SIGNATURE-ERROR-WITH-SINGLE-USE-RECOVERY`: Condition: `into_sign_signature_error(self, params)` is evaluated over `MlDsa87SignErrorConversionParams { declaration, stage_idempotency_key, unconsumed_signing_material }` (with `Option<StageIdempotencyKey>` and `Option<SingleUseSigningMaterial>`).
//!   Decision: computes `disposition = self.pre_effect_disposition()` and `member_identifier = params.declaration.member_identifier()`, boxes `self` unchanged into `SignatureRecoverableSignCause::MemberSource(Box::new(self))` without `Arc` or `Rc`, and constructs `SignatureError::new(SignatureErrorParams { member_identifier, stage_idempotency_key: params.stage_idempotency_key, classification: SignatureErrorClassification::SignPreEffect { disposition, cause, unconsumed_signing_material: params.unconsumed_signing_material } })` with zero runtime checks (`CR-03`).
//!   Dependency: `MlDsa87Error::pre_effect_disposition`, `MlDsa87Declaration::member_identifier`, `Box::new`, and `SignatureError::new`.
//!   Outcome: returns `SignatureError` with `member_identifier() == SignatureIdentifier::MlDsa87`, `operation() == SignatureOperationKind::Sign`, `disposition() == disposition.into_disposition()`, `stage_idempotency_key() == params.stage_idempotency_key.as_ref()`, `downcast_member_source::<MlDsa87Error>()` recovering `Some(&MlDsa87Error)` (with any inner collaborator, idempotency-primitive, declaration, or acceptance error intact), and `params.unconsumed_signing_material` preserved by move.
//! - `BRANCH-INTO-VERIFY-SIGNATURE-ERROR`: Condition: `into_verify_signature_error(self, params)` is evaluated over `MlDsa87VerifyErrorConversionParams { declaration, stage_idempotency_key }` (with `Option<StageIdempotencyKey>`).
//!   Decision: computes `disposition = self.disposition()` and `member_identifier = params.declaration.member_identifier()`, boxes `self` unchanged into `SignatureVerifyCause::MemberSource(Box::new(self))` without `Arc` or `Rc`, and constructs `SignatureError::new(SignatureErrorParams { member_identifier, stage_idempotency_key: params.stage_idempotency_key, classification: SignatureErrorClassification::Verify { disposition, cause } })` with zero runtime checks (`CR-03`).
//!   Dependency: `MlDsa87Error::disposition`, `MlDsa87Declaration::member_identifier`, `Box::new`, and `SignatureError::new`.
//!   Outcome: returns `SignatureError` with `member_identifier() == SignatureIdentifier::MlDsa87`, `operation() == SignatureOperationKind::Verify`, `disposition() == disposition`, `stage_idempotency_key() == params.stage_idempotency_key.as_ref()`, `has_unconsumed_signing_material() == false`, and `downcast_member_source::<MlDsa87Error>()` recovering `Some(&MlDsa87Error)`.
//!
//! Branches (`MlDsa87Error::fmt` for `std::fmt::Display` and `std::fmt::Debug`, `MlDsa87Error::eq` for `PartialEq`):
//! - `BRANCH-ERROR-DISPLAY-AND-DEBUG-SECRET-AND-VENDOR-FREE@v2`: Condition: `MlDsa87Error` (or `MlDsa87ErrorReason` or `MlDsa87ErrorParams`) is formatted via `std::fmt::Display` or `std::fmt::Debug` across any of the twenty-two `MlDsa87ErrorReason` variants (including `KeyCommitmentMismatch { operation }`).
//!   Decision: exhaustive `match` renders `SignatureIdentifier::MlDsa87.name()`, `self.kind().name()`, identifier `.name()` spellings (`SignatureOperationKind::name`, `MlDsa87SigningKeyForm::name`, `MlDsa87ExpandedSigningKeyForm::name`, `SignatureLayerRole::name`, `SignatureContextPolicy::name`, `SigningKeyFormDescriptor::name`, `VerifyingKeyFormDescriptor::name`, `SignatureMessageFormDescriptor::name`, `DigitalSignatureFormDescriptor::name`, `EntropyIdentifier::name`), `EntropyDrawFormDescriptor::fmt`, declared expected widths from [`crate::declaration`] (`32`, `4_896`, `2_592`, `4_627`, and `context_policy.context_byte_bounds()`), or inner callee `Display` text, never using `Debug` text as an identifier spelling and never emitting raw secret bytes, raw commitment bytes, or `fips204`/`tiny-keccak` vendor names (`CR-03@v2`).
//!   Dependency: `SignatureIdentifier::name`, `SignatureOperationKind::name`, `MlDsa87ErrorKind::name`, `MlDsa87SigningKeyForm::name`, `MlDsa87ExpandedSigningKeyForm::name`, `SignatureLayerRole::name`, `SignatureContextPolicy::name`, `SignatureContextPolicy::context_byte_bounds`, `SigningKeyFormDescriptor::name`, `SigningKeyFormDescriptor::key_byte_length`, `VerifyingKeyFormDescriptor::name`, `SignatureMessageFormDescriptor::name`, `DigitalSignatureFormDescriptor::name`, `EntropyIdentifier::name`, `EntropyDrawFormDescriptor::fmt`, `EntropyError::fmt`, `IdempotencyPrimitiveError::fmt`, `EntropyDeclarationError::fmt`, `EntropyCompositionRefusal::fmt`, `SignatureDeclarationError::fmt`, `SignatureCompositionRefusal::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free, vendor-free diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-STRUCTURAL-EQUALITY@v2`: Condition: two `MlDsa87Error` values (or two `MlDsa87ErrorReason` or `MlDsa87ErrorParams` values) are compared via `PartialEq::eq` across all twenty-two variants.
//!   Decision: derived `PartialEq` compares the active `MlDsa87ErrorReason` variant and all owned fields structurally across all build configurations, delegating `Entropy(a) == Entropy(b)` to `EntropyError::eq` (comparing `EntropyDisposition`, cause arm, and `EntropyRefusalDetail` while stopping at `EntropyError`'s own opaque member-source boundary), `IdempotencyPrimitive(a) == IdempotencyPrimitive(b)` to `IdempotencyPrimitiveError::eq`, `EntropyDeclaration(a) == EntropyDeclaration(b)` to `EntropyDeclarationError::eq`, `EntropyAcceptance(a) == EntropyAcceptance(b)` to `EntropyCompositionRefusal::eq`, `SignatureDeclaration(a) == SignatureDeclaration(b)` to `SignatureDeclarationError::eq`, and `SignatureAcceptance(a) == SignatureAcceptance(b)` to `SignatureCompositionRefusal::eq`.
//!   Dependency: `EntropyError::eq`, `IdempotencyPrimitiveError::eq`, `EntropyDeclarationError::eq`, `EntropyCompositionRefusal::eq`, `SignatureDeclarationError::eq`, and `SignatureCompositionRefusal::eq`.
//!   Outcome: returns `true` when variants and compared fields match and `false` when variants or compared fields differ.
//!
//! Branches (canonical closed-set and value ordering across `MlDsa87IdentifierDomain`, `MlDsa87SeedSigningKeyForm`, `MlDsa87ExpandedSigningKeyForm`, `MlDsa87SigningKeyEncoding`, `MlDsa87SigningKeyDescriptorNarrowing`, and `MlDsa87ErrorKind`):
//! - `BRANCH-CLOSED-SET-AND-NARROWING-ORDER@v2`: Condition: members of `MlDsa87IdentifierDomain`, `MlDsa87SeedSigningKeyForm`, `MlDsa87ExpandedSigningKeyForm`, `MlDsa87SigningKeyEncoding`, `MlDsa87SigningKeyDescriptorNarrowing`, or `MlDsa87ErrorKind` (`ALL` length `22`) are compared via `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every parameterless closed set strictly in ascending declaration order matching its `ALL` slice and orders parameterized `MlDsa87SigningKeyEncoding` and `MlDsa87SigningKeyDescriptorNarrowing` values by variant in declared order and then by payload in declared order.
//!   Dependency: none.
//!   Outcome: `ALL` is strictly ascending under `Ord`, collecting reversed `ALL` into `BTreeSet` reproduces `ALL`, and parameterized variants order deterministically by variant and inner identifier.

mod formatting;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod projections;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_conversions_and_fmt;
#[cfg(test)]
mod test_dispositions;
#[cfg(test)]
mod test_equality;
#[cfg(test)]
mod test_error_custody;
#[cfg(test)]
mod test_projections;
#[cfg(test)]
mod test_signature_error_conversions;

use entropy_port::declaration::EntropyIdentifier;
use entropy_port::error::EntropyDisposition;
use signature_port::declaration::SignatureIdentifier;
use signature_port::error::{
    SignatureDisposition, SignatureError, SignatureErrorClassification, SignatureErrorParams,
    SignaturePreEffectDisposition, SignatureRecoverableSignCause, SignatureVerifyCause,
};

use crate::declaration::ML_DSA_87_INNER_ENTROPY_IDENTIFIER;

pub use self::interface::{
    MlDsa87Error, MlDsa87ErrorKind, MlDsa87ErrorKindAdmissionReturn, MlDsa87ErrorParams,
    MlDsa87ErrorReason, MlDsa87ExpandedSigningKeyForm,
    MlDsa87ExpandedSigningKeyFormAdmissionReturn, MlDsa87IdentifierAdmissionError,
    MlDsa87IdentifierAdmissionErrorParams, MlDsa87IdentifierDomain,
    MlDsa87IdentifierDomainAdmissionReturn, MlDsa87SeedSigningKeyForm,
    MlDsa87SeedSigningKeyFormAdmissionReturn, MlDsa87SignErrorConversionParams,
    MlDsa87SigningKeyDescriptorNarrowing, MlDsa87SigningKeyEncoding,
    MlDsa87VerifyErrorConversionParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    MlDsa87ErrorParamsOverrides, MlDsa87IdentifierAdmissionErrorParamsOverrides,
    MlDsa87SignErrorConversionParamsOverrides, MlDsa87VerifyErrorConversionParamsOverrides,
    build_ml_dsa_87_error, build_ml_dsa_87_error_params,
    build_ml_dsa_87_identifier_admission_error, build_ml_dsa_87_identifier_admission_error_params,
    build_ml_dsa_87_sign_error_conversion_params, build_ml_dsa_87_verify_error_conversion_params,
};

impl MlDsa87ErrorReason {
    /// Projects the closed [`MlDsa87ErrorKind`] corresponding to this failure reason without touching any inner error.
    #[must_use]
    pub const fn kind(&self) -> MlDsa87ErrorKind {
        match self {
            Self::Entropy(_) => MlDsa87ErrorKind::Entropy,
            Self::IdempotencyPrimitive(_) => MlDsa87ErrorKind::IdempotencyPrimitive,
            Self::EntropyDeclaration(_) => MlDsa87ErrorKind::EntropyDeclaration,
            Self::EntropyAcceptance(_) => MlDsa87ErrorKind::EntropyAcceptance,
            Self::SignatureDeclaration(_) => MlDsa87ErrorKind::SignatureDeclaration,
            Self::SignatureAcceptance(_) => MlDsa87ErrorKind::SignatureAcceptance,
            Self::UnexpectedEntropyDrawForm { .. } => MlDsa87ErrorKind::UnexpectedEntropyDrawForm,
            Self::EntropyDrawByteWidth { .. } => MlDsa87ErrorKind::EntropyDrawByteWidth,
            Self::DisallowedLayerRole { .. } => MlDsa87ErrorKind::DisallowedLayerRole,
            Self::DisallowedMessageForm { .. } => MlDsa87ErrorKind::DisallowedMessageForm,
            Self::DisallowedSigningKeyForm { .. } => MlDsa87ErrorKind::DisallowedSigningKeyForm,
            Self::DisallowedVerifyingKeyForm { .. } => MlDsa87ErrorKind::DisallowedVerifyingKeyForm,
            Self::DisallowedDigitalSignatureForm { .. } => {
                MlDsa87ErrorKind::DisallowedDigitalSignatureForm
            }
            Self::SigningKeyByteWidth { .. } => MlDsa87ErrorKind::SigningKeyByteWidth,
            Self::MalformedExpandedSigningKey { .. } => {
                MlDsa87ErrorKind::MalformedExpandedSigningKey
            }
            Self::VerifyingKeyByteWidth { .. } => MlDsa87ErrorKind::VerifyingKeyByteWidth,
            Self::MalformedVerifyingKey => MlDsa87ErrorKind::MalformedVerifyingKey,
            Self::DomainContextLengthOutOfBounds { .. } => {
                MlDsa87ErrorKind::DomainContextLengthOutOfBounds
            }
            Self::HedgedSigningRejected { .. } => MlDsa87ErrorKind::HedgedSigningRejected,
            Self::SignatureByteWidth { .. } => MlDsa87ErrorKind::SignatureByteWidth,
            Self::CryptographicVerificationFailed { .. } => {
                MlDsa87ErrorKind::CryptographicVerificationFailed
            }
            Self::KeyCommitmentMismatch { .. } => MlDsa87ErrorKind::KeyCommitmentMismatch,
        }
    }

    /// Maps `self` into its [`SignaturePreEffectDisposition`] (`ValueRefusal` or `PreEffectFailure`) under `SignatureEffectProfile::PureInProcessTransform` (`CR-03@v2`).
    #[must_use]
    pub fn pre_effect_disposition(&self) -> SignaturePreEffectDisposition {
        match self {
            Self::Entropy(inner) => match inner.disposition() {
                EntropyDisposition::ValueRefusal => SignaturePreEffectDisposition::ValueRefusal,
                EntropyDisposition::PreEffectFailure
                | EntropyDisposition::SettledPostEffectFailure
                | EntropyDisposition::AmbiguousInFlightFailure => {
                    SignaturePreEffectDisposition::PreEffectFailure
                }
            },
            Self::IdempotencyPrimitive(_)
            | Self::EntropyDeclaration(_)
            | Self::EntropyAcceptance(_)
            | Self::UnexpectedEntropyDrawForm { .. }
            | Self::EntropyDrawByteWidth { .. } => SignaturePreEffectDisposition::PreEffectFailure,
            Self::SignatureDeclaration(_)
            | Self::SignatureAcceptance(_)
            | Self::DisallowedLayerRole { .. }
            | Self::DisallowedMessageForm { .. }
            | Self::DisallowedSigningKeyForm { .. }
            | Self::DisallowedVerifyingKeyForm { .. }
            | Self::DisallowedDigitalSignatureForm { .. }
            | Self::SigningKeyByteWidth { .. }
            | Self::MalformedExpandedSigningKey { .. }
            | Self::VerifyingKeyByteWidth { .. }
            | Self::MalformedVerifyingKey
            | Self::DomainContextLengthOutOfBounds { .. }
            | Self::HedgedSigningRejected { .. }
            | Self::SignatureByteWidth { .. }
            | Self::CryptographicVerificationFailed { .. }
            | Self::KeyCommitmentMismatch { .. } => SignaturePreEffectDisposition::ValueRefusal,
        }
    }
}

impl MlDsa87Error {
    /// Constructs [`MlDsa87Error`] infallibly from [`MlDsa87ErrorParams`] with zero runtime checks (`CR-03`).
    #[must_use]
    pub fn new(params: MlDsa87ErrorParams) -> Self {
        Self {
            reason: params.reason,
        }
    }

    /// Projects [`SignatureIdentifier::MlDsa87`].
    #[must_use]
    pub const fn member_identifier(&self) -> SignatureIdentifier {
        SignatureIdentifier::MlDsa87
    }

    /// Projects the fixed inner `entropy-port` member selection ([`EntropyIdentifier::Os`]).
    #[must_use]
    pub const fn inner_entropy_identifier(&self) -> EntropyIdentifier {
        ML_DSA_87_INNER_ENTROPY_IDENTIFIER
    }

    /// Borrows the sealed [`MlDsa87ErrorReason`].
    #[must_use]
    pub const fn reason(&self) -> &MlDsa87ErrorReason {
        &self.reason
    }

    /// Projects the closed [`MlDsa87ErrorKind`] for `self`.
    #[must_use]
    pub const fn kind(&self) -> MlDsa87ErrorKind {
        self.reason.kind()
    }

    /// Projects the narrowed [`SignaturePreEffectDisposition`] (`ValueRefusal` or `PreEffectFailure`).
    #[must_use]
    pub fn pre_effect_disposition(&self) -> SignaturePreEffectDisposition {
        self.reason.pre_effect_disposition()
    }

    /// Widens `self.pre_effect_disposition()` into [`SignatureDisposition`].
    #[must_use]
    pub fn disposition(&self) -> SignatureDisposition {
        self.pre_effect_disposition().into_disposition()
    }

    /// Consumes `self` and moves out its owned [`MlDsa87ErrorReason`].
    #[must_use]
    pub fn into_reason(self) -> MlDsa87ErrorReason {
        self.reason
    }

    /// Converts `self` into a `SignPreEffect` [`SignatureError`], preserving `self` behind `OpaqueSignatureMemberError` and returning any unconsumed `SingleUseSigningMaterial` by move (`CR-03`).
    #[must_use]
    pub fn into_sign_signature_error(
        self,
        params: MlDsa87SignErrorConversionParams<'_>,
    ) -> SignatureError {
        let disposition = self.pre_effect_disposition();
        let member_identifier = params.declaration.member_identifier();
        SignatureError::new(SignatureErrorParams {
            member_identifier,
            stage_idempotency_key: params.stage_idempotency_key,
            classification: SignatureErrorClassification::SignPreEffect {
                disposition,
                cause: SignatureRecoverableSignCause::MemberSource(Box::new(self)),
                unconsumed_signing_material: params.unconsumed_signing_material,
            },
        })
    }

    /// Converts `self` into a `Verify` [`SignatureError`], preserving `self` behind `OpaqueSignatureMemberError` (`CR-03`).
    #[must_use]
    pub fn into_verify_signature_error(
        self,
        params: MlDsa87VerifyErrorConversionParams<'_>,
    ) -> SignatureError {
        let disposition = self.disposition();
        let member_identifier = params.declaration.member_identifier();
        SignatureError::new(SignatureErrorParams {
            member_identifier,
            stage_idempotency_key: params.stage_idempotency_key,
            classification: SignatureErrorClassification::Verify {
                disposition,
                cause: SignatureVerifyCause::MemberSource(Box::new(self)),
            },
        })
    }
}
