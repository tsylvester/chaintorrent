//! Uniquely owned thread-safe `Secp256k1Error` confining `k256` key, signing, and verification refusals with zero vendor type leakage and recovering unconsumed single-use signing material by move over [`crate::declaration`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`signature_port::declaration`], [`signature_port::error`], and [`signature_port::acceptance`].
//!
//! This concrete-error folder sits directly above [`crate::declaration`] inside `concrete-signature-secp256k1` with zero `entropy-port`, `protocol-products`, algebraic-capability, process-boundary, or public vendor `k256` dependencies, owning the typed `Secp256k1Error` member error, its operation-scoped `Secp256k1SignReason` and `Secp256k1VerifyReason` taxonomies, move-preserving `SingleUseSigningMaterial` recovery, infallible lifting into `SignatureError`, and pre-decode receipt-refusal mapping from `SignatureCompositionRefusal` (`CR-03`, `X33`).
//! Deterministic `RFC 6979` `secp256k1` declares `SignatureEffectProfile::PureInProcessTransform` and `SignatureCollaboratorSet::None` in [`crate::declaration`] with zero irreversible side effects and zero inner family calls, so `Secp256k1Error` narrows failure dispositions strictly to `SignaturePreEffectDisposition` (`ValueRefusal` and `PreEffectFailure` from [`signature_port::error`]), making `SettledPostEffectFailure` and `AmbiguousInFlightFailure` unrepresentable at the member level.
//! Splitting `Secp256k1ErrorClassification` into `Sign { reason: Secp256k1SignReason, unconsumed_signing_material: Option<SingleUseSigningMaterial> }` and `Verify { reason: Secp256k1VerifyReason }` makes `Sign`/`Verify` reason cross-pairing and single-use signing-material attachment on `Verify` unrepresentable by type construction, so `Secp256k1Error::new` is infallible with zero runtime checks, zero hidden defaults, and zero `unwrap`, `expect`, or `panic!`.
//! All `k256` key-scalar, SEC1 verifying-key, signature-encoding, non-canonical high-`s` malleability, deterministic signing, and cryptographic verification refusals are confined to closed repo-owned variants carrying zero `k256` vendor error handles and zero raw secret or commitment bytes, so `Secp256k1Error` implements unconditional `PartialEq` and `Eq` (comparing `unconsumed_signing_material` by `Option<SigningKeyFormDescriptor>` in non-test builds and by constant-time `SingleUseSigningMaterial::eq` under `#[cfg(any(test, feature = "test-support"))]`) and delegates `std::error::Error::source` solely to carried `SignatureDeclarationError` values.
//! Lifting `Secp256k1Error` into `SignatureError` moves any unconsumed `SingleUseSigningMaterial` out onto the outer `SignatureError` before boxing `self` unchanged as `OpaqueSignatureMemberError` so `SignatureError::downcast_member_source::<Secp256k1Error>()` recovers `&Secp256k1Error` intact while `SignatureError::into_unconsumed_signing_material` returns the single-use wrapper by move; pre-decode `SignatureCompositionRefusal` failures from [`signature_port::acceptance`] map directly into `SignatureError` (`ValueRefusal`, `ReceiptFormRefusal { expected_slot }`, `member_source() == None`, preserving any `SingleUseSigningMaterial` by move on `Sign`) without decoding wire bytes or fabricating a live member error.
//!
//! Requirements:
//! - `CR-03`
//! - `X33`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every error enum's variants and zero vendor types in public signatures):
//! - Operation-scoped concrete failure reason enums (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero raw secret or commitment bytes, and zero `k256` vendor error handles):
//!   - `Secp256k1SignReason` (exposing `pub const fn operation(&self) -> SignatureOperationKind` returning `SignatureOperationKind::Sign` and `pub const fn disposition(&self) -> SignaturePreEffectDisposition`):
//!     - `ValueRefusal` variants:
//!       - `SigningKeyReceipt(SignatureDeclarationError)` — `SigningMaterialSlot::decode_receipt` failure on `SignatureInputSlot::SigningKey` (carrying `SignatureDeclarationError` from [`signature_port::declaration`] unchanged; `Error::source` returns `Some(source)`);
//!       - `MessageReceipt(SignatureDeclarationError)` — `SignatureMessageProduct::decode_receipt` failure on `SignatureInputSlot::MessageTranscript`, including non-`32`-byte (`EIP712_HASH_BYTES`) payloads on `SignatureMessageFormDescriptor::BaseChainEip712DigestIntent` enforced by [`signature_port::declaration`] (carrying `SignatureDeclarationError` unchanged; `Error::source` returns `Some(source)`);
//!       - `PqRotationAndMigrationAuthorityDenied { layer_role: SignatureLayerRole }` — runtime defense-in-depth refusal denying `SignatureLayerRole::PqAnchorRotationAndMigration` on `secp256k1` (`X33`);
//!       - `DisallowedLayerOrContextPolicy { layer_role: SignatureLayerRole, context_policy: SignatureContextPolicy }` — runtime refusal when a decoded message violates `secp256k1`'s `Base`/`ClaimVoucher` layer or context-policy scoping (`CR-03`, `X33`);
//!       - `DomainContextOutsideDeclaredBounds { declared_bounds: SignatureByteWidthBounds, actual_bytes: usize }` — decoded `domain_context.len()` falls outside `SignatureStagePlanParams::declared_context_bounds()` (`CR-03`);
//!       - `DisallowedSignerKeyCommitment` — decoded signing-key commitment matches `SignatureStagePlanParams::disallowed_component_commitments()` (zero commitment bytes emitted, `CR-03`);
//!       - `InvalidSigningKeyScalar { actual_bytes: usize }` — confines `k256` signing-key scalar construction refusal (length outside `SECP256K1_SIGNING_KEY_SCALAR_BYTES`, zero scalar, or scalar at or above curve order) with zero secret bytes and zero vendor type leakage (`CR-03`);
//!       - `SigningKeyCommitmentMismatch` — public key derived from the `k256` signing scalar disagrees with `SigningKeyView::public_key_commitment` (zero key or commitment bytes emitted, `CR-03`).
//!     - `PreEffectFailure` variants:
//!       - `DeterministicSigningRefused` — confines deterministic `RFC 6979` `k256` signing invocation failure ahead of output emission with zero vendor type leakage and zero raw secret bytes (`CR-03`);
//!       - `SingleUseCustody(SignatureDeclarationError)` — `SingleUseSigningMaterial::commit` failure ahead of output emission (carrying `SignatureDeclarationError` unchanged; `Error::source` returns `Some(source)`);
//!       - `SignatureProduct(SignatureDeclarationError)` — `DigitalSignatureProduct::try_new` encoding failure ahead of output emission (carrying `SignatureDeclarationError` unchanged; `Error::source` returns `Some(source)`).
//!   - `Secp256k1VerifyReason` (exposing `pub const fn operation(&self) -> SignatureOperationKind` returning `SignatureOperationKind::Verify` and `pub const fn disposition(&self) -> SignaturePreEffectDisposition`):
//!     - `ValueRefusal` variants:
//!       - `VerifyingKeyReceipt(SignatureDeclarationError)` — `VerifyingKeyProduct::decode_receipt` failure on `SignatureInputSlot::VerifyingKey` (carrying `SignatureDeclarationError` unchanged; `Error::source` returns `Some(source)`);
//!       - `MessageReceipt(SignatureDeclarationError)` — `SignatureMessageProduct::decode_receipt` failure on `SignatureInputSlot::MessageTranscript`, including non-`32`-byte (`EIP712_HASH_BYTES`) payloads on `SignatureMessageFormDescriptor::BaseChainEip712DigestIntent` enforced by [`signature_port::declaration`] (carrying `SignatureDeclarationError` unchanged; `Error::source` returns `Some(source)`);
//!       - `DigitalSignatureReceipt(SignatureDeclarationError)` — `DigitalSignatureProduct::decode_receipt` failure on `SignatureInputSlot::DigitalSignature` (carrying `SignatureDeclarationError` unchanged; `Error::source` returns `Some(source)`);
//!       - `PqRotationAndMigrationAuthorityDenied { layer_role: SignatureLayerRole }` — runtime defense-in-depth refusal denying `SignatureLayerRole::PqAnchorRotationAndMigration` on `secp256k1` (`X33`);
//!       - `DisallowedLayerOrContextPolicy { layer_role: SignatureLayerRole, context_policy: SignatureContextPolicy }` — runtime refusal when a decoded message or signature violates `secp256k1`'s `Base`/`ClaimVoucher` layer or context-policy scoping (`CR-03`, `X33`);
//!       - `DomainContextOutsideDeclaredBounds { declared_bounds: SignatureByteWidthBounds, actual_bytes: usize }` — decoded `domain_context.len()` falls outside `SignatureStagePlanParams::declared_context_bounds()` (`CR-03`);
//!       - `DisallowedSignerKeyCommitment` — decoded verifying-key commitment matches `SignatureStagePlanParams::disallowed_component_commitments()` (`CR-03`);
//!       - `SignerKeyCommitmentMismatch` — `DigitalSignatureView::signer_key_commitment` disagrees with `VerifyingKeyView::key_commitment` (`CR-03`);
//!       - `SignatureLayerOrContextMismatch { message_layer_role: SignatureLayerRole, signature_layer_role: SignatureLayerRole, message_context_policy: SignatureContextPolicy, signature_context_policy: SignatureContextPolicy }` — `DigitalSignatureView` disagrees with `SignatureMessageView` on layer role or context policy (`CR-03`);
//!       - `InvalidVerifyingKeyEncoding { actual_bytes: usize }` — confines `k256` SEC1 verifying-key decoding refusal (length outside `SECP256K1_ACCEPTED_PUBLIC_KEY_WIDTHS`, invalid prefix, off-curve point, or point at infinity) with zero vendor type leakage (`CR-03`);
//!       - `VerifyingKeyCommitmentMismatch` — decoded `VerifyingKeyView::public_key_bytes` disagrees with `VerifyingKeyView::key_commitment` (`CR-03`);
//!       - `InvalidSignatureEncoding { actual_bytes: usize }` — confines `k256` signature-byte parsing refusal (length outside `SECP256K1_SIGNATURE_BYTE_MIN..=SECP256K1_SIGNATURE_BYTE_MAX`, zero `r` or `s`, out-of-range scalar component, or malformed `65`-byte trailer) with zero vendor type leakage (`CR-03`);
//!       - `NonCanonicalHighSSignature` — refuses malleable high-`s` ECDSA signatures (`s > n / 2`) fail-closed (`CR-03`, `X33`);
//!       - `VerificationRejected` — confines cryptographic verification failure over validly encoded `secp256k1` verifying key, domain-bound message transcript, and canonical low-`s` signature (`CR-03`).
//!     - `PreEffectFailure` variant:
//!       - `VerificationProduct(SignatureDeclarationError)` — `SignatureVerificationProduct::try_new` encoding failure ahead of output emission (carrying `SignatureDeclarationError` unchanged; `Error::source` returns `Some(source)`).
//!   - `Secp256k1ErrorCause` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; `Sign(Secp256k1SignReason)`, `Verify(Secp256k1VerifyReason)`), exposing `pub const fn operation(&self) -> SignatureOperationKind` and `pub const fn disposition(&self) -> SignaturePreEffectDisposition`, and delegating `std::error::Error::source` to the inner reason.
//! - Move-only constructor classification, parameter, and receipt-refusal lifting types (holding zero `Arc`/`Rc` handles, zero raw secret bytes, and form-descriptor-only `Debug` with zero production `Default`):
//!   - `Secp256k1ErrorClassification` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `Send + Sync + 'static`; `Sign { reason: Secp256k1SignReason, unconsumed_signing_material: Option<SingleUseSigningMaterial> }`, `Verify { reason: Secp256k1VerifyReason }`).
//!   - `Secp256k1ErrorParams` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `Send + Sync + 'static`; `{ pub classification: Secp256k1ErrorClassification }`).
//!   - `Secp256k1FamilyErrorParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub stage_idempotency_key: Option<StageIdempotencyKey> }` over [`boundary_wrappers::idempotency_primitives`]).
//!   - `Secp256k1ReceiptRefusalOperation` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `Send + Sync + 'static`; `Sign { unconsumed_signing_material: Option<SingleUseSigningMaterial> }`, `Verify`).
//!   - `Secp256k1ReceiptRefusalParams` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `Send + Sync + 'static`; `{ pub refusal: SignatureCompositionRefusal, pub stage_idempotency_key: Option<StageIdempotencyKey>, pub operation: Secp256k1ReceiptRefusalOperation }` over [`signature_port::acceptance`] and [`boundary_wrappers::idempotency_primitives`]).
//! - Uniquely owned thread-safe member error `Secp256k1Error` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, `std::error::Error`, unconditional `PartialEq` and `Eq`, form-descriptor-only `Debug`, secret-free `Display`, holding private `cause: Secp256k1ErrorCause` and private `unconsumed_signing_material: Option<SingleUseSigningMaterial>`):
//!   - Infallible construction: `pub fn new(params: Secp256k1ErrorParams) -> Self`.
//!   - Metadata and cause inspectors: `pub const fn member_identifier(&self) -> SignatureIdentifier`, `pub const fn operation(&self) -> SignatureOperationKind`, `pub const fn pre_effect_disposition(&self) -> SignaturePreEffectDisposition`, `pub const fn disposition(&self) -> SignatureDisposition`, `pub const fn cause(&self) -> &Secp256k1ErrorCause`, `pub const fn sign_reason(&self) -> Option<&Secp256k1SignReason>`, and `pub const fn verify_reason(&self) -> Option<&Secp256k1VerifyReason>`.
//!   - Single-use recovery inspectors and move extractors over [`boundary_wrappers::single_use_wrapper`] and [`signature_port::declaration`]: `pub const fn has_unconsumed_signing_material(&self) -> bool`, `pub fn unconsumed_signing_key_form(&self) -> Option<SigningKeyFormDescriptor>`, `pub fn unconsumed_single_use_form(&self) -> Option<SingleUseFormDescriptor>`, `pub fn take_unconsumed_signing_material(&mut self) -> Option<SingleUseSigningMaterial>`, and `pub fn into_unconsumed_signing_material(self) -> Option<SingleUseSigningMaterial>`.
//!   - Family-error lifting and pre-decode receipt-refusal mapping over [`signature_port::error`] and [`signature_port::acceptance`]:
//!     - `pub fn into_signature_error(mut self, params: Secp256k1FamilyErrorParams) -> SignatureError`;
//!     - `pub const fn map_sign_receipt_refusal_slot(refusal: &SignatureCompositionRefusal) -> SignatureSignInputSlot`;
//!     - `pub const fn map_verify_receipt_refusal_slot(refusal: &SignatureCompositionRefusal) -> SignatureVerifyInputSlot`;
//!     - `pub fn receipt_refusal_signature_error(params: Secp256k1ReceiptRefusalParams) -> SignatureError`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Default`-derived `<Type>Overrides` structs and `build_<type>` builders constructing valid production values for every owned struct (`Secp256k1ErrorParamsOverrides` + `build_secp256k1_error_params`, `Secp256k1ErrorOverrides` + `build_secp256k1_error`, `Secp256k1FamilyErrorParamsOverrides` + `build_secp256k1_family_error_params` composing `build_stage_idempotency_key` from [`boundary_wrappers::idempotency_primitives`], and `Secp256k1ReceiptRefusalParamsOverrides` + `build_secp256k1_receipt_refusal_params` composing `SECP256K1_MEMBER_IDENTIFIER` from [`crate::declaration`], `SigningKeyFormDescriptor::Ed25519IdentitySeed` from [`signature_port::declaration`], `SignatureCompositionRefusal::UnacceptedSigningKeyForm` from [`signature_port::acceptance`], and `build_stage_idempotency_key` from [`boundary_wrappers::idempotency_primitives`]).
//!
//! Branches (`Secp256k1SignReason::disposition`, `Secp256k1SignReason::operation`, `Secp256k1VerifyReason::disposition`, `Secp256k1VerifyReason::operation`, `Secp256k1ErrorCause::operation`, `Secp256k1ErrorCause::disposition`):
//! - `BRANCH-SIGN-REASON-VALUE-REFUSAL`: Condition: `Secp256k1SignReason` is `SigningKeyReceipt(_)`, `MessageReceipt(_)`, `PqRotationAndMigrationAuthorityDenied { .. }`, `DisallowedLayerOrContextPolicy { .. }`, `DomainContextOutsideDeclaredBounds { .. }`, `DisallowedSignerKeyCommitment`, `InvalidSigningKeyScalar { .. }`, or `SigningKeyCommitmentMismatch`.
//!   Decision: exhaustive `match` classifies caller-input decode, `X33` rotation-authority, layer/context, bound, signing-scalar, and commitment-mismatch refusals as `SignaturePreEffectDisposition::ValueRefusal` and projects `operation` as `SignatureOperationKind::Sign` (`CR-03`, `X33`).
//!   Dependency: none.
//!   Outcome: returns `SignaturePreEffectDisposition::ValueRefusal` from `disposition` and `SignatureOperationKind::Sign` from `operation`.
//! - `BRANCH-SIGN-REASON-PRE-EFFECT-FAILURE`: Condition: `Secp256k1SignReason` is `DeterministicSigningRefused`, `SingleUseCustody(_)`, or `SignatureProduct(_)`.
//!   Decision: exhaustive `match` classifies confined deterministic `RFC 6979` signing failure, single-use custody commit failure, and output signature-product encoding failure ahead of output emission as `SignaturePreEffectDisposition::PreEffectFailure` and projects `operation` as `SignatureOperationKind::Sign` (`CR-03`).
//!   Dependency: none.
//!   Outcome: returns `SignaturePreEffectDisposition::PreEffectFailure` from `disposition` and `SignatureOperationKind::Sign` from `operation`.
//! - `BRANCH-VERIFY-REASON-VALUE-REFUSAL`: Condition: `Secp256k1VerifyReason` is `VerifyingKeyReceipt(_)`, `MessageReceipt(_)`, `DigitalSignatureReceipt(_)`, `PqRotationAndMigrationAuthorityDenied { .. }`, `DisallowedLayerOrContextPolicy { .. }`, `DomainContextOutsideDeclaredBounds { .. }`, `DisallowedSignerKeyCommitment`, `SignerKeyCommitmentMismatch`, `SignatureLayerOrContextMismatch { .. }`, `InvalidVerifyingKeyEncoding { .. }`, `VerifyingKeyCommitmentMismatch`, `InvalidSignatureEncoding { .. }`, `NonCanonicalHighSSignature`, or `VerificationRejected`.
//!   Decision: exhaustive `match` classifies verification receipt-decode, `X33` rotation-authority, layer/context, commitment-mismatch, malformed verifying-key or signature encoding, malleable high-`s` ECDSA, and cryptographic verification failures as `SignaturePreEffectDisposition::ValueRefusal` and projects `operation` as `SignatureOperationKind::Verify` (`CR-03`, `X33`).
//!   Dependency: none.
//!   Outcome: returns `SignaturePreEffectDisposition::ValueRefusal` from `disposition` and `SignatureOperationKind::Verify` from `operation`.
//! - `BRANCH-VERIFY-REASON-PRE-EFFECT-FAILURE`: Condition: `Secp256k1VerifyReason` is `VerificationProduct(_)`.
//!   Decision: exhaustive `match` classifies output verification-receipt product encoding failure ahead of output emission as `SignaturePreEffectDisposition::PreEffectFailure` and projects `operation` as `SignatureOperationKind::Verify` (`CR-03`).
//!   Dependency: none.
//!   Outcome: returns `SignaturePreEffectDisposition::PreEffectFailure` from `disposition` and `SignatureOperationKind::Verify` from `operation`.
//! - `BRANCH-CAUSE-PROJECTIONS`: Condition: `Secp256k1ErrorCause::operation(&self)` or `Secp256k1ErrorCause::disposition(&self)` is evaluated on `Secp256k1ErrorCause::Sign(reason)` or `Secp256k1ErrorCause::Verify(reason)`.
//!   Decision: exhaustive `match` delegates directly to `Secp256k1SignReason::{operation, disposition}` or `Secp256k1VerifyReason::{operation, disposition}` with zero wildcard arms.
//!   Dependency: `Secp256k1SignReason::{operation, disposition}` and `Secp256k1VerifyReason::{operation, disposition}`.
//!   Outcome: returns the exact `SignatureOperationKind` or `SignaturePreEffectDisposition`.
//!
//! Branches (`Secp256k1Error::new`):
//! - `BRANCH-NEW-SIGN-ERROR`: Condition: `params.classification` is `Secp256k1ErrorClassification::Sign { reason, unconsumed_signing_material }`.
//!   Decision: exhaustive consuming `match` seals `Secp256k1ErrorCause::Sign(reason)` and moves `unconsumed_signing_material` directly into `Secp256k1Error` with zero runtime checks, zero hidden defaults, and zero secret-byte copying (`CR-03`, `X33`).
//!   Dependency: none.
//!   Outcome: returns `Secp256k1Error` with `member_identifier() == SignatureIdentifier::Secp256k1`, `operation() == SignatureOperationKind::Sign`, `pre_effect_disposition() == reason.disposition()`, and `unconsumed_signing_material` preserved by move.
//! - `BRANCH-NEW-VERIFY-ERROR`: Condition: `params.classification` is `Secp256k1ErrorClassification::Verify { reason }`.
//!   Decision: exhaustive consuming `match` seals `Secp256k1ErrorCause::Verify(reason)` and sets `unconsumed_signing_material` to `None`, making single-use signing-material attachment on `Verify` unrepresentable by type (`CR-03`, `X33`).
//!   Dependency: none.
//!   Outcome: returns `Secp256k1Error` with `member_identifier() == SignatureIdentifier::Secp256k1`, `operation() == SignatureOperationKind::Verify`, `pre_effect_disposition() == reason.disposition()`, and `has_unconsumed_signing_material() == false`.
//!
//! Branches (`Secp256k1Error::member_identifier`, `Secp256k1Error::operation`, `Secp256k1Error::pre_effect_disposition`, `Secp256k1Error::disposition`, `Secp256k1Error::cause`, `Secp256k1Error::sign_reason`, `Secp256k1Error::verify_reason`):
//! - `BRANCH-ERROR-METADATA-AND-REASON-PROJECTIONS`: Condition: a constructed `Secp256k1Error` is queried via `member_identifier`, `operation`, `pre_effect_disposition`, `disposition`, `cause`, `sign_reason`, or `verify_reason`.
//!   Decision: returns `SECP256K1_MEMBER_IDENTIFIER` from [`crate::declaration`], delegates `operation` and `pre_effect_disposition` to `self.cause`, widens `disposition` via `SignaturePreEffectDisposition::into_disposition`, borrows `&self.cause`, and projects `Some(reason)` or `None` via exhaustive `match` on `self.cause` (`CR-03`, `X33`).
//!   Dependency: `Secp256k1ErrorCause::{operation, disposition}` and `SignaturePreEffectDisposition::into_disposition`.
//!   Outcome: returns `SignatureIdentifier::Secp256k1`, `SignatureOperationKind`, `SignaturePreEffectDisposition`, `SignatureDisposition`, `&Secp256k1ErrorCause`, `Option<&Secp256k1SignReason>`, or `Option<&Secp256k1VerifyReason>`.
//!
//! Branches (`Secp256k1Error::has_unconsumed_signing_material`, `Secp256k1Error::unconsumed_signing_key_form`, `Secp256k1Error::unconsumed_single_use_form`, `Secp256k1Error::take_unconsumed_signing_material`, `Secp256k1Error::into_unconsumed_signing_material`):
//! - `BRANCH-SINGLE-USE-RECOVERY-PRESENT`: Condition: `self` holds `Some(SingleUseSigningMaterial)` on a `Sign` refusal.
//!   Decision: shared-reference inspectors project `SingleUseSigningMaterial::form_descriptor` and `SingleUseSigningMaterial::single_use_form_descriptor` without reading secret bytes or consuming `self`; `take_unconsumed_signing_material(&mut self)` moves out `Some(SingleUseSigningMaterial)` once via `Option::take` while retaining `self` intact; and `into_unconsumed_signing_material(self)` consumes `self` and moves out `Some(SingleUseSigningMaterial)` (`CR-03`).
//!   Dependency: `SingleUseSigningMaterial::{form_descriptor, single_use_form_descriptor}`.
//!   Outcome: `has_unconsumed_signing_material` returns `true`, form inspectors return `Some(...)`, and `take_unconsumed_signing_material` or `into_unconsumed_signing_material` returns `Some(SingleUseSigningMaterial)` by move.
//! - `BRANCH-SINGLE-USE-RECOVERY-ABSENT`: Condition: `self` holds `None` in `unconsumed_signing_material` (persistent-key `Sign` refusal, any `Verify` refusal, or after a prior `take_unconsumed_signing_material`).
//!   Decision: shared-reference inspectors report absence without touching `self.cause`, and move extractors return `None` (`CR-03`).
//!   Dependency: none.
//!   Outcome: `has_unconsumed_signing_material` returns `false`, and form inspectors, `take_unconsumed_signing_material`, and `into_unconsumed_signing_material` return `None`.
//!
//! Branches (`Secp256k1Error::into_signature_error`):
//! - `BRANCH-LIFT-SIGN-INTO-SIGNATURE-ERROR`: Condition: `self.cause` is `Secp256k1ErrorCause::Sign(_)`.
//!   Decision: moves `unconsumed_signing_material` out of `self` via `self.take_unconsumed_signing_material()`, reads `disposition = self.pre_effect_disposition()`, boxes the remaining `self` (carrying `unconsumed_signing_material == None` and its exact `Secp256k1SignReason` intact) as `OpaqueSignatureMemberError`, and constructs `SignatureError` infallibly via `SignatureError::new` with `SECP256K1_MEMBER_IDENTIFIER`, `params.stage_idempotency_key`, and `SignatureErrorClassification::SignPreEffect { disposition, cause: SignatureRecoverableSignCause::MemberSource(Box::new(self)), unconsumed_signing_material }` (`CR-03`, `X33`).
//!   Dependency: `Secp256k1Error::take_unconsumed_signing_material`, `Secp256k1Error::pre_effect_disposition`, and `SignatureError::new`.
//!   Outcome: returns `SignatureError` carrying `SignatureIdentifier::Secp256k1`, `SignatureOperationKind::Sign`, the exact pre-effect disposition, `SignatureError::downcast_member_source::<Secp256k1Error>()` recovering `Some(&Secp256k1Error)` intact, and any unconsumed `SingleUseSigningMaterial` recoverable by move on the outer `SignatureError`.
//! - `BRANCH-LIFT-VERIFY-INTO-SIGNATURE-ERROR`: Condition: `self.cause` is `Secp256k1ErrorCause::Verify(_)`.
//!   Decision: widens `disposition = self.disposition()`, boxes `self` unchanged as `OpaqueSignatureMemberError`, and constructs `SignatureError` infallibly via `SignatureError::new` with `SECP256K1_MEMBER_IDENTIFIER`, `params.stage_idempotency_key`, and `SignatureErrorClassification::Verify { disposition, cause: SignatureVerifyCause::MemberSource(Box::new(self)) }` (`CR-03`, `X33`).
//!   Dependency: `Secp256k1Error::disposition` and `SignatureError::new`.
//!   Outcome: returns `SignatureError` carrying `SignatureIdentifier::Secp256k1`, `SignatureOperationKind::Verify`, the exact pre-effect disposition, `has_unconsumed_signing_material() == false`, and `SignatureError::downcast_member_source::<Secp256k1Error>()` recovering `Some(&Secp256k1Error)` intact.
//!
//! Branches (`Secp256k1Error::map_sign_receipt_refusal_slot`, `Secp256k1Error::map_verify_receipt_refusal_slot`, `Secp256k1Error::receipt_refusal_signature_error`):
//! - `BRANCH-MAP-SIGN-RECEIPT-REFUSAL-SLOT`: Condition: `Secp256k1Error::map_sign_receipt_refusal_slot(refusal)` is evaluated over any of the twenty-four closed `SignatureCompositionRefusal` variants from [`signature_port::acceptance`].
//!   Decision: exhaustive `match` (zero wildcard arms) maps `PqRotationAndMigrationAuthorityDenied`, `SchemeDisallowedForLayer`, `ContextPolicyDisallowedForLayerAndScheme`, `MessageLayerOrContextMismatch`, `UnacceptedMessageForm`, and `IncompatibleProtocolFormBinding` to `SignatureSignInputSlot::MessageTranscript`.
//!   Maps `CollaboratorSetMismatch`, `OperationMismatch`, `SigningKeySchemeOrIsolationMismatch`, `SigningKeyMaterialKindMismatch`, `UnacceptedSigningKeyForm`, `MemoryOnlySigningCustodyForbidden`, `InvalidSingleUseSigningScope`, `InvalidSingleUseSigningPayloadKind`, `SigningCustodyDescriptorMismatch`, `UnacceptedVerifyingKeyForm`, `UnacceptedDigitalSignatureForm`, `ZeroProvenanceCommitment`, `TooManyProvenanceCommitments`, `ProvenanceSignerCommitmentMismatch`, `MissingCompositeComponentProvenance`, `UnexpectedCompositeComponentProvenance`, `DuplicateCompositeComponentProvenance`, and `CompositeComponentKeyReuseForbidden` to `SignatureSignInputSlot::SigningKey` (`CR-03`, `X33`).
//!   Dependency: none.
//!   Outcome: returns the exact `SignatureSignInputSlot`.
//! - `BRANCH-MAP-VERIFY-RECEIPT-REFUSAL-SLOT`: Condition: `Secp256k1Error::map_verify_receipt_refusal_slot(refusal)` is evaluated over any of the twenty-four closed `SignatureCompositionRefusal` variants from [`signature_port::acceptance`].
//!   Decision: exhaustive `match` (zero wildcard arms) maps `UnacceptedDigitalSignatureForm` and `ProvenanceSignerCommitmentMismatch` to `SignatureVerifyInputSlot::DigitalSignature`, and maps `PqRotationAndMigrationAuthorityDenied`, `SchemeDisallowedForLayer`, `ContextPolicyDisallowedForLayerAndScheme`, `MessageLayerOrContextMismatch`, `UnacceptedMessageForm`, and `IncompatibleProtocolFormBinding` to `SignatureVerifyInputSlot::MessageTranscript`.
//!   Maps `CollaboratorSetMismatch`, `OperationMismatch`, `SigningKeySchemeOrIsolationMismatch`, `SigningKeyMaterialKindMismatch`, `UnacceptedSigningKeyForm`, `MemoryOnlySigningCustodyForbidden`, `InvalidSingleUseSigningScope`, `InvalidSingleUseSigningPayloadKind`, `SigningCustodyDescriptorMismatch`, `UnacceptedVerifyingKeyForm`, `ZeroProvenanceCommitment`, `TooManyProvenanceCommitments`, `MissingCompositeComponentProvenance`, `UnexpectedCompositeComponentProvenance`, `DuplicateCompositeComponentProvenance`, and `CompositeComponentKeyReuseForbidden` to `SignatureVerifyInputSlot::VerifyingKey` (`CR-03`, `X33`).
//!   Dependency: none.
//!   Outcome: returns the exact `SignatureVerifyInputSlot`.
//! - `BRANCH-RECEIPT-REFUSAL-SIGN-TO-SIGNATURE-ERROR`: Condition: `params.operation` is `Secp256k1ReceiptRefusalOperation::Sign { unconsumed_signing_material }`.
//!   Decision: resolves `expected_slot = Self::map_sign_receipt_refusal_slot(&params.refusal)` and calls `SignatureError::new` under `SECP256K1_MEMBER_IDENTIFIER`, `params.stage_idempotency_key`, `SignaturePreEffectDisposition::ValueRefusal`, `SignatureRecoverableSignCause::ReceiptFormRefusal { expected_slot }`, and moved `unconsumed_signing_material` ahead of receipt decoding without consuming single-use material (`CR-03`, `X33`).
//!   Dependency: `Secp256k1Error::map_sign_receipt_refusal_slot` and `SignatureError::new`.
//!   Outcome: returns `SignatureError` carrying `SignatureDisposition::ValueRefusal`, `SignatureOperationKind::Sign`, `SignatureRefusalDetail::ReceiptFormRefusal { expected_slot: expected_slot.into_input_slot() }`, `member_source() == None`, and any unconsumed `SingleUseSigningMaterial` preserved by move.
//! - `BRANCH-RECEIPT-REFUSAL-VERIFY-TO-SIGNATURE-ERROR`: Condition: `params.operation` is `Secp256k1ReceiptRefusalOperation::Verify`.
//!   Decision: resolves `expected_slot = Self::map_verify_receipt_refusal_slot(&params.refusal)` and calls `SignatureError::new` under `SECP256K1_MEMBER_IDENTIFIER`, `params.stage_idempotency_key`, `SignatureDisposition::ValueRefusal`, and `SignatureVerifyCause::ReceiptFormRefusal { expected_slot }` ahead of receipt decoding (`CR-03`, `X33`).
//!   Dependency: `Secp256k1Error::map_verify_receipt_refusal_slot` and `SignatureError::new`.
//!   Outcome: returns `SignatureError` carrying `SignatureDisposition::ValueRefusal`, `SignatureOperationKind::Verify`, `SignatureRefusalDetail::ReceiptFormRefusal { expected_slot: expected_slot.into_input_slot() }`, `member_source() == None`, and `has_unconsumed_signing_material() == false`.
//!
//! Branches (`Secp256k1Error::source`, `Secp256k1ErrorCause::source`, `Secp256k1SignReason::source`, `Secp256k1VerifyReason::source` for `std::error::Error`):
//! - `BRANCH-ERROR-SOURCE-DECLARATION-DELEGATED`: Condition: `self` carries a nested `SignatureDeclarationError` (`Secp256k1SignReason::{SigningKeyReceipt, MessageReceipt, SingleUseCustody, SignatureProduct}` or `Secp256k1VerifyReason::{VerifyingKeyReceipt, MessageReceipt, DigitalSignatureReceipt, VerificationProduct}`).
//!   Decision: exhaustive `match` returns `Some(source)` referencing the carried `SignatureDeclarationError` unchanged (`CR-03`).
//!   Dependency: none.
//!   Outcome: returns `Some(&SignatureDeclarationError as &(dyn std::error::Error + 'static))`.
//! - `BRANCH-ERROR-SOURCE-CONFINED-LEAF`: Condition: `self` carries any confined `k256` cryptographic, commitment, length, malleability, or `X33` layer/authority refusal variant (`PqRotationAndMigrationAuthorityDenied`, `DisallowedLayerOrContextPolicy`, `DomainContextOutsideDeclaredBounds`, `DisallowedSignerKeyCommitment`, `InvalidSigningKeyScalar`, `SigningKeyCommitmentMismatch`, `DeterministicSigningRefused`, `SignerKeyCommitmentMismatch`, `SignatureLayerOrContextMismatch`, `InvalidVerifyingKeyEncoding`, `VerifyingKeyCommitmentMismatch`, `InvalidSignatureEncoding`, `NonCanonicalHighSSignature`, or `VerificationRejected`).
//!   Decision: exhaustive `match` returns `None`, confirming zero `k256` vendor error handles cross the error boundary (`CR-03`, `X33`).
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`Secp256k1Error::eq` for `PartialEq`):
//! - `BRANCH-ERROR-EQUALITY-MATCH`: Condition: `self` and `other` hold equal `cause` (`Secp256k1ErrorCause::eq`) and matching `unconsumed_signing_material` (constant-time `SingleUseSigningMaterial::eq` over form descriptor and content under `#[cfg(any(test, feature = "test-support"))]`; `Option<SigningKeyFormDescriptor>` equality in non-test builds).
//!   Decision: compares `self.cause == other.cause` and wrapper metadata (plus constant-time content under test configuration) without comparing raw secret bytes in non-test builds (`CR-03`).
//!   Dependency: `Secp256k1ErrorCause::eq` and `SingleUseSigningMaterial::form_descriptor` (plus `SingleUseSigningMaterial::eq` under `#[cfg(any(test, feature = "test-support"))]`).
//!   Outcome: returns `true`.
//! - `BRANCH-ERROR-EQUALITY-MISMATCH`: Condition: `self` and `other` differ in `cause` or in `unconsumed_signing_material` (presence or `SigningKeyFormDescriptor` in all builds, or secret content under `#[cfg(any(test, feature = "test-support"))]`).
//!   Decision: detects mismatch across `cause` or wrapper metadata/content (`CR-03`).
//!   Dependency: `Secp256k1ErrorCause::eq` and `SingleUseSigningMaterial::form_descriptor` (plus `SingleUseSigningMaterial::eq` under `#[cfg(any(test, feature = "test-support"))]`).
//!   Outcome: returns `false`.
//!
//! Branches (`Secp256k1Error::fmt`, `Secp256k1ErrorCause::fmt`, `Secp256k1SignReason::fmt`, `Secp256k1VerifyReason::fmt`, `Secp256k1ErrorClassification::fmt`, `Secp256k1ErrorParams::fmt`, `Secp256k1ReceiptRefusalOperation::fmt`, `Secp256k1ReceiptRefusalParams::fmt` for `std::fmt::Debug` and `std::fmt::Display`):
//! - `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`: Condition: any owned error, reason, classification, or parameter value in `error` is formatted via `std::fmt::Debug` or `std::fmt::Display` (including when carrying `Some(SingleUseSigningMaterial)`).
//!   Decision: exhaustive `match` renders canonical identifier `.name()` spellings (`SECP256K1_MEMBER_IDENTIFIER.name()`, `SignatureOperationKind::name`, `SignaturePreEffectDisposition::name`, `SignatureLayerRole::name`, `SignatureContextPolicy::name`, `SigningKeyFormDescriptor::name`), declared width bounds from [`crate::declaration`] (`SECP256K1_SIGNING_KEY_SCALAR_BYTES`, `SECP256K1_ACCEPTED_PUBLIC_KEY_WIDTHS`, `SECP256K1_SIGNATURE_BYTE_MIN`, `SECP256K1_SIGNATURE_BYTE_MAX`), secret-free `SignatureDeclarationError` and `SignatureCompositionRefusal` `Display` summaries, and form-descriptor-only `SingleUseSigningMaterial` `Debug` output without reading or emitting raw secret bytes, key commitments, or `k256` vendor error text (`CR-03`, `X33`).
//!   Dependency: `SignatureIdentifier::name`, `SignatureOperationKind::name`, `SignaturePreEffectDisposition::name`, `SignatureLayerRole::name`, `SignatureContextPolicy::name`, `SigningKeyFormDescriptor::name`, `SignatureDeclarationError::fmt`, `SignatureCompositionRefusal::fmt`, and `SingleUseSigningMaterial::fmt`.
//!   Outcome: writes secret-free diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (canonical total ordering of `Secp256k1FamilyErrorParams`):
//! - `BRANCH-FAMILY-ERROR-PARAMS-TOTAL-ORDER`: Condition: `Secp256k1FamilyErrorParams` values are compared through `PartialOrd` or `Ord` or stored in a `BTreeSet` or `BTreeMap`.
//!   Decision: derived `Ord` orders `Secp256k1FamilyErrorParams` deterministically by `stage_idempotency_key` (`None` before `Some(key)` ordered by `StageIdempotencyKey::cmp`).
//!   Dependency: `Ord::cmp` on `Option<StageIdempotencyKey>`.
//!   Outcome: returns `std::cmp::Ordering` consistent with `Eq` and `Hash` for deterministic ordered-set membership.

mod error_fmt;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_diagnostics_and_equality;
#[cfg(test)]
mod test_lifting;
#[cfg(test)]
mod test_lifting_and_refusals;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use signature_port::acceptance::SignatureCompositionRefusal;
use signature_port::declaration::{
    SignatureIdentifier, SignatureOperationKind, SignatureSignInputSlot, SignatureVerifyInputSlot,
    SigningKeyFormDescriptor, SingleUseSigningMaterial,
};
use signature_port::error::{
    SignatureDisposition, SignatureError, SignatureErrorClassification, SignatureErrorParams,
    SignaturePreEffectDisposition, SignatureRecoverableSignCause, SignatureVerifyCause,
};

use crate::declaration::SECP256K1_MEMBER_IDENTIFIER;

pub use self::interface::{
    Secp256k1Error, Secp256k1ErrorCause, Secp256k1ErrorClassification, Secp256k1ErrorParams,
    Secp256k1FamilyErrorParams, Secp256k1ReceiptRefusalOperation, Secp256k1ReceiptRefusalParams,
    Secp256k1SignReason, Secp256k1VerifyReason,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    Secp256k1ErrorOverrides, Secp256k1ErrorParamsOverrides, Secp256k1FamilyErrorParamsOverrides,
    Secp256k1ReceiptRefusalParamsOverrides, build_secp256k1_error, build_secp256k1_error_params,
    build_secp256k1_family_error_params, build_secp256k1_receipt_refusal_params,
};

impl Secp256k1SignReason {
    /// Projects the closed [`SignatureOperationKind`] (`SignatureOperationKind::Sign`) for this reason (`CR-03`, `X33`).
    #[must_use]
    pub const fn operation(&self) -> SignatureOperationKind {
        SignatureOperationKind::Sign
    }

    /// Classifies this `Sign` reason into its narrowed pre-effect [`SignaturePreEffectDisposition`] (`CR-03`, `X33`).
    #[must_use]
    pub const fn disposition(&self) -> SignaturePreEffectDisposition {
        match self {
            Self::SigningKeyReceipt(_)
            | Self::MessageReceipt(_)
            | Self::PqRotationAndMigrationAuthorityDenied { .. }
            | Self::DisallowedLayerOrContextPolicy { .. }
            | Self::DomainContextOutsideDeclaredBounds { .. }
            | Self::DisallowedSignerKeyCommitment
            | Self::InvalidSigningKeyScalar { .. }
            | Self::SigningKeyCommitmentMismatch => SignaturePreEffectDisposition::ValueRefusal,
            Self::DeterministicSigningRefused
            | Self::SingleUseCustody(_)
            | Self::SignatureProduct(_) => SignaturePreEffectDisposition::PreEffectFailure,
        }
    }
}

impl Secp256k1VerifyReason {
    /// Projects the closed [`SignatureOperationKind`] (`SignatureOperationKind::Verify`) for this reason (`CR-03`, `X33`).
    #[must_use]
    pub const fn operation(&self) -> SignatureOperationKind {
        SignatureOperationKind::Verify
    }

    /// Classifies this `Verify` reason into its narrowed pre-effect [`SignaturePreEffectDisposition`] (`CR-03`, `X33`).
    #[must_use]
    pub const fn disposition(&self) -> SignaturePreEffectDisposition {
        match self {
            Self::VerifyingKeyReceipt(_)
            | Self::MessageReceipt(_)
            | Self::DigitalSignatureReceipt(_)
            | Self::PqRotationAndMigrationAuthorityDenied { .. }
            | Self::DisallowedLayerOrContextPolicy { .. }
            | Self::DomainContextOutsideDeclaredBounds { .. }
            | Self::DisallowedSignerKeyCommitment
            | Self::SignerKeyCommitmentMismatch
            | Self::SignatureLayerOrContextMismatch { .. }
            | Self::InvalidVerifyingKeyEncoding { .. }
            | Self::VerifyingKeyCommitmentMismatch
            | Self::InvalidSignatureEncoding { .. }
            | Self::NonCanonicalHighSSignature
            | Self::VerificationRejected => SignaturePreEffectDisposition::ValueRefusal,
            Self::VerificationProduct(_) => SignaturePreEffectDisposition::PreEffectFailure,
        }
    }
}

impl Secp256k1ErrorCause {
    /// Projects the closed [`SignatureOperationKind`] by delegating exhaustively to the inner reason (`CR-03`, `X33`).
    #[must_use]
    pub const fn operation(&self) -> SignatureOperationKind {
        match self {
            Self::Sign(reason) => reason.operation(),
            Self::Verify(reason) => reason.operation(),
        }
    }

    /// Projects the narrowed pre-effect [`SignaturePreEffectDisposition`] by delegating exhaustively to the inner reason (`CR-03`, `X33`).
    #[must_use]
    pub const fn disposition(&self) -> SignaturePreEffectDisposition {
        match self {
            Self::Sign(reason) => reason.disposition(),
            Self::Verify(reason) => reason.disposition(),
        }
    }
}

impl Secp256k1Error {
    /// Infallibly constructs [`Secp256k1Error`] from an operation-scoped [`Secp256k1ErrorParams`] classification, moving any `Sign` [`SingleUseSigningMaterial`] intact (`CR-03`, `X33`).
    #[must_use]
    pub fn new(params: Secp256k1ErrorParams) -> Self {
        match params.classification {
            Secp256k1ErrorClassification::Sign {
                reason,
                unconsumed_signing_material,
            } => Self {
                cause: Secp256k1ErrorCause::Sign(reason),
                unconsumed_signing_material,
            },
            Secp256k1ErrorClassification::Verify { reason } => Self {
                cause: Secp256k1ErrorCause::Verify(reason),
                unconsumed_signing_material: None,
            },
        }
    }

    /// Projects the static `secp256k1` [`SignatureIdentifier`] (`SignatureIdentifier::Secp256k1`, `CR-03`, `X33`).
    #[must_use]
    pub const fn member_identifier(&self) -> SignatureIdentifier {
        SECP256K1_MEMBER_IDENTIFIER
    }

    /// Projects the closed [`SignatureOperationKind`] (`Sign` or `Verify`, `CR-03`, `X33`).
    #[must_use]
    pub const fn operation(&self) -> SignatureOperationKind {
        self.cause.operation()
    }

    /// Projects the narrowed pre-effect [`SignaturePreEffectDisposition`] (`CR-03`, `X33`).
    #[must_use]
    pub const fn pre_effect_disposition(&self) -> SignaturePreEffectDisposition {
        self.cause.disposition()
    }

    /// Widens the pre-effect disposition into concrete-independent [`SignatureDisposition`] (`CR-03`, `X33`).
    #[must_use]
    pub const fn disposition(&self) -> SignatureDisposition {
        self.cause.disposition().into_disposition()
    }

    /// Borrows the operation-scoped [`Secp256k1ErrorCause`] (`CR-03`, `X33`).
    #[must_use]
    pub const fn cause(&self) -> &Secp256k1ErrorCause {
        &self.cause
    }

    /// Borrows the inner [`Secp256k1SignReason`] when `self` represents a `Sign` refusal (`CR-03`, `X33`).
    #[must_use]
    pub const fn sign_reason(&self) -> Option<&Secp256k1SignReason> {
        match &self.cause {
            Secp256k1ErrorCause::Sign(reason) => Some(reason),
            Secp256k1ErrorCause::Verify(_) => None,
        }
    }

    /// Borrows the inner [`Secp256k1VerifyReason`] when `self` represents a `Verify` refusal (`CR-03`, `X33`).
    #[must_use]
    pub const fn verify_reason(&self) -> Option<&Secp256k1VerifyReason> {
        match &self.cause {
            Secp256k1ErrorCause::Sign(_) => None,
            Secp256k1ErrorCause::Verify(reason) => Some(reason),
        }
    }

    /// Reports whether `self` currently holds an unconsumed [`SingleUseSigningMaterial`] wrapper (`CR-03`).
    #[must_use]
    pub const fn has_unconsumed_signing_material(&self) -> bool {
        self.unconsumed_signing_material.is_some()
    }

    /// Projects the [`SigningKeyFormDescriptor`] of any unconsumed signing material without reading secret bytes (`CR-03`).
    #[must_use]
    pub fn unconsumed_signing_key_form(&self) -> Option<SigningKeyFormDescriptor> {
        self.unconsumed_signing_material
            .as_ref()
            .map(SingleUseSigningMaterial::form_descriptor)
    }

    /// Projects the [`SingleUseFormDescriptor`] of any unconsumed signing material without reading secret bytes (`CR-03`).
    #[must_use]
    pub fn unconsumed_single_use_form(&self) -> Option<SingleUseFormDescriptor> {
        self.unconsumed_signing_material
            .as_ref()
            .map(SingleUseSigningMaterial::single_use_form_descriptor)
    }

    /// Moves out any unconsumed [`SingleUseSigningMaterial`] once via `Option::take` while retaining `self` intact (`CR-03`).
    pub fn take_unconsumed_signing_material(&mut self) -> Option<SingleUseSigningMaterial> {
        self.unconsumed_signing_material.take()
    }

    /// Consumes `self` and moves out any unconsumed [`SingleUseSigningMaterial`] (`CR-03`).
    #[must_use]
    pub fn into_unconsumed_signing_material(self) -> Option<SingleUseSigningMaterial> {
        self.unconsumed_signing_material
    }

    /// Infallibly lifts `self` into [`SignatureError`], hoisting any unconsumed [`SingleUseSigningMaterial`] onto the outer family error before boxing `self` unchanged as `OpaqueSignatureMemberError` (`CR-03`, `X33`).
    #[must_use]
    pub fn into_signature_error(mut self, params: Secp256k1FamilyErrorParams) -> SignatureError {
        match &self.cause {
            Secp256k1ErrorCause::Sign(_) => {
                let unconsumed_signing_material = self.take_unconsumed_signing_material();
                let disposition = self.pre_effect_disposition();
                SignatureError::new(SignatureErrorParams {
                    member_identifier: SECP256K1_MEMBER_IDENTIFIER,
                    stage_idempotency_key: params.stage_idempotency_key,
                    classification: SignatureErrorClassification::SignPreEffect {
                        disposition,
                        cause: SignatureRecoverableSignCause::MemberSource(Box::new(self)),
                        unconsumed_signing_material,
                    },
                })
            }
            Secp256k1ErrorCause::Verify(_) => {
                let disposition = self.disposition();
                SignatureError::new(SignatureErrorParams {
                    member_identifier: SECP256K1_MEMBER_IDENTIFIER,
                    stage_idempotency_key: params.stage_idempotency_key,
                    classification: SignatureErrorClassification::Verify {
                        disposition,
                        cause: SignatureVerifyCause::MemberSource(Box::new(self)),
                    },
                })
            }
        }
    }

    /// Exhaustively maps a pre-decode [`SignatureCompositionRefusal`] to its `Sign`-scoped [`SignatureSignInputSlot`] (`CR-03`, `X33`).
    #[must_use]
    pub const fn map_sign_receipt_refusal_slot(
        refusal: &SignatureCompositionRefusal,
    ) -> SignatureSignInputSlot {
        match refusal {
            SignatureCompositionRefusal::PqRotationAndMigrationAuthorityDenied { .. }
            | SignatureCompositionRefusal::SchemeDisallowedForLayer { .. }
            | SignatureCompositionRefusal::ContextPolicyDisallowedForLayerAndScheme { .. }
            | SignatureCompositionRefusal::MessageLayerOrContextMismatch { .. }
            | SignatureCompositionRefusal::UnacceptedMessageForm { .. }
            | SignatureCompositionRefusal::IncompatibleProtocolFormBinding { .. } => {
                SignatureSignInputSlot::MessageTranscript
            }
            SignatureCompositionRefusal::CollaboratorSetMismatch { .. }
            | SignatureCompositionRefusal::OperationMismatch { .. }
            | SignatureCompositionRefusal::SigningKeySchemeOrIsolationMismatch { .. }
            | SignatureCompositionRefusal::SigningKeyMaterialKindMismatch { .. }
            | SignatureCompositionRefusal::UnacceptedSigningKeyForm { .. }
            | SignatureCompositionRefusal::MemoryOnlySigningCustodyForbidden { .. }
            | SignatureCompositionRefusal::InvalidSingleUseSigningScope { .. }
            | SignatureCompositionRefusal::InvalidSingleUseSigningPayloadKind { .. }
            | SignatureCompositionRefusal::SigningCustodyDescriptorMismatch { .. }
            | SignatureCompositionRefusal::UnacceptedVerifyingKeyForm { .. }
            | SignatureCompositionRefusal::UnacceptedDigitalSignatureForm { .. }
            | SignatureCompositionRefusal::ZeroProvenanceCommitment
            | SignatureCompositionRefusal::TooManyProvenanceCommitments { .. }
            | SignatureCompositionRefusal::ProvenanceSignerCommitmentMismatch { .. }
            | SignatureCompositionRefusal::MissingCompositeComponentProvenance { .. }
            | SignatureCompositionRefusal::UnexpectedCompositeComponentProvenance { .. }
            | SignatureCompositionRefusal::DuplicateCompositeComponentProvenance { .. }
            | SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden { .. } => {
                SignatureSignInputSlot::SigningKey
            }
        }
    }

    /// Exhaustively maps a pre-decode [`SignatureCompositionRefusal`] to its `Verify`-scoped [`SignatureVerifyInputSlot`] (`CR-03`, `X33`).
    #[must_use]
    pub const fn map_verify_receipt_refusal_slot(
        refusal: &SignatureCompositionRefusal,
    ) -> SignatureVerifyInputSlot {
        match refusal {
            SignatureCompositionRefusal::UnacceptedDigitalSignatureForm { .. }
            | SignatureCompositionRefusal::ProvenanceSignerCommitmentMismatch { .. } => {
                SignatureVerifyInputSlot::DigitalSignature
            }
            SignatureCompositionRefusal::PqRotationAndMigrationAuthorityDenied { .. }
            | SignatureCompositionRefusal::SchemeDisallowedForLayer { .. }
            | SignatureCompositionRefusal::ContextPolicyDisallowedForLayerAndScheme { .. }
            | SignatureCompositionRefusal::MessageLayerOrContextMismatch { .. }
            | SignatureCompositionRefusal::UnacceptedMessageForm { .. }
            | SignatureCompositionRefusal::IncompatibleProtocolFormBinding { .. } => {
                SignatureVerifyInputSlot::MessageTranscript
            }
            SignatureCompositionRefusal::CollaboratorSetMismatch { .. }
            | SignatureCompositionRefusal::OperationMismatch { .. }
            | SignatureCompositionRefusal::SigningKeySchemeOrIsolationMismatch { .. }
            | SignatureCompositionRefusal::SigningKeyMaterialKindMismatch { .. }
            | SignatureCompositionRefusal::UnacceptedSigningKeyForm { .. }
            | SignatureCompositionRefusal::MemoryOnlySigningCustodyForbidden { .. }
            | SignatureCompositionRefusal::InvalidSingleUseSigningScope { .. }
            | SignatureCompositionRefusal::InvalidSingleUseSigningPayloadKind { .. }
            | SignatureCompositionRefusal::SigningCustodyDescriptorMismatch { .. }
            | SignatureCompositionRefusal::UnacceptedVerifyingKeyForm { .. }
            | SignatureCompositionRefusal::ZeroProvenanceCommitment
            | SignatureCompositionRefusal::TooManyProvenanceCommitments { .. }
            | SignatureCompositionRefusal::MissingCompositeComponentProvenance { .. }
            | SignatureCompositionRefusal::UnexpectedCompositeComponentProvenance { .. }
            | SignatureCompositionRefusal::DuplicateCompositeComponentProvenance { .. }
            | SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden { .. } => {
                SignatureVerifyInputSlot::VerifyingKey
            }
        }
    }

    /// Directly maps a pre-decode [`SignatureCompositionRefusal`] into [`SignatureError`] (`ValueRefusal`, `ReceiptFormRefusal`, `member_source() == None`) without decoding wire bytes or fabricating a live member error, preserving any `Sign` [`SingleUseSigningMaterial`] by move (`CR-03`, `X33`).
    #[must_use]
    pub fn receipt_refusal_signature_error(
        params: Secp256k1ReceiptRefusalParams,
    ) -> SignatureError {
        match params.operation {
            Secp256k1ReceiptRefusalOperation::Sign {
                unconsumed_signing_material,
            } => {
                let expected_slot = Self::map_sign_receipt_refusal_slot(&params.refusal);
                SignatureError::new(SignatureErrorParams {
                    member_identifier: SECP256K1_MEMBER_IDENTIFIER,
                    stage_idempotency_key: params.stage_idempotency_key,
                    classification: SignatureErrorClassification::SignPreEffect {
                        disposition: SignaturePreEffectDisposition::ValueRefusal,
                        cause: SignatureRecoverableSignCause::ReceiptFormRefusal { expected_slot },
                        unconsumed_signing_material,
                    },
                })
            }
            Secp256k1ReceiptRefusalOperation::Verify => {
                let expected_slot = Self::map_verify_receipt_refusal_slot(&params.refusal);
                SignatureError::new(SignatureErrorParams {
                    member_identifier: SECP256K1_MEMBER_IDENTIFIER,
                    stage_idempotency_key: params.stage_idempotency_key,
                    classification: SignatureErrorClassification::Verify {
                        disposition: SignatureDisposition::ValueRefusal,
                        cause: SignatureVerifyCause::ReceiptFormRefusal { expected_slot },
                    },
                })
            }
        }
    }
}
