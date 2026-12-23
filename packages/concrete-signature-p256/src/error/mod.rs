//! Uniquely owned secret-free thread-safe `P256Error` confining RustCrypto `p256` key, signature, and verification refusals without vendor type leakage and recovering unconsumed `SingleUseSigningMaterial` by move over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`signature_port::declaration`], [`signature_port::error`], and [`signature_port::acceptance`].
//!
//! Deterministic `RFC 6979` `ECDSA P-256` (`SignatureIdentifier::P256`, `SignatureSchemeId::EcdsaP256`, `SignatureCollaboratorSet::None`, zero `entropy-port` dependency, `SignatureEffectProfile::PureInProcessTransform`) performs pure in-process signing and verification across `LC08` upstream ingest attestations, Stage-1 `Base` accounts and intents, and explicit-nonce claim-voucher attestations with zero irreversible side effects and zero transient collaborator calls (`CR-03`, `LC08`).
//! Because every `P-256` failure is deterministic over the received inputs with zero irreversible effect performed, every `P256Error` classifies unconditionally as `SignaturePreEffectDisposition::ValueRefusal` (`SignatureDisposition::ValueRefusal`), routing callers to `SignatureSafeRecoveryAction::RejectInputAndInspectCause` while preserving move-only `SingleUseSigningMaterial` from [`signature_port::declaration`] on every `Sign` refusal and carrying zero `SingleUseSigningMaterial` on `Verify` refusals.
//! Every RustCrypto `p256` scalar, `SEC1` point, fixed/DER signature, and verification failure is confined locally into closed repo-owned reasons without exposing vendor error handles on the public surface, so `P256Error` remains uniquely owned (`Send + Sync + 'static`, zero `Arc` or `Rc`), secret-free, and unconditionally `PartialEq` and `Eq` across all build configurations.
//! Key-commitment agreement failures (`SigningKeyCommitmentMismatch` during `Sign` and `VerifyingKeyCommitmentMismatch` during `Verify`) enforce `CT-KEY-COMMIT-V1` `cSHAKE256-512` public-key commitment binding (`CR-03`) without leaking raw secret scalars, raw public-key bytes, or raw commitment bytes into errors, `Debug`, or `Display`, while `SignatureDeclaration` and `SignatureAcceptance` preserve upstream `SignatureDeclarationError` and `SignatureCompositionRefusal` unchanged for `std::error::Error::source` chaining and receipt-time `ReceiptFormRefusal` lifting.
//!
//! Requirements:
//! - `CR-03`
//! - `LC08`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any enum's variants):
//! - Closed operation-scoped declaration-stage and reason-kind identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending derived `Ord` order and total lowercase snake-case `pub const fn name(self) -> &'static str` for secret-free diagnostics and `tracing` fields (never using `Debug` text as a key or label):
//!   - `P256SignDeclarationStage` (`SigningKeyReceiptDecode`, `MessageReceiptDecode`, `DigitalSignatureOutputEncode`, `SingleUseMaterialCommit`; `ALL: [Self; 4]`; spellings `"signing_key_receipt_decode"`, `"message_receipt_decode"`, `"digital_signature_output_encode"`, `"single_use_material_commit"`), scoping `Sign`-side `SignatureDeclarationError` origins without admitting `Verify`-only stages.
//!   - `P256VerifyDeclarationStage` (`VerifyingKeyReceiptDecode`, `MessageReceiptDecode`, `DigitalSignatureReceiptDecode`, `VerificationOutputEncode`; `ALL: [Self; 4]`; spellings `"verifying_key_receipt_decode"`, `"message_receipt_decode"`, `"digital_signature_receipt_decode"`, `"verification_output_encode"`), scoping `Verify`-side `SignatureDeclarationError` origins without admitting `Sign`-only stages.
//!   - `P256ErrorKind` (`SignatureAcceptance`, `SignatureDeclaration`, `DomainContextOutsideStageBounds`, `ExcludedKeyCommitment`, `InvalidSigningKeyScalar`, `SigningKeyCommitmentMismatch`, `SigningFailed`, `InvalidVerifyingKeyEncoding`, `VerifyingKeyCommitmentMismatch`, `SignerKeyCommitmentMismatch`, `SignatureLayerOrContextMismatch`, `InvalidSignatureEncoding`, `VerificationFailed`; `ALL: [Self; 13]`; distinct lowercase snake-case spellings matching each variant name), projecting a compact secret-free closed failure kind for structured telemetry without carrying payload fields.
//! - Operation-partitioned closed failure reasons (`Clone`, `Debug`, `PartialEq`, `Eq`, zero vendor `p256` types, zero raw secret or commitment bytes, making cross-operation reason mismatches unrepresentable by construction):
//!   - `P256SignErrorReason`:
//!     - `SignatureAcceptance(SignatureCompositionRefusal)` — pre-decode `accept_signature_forms` refusal from [`signature_port::acceptance`] carried unchanged ahead of receipt decoding;
//!     - `SignatureDeclaration { stage: P256SignDeclarationStage, source: SignatureDeclarationError }` — `Sign`-side receipt decode, emitted `DigitalSignatureProduct` encode, or `SingleUseSigningMaterial::commit` failure from [`signature_port::declaration`] carried unchanged;
//!     - `DomainContextOutsideStageBounds { min_bytes: usize, max_bytes: usize, actual_bytes: usize }` — decoded `SignatureMessageView::domain_context` byte length falling outside the stage plan's narrowed `declared_context_bounds` (`CR-03`, `LC08`);
//!     - `ExcludedKeyCommitment` — decoded `SigningKeyView::public_key_commitment` appearing in `SignatureStagePlanParams::disallowed_component_commitments` (`CR-03`);
//!     - `InvalidSigningKeyScalar` — confined RustCrypto `p256` `SEC1` `32`-byte scalar refusal (such as scalar `>= n`, `CR-03`);
//!     - `SigningKeyCommitmentMismatch` — derived `P-256` public key failing `CT-KEY-COMMIT-V1` `cSHAKE256-512` commitment agreement against `SigningKeyView::public_key_commitment` (`CR-03`);
//!     - `SigningFailed` — confined RustCrypto `p256` deterministic `RFC 6979` `ECDSA P-256` signing refusal (`CR-03`, `LC08`);
//!     - Exposes `pub const fn kind(&self) -> P256ErrorKind` and `pub const fn receipt_refusal_slot(&self) -> Option<SignatureSignInputSlot>` mapping `SignatureAcceptance(refusal)` exhaustively across all `24` `SignatureCompositionRefusal` variants to `SignatureSignInputSlot::SigningKey` or `SignatureSignInputSlot::MessageTranscript` from [`signature_port::declaration`].
//!   - `P256VerifyErrorReason`:
//!     - `SignatureAcceptance(SignatureCompositionRefusal)` — pre-decode `accept_signature_forms` refusal from [`signature_port::acceptance`] carried unchanged ahead of receipt decoding;
//!     - `SignatureDeclaration { stage: P256VerifyDeclarationStage, source: SignatureDeclarationError }` — `Verify`-side receipt decode or emitted `SignatureVerificationProduct` encode failure from [`signature_port::declaration`] carried unchanged;
//!     - `DomainContextOutsideStageBounds { min_bytes: usize, max_bytes: usize, actual_bytes: usize }` — decoded `SignatureMessageView::domain_context` byte length falling outside the stage plan's narrowed `declared_context_bounds` (`CR-03`, `LC08`);
//!     - `ExcludedKeyCommitment` — decoded `VerifyingKeyView::key_commitment` appearing in `SignatureStagePlanParams::disallowed_component_commitments` (`CR-03`);
//!     - `InvalidVerifyingKeyEncoding` — confined RustCrypto `p256` `SEC1` `33`-byte compressed or `65`-byte uncompressed point decoding refusal (invalid tag prefix, off-curve coordinates, non-canonical field coordinates, or identity point, `CR-03`, `LC08`);
//!     - `VerifyingKeyCommitmentMismatch` — decoded `VerifyingKeyView::public_key_bytes` failing `CT-KEY-COMMIT-V1` `cSHAKE256-512` commitment agreement against `VerifyingKeyView::key_commitment` (`CR-03`);
//!     - `SignerKeyCommitmentMismatch` — cross-slot disagreement between `VerifyingKeyView::key_commitment` and `DigitalSignatureView::signer_key_commitment` (`CR-03`);
//!     - `SignatureLayerOrContextMismatch { expected_layer_role: SignatureLayerRole, actual_layer_role: SignatureLayerRole, expected_context_policy: SignatureContextPolicy, actual_context_policy: SignatureContextPolicy }` — cross-slot disagreement between `SignatureMessageView` and `DigitalSignatureView` rejecting cross-layer and cross-context substitutions (`CR-03`, `LC08`);
//!     - `InvalidSignatureEncoding` — confined RustCrypto `p256` fixed `64`-byte `r || s` or `ASN.1 DER` `64..=72`-byte signature decoding refusal (malformed framing, non-canonical DER, or zero/out-of-range `r` or `s`; standard `ASN.1 DER` `s` values remain admissible during `Verify` so external `LC08` npm ingest attestations and Wycheproof valid vectors verify without spurious low-`S` rejection, `CR-03`, `LC08`);
//!     - `VerificationFailed` — confined RustCrypto `p256` cryptographic `ECDSA P-256` verification mismatch (`CR-03`, `LC08`);
//!     - Exposes `pub const fn kind(&self) -> P256ErrorKind` and `pub const fn receipt_refusal_slot(&self) -> Option<SignatureVerifyInputSlot>` mapping `SignatureAcceptance(refusal)` exhaustively across all `24` `SignatureCompositionRefusal` variants to `SignatureVerifyInputSlot::VerifyingKey`, `SignatureVerifyInputSlot::DigitalSignature`, or `SignatureVerifyInputSlot::MessageTranscript` from [`signature_port::declaration`].
//!   - `P256ErrorReason` (`Sign(P256SignErrorReason)`, `Verify(P256VerifyErrorReason)`), exposing `pub const fn operation(&self) -> SignatureOperationKind`, `pub const fn kind(&self) -> P256ErrorKind`, and `pub const fn receipt_refusal_slot(&self) -> Option<SignatureInputSlot>` (widening `SignatureSignInputSlot` and `SignatureVerifyInputSlot` via `into_input_slot`).
//! - Typed constructor and lifting parameter objects (omitting production `Default` so callers never fabricate an error or classification implicitly):
//!   - `P256ErrorClassification` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `Send + Sync + 'static`):
//!     `Sign { reason: P256SignErrorReason, unconsumed_signing_material: Option<SingleUseSigningMaterial> }` and `Verify { reason: P256VerifyErrorReason }`, making attachment of `SingleUseSigningMaterial` to a `Verify` error unrepresentable by construction.
//!   - `P256ErrorParams` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `Send + Sync + 'static`; `{ pub classification: P256ErrorClassification }`).
//!   - `P256IntoSignatureErrorParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub stage_idempotency_key: Option<StageIdempotencyKey> }` over [`boundary_wrappers::idempotency_primitives`]).
//! - Uniquely owned concrete member error class `P256Error` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, `std::error::Error`, unconditional `PartialEq` and `Eq`, form-descriptor-only `Debug`, secret-free `Display`, zero `Arc` or `Rc`, zero standalone exported functions beside the class):
//!   - Private fields `reason: P256ErrorReason` and `unconsumed_signing_material: Option<SingleUseSigningMaterial>`.
//!   - Infallible constructor `pub fn new(params: P256ErrorParams) -> Self` — exhaustive consuming `match` on `params.classification` sealing `reason` and `unconsumed_signing_material` with zero runtime checks, `unwrap`, `expect`, or `panic!`.
//!   - Metadata projections:
//!     `pub const fn member_identifier(&self) -> SignatureIdentifier` (projecting `P256_MEMBER_IDENTIFIER` from [`crate::declaration`]), `pub const fn operation(&self) -> SignatureOperationKind`, `pub const fn disposition(&self) -> SignaturePreEffectDisposition` (projecting `SignaturePreEffectDisposition::ValueRefusal` from [`signature_port::error`]), `pub const fn reason(&self) -> &P256ErrorReason`, `pub const fn reason_kind(&self) -> P256ErrorKind`, and `pub const fn receipt_refusal_slot(&self) -> Option<SignatureInputSlot>`.
//!   - Pre-effect single-use signing-material inspection and move recovery:
//!     `pub const fn has_unconsumed_signing_material(&self) -> bool`, `pub fn unconsumed_signing_key_form(&self) -> Option<SigningKeyFormDescriptor>`, `pub fn take_unconsumed_signing_material(&mut self) -> Option<SingleUseSigningMaterial>`, and `pub fn into_unconsumed_signing_material(self) -> Option<SingleUseSigningMaterial>`.
//!   - Infallible family-error lift `pub fn into_signature_error(self, params: P256IntoSignatureErrorParams) -> SignatureError`:
//!     Maps pre-decode `SignatureAcceptance` reasons into `SignatureError::new` (`ValueRefusal`, `ReceiptFormRefusal { expected_slot }`, moving `unconsumed_signing_material` intact on `Sign`) per [`signature_port::acceptance`], and hoists `unconsumed_signing_material` out of `self` into `SignatureError` ahead of boxing `self` into `MemberSource(Box::new(self))` on every other reason so callers recover both `&P256Error` via `SignatureError::downcast_member_source::<P256Error>()` and `Option<SingleUseSigningMaterial>` via `SignatureError::take_unconsumed_signing_material()` or `SignatureError::into_unconsumed_signing_material()` without trapping single-use material inside an opaque trait object (`CR-03`, `LC08`).
//!   - Unconditional `PartialEq` and `Eq` comparing `self.reason == other.reason` and comparing `self.unconsumed_signing_material` by `Option<SigningKeyFormDescriptor>` in non-test builds (preventing secret-byte equality comparisons in production) and by constant-time `SingleUseSigningMaterial::eq` under `#[cfg(any(test, feature = "test-support"))]`.
//!   - `std::error::Error::source` returning `Some(source)` on `SignatureDeclaration`, `Some(refusal)` on `SignatureAcceptance`, and `None` on every confined `p256` and cross-slot validation reason.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object overrides and valid-object builders (omitting enum builders, invalidators, and class mocks because `P256Error` is an owned error class constructed strictly from typed params):
//!     `P256ErrorParamsOverrides` (`#[derive(Default)]`, `{ pub classification: Option<P256ErrorClassification> }`), `build_p256_error_params(overrides: P256ErrorParamsOverrides) -> P256ErrorParams`, `build_p256_error(overrides: P256ErrorParamsOverrides) -> P256Error`, `P256IntoSignatureErrorParamsOverrides` (`#[derive(Default)]`, `{ pub stage_idempotency_key: Option<Option<StageIdempotencyKey>> }`), and `build_p256_into_signature_error_params(overrides: P256IntoSignatureErrorParamsOverrides) -> P256IntoSignatureErrorParams`.
//!
//! Branches (`P256SignDeclarationStage::name`, `P256VerifyDeclarationStage::name`, `P256ErrorKind::name`):
//! - `BRANCH-ERROR-IDENTIFIER-SPELLING`: Condition: any closed variant of `P256SignDeclarationStage`, `P256VerifyDeclarationStage`, or `P256ErrorKind` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps every closed variant to its distinct static lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct `&'static str`.
//!
//! Branches (`P256SignDeclarationStage`, `P256VerifyDeclarationStage`, `P256ErrorKind`, and `P256IntoSignatureErrorParams` canonical `Ord` and `ALL` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` arrays on `P256SignDeclarationStage`, `P256VerifyDeclarationStage`, and `P256ErrorKind` or values of `P256IntoSignatureErrorParams` are compared via `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed-set `ALL` array in strictly ascending declaration order matching `BTreeSet` iteration and orders `P256IntoSignatureErrorParams` deterministically by `stage_idempotency_key`.
//!   Dependency: `Ord::cmp`.
//!   Outcome: returns deterministic `std::cmp::Ordering` with strictly ascending `ALL` slices.
//!
//! Branches (`P256SignErrorReason::kind`, `P256VerifyErrorReason::kind`, `P256ErrorReason::kind`, `P256ErrorReason::operation`):
//! - `BRANCH-REASON-KIND-AND-OPERATION`: Condition: `kind(&self)` is called on any `P256SignErrorReason`, `P256VerifyErrorReason`, or `P256ErrorReason` variant, or `operation(&self)` is called on `P256ErrorReason`.
//!   Decision: exhaustive `match` maps each reason variant to its exact `P256ErrorKind` (including `SigningKeyCommitmentMismatch` and `VerifyingKeyCommitmentMismatch`) and maps `P256ErrorReason::Sign(_)` to `SignatureOperationKind::Sign` and `P256ErrorReason::Verify(_)` to `SignatureOperationKind::Verify`.
//!   Dependency: none.
//!   Outcome: returns the exact `P256ErrorKind` or `SignatureOperationKind`.
//!
//! Branches (`P256SignErrorReason::receipt_refusal_slot`, `P256VerifyErrorReason::receipt_refusal_slot`, `P256ErrorReason::receipt_refusal_slot`):
//! - `BRANCH-ACCEPTANCE-REFUSAL-SIGN-SIGNING-KEY-SLOT`: Condition: `self` is `P256SignErrorReason::SignatureAcceptance(refusal)` (or `P256ErrorReason::Sign` wrapping it) and `refusal` is `CollaboratorSetMismatch`, `OperationMismatch`, `SigningKeySchemeOrIsolationMismatch`, `SigningKeyMaterialKindMismatch`, `UnacceptedSigningKeyForm`, `MemoryOnlySigningCustodyForbidden`, `InvalidSingleUseSigningScope`, `InvalidSingleUseSigningPayloadKind`, `SigningCustodyDescriptorMismatch`, `UnacceptedVerifyingKeyForm`, `UnacceptedDigitalSignatureForm`, `ZeroProvenanceCommitment`, `TooManyProvenanceCommitments`, `ProvenanceSignerCommitmentMismatch`, `MissingCompositeComponentProvenance`, `UnexpectedCompositeComponentProvenance`, `DuplicateCompositeComponentProvenance`, or `CompositeComponentKeyReuseForbidden`.
//!   Decision: exhaustive `match` over `SignatureCompositionRefusal` classifies collaborator, operation, signing-key form/custody, and key-provenance acceptance refusals to `SignatureSignInputSlot::SigningKey` (widened via `SignatureSignInputSlot::into_input_slot` on `P256ErrorReason`).
//!   Dependency: `SignatureSignInputSlot::into_input_slot` from [`signature_port::declaration`].
//!   Outcome: returns `Some(SignatureSignInputSlot::SigningKey)` (or `Some(SignatureInputSlot::SigningKey)` on `P256ErrorReason`).
//! - `BRANCH-ACCEPTANCE-REFUSAL-SIGN-MESSAGE-SLOT`: Condition: `self` is `P256SignErrorReason::SignatureAcceptance(refusal)` (or `P256ErrorReason::Sign` wrapping it) and `refusal` is `PqRotationAndMigrationAuthorityDenied`, `SchemeDisallowedForLayer`, `ContextPolicyDisallowedForLayerAndScheme`, `MessageLayerOrContextMismatch`, `UnacceptedMessageForm`, or `IncompatibleProtocolFormBinding`.
//!   Decision: exhaustive `match` over `SignatureCompositionRefusal` classifies layer-authority, domain-context policy, message-form, and protocol-binding acceptance refusals to `SignatureSignInputSlot::MessageTranscript` (widened via `SignatureSignInputSlot::into_input_slot` on `P256ErrorReason`, `CR-03`, `LC08`).
//!   Dependency: `SignatureSignInputSlot::into_input_slot` from [`signature_port::declaration`].
//!   Outcome: returns `Some(SignatureSignInputSlot::MessageTranscript)` (or `Some(SignatureInputSlot::MessageTranscript)` on `P256ErrorReason`).
//! - `BRANCH-ACCEPTANCE-REFUSAL-VERIFY-VERIFYING-KEY-SLOT`: Condition: `self` is `P256VerifyErrorReason::SignatureAcceptance(refusal)` (or `P256ErrorReason::Verify` wrapping it) and `refusal` is `CollaboratorSetMismatch`, `OperationMismatch`, `SigningKeySchemeOrIsolationMismatch`, `SigningKeyMaterialKindMismatch`, `UnacceptedSigningKeyForm`, `MemoryOnlySigningCustodyForbidden`, `InvalidSingleUseSigningScope`, `InvalidSingleUseSigningPayloadKind`, `SigningCustodyDescriptorMismatch`, `UnacceptedVerifyingKeyForm`, `ZeroProvenanceCommitment`, `TooManyProvenanceCommitments`, `ProvenanceSignerCommitmentMismatch`, `MissingCompositeComponentProvenance`, `UnexpectedCompositeComponentProvenance`, `DuplicateCompositeComponentProvenance`, or `CompositeComponentKeyReuseForbidden`.
//!   Decision: exhaustive `match` over `SignatureCompositionRefusal` classifies collaborator, operation, key-form, and key-provenance acceptance refusals to `SignatureVerifyInputSlot::VerifyingKey` (widened via `SignatureVerifyInputSlot::into_input_slot` on `P256ErrorReason`).
//!   Dependency: `SignatureVerifyInputSlot::into_input_slot` from [`signature_port::declaration`].
//!   Outcome: returns `Some(SignatureVerifyInputSlot::VerifyingKey)` (or `Some(SignatureInputSlot::VerifyingKey)` on `P256ErrorReason`).
//! - `BRANCH-ACCEPTANCE-REFUSAL-VERIFY-SIGNATURE-SLOT`: Condition: `self` is `P256VerifyErrorReason::SignatureAcceptance(SignatureCompositionRefusal::UnacceptedDigitalSignatureForm { .. })` (or `P256ErrorReason::Verify` wrapping it).
//!   Decision: exhaustive `match` over `SignatureCompositionRefusal` classifies digital-signature form acceptance refusal to `SignatureVerifyInputSlot::DigitalSignature` (widened via `SignatureVerifyInputSlot::into_input_slot` on `P256ErrorReason`, `CR-03`, `LC08`).
//!   Dependency: `SignatureVerifyInputSlot::into_input_slot` from [`signature_port::declaration`].
//!   Outcome: returns `Some(SignatureVerifyInputSlot::DigitalSignature)` (or `Some(SignatureInputSlot::DigitalSignature)` on `P256ErrorReason`).
//! - `BRANCH-ACCEPTANCE-REFUSAL-VERIFY-MESSAGE-SLOT`: Condition: `self` is `P256VerifyErrorReason::SignatureAcceptance(refusal)` (or `P256ErrorReason::Verify` wrapping it) and `refusal` is `PqRotationAndMigrationAuthorityDenied`, `SchemeDisallowedForLayer`, `ContextPolicyDisallowedForLayerAndScheme`, `MessageLayerOrContextMismatch`, `UnacceptedMessageForm`, or `IncompatibleProtocolFormBinding`.
//!   Decision: exhaustive `match` over `SignatureCompositionRefusal` classifies layer-authority, domain-context policy, message-form, and protocol-binding acceptance refusals to `SignatureVerifyInputSlot::MessageTranscript` (widened via `SignatureVerifyInputSlot::into_input_slot` on `P256ErrorReason`, `CR-03`, `LC08`).
//!   Dependency: `SignatureVerifyInputSlot::into_input_slot` from [`signature_port::declaration`].
//!   Outcome: returns `Some(SignatureVerifyInputSlot::MessageTranscript)` (or `Some(SignatureInputSlot::MessageTranscript)` on `P256ErrorReason`).
//! - `BRANCH-NON-ACCEPTANCE-REASON-NO-RECEIPT-SLOT`: Condition: `self` is any non-`SignatureAcceptance` variant of `P256SignErrorReason`, `P256VerifyErrorReason`, or `P256ErrorReason`.
//!   Decision: exhaustive `match` reports no receipt-form acceptance slot because the failure occurred after pre-decode receipt acceptance.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`P256Error::new`):
//! - `BRANCH-NEW-SIGN-ERROR`: Condition: `params.classification` is `P256ErrorClassification::Sign { reason, unconsumed_signing_material }`.
//!   Decision: exhaustive consuming `match` seals `P256ErrorReason::Sign(reason)` and moves `unconsumed_signing_material` directly into private fields with zero runtime checks, `unwrap`, `expect`, or `panic!` (`CR-03`, `LC08`).
//!   Dependency: none.
//!   Outcome: returns `P256Error` with `operation() == SignatureOperationKind::Sign`, `disposition() == SignaturePreEffectDisposition::ValueRefusal`, and `unconsumed_signing_material` preserved by move.
//! - `BRANCH-NEW-VERIFY-ERROR`: Condition: `params.classification` is `P256ErrorClassification::Verify { reason }`.
//!   Decision: exhaustive consuming `match` seals `P256ErrorReason::Verify(reason)` and sets `unconsumed_signing_material` to `None` with zero runtime checks (`CR-03`, `LC08`).
//!   Dependency: none.
//!   Outcome: returns `P256Error` with `operation() == SignatureOperationKind::Verify`, `disposition() == SignaturePreEffectDisposition::ValueRefusal`, and `has_unconsumed_signing_material() == false`.
//!
//! Branches (`P256Error::member_identifier`, `P256Error::operation`, `P256Error::disposition`, `P256Error::reason`, `P256Error::reason_kind`, `P256Error::receipt_refusal_slot`):
//! - `BRANCH-ERROR-METADATA-PROJECTIONS`: Condition: any metadata accessor is called on a constructed `P256Error`.
//!   Decision: projects `P256_MEMBER_IDENTIFIER` (`SignatureIdentifier::P256`) from [`crate::declaration`], `SignaturePreEffectDisposition::ValueRefusal` from [`signature_port::error`], `&self.reason`, and `self.reason`'s `operation`, `kind`, and `receipt_refusal_slot` directly without cloning or re-validating (`CR-03`, `LC08`).
//!   Dependency: `P256ErrorReason::operation`, `P256ErrorReason::kind`, and `P256ErrorReason::receipt_refusal_slot`.
//!   Outcome: returns `SignatureIdentifier::P256`, `SignatureOperationKind`, `SignaturePreEffectDisposition::ValueRefusal`, `&P256ErrorReason`, `P256ErrorKind`, or `Option<SignatureInputSlot>`.
//!
//! Branches (`P256Error::has_unconsumed_signing_material`, `P256Error::unconsumed_signing_key_form`, `P256Error::take_unconsumed_signing_material`, `P256Error::into_unconsumed_signing_material`):
//! - `BRANCH-SINGLE-USE-RECOVERY-PRESENT`: Condition: `self` holds `Some(SingleUseSigningMaterial)` on a `Sign` refusal prior to extraction.
//!   Decision: shared-reference inspectors report presence and project `SingleUseSigningMaterial::form_descriptor` without exposing secret bytes or consuming `self`; `take_unconsumed_signing_material(&mut self)` moves out `Some(SingleUseSigningMaterial)` once via `Option::take` while retaining `self` intact; and `into_unconsumed_signing_material(self)` consumes `self` and moves out `Some(SingleUseSigningMaterial)`.
//!   Dependency: `SingleUseSigningMaterial::form_descriptor` from [`signature_port::declaration`].
//!   Outcome: `has_unconsumed_signing_material` returns `true`, `unconsumed_signing_key_form` returns `Some(SigningKeyFormDescriptor)`, and `take_unconsumed_signing_material` or `into_unconsumed_signing_material` returns `Some(SingleUseSigningMaterial)` by move.
//! - `BRANCH-SINGLE-USE-RECOVERY-ABSENT`: Condition: `self` holds `None` in `unconsumed_signing_material` (persistent-key `Sign` refusal, any `Verify` refusal, or after a prior `take_unconsumed_signing_material` or lift into `SignatureError`).
//!   Decision: shared-reference inspectors report absence without altering `self.reason`, and `take_unconsumed_signing_material` or `into_unconsumed_signing_material` returns `None`.
//!   Dependency: none.
//!   Outcome: `has_unconsumed_signing_material` returns `false`, and `unconsumed_signing_key_form`, `take_unconsumed_signing_material`, and `into_unconsumed_signing_material` return `None`.
//!
//! Branches (`P256Error::into_signature_error`):
//! - `BRANCH-LIFT-SIGN-ACCEPTANCE-REFUSAL-TO-SIGNATURE-ERROR`: Condition: `self.reason` is `P256ErrorReason::Sign(P256SignErrorReason::SignatureAcceptance(_))`.
//!   Decision: projects `expected_slot: SignatureSignInputSlot` via `P256SignErrorReason::receipt_refusal_slot`, moves `self.unconsumed_signing_material` out intact, and constructs `SignatureError::new` with `P256_MEMBER_IDENTIFIER`, `params.stage_idempotency_key`, and `SignatureErrorClassification::SignPreEffect { disposition: SignaturePreEffectDisposition::ValueRefusal, cause: SignatureRecoverableSignCause::ReceiptFormRefusal { expected_slot }, unconsumed_signing_material }` (`CR-03`, `LC08`).
//!   Dependency: `P256SignErrorReason::receipt_refusal_slot` and `SignatureError::new` from [`signature_port::error`].
//!   Outcome: returns `SignatureError` with `ValueRefusal`, `ReceiptFormRefusal { expected_slot }`, `member_source() == None`, and `unconsumed_signing_material` preserved by move.
//! - `BRANCH-LIFT-SIGN-MEMBER-SOURCE-TO-SIGNATURE-ERROR`: Condition: `self.reason` is any non-`SignatureAcceptance` `P256ErrorReason::Sign(_)` variant (including `SigningKeyCommitmentMismatch`, `InvalidSigningKeyScalar`, `SigningFailed`, `SignatureDeclaration`, `DomainContextOutsideStageBounds`, and `ExcludedKeyCommitment`).
//!   Decision: hoists `unconsumed_signing_material` out of `self` via `Option::take` so single-use material is never trapped inside the opaque trait object, boxes `self` as `OpaqueSignatureMemberError`, and constructs `SignatureError::new` with `P256_MEMBER_IDENTIFIER`, `params.stage_idempotency_key`, and `SignatureErrorClassification::SignPreEffect { disposition: SignaturePreEffectDisposition::ValueRefusal, cause: SignatureRecoverableSignCause::MemberSource(Box::new(self)), unconsumed_signing_material }` (`CR-03`, `LC08`).
//!   Dependency: `SignatureError::new` from [`signature_port::error`].
//!   Outcome: returns `SignatureError` with `ValueRefusal`, `downcast_member_source::<P256Error>()` recovering `Some(&P256Error)` (carrying `has_unconsumed_signing_material() == false` and the exact `P256ErrorReason`), and `unconsumed_signing_material` preserved by move on `SignatureError`.
//! - `BRANCH-LIFT-VERIFY-ACCEPTANCE-REFUSAL-TO-SIGNATURE-ERROR`: Condition: `self.reason` is `P256ErrorReason::Verify(P256VerifyErrorReason::SignatureAcceptance(_))`.
//!   Decision: projects `expected_slot: SignatureVerifyInputSlot` via `P256VerifyErrorReason::receipt_refusal_slot` and constructs `SignatureError::new` with `P256_MEMBER_IDENTIFIER`, `params.stage_idempotency_key`, and `SignatureErrorClassification::Verify { disposition: SignatureDisposition::ValueRefusal, cause: SignatureVerifyCause::ReceiptFormRefusal { expected_slot } }` (`CR-03`, `LC08`).
//!   Dependency: `P256VerifyErrorReason::receipt_refusal_slot` and `SignatureError::new` from [`signature_port::error`].
//!   Outcome: returns `SignatureError` with `ValueRefusal`, `ReceiptFormRefusal { expected_slot }`, `member_source() == None`, and `has_unconsumed_signing_material() == false`.
//! - `BRANCH-LIFT-VERIFY-MEMBER-SOURCE-TO-SIGNATURE-ERROR`: Condition: `self.reason` is any non-`SignatureAcceptance` `P256ErrorReason::Verify(_)` variant (including `VerifyingKeyCommitmentMismatch`, `SignerKeyCommitmentMismatch`, `SignatureLayerOrContextMismatch`, `InvalidVerifyingKeyEncoding`, `InvalidSignatureEncoding`, `VerificationFailed`, `SignatureDeclaration`, `DomainContextOutsideStageBounds`, and `ExcludedKeyCommitment`).
//!   Decision: boxes `self` as `OpaqueSignatureMemberError` and constructs `SignatureError::new` with `P256_MEMBER_IDENTIFIER`, `params.stage_idempotency_key`, and `SignatureErrorClassification::Verify { disposition: SignatureDisposition::ValueRefusal, cause: SignatureVerifyCause::MemberSource(Box::new(self)) }` (`CR-03`, `LC08`).
//!   Dependency: `SignatureError::new` from [`signature_port::error`].
//!   Outcome: returns `SignatureError` with `ValueRefusal`, `downcast_member_source::<P256Error>()` recovering `Some(&P256Error)` with the exact `P256ErrorReason`, and `has_unconsumed_signing_material() == false`.
//!
//! Branches (`P256Error::source` for `std::error::Error`):
//! - `BRANCH-ERROR-SOURCE-DECLARATION`: Condition: `self.reason` is `P256ErrorReason::Sign(P256SignErrorReason::SignatureDeclaration { source, .. })` or `P256ErrorReason::Verify(P256VerifyErrorReason::SignatureDeclaration { source, .. })`.
//!   Decision: returns `&*source` intact so callers traverse the unchanged `SignatureDeclarationError` chain.
//!   Dependency: none.
//!   Outcome: returns `Some(source as &(dyn std::error::Error + 'static))`.
//! - `BRANCH-ERROR-SOURCE-ACCEPTANCE`: Condition: `self.reason` is `P256ErrorReason::Sign(P256SignErrorReason::SignatureAcceptance(refusal))` or `P256ErrorReason::Verify(P256VerifyErrorReason::SignatureAcceptance(refusal))`.
//!   Decision: returns `&*refusal` intact so callers inspect the unchanged `SignatureCompositionRefusal` chain.
//!   Dependency: none.
//!   Outcome: returns `Some(refusal as &(dyn std::error::Error + 'static))`.
//! - `BRANCH-ERROR-SOURCE-CONFINED-LEAF`: Condition: `self.reason` is any confined `p256` or cross-slot validation variant (`DomainContextOutsideStageBounds`, `ExcludedKeyCommitment`, `InvalidSigningKeyScalar`, `SigningKeyCommitmentMismatch`, `SigningFailed`, `InvalidVerifyingKeyEncoding`, `VerifyingKeyCommitmentMismatch`, `SignerKeyCommitmentMismatch`, `SignatureLayerOrContextMismatch`, `InvalidSignatureEncoding`, or `VerificationFailed`).
//!   Decision: exposes zero vendor `p256` error handle on the public error chain (`CR-03`, `LC08`).
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`P256Error::eq` for `PartialEq`):
//! - `BRANCH-ERROR-EQUALITY-MATCH`: Condition: `self` and `other` carry equal `reason` and equal `unconsumed_signing_material` (`Option<SigningKeyFormDescriptor>` equality in non-test builds; constant-time `SingleUseSigningMaterial::eq` over form descriptor and secret content under `#[cfg(any(test, feature = "test-support"))]`).
//!   Decision: compares `self.reason == other.reason` and compares `unconsumed_signing_material` without raw secret comparison in production builds.
//!   Dependency: `P256ErrorReason::eq` and `SingleUseSigningMaterial::form_descriptor` (plus `SingleUseSigningMaterial::eq` under `#[cfg(any(test, feature = "test-support"))]`).
//!   Outcome: returns `true`.
//! - `BRANCH-ERROR-EQUALITY-MISMATCH`: Condition: `self` and `other` differ in `reason` or in `unconsumed_signing_material` (presence or `SigningKeyFormDescriptor` in all builds, or secret content under `#[cfg(any(test, feature = "test-support"))]`).
//!   Decision: detects mismatch across `reason` or `unconsumed_signing_material` comparison.
//!   Dependency: `P256ErrorReason::eq` and `SingleUseSigningMaterial::form_descriptor` (plus `SingleUseSigningMaterial::eq` under `#[cfg(any(test, feature = "test-support"))]`).
//!   Outcome: returns `false`.
//!
//! Branches (`P256Error::fmt` for `std::fmt::Debug` and `std::fmt::Display`, plus `P256ErrorClassification` and `P256ErrorParams` `std::fmt::Debug`):
//! - `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`: Condition: `P256Error`, `P256ErrorClassification`, or `P256ErrorParams` is formatted via `std::fmt::Debug` or `std::fmt::Display` (including when carrying `Some(SingleUseSigningMaterial)` or any `P256ErrorReason` variant).
//!   Decision: renders `P256_MEMBER_IDENTIFIER.name()`, `operation().name()`, `reason_kind().name()`, stage/layer/context `.name()` spellings, non-secret byte bounds, upstream secret-free `SignatureDeclarationError` or `SignatureCompositionRefusal` `Display` text, and `unconsumed_signing_material` strictly via form-descriptor-only `SingleUseSigningMaterial` `Debug` or `SigningKeyFormDescriptor::name`, never reading or emitting raw secret scalars, raw public-key bytes, or raw commitment bytes (`CR-03`, `LC08`).
//!   Dependency: `SignatureIdentifier::name`, `SignatureOperationKind::name`, `SignatureLayerRole::name`, `SignatureContextPolicy::name`, `SigningKeyFormDescriptor::name`, `SingleUseSigningMaterial::fmt`, `P256SignDeclarationStage::name`, `P256VerifyDeclarationStage::name`, and `P256ErrorKind::name`.
//!   Outcome: writes secret-free diagnostic output and returns `std::fmt::Result`.
