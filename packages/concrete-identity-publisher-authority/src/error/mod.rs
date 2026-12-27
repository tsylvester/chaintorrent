//! Uniquely owned thread-safe `PublisherAuthorityIdentityError` preserving inner `HashingError`, `SignatureError`, `ChainFormsError`, `ChainError`, `PublisherAuthorityIdentityDeclarationError`, `IdentityCompositionRefusal`, and `IdentityDeclarationError` causes unchanged, recovering unconsumed `SingleUseWrapper` inputs by move on pre-effect refusal, and converting infallibly into `IdentityError`.
//!
//! Cross-references [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::compatibility_suite`], [`hashing_port::declaration`], [`hashing_port::error`], [`signature_port::declaration`], [`signature_port::error`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], [`chain_port::declaration`], [`chain_port::error`], [`identity_port::declaration`], [`identity_port::error`], and [`identity_port::acceptance`].
//!
//! This in-process concrete error folder sits directly above [`crate::declaration`] and its owning/inner family ports with zero `tracing` or `telemetry-capture` dependency, zero process-boundary or vendor handles on its public surface, and zero production edges to sibling concretes or adapters.
//! It owns the uniquely owned, thread-safe, move-only member error `PublisherAuthorityIdentityError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`, pointer-sized via private boxed storage) returned internally by `concrete-identity-publisher-authority` and boxed unchanged as `BoxedIdentityMemberError` inside `IdentityError` from [`identity_port::error`] so callers naming `concrete-identity-publisher-authority` can recover `&PublisherAuthorityIdentityError` via `IdentityError::downcast_member_source_ref` and inspect preserved inner family errors unchanged.
//! Raw secret bytes, private keys, and raw single-use payload bytes never enter diagnostics: every `Debug` and `Display` implementation renders closed identifier `name()` spellings, closed form descriptors, and delegated inner error messages alone per [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`], never suggesting insecure bypasses (`XA-04`), while unconsumed move-only `SingleUseWrapper` values are carried by move strictly on `ValueRefusal` and `PreEffectFailure` outcomes and never on `SettledPostEffectFailure` or `AmbiguousInFlightFailure`.
//!
//! Requirements:
//! - `IW-01`
//! - `IW-03`
//! - `PC-01`
//! - `XA-04`
//! - `S42`
//!
//! Architectural surface and owned types (strictly data-only, zero production `Default` implementations, zero `Arc` or `Rc`, zero `unsafe`, zero vendor types, and zero shared word prefix or suffix across any closed enum's variants):
//! - Closed error-classification identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each declaring `ALL` in strictly ascending derived `Ord` and nonzero `u8` `wire_code` order (`0_u8` reserved and refused so zero-initialized or scrubbed buffers never alias a valid variant), total lowercase snake-case `const fn name(self) -> &'static str` (delegated by `Display::fmt` without relying on `Debug` text), distinct nonzero `const fn wire_code(self) -> u8`, boundary text admission `try_from_name(name: &str)` (`TryFrom<&str>`), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) returning its named `*AdmissionReturn` alias (`Result<Self, PublisherAuthorityErrorIdentifierRefusal>`):
//!   - `PublisherAuthorityErrorDomain` (`PublisherAuthorityErrorDomainAdmissionReturn`; `Domain`, `FailureCategory`, `InnerPortFamily`, `DidRejection`, `BindingViolation`; spellings `"domain"`, `"failure_category"`, `"inner_port_family"`, `"did_rejection"`, `"binding_violation"`, wire codes `1_u8..=5_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set domain names as text.
//!   - `PublisherAuthorityFailureCategory` (`PublisherAuthorityFailureCategoryAdmissionReturn`; `DeclarationInvariant`, `CompositionAdmission`, `ReceiptDecode`, `DidAnchorConflict`, `CapabilityLayerReuse`, `AuthorityVerification`, `InnerPortFailure`; spellings `"declaration_invariant"`, `"composition_admission"`, `"receipt_decode"`, `"did_anchor_conflict"`, `"capability_layer_reuse"`, `"authority_verification"`, `"inner_port_failure"`, wire codes `1_u8..=7_u8`) providing a copyable closed classification for diagnostics without cloning error payloads.
//!   - `PublisherAuthorityInnerPortFamily` (`PublisherAuthorityInnerPortFamilyAdmissionReturn`; `Hashing`, `Signature`, `TranscriptForms`, `ChainLedger`; spellings `"hashing"`, `"signature"`, `"transcript_forms"`, `"chain_ledger"`, wire codes `1_u8..=4_u8`) identifying which declared inner family port raised a preserved inner family error.
//!   - `DidAnchorRejectionReason` (`DidAnchorRejectionReasonAdmissionReturn`; `ForbiddenPrivateKey`, `MixedVerificationMethods`, `AkpThumbprintDivergence`, `JcsDigestConflict`, `PrincipalBindingMismatch`, `EnvelopeKeyDiscrepancy`; spellings `"forbidden_private_key"`, `"mixed_verification_methods"`, `"akp_thumbprint_divergence"`, `"jcs_digest_conflict"`, `"principal_binding_mismatch"`, `"envelope_key_discrepancy"`, wire codes `1_u8..=6_u8`) classifying `W3C CID v1.0` `RFC 9964` `AKP` (`priv` forbidden, `SHA-512` thumbprint, non-mixed verification methods) and `ChainTorrentModuleLweEnvelopeKey2026` JCS `bytes64` DID anchor rejections without echoing raw DID or key bytes (`IW-01`, `IW-03`, `PC-01`, `S42`).
//!   - `AuthorityBindingRejectionReason` (`AuthorityBindingRejectionReasonAdmissionReturn`; `UnsupportedAuthorityPosture`, `PqAnchorCommitmentInvalid`, `RecipientPopRejected`, `HandshakePolicyViolation`, `OnChainAuthorityDivergence`; spellings `"unsupported_authority_posture"`, `"pq_anchor_commitment_invalid"`, `"recipient_pop_rejected"`, `"handshake_policy_violation"`, `"on_chain_authority_divergence"`, wire codes `1_u8..=5_u8`) classifying explicit-publisher authority, Day-1 `ML-DSA-87` PQ anchor, recipient-delivery PoP, handshake policy, and on-chain authority verification rejections (`IW-01`, `IW-03`, `PC-01`, `S42`).
//! - Secret-free uniquely owned boundary identifier refusal `PublisherAuthorityErrorIdentifierRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` and returning `None` from `std::error::Error::source`):
//!   - `UnrecognizedName { domain: PublisherAuthorityErrorDomain, unrecognized_name: String }`
//!   - `InvalidWireCode { domain: PublisherAuthorityErrorDomain, wire_code: u8 }`
//! - Closed member cause sum `PublisherAuthorityIdentityCause` (move-only `!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero vendor types):
//!   - Local pre-decode, DID-anchor, capability-layer, and explicit-publisher authority causes:
//!     - `Declaration(PublisherAuthorityIdentityDeclarationError)` (preserving `PublisherAuthorityIdentityDeclarationError` from [`crate::declaration`] unchanged).
//!     - `Composition(IdentityCompositionRefusal)` (preserving `IdentityCompositionRefusal` from [`identity_port::acceptance`] unchanged).
//!     - `Receipt(IdentityDeclarationError)` (preserving `IdentityDeclarationError` from [`identity_port::declaration`] unchanged).
//!     - `DidAnchor { reason: DidAnchorRejectionReason, did_anchor_form: DidDocumentAnchorFormDescriptor }` (`IW-03`, `S42` over [`protocol_products::key_commitment`]).
//!     - `CapabilityLayerReuse { first_layer: IdentityCapabilityLayer, second_layer: IdentityCapabilityLayer }` (`IW-01` over `IdentityCapabilityLayer` from [`identity_port::declaration`], whose secret-bearing layers project `SecretCustodyClass::CustodyProtected` from [`boundary_wrappers::secret_wrapper`]).
//!     - `AuthorityBinding { reason: AuthorityBindingRejectionReason, chain_forms: SuiteChainFormsIdentifier, principal_form: PrincipalIdFormDescriptor, envelope_public_key_form: Option<EnvelopePublicKeyFormDescriptor>, pop_statement_form: Option<PopStatementFormDescriptor> }` (`IW-01`, `IW-03`, `PC-01`, `S42` over [`protocol_products::compatibility_suite`], [`protocol_products::deployment_identity`], and [`protocol_products::envelope_and_pop_forms`]).
//!   - Preserved inner family-port error causes (boxed to keep `PublisherAuthorityIdentityCause` uniform and pointer-sized per inner arm, preserving every inner family error unchanged with zero lossy string conversion):
//!     - `Hashing { operation: HashingOperationKind, source: Box<HashingError> }` over [`hashing_port::declaration`] and [`hashing_port::error`].
//!     - `Signature { operation: SignatureOperationKind, source: Box<SignatureError> }` over [`signature_port::declaration`] and [`signature_port::error`].
//!     - `ChainForms { operation: ChainFormsOperationKind, source: Box<ChainFormsError> }` over [`chain_forms_port::declaration`] and [`chain_forms_port::error`].
//!     - `Ledger { operation: ChainOperation, source: Box<ChainError> }` over [`chain_port::declaration`] and [`chain_port::error`].
//!   - Methods on `PublisherAuthorityIdentityCause`:
//!     - `const fn category(&self) -> PublisherAuthorityFailureCategory` (total classification mapping each variant to its `PublisherAuthorityFailureCategory`).
//!     - `const fn inner_port_family(&self) -> Option<PublisherAuthorityInnerPortFamily>` (mapping `Hashing`, `Signature`, `ChainForms`, and `Ledger` to `Some(PublisherAuthorityInnerPortFamily)` and all other variants to `None`).
//! - Compile-time-valid outcome classification, constructor parameters, and consuming recovery split (all move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug` rendering `unconsumed_single_use_inputs` solely as `Vec<SingleUseFormDescriptor>`, unconditional `PartialEq` and `Eq`):
//!   - `PublisherAuthorityIdentityErrorOutcome` enforcing pre-effect single-use recovery eligibility by construction via the narrowed disposition subsets from [`identity_port::error`]:
//!     - `Recoverable { disposition: IdentityRecoverableDisposition, unconsumed_single_use_inputs: Vec<SingleUseWrapper> }` (admitting `ValueRefusal` and `PreEffectFailure` with move-only `SingleUseWrapper` inputs from [`boundary_wrappers::single_use_wrapper`]).
//!     - `SettledOrAmbiguous { disposition: IdentityNonRecoverableDisposition }` (admitting `SettledPostEffect` and `AmbiguousInFlight` with zero single-use inputs by type).
//!   - `PublisherAuthorityIdentityErrorParams { pub operation: IdentityOperationKind, pub capability_layer: IdentityCapabilityLayer, pub recovery_action: IdentityRecoveryAction, pub stage_idempotency_key: Option<StageIdempotencyKey>, pub cause: PublisherAuthorityIdentityCause, pub outcome: PublisherAuthorityIdentityErrorOutcome }` over [`identity_port::declaration`], [`identity_port::error`], and [`boundary_wrappers::idempotency_primitives`].
//!   - `PublisherAuthorityIdentityErrorRecoverySplit { pub error_without_inputs: PublisherAuthorityIdentityError, pub unconsumed_single_use_inputs: Vec<SingleUseWrapper> }`.
//! - Uniquely owned thread-safe member error `PublisherAuthorityIdentityError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, `PartialEq`, `Eq`, form-descriptor-only `Debug`, `XA-04` secret-free `Display`, `std::error::Error`):
//!   - Boxes its private payload inside `Box<PublisherAuthorityIdentityErrorInner>` (`std::mem::size_of::<PublisherAuthorityIdentityError>() == std::mem::size_of::<usize>()`), keeping `Result<T, PublisherAuthorityIdentityError>` pointer-sized under `-D clippy::result-large-err`.
//!   - Stores private narrowed disposition tag (`IdentityDispositionNarrowing` from [`identity_port::error`]) alongside `operation`, `capability_layer`, `recovery_action`, `stage_idempotency_key`, `cause`, and `unconsumed_single_use_inputs: Vec<SingleUseWrapper>`.
//!     Rationale: storing `IdentityDispositionNarrowing` privately inside `PublisherAuthorityIdentityErrorInner` makes `PublisherAuthorityIdentityError::new` and `PublisherAuthorityIdentityError::into_identity_error` single exhaustive matches with zero runtime re-checking, zero `unwrap`/`expect`/`panic!`, and zero illegal `(disposition, unconsumed_single_use_inputs)` combinations.
//!   - Total infallible constructor `PublisherAuthorityIdentityError::new(params: PublisherAuthorityIdentityErrorParams) -> PublisherAuthorityIdentityError`.
//!   - Non-consuming metadata and cause inspectors:
//!     - `const fn member_identifier(&self) -> IdentityIdentifier` (always `PUBLISHER_AUTHORITY_MEMBER_IDENTIFIER` from [`crate::declaration`]).
//!     - `const fn operation(&self) -> IdentityOperationKind`
//!     - `const fn capability_layer(&self) -> IdentityCapabilityLayer`
//!     - `const fn capability_layer_custody_class(&self) -> Option<SecretCustodyClass>` (delegating to `IdentityCapabilityLayer::custody_class` onto [`boundary_wrappers::secret_wrapper`]).
//!     - `const fn disposition(&self) -> IdentityDisposition`
//!     - `const fn recovery_action(&self) -> IdentityRecoveryAction`
//!     - `const fn category(&self) -> PublisherAuthorityFailureCategory`
//!     - `const fn stage_idempotency_key(&self) -> Option<&StageIdempotencyKey>`
//!     - `const fn cause(&self) -> &PublisherAuthorityIdentityCause`
//!     - `const fn inner_port_family(&self) -> Option<PublisherAuthorityInnerPortFamily>`
//!     - Typed preserved-cause reference accessors: `fn declaration_error(&self) -> Option<&PublisherAuthorityIdentityDeclarationError>`, `fn composition_refusal(&self) -> Option<&IdentityCompositionRefusal>`, `fn receipt_error(&self) -> Option<&IdentityDeclarationError>`, `fn hashing_error(&self) -> Option<&HashingError>`, `fn signature_error(&self) -> Option<&SignatureError>`, `fn chain_forms_error(&self) -> Option<&ChainFormsError>`, and `fn chain_error(&self) -> Option<&ChainError>`.
//!     - Form-descriptor-only single-use inspectors: `fn has_unconsumed_single_use_inputs(&self) -> bool`, `fn unconsumed_single_use_input_count(&self) -> usize`, and `fn unconsumed_single_use_forms(&self) -> Vec<SingleUseFormDescriptor>` (preserving positional order without reading secret bytes).
//!   - Consuming by-value single-use recovery extractors and family-error conversion:
//!     - `fn into_unconsumed_single_use_inputs(self) -> Vec<SingleUseWrapper>`
//!     - `fn into_recovery_split(self) -> PublisherAuthorityIdentityErrorRecoverySplit`
//!     - `fn into_identity_error(self) -> IdentityError` (splits any unconsumed `Vec<SingleUseWrapper>` by move, boxes `error_without_inputs` unchanged as `BoxedIdentityMemberError`, and constructs `IdentityError` infallibly via `IdentityError::from_recoverable_member_source` on `IdentityDispositionNarrowing::Recoverable` or `IdentityError::from_non_recoverable_member_source` on `IdentityDispositionNarrowing::SettledOrAmbiguous`).
//!   - Trait implementations:
//!     - `std::error::Error::source(&self) -> Option<&(dyn std::error::Error + 'static)>` returning `Some(error)` for `Declaration`, `Composition`, `Receipt`, `Hashing`, `Signature`, `ChainForms`, and `Ledger`, and `None` for local `DidAnchor`, `CapabilityLayerReuse`, and `AuthorityBinding` causes.
//!     - Unconditional `PartialEq` and `Eq` across all build configurations comparing `operation`, `capability_layer`, `recovery_action`, `stage_idempotency_key`, `disposition`, and `cause` (delegating `PublisherAuthorityIdentityDeclarationError`, `IdentityCompositionRefusal`, `IdentityDeclarationError`, `HashingError`, `SignatureError`, and `ChainError` to `PartialEq`; delegating `ChainFormsError` to `PartialEq` under `#[cfg(any(test, feature = "test-support"))]` and to `(err.disposition(), err.context(), err.refusal_detail())` under `#[cfg(not(any(test, feature = "test-support")))]`), plus `unconsumed_single_use_forms()` under `#[cfg(not(any(test, feature = "test-support")))]` or constant-time `SingleUseWrapper` slice equality under `#[cfg(any(test, feature = "test-support"))]`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `PublisherAuthorityIdentityErrorParams` (`PublisherAuthorityIdentityErrorParamsOverrides`, `build_publisher_authority_identity_error_params`), `PublisherAuthorityIdentityError` (`build_publisher_authority_identity_error`), and `PublisherAuthorityIdentityErrorRecoverySplit` (`PublisherAuthorityIdentityErrorRecoverySplitOverrides`, `build_publisher_authority_identity_error_recovery_split`), with zero enum builders on closed-set or sum enums.
//!
//! Branches (`PublisherAuthorityErrorDomain`, `PublisherAuthorityFailureCategory`, `PublisherAuthorityInnerPortFamily`, `DidAnchorRejectionReason`, and `AuthorityBindingRejectionReason` `ALL`, `Ord`, `name`, `wire_code`, `Display::fmt`, `try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, and `TryFrom<u8>`):
//! - `BRANCH-IDENTITY-ERROR-IDENTIFIER-ORDER-SPELLING-AND-CODE`: Condition: `ALL`, `Ord::cmp`, `name(self)`, `wire_code(self)`, or `Display::fmt` is evaluated on `PublisherAuthorityErrorDomain`, `PublisherAuthorityFailureCategory`, `PublisherAuthorityInnerPortFamily`, `DidAnchorRejectionReason`, or `AuthorityBindingRejectionReason`.
//!   Decision: derived `Ord` matches strictly ascending `ALL` and nonzero `u8` `wire_code` order (`1_u8..=N_u8`, `0_u8` reserved), exhaustive `match` maps each closed variant to its distinct lowercase snake-case `&'static str` spelling and nonzero `u8` wire code, and `Display::fmt` delegates to `self.name()`.
//!   Dependency: `std::fmt::Formatter::write_str` on `Display::fmt`.
//!   Outcome: returns the canonical `&'static str`, nonzero `u8`, ascending ordering, or `std::fmt::Result`.
//! - `BRANCH-IDENTITY-ERROR-IDENTIFIER-ADMIT-KNOWN`: Condition: boundary `name: &str` or `wire_code: u8` matches a declared variant in the target identifier's `ALL` slice.
//!   Decision: total scan over `ALL` selects the unique variant owning `name` or `wire_code`.
//!   Dependency: `<Identifier>::name` or `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTITY-ERROR-IDENTIFIER-REFUSE-UNKNOWN`: Condition: boundary `name: &str` or `wire_code: u8` (including reserved `0_u8`, empty, uppercase, or whitespace-padded text) matches no variant in `ALL`.
//!   Decision: fails closed under the target identifier's `PublisherAuthorityErrorDomain` tag.
//!   Dependency: `<Identifier>::name` or `<Identifier>::wire_code`.
//!   Outcome: returns `Err(PublisherAuthorityErrorIdentifierRefusal::UnrecognizedName { domain, unrecognized_name })` or `Err(PublisherAuthorityErrorIdentifierRefusal::InvalidWireCode { domain, wire_code })`.
//!
//! Branches (`PublisherAuthorityIdentityCause::category` and `inner_port_family`):
//! - `BRANCH-IDENTITY-CAUSE-CLASSIFICATION`: Condition: `category(&self)` or `inner_port_family(&self)` is evaluated on any closed `PublisherAuthorityIdentityCause` variant.
//!   Decision: exhaustive `match` maps `Declaration` to `DeclarationInvariant`, `Composition` to `CompositionAdmission`, `Receipt` to `ReceiptDecode`, `DidAnchor` to `DidAnchorConflict`, `CapabilityLayerReuse` to `CapabilityLayerReuse`, `AuthorityBinding` to `AuthorityVerification`, and all four inner-port variants (`Hashing`, `Signature`, `ChainForms`, `Ledger`) to `InnerPortFailure`; `inner_port_family` returns `Some(PublisherAuthorityInnerPortFamily::{Hashing, Signature, TranscriptForms, ChainLedger})` solely on the matching inner-port variant and `None` otherwise.
//!   Dependency: none.
//!   Outcome: returns the exact `PublisherAuthorityFailureCategory` or `Option<PublisherAuthorityInnerPortFamily>`.
//!
//! Branches (`PublisherAuthorityIdentityError::new`):
//! - `BRANCH-IDENTITY-ERROR-NEW-RECOVERABLE`: Condition: `params.outcome` is `PublisherAuthorityIdentityErrorOutcome::Recoverable { disposition, unconsumed_single_use_inputs }`.
//!   Decision: single exhaustive `match` with zero runtime checks stores `IdentityDispositionNarrowing::Recoverable(disposition)`, moves `params.operation`, `params.capability_layer`, `params.recovery_action`, `params.stage_idempotency_key`, `params.cause`, and `unconsumed_single_use_inputs` into `Box<PublisherAuthorityIdentityErrorInner>`.
//!   Dependency: `Box::new`.
//!   Outcome: returns uniquely owned pointer-sized `PublisherAuthorityIdentityError` preserving all moved `SingleUseWrapper` inputs (`IW-01`, `IW-03`, `PC-01`, `XA-04`, `S42`).
//! - `BRANCH-IDENTITY-ERROR-NEW-SETTLED-OR-AMBIGUOUS`: Condition: `params.outcome` is `PublisherAuthorityIdentityErrorOutcome::SettledOrAmbiguous { disposition }`.
//!   Decision: single exhaustive `match` with zero runtime checks stores `IdentityDispositionNarrowing::SettledOrAmbiguous(disposition)`, moves `params.operation`, `params.capability_layer`, `params.recovery_action`, `params.stage_idempotency_key`, and `params.cause`, and sets `unconsumed_single_use_inputs` to an empty `Vec` inside `Box<PublisherAuthorityIdentityErrorInner>`.
//!   Dependency: `Box::new`.
//!   Outcome: returns uniquely owned pointer-sized `PublisherAuthorityIdentityError` with `has_unconsumed_single_use_inputs() == false`.
//!
//! Branches (`PublisherAuthorityIdentityError` metadata, preserved-cause, and single-use form inspectors):
//! - `BRANCH-IDENTITY-ERROR-METADATA-ACCESSORS`: Condition: `member_identifier`, `operation`, `capability_layer`, `capability_layer_custody_class`, `disposition`, `recovery_action`, `category`, `stage_idempotency_key`, `cause`, or `inner_port_family` is called on `&PublisherAuthorityIdentityError`.
//!   Decision: returns `PUBLISHER_AUTHORITY_MEMBER_IDENTIFIER` on `member_identifier`, delegates `capability_layer_custody_class` to `IdentityCapabilityLayer::custody_class`, widens the private `IdentityDispositionNarrowing` tag via `IdentityRecoverableDisposition::into_disposition` or `IdentityNonRecoverableDisposition::into_disposition` on `disposition`, and reads stored fields or `PublisherAuthorityIdentityCause` projections without cloning.
//!   Dependency: `PUBLISHER_AUTHORITY_MEMBER_IDENTIFIER` from [`crate::declaration`], `IdentityCapabilityLayer::custody_class` from [`identity_port::declaration`], `IdentityRecoverableDisposition::into_disposition` and `IdentityNonRecoverableDisposition::into_disposition` from [`identity_port::error`], and `PublisherAuthorityIdentityCause::{category, inner_port_family}`.
//!   Outcome: returns the exact metadata value or borrow.
//! - `BRANCH-IDENTITY-ERROR-PRESERVED-INNER-ACCESSORS`: Condition: `declaration_error`, `composition_refusal`, `receipt_error`, `hashing_error`, `signature_error`, `chain_forms_error`, or `chain_error` is called on `&PublisherAuthorityIdentityError`.
//!   Decision: matches `self.inner.cause` against the corresponding variant (`Declaration`, `Composition`, `Receipt`, `Hashing`, `Signature`, `ChainForms`, or `Ledger`) and borrows the preserved inner error unchanged; all other causes yield `None`.
//!   Dependency: none.
//!   Outcome: returns `Some(&InnerError)` on a matching cause or `None` otherwise.
//! - `BRANCH-IDENTITY-ERROR-SINGLE-USE-FORM-INSPECTION`: Condition: `has_unconsumed_single_use_inputs`, `unconsumed_single_use_input_count`, or `unconsumed_single_use_forms` is called on `&PublisherAuthorityIdentityError`.
//!   Decision: inspects `self.inner.unconsumed_single_use_inputs` without consuming or exposing raw bytes; `unconsumed_single_use_forms` projects each element through `SingleUseWrapper::form_descriptor` in positional order.
//!   Dependency: `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `bool`, `usize`, or `Vec<SingleUseFormDescriptor>`.
//!
//! Branches (`PublisherAuthorityIdentityError::into_unconsumed_single_use_inputs`, `into_recovery_split`, and `into_identity_error`):
//! - `BRANCH-IDENTITY-ERROR-SINGLE-USE-EXTRACTION`: Condition: `into_unconsumed_single_use_inputs(self)` or `into_recovery_split(self)` is called by value on `PublisherAuthorityIdentityError`.
//!   Decision: moves `self.inner.unconsumed_single_use_inputs` out without cloning; `into_unconsumed_single_use_inputs` returns the moved `Vec<SingleUseWrapper>`, while `into_recovery_split` returns `PublisherAuthorityIdentityErrorRecoverySplit { error_without_inputs, unconsumed_single_use_inputs }` preserving `operation`, `capability_layer`, `recovery_action`, `stage_idempotency_key`, disposition, and `cause` on `error_without_inputs` with an empty `Vec`.
//!   Dependency: none.
//!   Outcome: returns `Vec<SingleUseWrapper>` or `PublisherAuthorityIdentityErrorRecoverySplit` with move-only single-use custody intact (`XA-04`).
//! - `BRANCH-IDENTITY-ERROR-INTO-IDENTITY-ERROR-RECOVERABLE`: Condition: `into_identity_error(self)` is called when the private disposition tag is `IdentityDispositionNarrowing::Recoverable(disposition)`.
//!   Decision: splits `unconsumed_single_use_inputs` from `self` via `into_recovery_split`, boxes `error_without_inputs` unchanged as `BoxedIdentityMemberError`, and invokes `IdentityError::from_recoverable_member_source` carrying `disposition`, `operation`, `capability_layer`, `recovery_action`, `member_source`, and `unconsumed_single_use_inputs` with zero runtime checks.
//!   Dependency: `IdentityError::from_recoverable_member_source` from [`identity_port::error`] and `Box::new`.
//!   Outcome: returns `IdentityError` infallibly with `downcast_member_source_ref::<PublisherAuthorityIdentityError>()` returning `Some(&error_without_inputs)` and all pre-effect `SingleUseWrapper` inputs preserved by move (`IW-01`, `IW-03`, `PC-01`, `XA-04`, `S42`).
//! - `BRANCH-IDENTITY-ERROR-INTO-IDENTITY-ERROR-SETTLED-OR-AMBIGUOUS`: Condition: `into_identity_error(self)` is called when the private disposition tag is `IdentityDispositionNarrowing::SettledOrAmbiguous(disposition)`.
//!   Decision: boxes `self` unchanged as `BoxedIdentityMemberError` (guaranteed empty `unconsumed_single_use_inputs` by invariant) and invokes `IdentityError::from_non_recoverable_member_source` carrying `disposition`, `operation`, `capability_layer`, `recovery_action`, and `member_source` with zero runtime checks.
//!   Dependency: `IdentityError::from_non_recoverable_member_source` from [`identity_port::error`] and `Box::new`.
//!   Outcome: returns `IdentityError` infallibly with `downcast_member_source_ref::<PublisherAuthorityIdentityError>()` returning `Some(&self)` and zero unconsumed single-use inputs.
//!
//! Branches (`PublisherAuthorityIdentityError`, `PublisherAuthorityIdentityCause`, `PublisherAuthorityIdentityErrorOutcome`, `PublisherAuthorityIdentityErrorParams`, `PublisherAuthorityIdentityErrorRecoverySplit`, and `PublisherAuthorityErrorIdentifierRefusal` trait implementations):
//! - `BRANCH-IDENTITY-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`: Condition: `Debug::fmt` or `Display::fmt` is evaluated on `PublisherAuthorityIdentityError`, `PublisherAuthorityIdentityCause`, `PublisherAuthorityIdentityErrorOutcome`, `PublisherAuthorityIdentityErrorParams`, `PublisherAuthorityIdentityErrorRecoverySplit`, or `PublisherAuthorityErrorIdentifierRefusal`.
//!   Decision: renders only closed identifier `name()` spellings, `IdentityRecoveryAction::guidance`, preserved inner error `Debug`/`Display`, and `Vec<SingleUseFormDescriptor>` (never reading raw secret, key, or single-use payload bytes, and never suggesting insecure bypasses per `XA-04`).
//!   Dependency: closed identifier `name()` accessors, `IdentityRecoveryAction::guidance` from [`identity_port::error`], `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`], and inner error `Debug`/`Display` implementations.
//!   Outcome: writes secret-free diagnostic text to the formatter.
//! - `BRANCH-IDENTITY-ERROR-SOURCE-CHAIN`: Condition: `std::error::Error::source(&self)` is evaluated on `PublisherAuthorityIdentityError` or `PublisherAuthorityErrorIdentifierRefusal`.
//!   Decision: on `PublisherAuthorityIdentityError`, returns `Some(error)` for `Declaration`, `Composition`, `Receipt`, `Hashing`, `Signature`, `ChainForms`, and `Ledger`, and `None` for local `DidAnchor`, `CapabilityLayerReuse`, and `AuthorityBinding` causes; on `PublisherAuthorityErrorIdentifierRefusal`, always returns `None`.
//!   Dependency: none.
//!   Outcome: returns `Option<&(dyn std::error::Error + 'static)>` preserving the exact inner error chain unchanged.
//! - `BRANCH-IDENTITY-ERROR-EQUALITY`: Condition: `PartialEq::eq` is evaluated on `PublisherAuthorityIdentityError`, `PublisherAuthorityIdentityCause`, `PublisherAuthorityIdentityErrorOutcome`, `PublisherAuthorityIdentityErrorParams`, or `PublisherAuthorityIdentityErrorRecoverySplit`.
//!   Decision: compares `operation`, `capability_layer`, `recovery_action`, `stage_idempotency_key`, disposition, and `cause` structurally (comparing `ChainFormsError` by `PartialEq` under `#[cfg(any(test, feature = "test-support"))]` and by `(disposition, context, refusal_detail)` in production builds), and compares `unconsumed_single_use_inputs` by `Vec<SingleUseFormDescriptor>` in production builds or constant-time `SingleUseWrapper` slice equality under `#[cfg(any(test, feature = "test-support"))]`.
//!   Dependency: `SingleUseWrapper::form_descriptor` (or `SingleUseWrapper::eq` under `test-support`) and inner error equality/inspectors.
//!   Outcome: returns `true` when all compared fields match and `false` otherwise.

mod diagnostics;
mod identifiers;
mod interface;
mod member_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_diagnostics_and_equality;
#[cfg(test)]
mod test_error_lifecycle;

pub use self::interface::{
    AuthorityBindingRejectionReason, AuthorityBindingRejectionReasonAdmissionReturn,
    DidAnchorRejectionReason, DidAnchorRejectionReasonAdmissionReturn,
    PublisherAuthorityErrorDomain, PublisherAuthorityErrorDomainAdmissionReturn,
    PublisherAuthorityErrorIdentifierRefusal, PublisherAuthorityFailureCategory,
    PublisherAuthorityFailureCategoryAdmissionReturn, PublisherAuthorityIdentityCause,
    PublisherAuthorityIdentityError, PublisherAuthorityIdentityErrorOutcome,
    PublisherAuthorityIdentityErrorParams, PublisherAuthorityIdentityErrorRecoverySplit,
    PublisherAuthorityInnerPortFamily, PublisherAuthorityInnerPortFamilyAdmissionReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    PublisherAuthorityIdentityErrorParamsOverrides,
    PublisherAuthorityIdentityErrorRecoverySplitOverrides,
    build_publisher_authority_identity_error, build_publisher_authority_identity_error_params,
    build_publisher_authority_identity_error_recovery_split,
};
