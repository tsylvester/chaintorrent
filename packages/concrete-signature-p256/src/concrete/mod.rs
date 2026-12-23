//! Cohesive deterministic `RFC 6979` `ECDSA P-256` `ISignaturePort` concrete implementation over private RustCrypto `p256` with zero `entropy-port` dependency in narrow `deps`, verified against Wycheproof test vectors and `signature-port` `test-support` producer and consumer contract runners, over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::intent_and_voucher_forms`], [`signature_port::declaration`], [`signature_port::error`], [`signature_port::port`], [`signature_port::acceptance`], and [`signature_port::call`].
//!
//! Deterministic `RFC 6979` `ECDSA P-256` (`SignatureIdentifier::P256`, `SignatureSchemeId::EcdsaP256`, `SignatureCollaboratorSet::None`, `SignatureKeyUsageIsolation::SingleSchemeIsolated`, `SignatureEffectProfile::PureInProcessTransform`) implements the cohesive dynamically dispatchable `ISignaturePort` (`sign` and `verify`) from [`signature_port::port`] across `LC08` upstream ingest attestations (including npm `name@version:integrity` verified on chain via `Base` `RIP-7212` and `Chain_PQ` `0x0B`), Stage-1 `Base` accounts and explicit-`IntentNonce` intents (`LC-13`, `IW-07`), and explicit-`VoucherNonce` claim-voucher attestations (`CR-03`) without address derivation, subset-only public-key recovery, or post-quantum anchor rotation and `Chain_PQ` migration authority.
//! Behind the family boundary, every RustCrypto `p256` key, signature, and verification handle, every `tiny-keccak` `cSHAKE256` sponge state, and every concrete internal input and output object stays strictly private inside this folder with zero vendor types on the public surface, zero `entropy-port` or `hashing-port` collaborator handles in narrow constructor parameters, zero `clock-port` dependency, and zero irreversible side effects.
//! Transient secret signing scalars remain inside zeroize-on-drop `SecretWrapper` from [`boundary_wrappers::secret_wrapper`], move-only `SingleUseSigningMaterial` over [`boundary_wrappers::single_use_wrapper`], and private zeroize-on-drop RustCrypto `p256` signing keys scrubbed on every exit path, never entering errors, `Debug`, `Display`, or telemetry.
//!
//! Requirements:
//! - `CR-03`
//! - `IW-07`
//! - `LC-13`
//! - `LC08`
//!
//! Architectural surface, owned types, and private cryptographic contract:
//! - Constructor parameter object and concrete class (one boundary-implementing class per folder, zero standalone exported production functions beside the class, zero production `Default` implementations so callers cannot instantiate the concrete without passing zero-setting admission in [`crate::settings`]):
//!   - `P256SignatureConcreteParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub settings: P256Settings }`), carrying already-admitted `P256Settings` from [`crate::settings`] and zero collaborator handles (`SignatureCollaboratorSet::None`, holding only what this concrete calls).
//!   - `P256SignatureConcrete` (`Clone`, secret-free `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, holding private `declaration: P256Declaration` from [`crate::declaration`], zero `Arc`/`Rc` handles, zero mutable state, zero lock guards, and zero vendor fields):
//!     - Infallible constructor `pub fn new(params: P256SignatureConcreteParams) -> Self` — delegates to `P256Declaration::new(P256DeclarationParams { settings: params.settings })` with zero runtime checks, `unwrap`, `expect`, or `panic!`.
//!       Because `P256Settings` is admitted at the configuration boundary in [`crate::settings`] and `P256Declaration::new` is infallible, construction carries no unreachable error arm (`CR-03`, `LC08`).
//!     - Bound settings and declaration accessors:
//!       `pub const fn settings(&self) -> P256Settings`, `pub const fn declaration(&self) -> &P256Declaration`, and `pub const fn member_declaration(&self) -> &SignatureMemberDeclaration`.
//!     - `impl ISignaturePort for P256SignatureConcrete` implementing `sign<'a>(&'a self, params: SignatureSignParams, payload: SignatureSignPayload) -> SignatureSignFuture<'a>` and `verify<'a>(&'a self, params: SignatureVerifyParams, payload: SignatureVerifyPayload) -> SignatureVerifyFuture<'a>` from [`signature_port::port`]:
//!       Both methods return heap-allocated `Send` futures completing without thread-blocking calls, lock guards, or span guards held across `.await` points and remain cancel-safe prior to `SingleUseSigningMaterial::commit`.
//! - Private `CT-KEY-COMMIT-V1` key-commitment verification (`CR-03`, `LC-13`):
//!   - Computes every `BYTES64_IDENTIFIER_BYTES` (`64`-byte, `512`-bit) key commitment via `NIST SP 800-185` `cSHAKE256(X, L = 512, N = b"", S = b"CT-KEY-COMMIT-V1")` (`tiny_keccak::CShake::v256(b"", KEY_COMMITMENT_DOMAIN_TAG)` using `KEY_COMMITMENT_DOMAIN_TAG` from [`protocol_products::key_commitment`]) over `X = SignatureSchemeId::EcdsaP256.frame_commitment_preimage(public_key_bytes)` (`b"CT-KEY-COMMIT-V1" ‖ u16be(0x0007) ‖ u32be(|pk|) ‖ pk`).
//!     Empty `N = b""` complies with `NIST SP 800-185` and non-empty `S = b"CT-KEY-COMMIT-V1"` enforces `bytepad` plus `0x04` `cSHAKE` domain padding rather than collapsing to `SHAKE256` (`0x1F`), keeping commitments bit-for-bit identical across all `concrete-signature-*` packages and verifiers while preserving `SignatureCollaboratorSet::None` with zero `hashing-port` collaborator.
//!   - During `sign`, `VerifyingKeyFormDescriptor::EcdsaP256` admits both `33`-byte compressed (`ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES`) and `65`-byte uncompressed (`ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES`) `SEC1` public-key encodings while `SigningKeyView` carries only the `32`-byte scalar and `public_key_commitment`; accordingly, `sign` derives the `P-256` public point from the decoded signing scalar and accepts `SigningKeyView::public_key_commitment` when it equals the `CT-KEY-COMMIT-V1` `cSHAKE256-512` commitment over either the derived `33`-byte compressed `SEC1` encoding or the derived `65`-byte uncompressed `SEC1` encoding (both cryptographically binding the exact derived public key), refusing every other value as `P256SignErrorReason::SigningKeyCommitmentMismatch`.
//!   - During `verify`, `VerifyingKeyView` carries explicit `public_key_bytes`, so `verify` requires `VerifyingKeyView::key_commitment` to equal the exact `CT-KEY-COMMIT-V1` `cSHAKE256-512` commitment over `VerifyingKeyView::public_key_bytes`, refusing any mismatch (including compressed-versus-uncompressed encoding substitution) as `P256VerifyErrorReason::VerifyingKeyCommitmentMismatch`.
//! - Private domain-context transcript framing and `RFC 6979` `ECDSA P-256` encoding contract (`CR-03`, `IW-07`, `LC-13`, `LC08`):
//!   - Under `SignatureContextPolicy::EmptyExternalStandard` (`UpstreamIngestEmptyContext`, `domain_context.is_empty()`), `sign` and `verify` operate directly over raw `SignatureMessageView::message_bytes` with standard `ECDSA-P256-SHA256` (`RFC 6979`) and zero added prefix so external `LC08` npm `name@version:integrity` attestations and Wycheproof `ECDSA P-256 SHA-256` vectors verify bit-for-bit without wrapper framing divergence.
//!   - Under `SignatureContextPolicy::RequiredNonEmpty` (`ClaimVoucherNonEmptyContext`, `BaseChainExplicitContextIntent`, `UpstreamIngestNonEmptyContext`, `domain_context` `1..=255` bytes), `ECDSA P-256` lacks a native context input, so `sign` and `verify` hash the injective framed transcript `b"CT-ECDSA-P256-CTX-V1" ‖ [layer_role.wire_code()] ‖ [u8::try_from(domain_context.len())] ‖ domain_context ‖ u32be(message_bytes.len()) ‖ message_bytes` sized via checked `usize::checked_add` and `u32::try_from`, cryptographically isolating every `(layer_role, domain_context, message_bytes)` tuple against cross-layer, cross-domain, and truncated-context substitutions (`CR-03`, `LC-13`).
//!   - `sign` emits canonical low-`S` normalized fixed `64`-byte big-endian `r ‖ s` signatures (`MIN_ECDSA_P256_SIGNATURE_BYTES`, fitting unconditionally within `MIN_ECDSA_P256_SIGNATURE_BYTES..=MAX_ECDSA_P256_SIGNATURE_BYTES` from [`protocol_products::intent_and_voucher_forms`] without risking `< 64`-byte short `ASN.1 DER` lengths and matching `Base` `RIP-7212` and `Chain_PQ` `0x0B` fixed-word layout).
//!   - `verify` admits both fixed `64`-byte big-endian `r ‖ s` signatures and canonical `64..=72`-byte `ASN.1 DER` signatures (disambiguating `64`-byte inputs starting with `[0x30, 0x3E, 0x02]` by checking strict canonical `DER` before fixed `r ‖ s`, while parsing `65..=72`-byte inputs strictly as canonical `DER`), refusing malformed framing, non-canonical `DER`, and zero or `>= n` `r`/`s` values as `P256VerifyErrorReason::InvalidSignatureEncoding`.
//!     After decoding valid `1 <= r, s < n`, `verify` normalizes `s` prior to RustCrypto `p256` verification so standard `ASN.1 DER` high-`S` values remain admissible for external `LC08` npm attestations and Wycheproof valid vectors without spurious low-`S` rejection (`CR-03`, `LC08`), while replay keying remains strictly explicit-nonce over `SignatureVerificationProduct` (`IntentNonce` and `VoucherNonce` from [`protocol_products::intent_and_voucher_forms`], omitting raw signature bytes, `LC-13`).
//! - Direct workspace instrumentation (`tracing`) and shared `telemetry-capture` verification:
//!   - Every `ISignaturePort::sign` and `ISignaturePort::verify` invocation executes inside a direct `tracing::info_span!("p256_signature_concrete", ...)` carrying hex-formatted `run_key` (`correlation_id`) and `stage_id` (`stage_identity_digest`) from `payload.idempotency_key` in [`boundary_wrappers::idempotency_primitives`], `member_identifier = P256_MEMBER_IDENTIFIER.name()`, and `operation = SignatureOperationKind::name`.
//!   - Every outcome emits one secret-free structured event inside that span (`tracing::info!` on `Ok` carrying `duration_micros: u128`, `member_identifier`, `operation`, and the emitted form descriptor `.name()`; `tracing::warn!` on `Err` carrying `duration_micros: u128`, `member_identifier`, `operation`, `disposition = SignatureDisposition::ValueRefusal.name()`, `reason_kind = P256ErrorKind::name`, and `refusal_detail` / `expected_slot` rendered strictly from canonical `.name()` spellings), never logging raw secret scalars, raw public-key bytes, raw signature bytes, or raw commitment bytes.
//!   - Monotonic elapsed microseconds are sampled via `std::time::Instant` under `#[cfg(not(target_arch = "wasm32"))]` and recorded as `0_u128` under `#[cfg(target_arch = "wasm32")]` strictly for the structured `tracing` outcome event without entering any return product, error, or branch decision, keeping this concrete deterministic, WASM-compatible, and independent of `clock-port`.
//!   - Tests capture and assert spans, enter/exit counts, outcome events, and secret-free redaction exclusively through `telemetry_capture::capture` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`, zero local `tracing::Subscriber`, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache`, and zero retries, warm-up calls, yields, sleeps, or locks).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned constructor-params overrides `P256SignatureConcreteParamsOverrides` (`#[derive(Default)]`, `{ pub settings: Option<P256Settings> }`), builder `pub fn build_p256_signature_concrete_params(overrides: P256SignatureConcreteParamsOverrides) -> P256SignatureConcreteParams` (defaulting `settings` via `build_p256_settings(Default::default())` from [`crate::settings`]), and real-instance builder `pub fn build_p256_signature_concrete(overrides: P256SignatureConcreteParamsOverrides) -> P256SignatureConcrete` (calling `P256SignatureConcrete::new(build_p256_signature_concrete_params(overrides))`), omitting invalidators and class mocks because `P256SignatureConcreteParams` carries only already-admitted `P256Settings` and `P256SignatureConcrete` is an owned concrete class.
//! - Verification suite (`test.rs`):
//!   - Exercises Wycheproof `ECDSA P-256 SHA-256` vectors (valid `DER` including high-`S`, invalid `DER`, zero/out-of-range `r`/`s`, invalid `SEC1` points, and signature mismatches), `RFC 6979` determinism, `LC08` npm `name@version:integrity` attestations, `Base` intents (`IW-07`, `LC-13`), claim vouchers (`CR-03`), disallowed-layer refusals, single-use pre-effect move recovery, `telemetry_capture::capture` instrumentation assertions, and reusable `run_signature_producer_contract` and `run_signature_consumer_contract` runners from [`signature_port::call`] wired with `P256SignatureConcrete` under `SignatureIdentifier::P256` in `SignatureCallDeps`.
//!
//! Branches (`P256SignatureConcrete::new`):
//! - `BRANCH-NEW-P256-SIGNATURE-CONCRETE`: Condition: `P256SignatureConcrete::new(params)` is called with `P256SignatureConcreteParams { settings }` holding admitted `P256Settings` from [`crate::settings`].
//!   Decision: constructs `P256Declaration::new(P256DeclarationParams { settings: params.settings })` binding `SignatureIdentifier::P256` with `SignatureCollaboratorSet::None` and zero runtime checks, `unwrap`, `expect`, or `panic!` (`CR-03`, `LC08`).
//!   Dependency: `P256Declaration::new` from [`crate::declaration`].
//!   Outcome: returns `P256SignatureConcrete` sealing the constructed `P256Declaration`.
//!
//! Branches (`P256SignatureConcrete::settings`, `P256SignatureConcrete::declaration`, `P256SignatureConcrete::member_declaration`):
//! - `BRANCH-ACCESS-SETTINGS-AND-DECLARATION`: Condition: `settings(&self)`, `declaration(&self)`, or `member_declaration(&self)` is called on a constructed `P256SignatureConcrete`.
//!   Decision: delegates directly to `self.declaration.settings()`, `&self.declaration`, or `self.declaration.member_declaration()` without cloning or re-validating.
//!   Dependency: `P256Declaration::settings` and `P256Declaration::member_declaration` from [`crate::declaration`].
//!   Outcome: returns `P256Settings`, `&P256Declaration`, or `&SignatureMemberDeclaration`.
//!
//! Branches (`P256SignatureConcreteParams` canonical `Ord` ordering):
//! - `BRANCH-CONCRETE-PARAMS-CANONICAL-ORDER`: Condition: `P256SignatureConcreteParams` values are compared via `PartialOrd` or `Ord` or collected into `BTreeSet` or `BTreeMap`.
//!   Decision: derived `Ord` orders `P256SignatureConcreteParams` deterministically by its `settings` field.
//!   Dependency: `Ord::cmp`.
//!   Outcome: returns deterministic `std::cmp::Ordering`.
//!
//! Branches (`P256SignatureConcrete::fmt` for `std::fmt::Debug`):
//! - `BRANCH-CONCRETE-DEBUG-SECRET-FREE`: Condition: `P256SignatureConcrete` is formatted via `std::fmt::Debug`.
//!   Decision: renders only the sealed `P256Declaration` metadata without vendor types or secret material (`CR-03`, `LC08`).
//!   Dependency: `P256Declaration::fmt` from [`crate::declaration`].
//!   Outcome: writes secret-free `Debug` output and returns `std::fmt::Result`.
//!
//! Branches (`ISignaturePort::sign` on `P256SignatureConcrete`):
//! - `BRANCH-SIGN-REFUSE-UNACCEPTED-FORM`: Condition: pre-decode `accept_signature_forms` refuses the received `SigningMaterialSlot` form or custody descriptor, `SignatureMessageProduct` form descriptor, or `params.plan_params` against `self.member_declaration()` and `P256_COLLABORATOR_SET` (including wrong operation, wrong scheme, disallowed layer role or context policy, or invalid signing custody descriptor).
//!   Decision: runs `accept_signature_forms` ahead of any `decode_receipt` call, wraps `P256SignErrorReason::SignatureAcceptance(refusal)` with `payload.input.signing_material.into_single_use()`, lifts via `P256Error::into_signature_error` with `Some(payload.idempotency_key)`, and emits a secret-free `tracing::warn!` outcome event inside `p256_signature_concrete` (`CR-03`, `IW-07`, `LC-13`, `LC08`).
//!   Dependency: `accept_signature_forms` from [`signature_port::acceptance`], `SigningMaterialSlot::into_single_use` from [`signature_port::declaration`], and `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`SignatureDisposition::ValueRefusal`, `SignatureRefusalDetail::ReceiptFormRefusal { expected_slot }`, `stage_idempotency_key: Some(payload.idempotency_key)`, unconsumed `SingleUseSigningMaterial` recovered by move when present).
//! - `BRANCH-SIGN-REFUSE-SIGNING-KEY-RECEIPT-DECODE`: Condition: pre-decode acceptance succeeds and borrow-only `payload.input.signing_material.decode_receipt` returns `Err(source)` for `P256_SIGNING_KEY_FORM`.
//!   Decision: preserves `SingleUseSigningMaterial` unconsumed without calling `commit`, wraps `P256SignErrorReason::SignatureDeclaration { stage: P256SignDeclarationStage::SigningKeyReceiptDecode, source }`, lifts via `P256Error::into_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`, `LC08`).
//!   Dependency: `accept_signature_forms` from [`signature_port::acceptance`], `SigningMaterialSlot::decode_receipt` and `SigningMaterialSlot::into_single_use` from [`signature_port::declaration`], and `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`ValueRefusal`, `MemberSource(Box<P256Error>)` recoverable via `downcast_member_source::<P256Error>()`, unconsumed `SingleUseSigningMaterial` recovered by move when present).
//! - `BRANCH-SIGN-REFUSE-MESSAGE-RECEIPT-DECODE`: Condition: signing-key receipt decode succeeds and `payload.input.message.decode_receipt` returns `Err(source)` for the received `SignatureMessageFormDescriptor`.
//!   Decision: preserves `SingleUseSigningMaterial` unconsumed before any commit, wraps `P256SignErrorReason::SignatureDeclaration { stage: P256SignDeclarationStage::MessageReceiptDecode, source }`, lifts via `P256Error::into_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`, `LC08`).
//!   Dependency: `SignatureMessageProduct::decode_receipt` and `SigningMaterialSlot::into_single_use` from [`signature_port::declaration`], and `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`ValueRefusal`, `MemberSource(Box<P256Error>)`, unconsumed `SingleUseSigningMaterial` recovered by move when present).
//! - `BRANCH-SIGN-REFUSE-CONTEXT-OUTSIDE-STAGE-BOUNDS`: Condition: both receipt decodes succeed and `message_view.domain_context.len()` falls outside `params.plan_params.declared_context_bounds()`.
//!   Decision: refuses narrowed stage-plan context-length violation before cryptographic signing, preserves `SingleUseSigningMaterial` unconsumed, wraps `P256SignErrorReason::DomainContextOutsideStageBounds { min_bytes, max_bytes, actual_bytes }`, lifts via `P256Error::into_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`, `LC08`).
//!   Dependency: `SignatureStagePlanParams::declared_context_bounds` and `SigningMaterialSlot::into_single_use` from [`signature_port::declaration`], and `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`ValueRefusal`, `MemberSource(Box<P256Error>)`, unconsumed `SingleUseSigningMaterial` recovered by move when present).
//! - `BRANCH-SIGN-REFUSE-EXCLUDED-KEY-COMMITMENT`: Condition: decoded context length lies within `declared_context_bounds` and `params.plan_params.contains_disallowed_component_commitment(&signing_key_view.public_key_commitment)` is `true`.
//!   Decision: refuses signing with an excluded key commitment ahead of cryptographic signing, preserves `SingleUseSigningMaterial` unconsumed, wraps `P256SignErrorReason::ExcludedKeyCommitment`, lifts via `P256Error::into_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`).
//!   Dependency: `SignatureStagePlanParams::contains_disallowed_component_commitment` and `SigningMaterialSlot::into_single_use` from [`signature_port::declaration`], and `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`ValueRefusal`, `MemberSource(Box<P256Error>)`, unconsumed `SingleUseSigningMaterial` recovered by move when present).
//! - `BRANCH-SIGN-REFUSE-INVALID-SIGNING-KEY-SCALAR`: Condition: bounds and exclusion checks pass and private RustCrypto `p256::ecdsa::SigningKey::from_bytes` refuses the decoded `32`-byte `SEC1` scalar (such as scalar `>= n`).
//!   Decision: confines the vendor scalar error into `P256SignErrorReason::InvalidSigningKeyScalar` with zero vendor type leakage, preserves `SingleUseSigningMaterial` unconsumed, lifts via `P256Error::into_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`).
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`], `SigningMaterialSlot::into_single_use` from [`signature_port::declaration`], and `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`ValueRefusal`, `MemberSource(Box<P256Error>)`, unconsumed `SingleUseSigningMaterial` recovered by move when present).
//! - `BRANCH-SIGN-REFUSE-SIGNING-KEY-COMMITMENT-MISMATCH`: Condition: the decoded `p256` signing scalar is valid and `signing_key_view.public_key_commitment` matches neither the `CT-KEY-COMMIT-V1` `cSHAKE256-512` commitment over the derived `33`-byte compressed `SEC1` public key nor that over the derived `65`-byte uncompressed `SEC1` public key.
//!   Decision: refuses mismatched key-commitment binding ahead of signing, preserves `SingleUseSigningMaterial` unconsumed, wraps `P256SignErrorReason::SigningKeyCommitmentMismatch`, lifts via `P256Error::into_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`, `LC-13`).
//!   Dependency: `SignatureSchemeId::frame_commitment_preimage` from [`protocol_products::key_commitment`], `SigningMaterialSlot::into_single_use` from [`signature_port::declaration`], and `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`ValueRefusal`, `MemberSource(Box<P256Error>)`, unconsumed `SingleUseSigningMaterial` recovered by move when present).
//! - `BRANCH-SIGN-REFUSE-CRYPTOGRAPHIC-SIGNING-FAILURE`: Condition: key-commitment verification succeeds and private RustCrypto `p256` deterministic `RFC 6979` signing returns an error (or transcript length framing overflows checked bounds).
//!   Decision: confines the signing failure into `P256SignErrorReason::SigningFailed` with zero vendor type leakage, preserves `SingleUseSigningMaterial` unconsumed, lifts via `P256Error::into_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`, `LC08`).
//!   Dependency: `SigningMaterialSlot::into_single_use` from [`signature_port::declaration`] and `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`ValueRefusal`, `MemberSource(Box<P256Error>)`, unconsumed `SingleUseSigningMaterial` recovered by move when present).
//! - `BRANCH-SIGN-REFUSE-OUTPUT-ENCODE`: Condition: deterministic `RFC 6979` signing produces low-`S` fixed `64`-byte `r ‖ s` bytes and `DigitalSignatureProduct::try_new` returns `Err(source)`.
//!   Decision: preserves `SingleUseSigningMaterial` unconsumed ahead of any commit, wraps `P256SignErrorReason::SignatureDeclaration { stage: P256SignDeclarationStage::DigitalSignatureOutputEncode, source }`, lifts via `P256Error::into_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`, `LC08`).
//!   Dependency: `DigitalSignatureProduct::try_new` and `SigningMaterialSlot::into_single_use` from [`signature_port::declaration`], and `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`ValueRefusal`, `MemberSource(Box<P256Error>)`, unconsumed `SingleUseSigningMaterial` recovered by move when present).
//! - `BRANCH-SIGN-REFUSE-SINGLE-USE-COMMIT`: Condition: `DigitalSignatureProduct::try_new` succeeds, `payload.input.signing_material` is `SigningMaterialSlot::SingleUse(single_use)`, and `single_use.commit(SingleUseCommitParams { mode: SingleUseCommitMode::OutputEmission })` returns `Err(commit_error)`.
//!   Decision: extracts `commit_error.reason().clone()` and `commit_error.into_unconsumed()`, wraps `P256SignErrorReason::SignatureDeclaration { stage: P256SignDeclarationStage::SingleUseMaterialCommit, source }` carrying `Some(unconsumed)`, lifts via `P256Error::into_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`, `LC08`).
//!   Dependency: `SingleUseSigningMaterial::commit` and `SingleUseSigningMaterialCommitError::into_unconsumed` from [`signature_port::declaration`], and `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`ValueRefusal`, `MemberSource(Box<P256Error>)`, unconsumed `SingleUseSigningMaterial` recovered by move).
//! - `BRANCH-SIGN-PERSISTENT-SUCCESS`: Condition: pre-decode acceptance, receipt decoding, stage-plan bounds and exclusion checks, scalar decoding, `CT-KEY-COMMIT-V1` commitment verification, deterministic `RFC 6979` low-`S` signing (over raw `message_bytes` for `EmptyExternalStandard` or injective `CT-ECDSA-P256-CTX-V1` framed transcript for `RequiredNonEmpty`), and `DigitalSignatureProduct::try_new` all succeed for `SigningMaterialSlot::Persistent`.
//!   Decision: scrubs transient secret intermediates on scope exit and emits a secret-free `tracing::info!` outcome event carrying `duration_micros`, `member_identifier`, `operation`, and `P256_SIGNATURE_FORM.name()` inside `p256_signature_concrete` (`CR-03`, `IW-07`, `LC-13`, `LC08`).
//!   Dependency: `accept_signature_forms` from [`signature_port::acceptance`], `SignatureSchemeId::frame_commitment_preimage` from [`protocol_products::key_commitment`], and `SigningMaterialSlot::decode_receipt`, `SignatureMessageProduct::decode_receipt`, and `DigitalSignatureProduct::try_new` from [`signature_port::declaration`].
//!   Outcome: returns `Ok(DigitalSignatureProduct)` bound to `P256_SIGNATURE_FORM`, `P256_SCHEME_ID`, `P256_KEY_USAGE_ISOLATION`, `message_view.layer_role`, `message_view.context_policy`, `signing_key_view.public_key_commitment`, and canonical low-`S` fixed `64`-byte `r ‖ s` signature bytes.
//! - `BRANCH-SIGN-SINGLE-USE-SUCCESS`: Condition: pre-decode acceptance, borrow-only receipt decoding, stage-plan bounds and exclusion checks, scalar decoding, `CT-KEY-COMMIT-V1` commitment verification, deterministic `RFC 6979` low-`S` signing, and `DigitalSignatureProduct::try_new` all succeed for `SigningMaterialSlot::SingleUse`, and `SingleUseSigningMaterial::commit` succeeds under `SingleUseCommitMode::OutputEmission`.
//!   Decision: consumes `SingleUseSigningMaterial` once strictly after output encoding succeeds, scrubs transient secret intermediates on scope exit, and emits a secret-free `tracing::info!` outcome event inside `p256_signature_concrete` (`CR-03`, `IW-07`, `LC-13`, `LC08`).
//!   Dependency: `accept_signature_forms` from [`signature_port::acceptance`], `SignatureSchemeId::frame_commitment_preimage` from [`protocol_products::key_commitment`], `SingleUseCommitParams` / `SingleUseCommitMode::OutputEmission` from [`boundary_wrappers::single_use_wrapper`], and `SigningMaterialSlot::decode_receipt`, `SignatureMessageProduct::decode_receipt`, `DigitalSignatureProduct::try_new`, and `SingleUseSigningMaterial::commit` from [`signature_port::declaration`].
//!   Outcome: commits `SingleUseSigningMaterial` once and returns `Ok(DigitalSignatureProduct)` bound to `P256_SIGNATURE_FORM` and canonical low-`S` fixed `64`-byte `r ‖ s` signature bytes.
//!
//! Branches (`ISignaturePort::verify` on `P256SignatureConcrete`):
//! - `BRANCH-VERIFY-REFUSE-UNACCEPTED-FORM`: Condition: pre-decode `accept_signature_forms` refuses the received `VerifyingKeyProduct`, `SignatureMessageProduct`, or `DigitalSignatureProduct` form descriptor or `params.plan_params` against `self.member_declaration()` and `P256_COLLABORATOR_SET` (including wrong operation, wrong scheme, or disallowed layer role or context policy).
//!   Decision: runs `accept_signature_forms` ahead of any `decode_receipt` call, wraps `P256VerifyErrorReason::SignatureAcceptance(refusal)`, lifts via `P256Error::into_signature_error` with `Some(payload.idempotency_key)`, and emits a secret-free `tracing::warn!` outcome event inside `p256_signature_concrete` (`CR-03`, `IW-07`, `LC-13`, `LC08`).
//!   Dependency: `accept_signature_forms` from [`signature_port::acceptance`] and `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`SignatureDisposition::ValueRefusal`, `SignatureRefusalDetail::ReceiptFormRefusal { expected_slot }`, `stage_idempotency_key: Some(payload.idempotency_key)`, `unconsumed_signing_material: None`).
//! - `BRANCH-VERIFY-REFUSE-VERIFYING-KEY-RECEIPT-DECODE`: Condition: pre-decode acceptance succeeds and `payload.input.verifying_key.decode_receipt` returns `Err(source)` for `P256_VERIFYING_KEY_FORM`.
//!   Decision: wraps `P256VerifyErrorReason::SignatureDeclaration { stage: P256VerifyDeclarationStage::VerifyingKeyReceiptDecode, source }`, lifts via `P256Error::into_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`, `LC08`).
//!   Dependency: `VerifyingKeyProduct::decode_receipt` from [`signature_port::declaration`] and `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`ValueRefusal`, `MemberSource(Box<P256Error>)` recoverable via `downcast_member_source::<P256Error>()`, `unconsumed_signing_material: None`).
//! - `BRANCH-VERIFY-REFUSE-MESSAGE-RECEIPT-DECODE`: Condition: verifying-key receipt decode succeeds and `payload.input.message.decode_receipt` returns `Err(source)` for the received `SignatureMessageFormDescriptor`.
//!   Decision: wraps `P256VerifyErrorReason::SignatureDeclaration { stage: P256VerifyDeclarationStage::MessageReceiptDecode, source }`, lifts via `P256Error::into_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`, `LC08`).
//!   Dependency: `SignatureMessageProduct::decode_receipt` from [`signature_port::declaration`] and `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`ValueRefusal`, `MemberSource(Box<P256Error>)`, `unconsumed_signing_material: None`).
//! - `BRANCH-VERIFY-REFUSE-DIGITAL-SIGNATURE-RECEIPT-DECODE`: Condition: verifying-key and message receipt decodes succeed and `payload.input.signature.decode_receipt` returns `Err(source)` for `P256_SIGNATURE_FORM`.
//!   Decision: wraps `P256VerifyErrorReason::SignatureDeclaration { stage: P256VerifyDeclarationStage::DigitalSignatureReceiptDecode, source }`, lifts via `P256Error::into_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`, `LC08`).
//!   Dependency: `DigitalSignatureProduct::decode_receipt` from [`signature_port::declaration`] and `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`ValueRefusal`, `MemberSource(Box<P256Error>)`, `unconsumed_signing_material: None`).
//! - `BRANCH-VERIFY-REFUSE-CONTEXT-OUTSIDE-STAGE-BOUNDS`: Condition: all three receipt decodes succeed and `message_view.domain_context.len()` falls outside `params.plan_params.declared_context_bounds()`.
//!   Decision: refuses narrowed stage-plan context-length violation ahead of cryptographic verification, wraps `P256VerifyErrorReason::DomainContextOutsideStageBounds { min_bytes, max_bytes, actual_bytes }`, lifts via `P256Error::into_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`, `LC08`).
//!   Dependency: `SignatureStagePlanParams::declared_context_bounds` from [`signature_port::declaration`] and `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`ValueRefusal`, `MemberSource(Box<P256Error>)`, `unconsumed_signing_material: None`).
//! - `BRANCH-VERIFY-REFUSE-EXCLUDED-KEY-COMMITMENT`: Condition: context bounds pass and `params.plan_params.contains_disallowed_component_commitment(&verifying_key_view.key_commitment)` is `true`.
//!   Decision: refuses verifying against an excluded key commitment, wraps `P256VerifyErrorReason::ExcludedKeyCommitment`, lifts via `P256Error::into_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`).
//!   Dependency: `SignatureStagePlanParams::contains_disallowed_component_commitment` from [`signature_port::declaration`] and `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`ValueRefusal`, `MemberSource(Box<P256Error>)`, `unconsumed_signing_material: None`).
//! - `BRANCH-VERIFY-REFUSE-SIGNER-KEY-COMMITMENT-MISMATCH`: Condition: exclusion checks pass and `verifying_key_view.key_commitment != signature_view.signer_key_commitment`.
//!   Decision: refuses cross-slot signer-commitment disagreement ahead of cryptographic verification, wraps `P256VerifyErrorReason::SignerKeyCommitmentMismatch`, lifts via `P256Error::into_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`, `LC-13`).
//!   Dependency: `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`ValueRefusal`, `MemberSource(Box<P256Error>)`, `unconsumed_signing_material: None`).
//! - `BRANCH-VERIFY-REFUSE-SIGNATURE-LAYER-OR-CONTEXT-MISMATCH`: Condition: signer commitments match and `message_view.layer_role != signature_view.layer_role` or `message_view.context_policy != signature_view.context_policy`.
//!   Decision: refuses cross-layer or cross-context substitution between `SignatureMessageView` and `DigitalSignatureView`, wraps `P256VerifyErrorReason::SignatureLayerOrContextMismatch { expected_layer_role, actual_layer_role, expected_context_policy, actual_context_policy }`, lifts via `P256Error::into_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`, `LC08`).
//!   Dependency: `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`ValueRefusal`, `MemberSource(Box<P256Error>)`, `unconsumed_signing_material: None`).
//! - `BRANCH-VERIFY-REFUSE-INVALID-VERIFYING-KEY-ENCODING`: Condition: cross-slot checks pass and private RustCrypto `p256::ecdsa::VerifyingKey::from_sec1_bytes` refuses `verifying_key_view.public_key_bytes` (invalid `SEC1` tag prefix, non-canonical field coordinates, off-curve point, or identity point).
//!   Decision: confines the vendor point-decoding error into `P256VerifyErrorReason::InvalidVerifyingKeyEncoding` with zero vendor type leakage, lifts via `P256Error::into_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`, `LC08`).
//!   Dependency: `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`ValueRefusal`, `MemberSource(Box<P256Error>)`, `unconsumed_signing_material: None`).
//! - `BRANCH-VERIFY-REFUSE-VERIFYING-KEY-COMMITMENT-MISMATCH`: Condition: `p256` verifying-key decoding succeeds and `verifying_key_view.key_commitment` disagrees with the `CT-KEY-COMMIT-V1` `cSHAKE256-512` commitment computed over `SignatureSchemeId::EcdsaP256.frame_commitment_preimage(&verifying_key_view.public_key_bytes)`.
//!   Decision: refuses verifying-key commitment disagreement ahead of signature verification, wraps `P256VerifyErrorReason::VerifyingKeyCommitmentMismatch`, lifts via `P256Error::into_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`, `LC-13`).
//!   Dependency: `SignatureSchemeId::frame_commitment_preimage` from [`protocol_products::key_commitment`] and `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`ValueRefusal`, `MemberSource(Box<P256Error>)`, `unconsumed_signing_material: None`).
//! - `BRANCH-VERIFY-REFUSE-INVALID-SIGNATURE-ENCODING`: Condition: verifying-key commitment matches and private RustCrypto `p256` fixed `64`-byte `r ‖ s` or canonical `64..=72`-byte `ASN.1 DER` decoding refuses `signature_view.signature_bytes` (malformed framing, non-canonical `DER`, or zero/out-of-range `r` or `s`).
//!   Decision: confines the vendor signature-decoding error into `P256VerifyErrorReason::InvalidSignatureEncoding` with zero vendor type leakage, lifts via `P256Error::into_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`, `LC08`).
//!   Dependency: `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`ValueRefusal`, `MemberSource(Box<P256Error>)`, `unconsumed_signing_material: None`).
//! - `BRANCH-VERIFY-REFUSE-VERIFICATION-FAILED`: Condition: signature decoding succeeds and private RustCrypto `p256::ecdsa::VerifyingKey::verify` (after normalizing `s` so standard `1 <= s < n` `ASN.1 DER` signatures remain admissible) rejects the signature against the `EmptyExternalStandard` raw `message_bytes` or `RequiredNonEmpty` injective `CT-ECDSA-P256-CTX-V1` framed transcript.
//!   Decision: confines cryptographic verification mismatch into `P256VerifyErrorReason::VerificationFailed` with zero vendor type leakage, lifts via `P256Error::into_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`, `IW-07`, `LC-13`, `LC08`).
//!   Dependency: `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`ValueRefusal`, `MemberSource(Box<P256Error>)`, `unconsumed_signing_material: None`).
//! - `BRANCH-VERIFY-REFUSE-OUTPUT-ENCODE`: Condition: cryptographic verification succeeds and `SignatureVerificationProduct::try_new` returns `Err(source)`.
//!   Decision: wraps `P256VerifyErrorReason::SignatureDeclaration { stage: P256VerifyDeclarationStage::VerificationOutputEncode, source }`, lifts via `P256Error::into_signature_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-03`, `LC08`).
//!   Dependency: `SignatureVerificationProduct::try_new` from [`signature_port::declaration`] and `P256Error::new` / `P256Error::into_signature_error` from [`crate::error`].
//!   Outcome: returns `Err(SignatureError)` (`ValueRefusal`, `MemberSource(Box<P256Error>)`, `unconsumed_signing_material: None`).
//! - `BRANCH-VERIFY-SUCCESS`: Condition: pre-decode acceptance, all three receipt decodes, stage-plan bounds, exclusion, cross-slot commitment/layer/context checks, `SEC1` verifying-key decoding, exact `CT-KEY-COMMIT-V1` `cSHAKE256-512` commitment check, signature decoding (`64`-byte `r ‖ s` or `64..=72`-byte canonical `ASN.1 DER`, admitting standard `1 <= s < n`), cryptographic `ECDSA P-256` verification, and `SignatureVerificationProduct::try_new` all succeed.
//!   Decision: emits a secret-free `tracing::info!` outcome event carrying `duration_micros`, `member_identifier`, `operation`, and `P256_VERIFICATION_FORM.name()` inside `p256_signature_concrete` (`CR-03`, `IW-07`, `LC-13`, `LC08`).
//!   Dependency: `accept_signature_forms` from [`signature_port::acceptance`], `SignatureSchemeId::frame_commitment_preimage` from [`protocol_products::key_commitment`], and `VerifyingKeyProduct::decode_receipt`, `SignatureMessageProduct::decode_receipt`, `DigitalSignatureProduct::decode_receipt`, and `SignatureVerificationProduct::try_new` from [`signature_port::declaration`].
//!   Outcome: returns `Ok(SignatureVerificationProduct)` bound to `P256_VERIFICATION_FORM`, `P256_SCHEME_ID`, `message_view.layer_role`, `message_view.context_policy`, `verifying_key_view.key_commitment`, and explicit-nonce `message_view.replay_binding` (omitting raw signature bytes).

mod crypto;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod sign;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_sign_bounds;
#[cfg(test)]
mod test_sign_crypto;
#[cfg(test)]
mod test_sign_intake;
#[cfg(test)]
mod test_vectors;
#[cfg(test)]
mod test_vectors_wycheproof;
#[cfg(test)]
mod test_verify_crypto;
#[cfg(test)]
mod test_verify_intake;
mod verify;

use std::fmt;

use signature_port::declaration::SignatureMemberDeclaration;
use signature_port::port::{
    ISignaturePort, SignatureSignFuture, SignatureSignParams, SignatureSignPayload,
    SignatureVerifyFuture, SignatureVerifyParams, SignatureVerifyPayload,
};

use crate::declaration::{P256Declaration, P256DeclarationParams};
use crate::settings::P256Settings;

pub use self::interface::{P256SignatureConcrete, P256SignatureConcreteParams};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    P256SignatureConcreteParamsOverrides, build_p256_signature_concrete,
    build_p256_signature_concrete_params,
};

impl P256SignatureConcrete {
    /// Infallibly constructs [`P256SignatureConcrete`] from admitted [`P256Settings`] by
    /// delegating directly to [`P256Declaration::new`] with zero runtime checks, `unwrap`,
    /// `expect`, or `panic!` (`CR-03`, `LC08`).
    #[must_use]
    pub fn new(params: P256SignatureConcreteParams) -> Self {
        Self {
            declaration: P256Declaration::new(P256DeclarationParams {
                settings: params.settings,
            }),
        }
    }

    /// Returns the admitted [`P256Settings`] sealed inside `self` (`CR-03`, `LC08`).
    #[must_use]
    pub const fn settings(&self) -> P256Settings {
        self.declaration.settings()
    }

    /// Borrows the sealed [`P256Declaration`] without cloning or re-validating (`CR-03`,
    /// `LC08`).
    #[must_use]
    pub const fn declaration(&self) -> &P256Declaration {
        &self.declaration
    }

    /// Borrows the sealed family [`SignatureMemberDeclaration`] without cloning or re-validating
    /// (`CR-03`, `LC08`).
    #[must_use]
    pub const fn member_declaration(&self) -> &SignatureMemberDeclaration {
        self.declaration.member_declaration()
    }
}

impl fmt::Debug for P256SignatureConcrete {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("P256SignatureConcrete")
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl ISignaturePort for P256SignatureConcrete {
    fn sign<'a>(
        &'a self,
        params: SignatureSignParams,
        payload: SignatureSignPayload,
    ) -> SignatureSignFuture<'a> {
        self::sign::execute_sign(self, params, payload)
    }

    fn verify<'a>(
        &'a self,
        params: SignatureVerifyParams,
        payload: SignatureVerifyPayload,
    ) -> SignatureVerifyFuture<'a> {
        self::verify::execute_verify(self, params, payload)
    }
}
