//! Deterministic `RFC 6979` `secp256k1` `ISignaturePort` concrete implementation over private `k256` and private `tiny-keccak` (`cshake`) `CT-KEY-COMMIT-V1` key-commitment verification with zero `entropy-port` dependency and zero post-quantum rotation or migration authority, depending on [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::intent_and_voucher_forms`], [`signature_port::declaration`], [`signature_port::error`], [`signature_port::port`], [`signature_port::acceptance`], and [`signature_port::call`].
//!
//! This concrete folder sits at the top of `concrete-signature-secp256k1` above [`crate::settings`], [`crate::declaration`], and [`crate::error`] with zero `entropy-port`, `hashing-port`, `clock-port`, algebraic-capability, process-boundary, or sibling-concrete dependencies, implementing the cohesive dynamically dispatchable `ISignaturePort` trait (`sign` and `verify`) from [`signature_port::port`] whole for `SignatureIdentifier::Secp256k1` (`SignatureSchemeId::Secp256k1`, `u16` `0x0006`) over private RustCrypto `k256` (`ecdsa` and `sha256` features) and private lockfile-pinned `tiny-keccak` (`cshake` feature) with zero vendor type leakage (`CR-03`, `IW-07`, `LC-13`, `X33`).
//! Deterministic `RFC 6979` `secp256k1` declares `SignatureCollaboratorSet::None` and `SignatureEffectProfile::PureInProcessTransform` in [`crate::declaration`], holds zero `entropy-port` dependency in narrow `deps` or `Cargo.toml`, and exposes neither address derivation (which belongs strictly to `chain-forms-port` over `PrincipalId` from [`protocol_products::deployment_identity`]) nor subset-only public-key recovery (`CR-03`, `IW-07`).
//! It owns no signed-intent or claim-voucher message schema (`IW-07`), scopes chain-layer verification strictly to Stage-1 `Base` (`Caip2ChainNamespace::Eip155` from [`protocol_products::intent_and_voucher_forms`]) and `Base` dual-signed `CT-CLAIM-VOUCHER-V1` classical companion verification, carries zero `pq_key_commitment` rotation or `Base` to `Chain_PQ` migration authority (`X33`), and emits signature-byte-free `SignatureVerificationProduct` receipts keyed strictly on explicit nonces (`IntentNonce` and `VoucherNonce` over `SignatureReplayBinding`, `LC-13`, `X33`).
//!
//! Rationale and cryptographic framing:
//! - Private `tiny-keccak` (`cshake`) `CT-KEY-COMMIT-V1` key-commitment verification: computing `NIST SP 800-185` `cSHAKE256(X, L = 512, N = b"", S = b"CT-KEY-COMMIT-V1")` (`tiny_keccak::CShake::v256(b"", KEY_COMMITMENT_DOMAIN_TAG)`) over `X = SignatureSchemeId::Secp256k1.frame_commitment_preimage(public_key_bytes)` (`b"CT-KEY-COMMIT-V1" || u16be(0x0006) || u32be(|pk|) || pk` from [`protocol_products::key_commitment`]) privately inside this concrete preserves `SignatureCollaboratorSet::None` with zero `hashing-port` collaborator and zero vendor type leakage while guaranteeing bit-for-bit identical `BYTES64_IDENTIFIER_BYTES` (`64`-byte) commitments across every `concrete-signature-*` concrete and verifier; empty `N = b""` conforms to `NIST SP 800-185` and non-empty `S = KEY_COMMITMENT_DOMAIN_TAG` enforces `bytepad` + `0x04` `cSHAKE` domain padding rather than collapsing to `SHAKE256` (`0x1F`) (`CR-03`, `LC-13`).
//! - Canonical three-width public-key commitment check on `sign` and exact-width check on `verify`: `VerifyingKeyFormDescriptor::Secp256k1` admits all three discrete `SECP256K1_ACCEPTED_PUBLIC_KEY_WIDTHS` (`33`-byte `SEC1` compressed, `64`-byte raw `x || y` coordinates, and `65`-byte `SEC1` uncompressed), and `SigningKeyView` carries `public_key_commitment` alongside the `32`-byte scalar without repeating public-key bytes.
//!   Accordingly, `sign` verifies in constant time that `SigningKeyView::public_key_commitment` matches the `CT-KEY-COMMIT-V1` commitment of at least one of the three canonical encodings of the derived `k256` verifying key point (all three encodings are bijections onto that single curve point and are length-separated in `frame_commitment_preimage`), while `verify` decodes `VerifyingKeyView::public_key_bytes` (`33`-byte or `65`-byte `SEC1` directly, or `64`-byte raw `x || y` prefixed with `0x04_u8` on stack) and checks `VerifyingKeyView::key_commitment` in constant time against the exact commitment of `VerifyingKeyView::public_key_bytes` (`CR-03`, `LC-13`).
//! - Message-form prehash separation: `SignatureMessageFormDescriptor::BaseChainEip712DigestIntent` carries `SignatureContextPolicy::EmptyExternalStandard` and exact `EIP712_HASH_BYTES` (`32..=32`) bytes from [`protocol_products::intent_and_voucher_forms`], so `sign` and `verify` pass its `32`-byte digest straight into `k256` `RFC 6979` prehash signing and verification for bit-for-bit `Base` EVM `EIP-712` / `ERC-1271` parity.
//!   `SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext` and `SignatureMessageFormDescriptor::BaseChainExplicitContextIntent` carry `SignatureContextPolicy::RequiredNonEmpty` (`1..=255`-byte `domain_context` and `1..=2_097_152`-byte `message_bytes`), so `sign` and `verify` compute a `32`-byte `SHA-256` (`k256::sha2::Sha256`) prehash over the injective frame `SECP256K1_CONTEXT_DIGEST_DOMAIN_TAG || [layer_role.wire_code()] || [replay_binding.kind().wire_code()] || replay_counter_be || [u8::try_from(domain_context.len())] || domain_context || u32be(message_bytes.len()) || message_bytes` (where `replay_counter_be` is `8`-byte big-endian `IntentNonce::counter`, `VoucherNonce::nonce`, or rotation counter, or empty for `LayerScopedNoCounter`), preventing cross-domain, cross-layer, truncated-context, and replay-nonce substitutions without owning any intent or voucher payload schema (`CR-03`, `IW-07`, `X33`).
//! - Low-`s` canonicalization and `65`-byte trailer validation without public-key recovery: `sign` always emits canonical low-`s` (`s <= n / 2`) `64`-byte compact `r || s` bytes (`SECP256K1_SIGNATURE_BYTE_MIN`), while `verify` accepts `64`-byte compact `r || s` and `65`-byte `r || s || v` (`SECP256K1_SIGNATURE_BYTE_MAX`, emitted by `Base` external wallets under `IW-07`) strictly when `v` lies in `SECP256K1_ADMITTED_SIGNATURE_TRAILER_BYTES` (`[0_u8, 1_u8, 27_u8, 28_u8]`, rejecting any other trailer byte as `Secp256k1VerifyReason::InvalidSignatureEncoding` without deriving a key from `v`) and refuses malleable high-`s` (`s > n / 2`) signatures fail-closed as `Secp256k1VerifyReason::NonCanonicalHighSSignature` (`CR-03`, `X33`).
//! - Direct secret-free `tracing` instrumentation and zero `clock-port` dependency: both `ISignaturePort::sign` and `ISignaturePort::verify` run inside a `tracing::info_span!(target: SECP256K1_TRACING_TARGET, "concrete_signature_secp256k1", ...)` attached via `tracing::Instrument::instrument` (holding zero lock guards or `!Send` span guards across `.await`, performing zero blocking calls, and remaining cancel-safe prior to `SingleUseSigningMaterial::commit`) carrying hex-formatted `run_key` (`correlation_id`), `stage_id` (`stage_identity_digest`), `member_identifier = "secp256k1"`, and `operation` (`"sign"` or `"verify"`).
//!   Each invocation emits one structured outcome event (`tracing::info!` on `Ok`, `tracing::warn!` on `Err`) carrying `duration_micros: u128` (measured via `std::time::Instant` under `#[cfg(not(target_arch = "wasm32"))]` and `0_u128` under `#[cfg(target_arch = "wasm32")]` strictly for the outcome event without entering any output product, error, or branch decision) alongside identifier `.name()` spellings and form-descriptor summaries alone, never logging raw secret bytes, key commitments, or signature bytes.
//! - Deterministic classical verification without microbenchmarking: `concrete-signature-secp256k1` declares no `bench.rs` target (`0` `E93` obligation), executes the reusable `signature-port` producer and consumer contract test runners (`run_signature_producer_contract` and `run_signature_consumer_contract` from [`signature_port::call`]) alongside Wycheproof `ecdsa_secp256k1_sha256` vectors and deterministic `RFC 6979` / cross-domain / cross-layer / replay-substitution tests, and asserts required instrumentation exclusively through `telemetry-capture` (`telemetry_capture::capture` in `[dev-dependencies]` with `features = ["test-support"]`, zero local `tracing::Subscriber`, `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache`, or local capture harness).
//!
//! Requirements:
//! - `CR-03`
//! - `IW-07`
//! - `LC-13`
//! - `X33`
//!
//! Architectural surface and owned types:
//! - Domain-separation, signature-trailer, and instrumentation-target constants:
//!   - `SECP256K1_CONTEXT_DIGEST_DOMAIN_TAG: &[u8]` (`b"CT-SECP256K1-CTX-V1"`, `19`-byte ASCII prefix isolating explicit-context `SHA-256` signing and verification transcripts from raw `32`-byte `BaseChainEip712DigestIntent` digests and `CT-KEY-COMMIT-V1` key commitments).
//!   - `SECP256K1_ADMITTED_SIGNATURE_TRAILER_BYTES: [u8; 4]` (`[0_u8, 1_u8, 27_u8, 28_u8]`, canonical recovery-ID trailer bytes admitted on `65`-byte `r || s || v` signatures in `verify` without enabling public-key recovery).
//!   - `SECP256K1_TRACING_TARGET: &str` (`"concrete_signature_secp256k1::concrete"`, stable `tracing` target filter for direct spans and outcome events asserted via `telemetry_capture::capture` in tests).
//! - Typed constructor parameters `Secp256k1ConcreteParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`; `{ pub declaration: Secp256k1Declaration }` over [`crate::declaration`]), carrying zero collaborator handles because deterministic `RFC 6979` `secp256k1` declares `SignatureCollaboratorSet::None` with zero `entropy-port` dependency.
//! - Stateless concrete implementation `Secp256k1Concrete` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, holding private `declaration: Secp256k1Declaration` with zero mutable interior state, zero lock guards, zero vendor `k256` fields, and zero `entropy-port` handles):
//!   - Infallible constructor: `pub fn Secp256k1Concrete::new(params: Secp256k1ConcreteParams) -> Self`.
//!   - Settings and declaration accessors: `pub const fn settings(&self) -> Secp256k1Settings` over [`crate::settings`], `pub const fn declaration(&self) -> &Secp256k1Declaration` over [`crate::declaration`], and `pub const fn member_declaration(&self) -> &SignatureMemberDeclaration` over [`signature_port::declaration`].
//!   - Cohesive `ISignaturePort` implementation from [`signature_port::port`]:
//!     - `fn sign<'a>(&'a self, params: SignatureSignParams, payload: SignatureSignPayload) -> SignatureSignFuture<'a>` returning `SignatureSignReturn` (`Result<DigitalSignatureProduct, SignatureError>` over [`signature_port::declaration`] and [`signature_port::error`]).
//!     - `fn verify<'a>(&'a self, params: SignatureVerifyParams, payload: SignatureVerifyPayload) -> SignatureVerifyFuture<'a>` returning `SignatureVerifyReturn` (`Result<SignatureVerificationProduct, SignatureError>` over [`signature_port::declaration`] and [`signature_port::error`]).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Default`-derived `<Type>Overrides` structs and `build_<type>` builders constructing valid production values for every owned struct:
//!     - `Secp256k1ConcreteParamsOverrides` (`#[derive(Default)]`; `{ pub declaration: Option<Secp256k1Declaration> }`) and `pub fn build_secp256k1_concrete_params(overrides: Secp256k1ConcreteParamsOverrides) -> Secp256k1ConcreteParams`, defaulting `declaration` via `build_secp256k1_declaration(Default::default())` from [`crate::declaration`].
//!     - `Secp256k1ConcreteOverrides` (`#[derive(Default)]`; `{ pub declaration: Option<Secp256k1Declaration> }`) and `pub fn build_secp256k1_concrete(overrides: Secp256k1ConcreteOverrides) -> Secp256k1Concrete`, constructing via `Secp256k1Concrete::new(build_secp256k1_concrete_params(Secp256k1ConcreteParamsOverrides { declaration: overrides.declaration }))`.
//!
//! Branches (`Secp256k1Concrete::new`):
//! - `BRANCH-NEW-SECP256K1-CONCRETE`: Condition: `Secp256k1Concrete::new(params)` receives `Secp256k1ConcreteParams { declaration }` carrying an admitted `Secp256k1Declaration` (`SignatureIdentifier::Secp256k1`, `SignatureCollaboratorSet::None`).
//!   Decision: seals `params.declaration` into `Secp256k1Concrete` with zero runtime checks, zero hidden defaults, zero mutable interior state, and zero `entropy-port` collaborators (`CR-03`, `IW-07`, `LC-13`, `X33`).
//!   Dependency: none.
//!   Outcome: returns `Secp256k1Concrete`.
//!
//! Branches (`Secp256k1Concrete::settings`, `Secp256k1Concrete::declaration`, `Secp256k1Concrete::member_declaration`):
//! - `BRANCH-CONCRETE-DECLARATION-AND-SETTINGS-ACCESS`: Condition: an existing `Secp256k1Concrete` is queried via `settings(&self)`, `declaration(&self)`, or `member_declaration(&self)`.
//!   Decision: delegates `settings` to `self.declaration.settings()`, borrows `&self.declaration`, or delegates `member_declaration` to `self.declaration.member_declaration()` without cloning (`CR-03`, `X33`).
//!   Dependency: `Secp256k1Declaration::{settings, member_declaration}` from [`crate::declaration`].
//!   Outcome: returns `Secp256k1Settings` from [`crate::settings`], `&Secp256k1Declaration`, or `&SignatureMemberDeclaration` from [`signature_port::declaration`].
//!
//! Branches (`<Secp256k1Concrete as ISignaturePort>::sign`):
//! - `BRANCH-SIGN-RECEIPT-FORM-REFUSED`: Condition: pre-decode `accept_signature_forms` over `self.declaration.member_declaration()`, `params.plan_params`, `SECP256K1_COLLABORATOR_SET`, and `SignatureInputForms::Sign` (built from `SigningMaterialSlot` and `SignatureMessageProduct` descriptors without decoding wire bytes or consuming single-use custody) returns `Err(refusal)` (including non-`Secp256k1` signing-key forms, `PqAnchorRotationAndMigration` or other non-`Base`/`ClaimVoucher` layers, `SecretCustodyClass::MemoryOnly`, disallowed `SingleUseScope` or `SingleUsePayloadKind`, or operation/context-policy mismatches).
//!   Decision: refuses unaccepted slot descriptors ahead of receipt decoding (`CR-03`, `IW-07`, `LC-13`, `X33`), moves `payload.input.signing_material.into_single_use()` into `Secp256k1Error::receipt_refusal_signature_error` attributed to `Some(payload.idempotency_key)`, and emits a structured secret-free `tracing::warn!` outcome event carrying `duration_micros`, `outcome = "err"`, `disposition`, `cause_kind`, `refusal_kind`, `expected_slot`, `safe_recovery_action`, and `unconsumed_signing_key_form` inside the `concrete_signature_secp256k1` span.
//!   Dependency: `accept_signature_forms` from [`signature_port::acceptance`], `SigningMaterialSlot::{form_descriptor, into_single_use}` and `SignatureMessageProduct::form_descriptor` from [`signature_port::declaration`], `Secp256k1Error::receipt_refusal_signature_error` from [`crate::error`], and `tracing` (`info_span!`, `warn!`, `Instrument::instrument`).
//!   Outcome: resolves to `Err(SignatureError)` carrying `SignatureDisposition::ValueRefusal`, `SignatureOperationKind::Sign`, `SignatureRefusalDetail::ReceiptFormRefusal { expected_slot }`, `member_source() == None`, `stage_idempotency_key() == Some(&payload.idempotency_key)`, and any `SingleUseSigningMaterial` preserved unconsumed by move.
//! - `BRANCH-SIGN-KEY-OR-MESSAGE-RECEIPT-DECODE-FAILED`: Condition: pre-decode `accept_signature_forms` succeeds, and either `payload.input.signing_material.decode_receipt` fails on `SignatureInputSlot::SigningKey` or `payload.input.message.decode_receipt` fails on `SignatureInputSlot::MessageTranscript` (including non-`32`-byte `EIP712_HASH_BYTES` payloads on `SignatureMessageFormDescriptor::BaseChainEip712DigestIntent`).
//!   Decision: borrows `SingleUseSigningMaterial` without consuming it during receipt decoding, wraps the intact `SignatureDeclarationError` into `Secp256k1SignReason::SigningKeyReceipt` or `Secp256k1SignReason::MessageReceipt` alongside moved `payload.input.signing_material.into_single_use()`, lifts via `Secp256k1Error::into_signature_error` attributed to `Some(payload.idempotency_key)`, and emits a structured secret-free `tracing::warn!` outcome event inside the `concrete_signature_secp256k1` span (`CR-03`, `X33`).
//!   Dependency: `SigningMaterialSlot::{decode_receipt, into_single_use}` and `SignatureMessageProduct::decode_receipt` from [`signature_port::declaration`], `Secp256k1Error::{new, into_signature_error}` from [`crate::error`], and `tracing`.
//!   Outcome: resolves to `Err(SignatureError)` carrying `SignatureDisposition::ValueRefusal`, `SignatureOperationKind::Sign`, `downcast_member_source::<Secp256k1Error>()` recovering `Secp256k1SignReason::{SigningKeyReceipt, MessageReceipt}` whose `Error::source()` preserves `SignatureDeclarationError`, and any `SingleUseSigningMaterial` preserved unconsumed by move.
//! - `BRANCH-SIGN-PQ-ROTATION-OR-DISALLOWED-LAYER-CONTEXT`: Condition: receipt decoding succeeds, and runtime defense-in-depth observes `message_view.layer_role == SignatureLayerRole::PqAnchorRotationAndMigration` or `!self.declaration.admits_layer_role(message_view.layer_role)` or `!message_view.layer_role.admits_context_policy(SECP256K1_SCHEME_ID, message_view.context_policy)`.
//!   Decision: refuses post-quantum anchor rotation or migration authority with `Secp256k1SignReason::PqRotationAndMigrationAuthorityDenied { layer_role }` (`X33`) and any other disallowed `(layer_role, context_policy)` with `Secp256k1SignReason::DisallowedLayerOrContextPolicy { layer_role, context_policy }` (`CR-03`, `X33`), recovers `SingleUseSigningMaterial` by move, lifts via `Secp256k1Error::into_signature_error`, and emits a structured secret-free `tracing::warn!` outcome event inside the `concrete_signature_secp256k1` span.
//!   Dependency: `Secp256k1Declaration::admits_layer_role` from [`crate::declaration`], `SignatureLayerRole::admits_context_policy` from [`signature_port::declaration`], `Secp256k1Error::{new, into_signature_error}` from [`crate::error`], and `tracing`.
//!   Outcome: resolves to `Err(SignatureError)` carrying `SignatureDisposition::ValueRefusal`, `SignatureOperationKind::Sign`, `downcast_member_source::<Secp256k1Error>()` recovering `PqRotationAndMigrationAuthorityDenied` or `DisallowedLayerOrContextPolicy`, and any `SingleUseSigningMaterial` preserved unconsumed by move.
//! - `BRANCH-SIGN-CONTEXT-OUTSIDE-BOUNDS-OR-DISALLOWED-COMMITMENT`: Condition: layer and context-policy checks pass, and either `!params.plan_params.declared_context_bounds().contains(message_view.domain_context.len())` or `params.plan_params.contains_disallowed_component_commitment(&signing_key_view.public_key_commitment)`.
//!   Decision: refuses out-of-bounds domain context via `Secp256k1SignReason::DomainContextOutsideDeclaredBounds { declared_bounds, actual_bytes }` or excluded signer key commitment via `Secp256k1SignReason::DisallowedSignerKeyCommitment` ahead of cryptographic signing (`CR-03`), recovers `SingleUseSigningMaterial` by move without logging raw commitment bytes, lifts via `Secp256k1Error::into_signature_error`, and emits a structured secret-free `tracing::warn!` outcome event inside the `concrete_signature_secp256k1` span.
//!   Dependency: `SignatureStagePlanParams::{declared_context_bounds, contains_disallowed_component_commitment}` and `SignatureByteWidthBounds::contains` from [`signature_port::declaration`], `Secp256k1Error::{new, into_signature_error}` from [`crate::error`], and `tracing`.
//!   Outcome: resolves to `Err(SignatureError)` carrying `SignatureDisposition::ValueRefusal`, `SignatureOperationKind::Sign`, `downcast_member_source::<Secp256k1Error>()` recovering `DomainContextOutsideDeclaredBounds` or `DisallowedSignerKeyCommitment`, and any `SingleUseSigningMaterial` preserved unconsumed by move.
//! - `BRANCH-SIGN-INVALID-SCALAR-OR-KEY-COMMITMENT-MISMATCH`: Condition: bounds and exclusion checks pass, and either private `k256::ecdsa::SigningKey::from_slice` rejects `signing_key_view.signing_key_material.expose_secret_bytes()` (length outside `SECP256K1_SIGNING_KEY_SCALAR_BYTES`, zero scalar, or scalar at or above curve order `n`), or `signing_key_view.public_key_commitment` disagrees in constant time with `cSHAKE256(SignatureSchemeId::Secp256k1.frame_commitment_preimage(pk), L = 512, N = b"", S = KEY_COMMITMENT_DOMAIN_TAG)` across all three canonical `SECP256K1_ACCEPTED_PUBLIC_KEY_WIDTHS` (`33`-byte compressed `SEC1`, `64`-byte raw `x || y`, and `65`-byte uncompressed `SEC1`) encodings of the derived verifying key.
//!   Decision: confines `k256` scalar refusal to `Secp256k1SignReason::InvalidSigningKeyScalar { actual_bytes }` or commitment mismatch to `Secp256k1SignReason::SigningKeyCommitmentMismatch` with zero vendor type leakage and zero raw secret or commitment bytes, zeroizes transient secret state on exit (`SecretWrapper` / `zeroize`), recovers `SingleUseSigningMaterial` by move, lifts via `Secp256k1Error::into_signature_error`, and emits a structured secret-free `tracing::warn!` outcome event inside the `concrete_signature_secp256k1` span (`CR-03`, `LC-13`).
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`], `SignatureSchemeId::frame_commitment_preimage` and `KEY_COMMITMENT_DOMAIN_TAG` from [`protocol_products::key_commitment`], private `k256::ecdsa::SigningKey::from_slice`, private `tiny_keccak::CShake::v256`, `Secp256k1Error::{new, into_signature_error}` from [`crate::error`], and `tracing`.
//!   Outcome: resolves to `Err(SignatureError)` carrying `SignatureDisposition::ValueRefusal`, `SignatureOperationKind::Sign`, `downcast_member_source::<Secp256k1Error>()` recovering `InvalidSigningKeyScalar` or `SigningKeyCommitmentMismatch`, and any `SingleUseSigningMaterial` preserved unconsumed by move.
//! - `BRANCH-SIGN-PRE-EFFECT-SIGNING-PRODUCT-OR-CUSTODY-FAILURE`: Condition: scalar admission and `CT-KEY-COMMIT-V1` commitment verification pass, and either deterministic `RFC 6979` `k256` prehash signing fails (`Secp256k1SignReason::DeterministicSigningRefused`), `DigitalSignatureProduct::try_new` fails ahead of single-use commit (`Secp256k1SignReason::SignatureProduct(err)`), or `SingleUseSigningMaterial::commit(SingleUseCommitParams { mode: SingleUseCommitMode::OutputEmission })` fails (`Secp256k1SignReason::SingleUseCustody(err)` recovering the unconsumed wrapper via `SingleUseSigningMaterialCommitError::into_unconsumed`).
//!   Decision: confines deterministic signing, output-product encoding, or single-use commit refusal ahead of output emission as `SignaturePreEffectDisposition::PreEffectFailure` with zero vendor type leakage, zeroizes transient secret state, recovers `SingleUseSigningMaterial` by move, lifts via `Secp256k1Error::into_signature_error`, and emits a structured secret-free `tracing::warn!` outcome event inside the `concrete_signature_secp256k1` span (`CR-03`).
//!   Dependency: private `k256` deterministic `RFC 6979` prehash signing, `DigitalSignatureProduct::try_new` and `SingleUseSigningMaterial::commit` from [`signature_port::declaration`], `SingleUseCommitParams` and `SingleUseCommitMode::OutputEmission` from [`boundary_wrappers::single_use_wrapper`], `Secp256k1Error::{new, into_signature_error}` from [`crate::error`], and `tracing`.
//!   Outcome: resolves to `Err(SignatureError)` carrying `SignatureDisposition::PreEffectFailure`, `SignatureOperationKind::Sign`, `downcast_member_source::<Secp256k1Error>()` recovering `DeterministicSigningRefused`, `SignatureProduct`, or `SingleUseCustody`, and any `SingleUseSigningMaterial` preserved unconsumed by move.
//! - `BRANCH-SIGN-SUCCESS-PERSISTENT-AND-SINGLE-USE`: Condition: pre-decode receipt acceptance, receipt decoding, runtime layer/context/bounds/exclusion checks, `k256` scalar admission, and `CT-KEY-COMMIT-V1` `cSHAKE256-512` key-commitment binding all pass across either `SigningMaterialSlot::Persistent` or `SigningMaterialSlot::SingleUse` custody and any of the three `Secp256k1AcceptedMessageForm` variants (`ClaimVoucherNonEmptyContext`, `BaseChainExplicitContextIntent`, `BaseChainEip712DigestIntent`).
//!   Decision: derives the `32`-byte prehash (exact `message_view.message_bytes` directly for `BaseChainEip712DigestIntent`, or injective `k256::sha2::Sha256` over `SECP256K1_CONTEXT_DIGEST_DOMAIN_TAG`, `layer_role.wire_code()`, `replay_binding`, length-prefixed `domain_context`, and length-prefixed `message_bytes` for `ClaimVoucherNonEmptyContext` and `BaseChainExplicitContextIntent`), computes the deterministic `RFC 6979` `k256` signature normalized to canonical low-`s` (`s <= n / 2`) `64`-byte compact `r || s` bytes with zero `entropy-port` calls, and encodes `DigitalSignatureProduct::try_new` under `SECP256K1_EMITTED_SIGNATURE_FORM` inheriting `SECP256K1_SCHEME_ID`, `SECP256K1_KEY_USAGE_ISOLATION`, `message_view.layer_role`, `message_view.context_policy`, and `signing_key_view.public_key_commitment`.
//!   Commits `SingleUseSigningMaterial` once via `SingleUseCommitMode::OutputEmission` solely after output product construction succeeds (leaving `Persistent` keys unconsumed), zeroizes transient secret material on drop, and emits a structured secret-free `tracing::info!` outcome event carrying `duration_micros`, `outcome = "ok"`, `emitted_form`, `scheme_id`, `usage_isolation`, `layer_role`, and `context_policy` inside the `concrete_signature_secp256k1` span (`CR-03`, `IW-07`, `LC-13`, `X33`).
//!   Dependency: `accept_signature_forms` from [`signature_port::acceptance`], `SigningMaterialSlot::decode_receipt`, `SignatureMessageProduct::decode_receipt`, `DigitalSignatureProduct::try_new`, and `SingleUseSigningMaterial::commit` from [`signature_port::declaration`], `SingleUseCommitParams` and `SingleUseCommitMode::OutputEmission` from [`boundary_wrappers::single_use_wrapper`], `SignatureSchemeId::frame_commitment_preimage` from [`protocol_products::key_commitment`], private `k256` (`ecdsa`, `sha256`), private `tiny_keccak::CShake::v256`, and `tracing` (`info_span!`, `info!`, `Instrument::instrument`).
//!   Outcome: resolves to `Ok(DigitalSignatureProduct)` carrying `DigitalSignatureFormDescriptor::Secp256k1`, canonical low-`s` `64`-byte compact signature bytes, and inherited signer commitment, layer role, and context policy.
//!
//! Branches (`<Secp256k1Concrete as ISignaturePort>::verify`):
//! - `BRANCH-VERIFY-RECEIPT-FORM-REFUSED`: Condition: pre-decode `accept_signature_forms` over `self.declaration.member_declaration()`, `params.plan_params`, `SECP256K1_COLLABORATOR_SET`, and `SignatureInputForms::Verify` (built from explicit `VerifyingKeyProduct`, `SignatureMessageProduct`, and `DigitalSignatureProduct` descriptors without decoding wire bytes) returns `Err(refusal)` (including non-`Secp256k1` key or signature forms, `PqAnchorRotationAndMigration` or other non-`Base`/`ClaimVoucher` layers, or operation/context-policy mismatches).
//!   Decision: refuses unaccepted slot descriptors ahead of receipt decoding (`CR-03`, `IW-07`, `LC-13`, `X33`), maps the refusal via `Secp256k1Error::receipt_refusal_signature_error` (`Secp256k1ReceiptRefusalOperation::Verify`) attributed to `Some(payload.idempotency_key)`, and emits a structured secret-free `tracing::warn!` outcome event inside the `concrete_signature_secp256k1` span.
//!   Dependency: `accept_signature_forms` from [`signature_port::acceptance`], `VerifyingKeyProduct::form_descriptor`, `SignatureMessageProduct::form_descriptor`, and `DigitalSignatureProduct::form_descriptor` from [`signature_port::declaration`], `Secp256k1Error::receipt_refusal_signature_error` from [`crate::error`], and `tracing` (`info_span!`, `warn!`, `Instrument::instrument`).
//!   Outcome: resolves to `Err(SignatureError)` carrying `SignatureDisposition::ValueRefusal`, `SignatureOperationKind::Verify`, `SignatureRefusalDetail::ReceiptFormRefusal { expected_slot }`, `member_source() == None`, `stage_idempotency_key() == Some(&payload.idempotency_key)`, and `has_unconsumed_signing_material() == false`.
//! - `BRANCH-VERIFY-RECEIPT-DECODE-FAILED`: Condition: pre-decode `accept_signature_forms` succeeds, and `VerifyingKeyProduct::decode_receipt`, `SignatureMessageProduct::decode_receipt` (including non-`32`-byte `EIP712_HASH_BYTES` payloads on `BaseChainEip712DigestIntent`), or `DigitalSignatureProduct::decode_receipt` returns `Err(err)`.
//!   Decision: wraps the intact `SignatureDeclarationError` into `Secp256k1VerifyReason::{VerifyingKeyReceipt, MessageReceipt, DigitalSignatureReceipt}`, lifts via `Secp256k1Error::into_signature_error` attributed to `Some(payload.idempotency_key)`, and emits a structured secret-free `tracing::warn!` outcome event inside the `concrete_signature_secp256k1` span (`CR-03`, `X33`).
//!   Dependency: `VerifyingKeyProduct::decode_receipt`, `SignatureMessageProduct::decode_receipt`, and `DigitalSignatureProduct::decode_receipt` from [`signature_port::declaration`], `Secp256k1Error::{new, into_signature_error}` from [`crate::error`], and `tracing`.
//!   Outcome: resolves to `Err(SignatureError)` carrying `SignatureDisposition::ValueRefusal`, `SignatureOperationKind::Verify`, `has_unconsumed_signing_material() == false`, and `downcast_member_source::<Secp256k1Error>()` recovering `VerifyingKeyReceipt`, `MessageReceipt`, or `DigitalSignatureReceipt` whose `Error::source()` preserves `SignatureDeclarationError`.
//! - `BRANCH-VERIFY-PQ-ROTATION-OR-DISALLOWED-LAYER-CONTEXT`: Condition: receipt decoding succeeds, and runtime defense-in-depth observes `SignatureLayerRole::PqAnchorRotationAndMigration` on `message_view` or `signature_view` (`Secp256k1VerifyReason::PqRotationAndMigrationAuthorityDenied`, `X33`), or `!self.declaration.admits_layer_role` / `!admits_context_policy` on `message_view` or `signature_view` (`Secp256k1VerifyReason::DisallowedLayerOrContextPolicy`).
//!   Decision: refuses forbidden rotation/migration authority or disallowed layer/context scoping (`CR-03`, `X33`), lifts via `Secp256k1Error::into_signature_error`, and emits a structured secret-free `tracing::warn!` outcome event inside the `concrete_signature_secp256k1` span.
//!   Dependency: `Secp256k1Declaration::admits_layer_role` from [`crate::declaration`], `SignatureLayerRole::admits_context_policy` from [`signature_port::declaration`], `Secp256k1Error::{new, into_signature_error}` from [`crate::error`], and `tracing`.
//!   Outcome: resolves to `Err(SignatureError)` carrying `SignatureDisposition::ValueRefusal`, `SignatureOperationKind::Verify`, `has_unconsumed_signing_material() == false`, and `downcast_member_source::<Secp256k1Error>()` recovering `PqRotationAndMigrationAuthorityDenied` or `DisallowedLayerOrContextPolicy`.
//! - `BRANCH-VERIFY-CONTEXT-BOUNDS-EXCLUSION-OR-CROSS-SLOT-MISMATCH`: Condition: layer and context-policy checks pass, and any post-decode bound or cross-slot invariant fails: `!params.plan_params.declared_context_bounds().contains(message_view.domain_context.len())` (`DomainContextOutsideDeclaredBounds`), either `verifying_key_view.key_commitment` or `signature_view.signer_key_commitment` matches `params.plan_params.disallowed_component_commitments()` (`DisallowedSignerKeyCommitment`), `signature_view.signer_key_commitment` disagrees in constant time with `verifying_key_view.key_commitment` (`SignerKeyCommitmentMismatch`), or `signature_view` disagrees with `message_view` on `(layer_role, context_policy)` (`SignatureLayerOrContextMismatch`).
//!   Decision: refuses out-of-bounds context, excluded commitment, cross-slot commitment mismatch, or cross-slot layer/context mismatch ahead of cryptographic verification without logging raw commitment bytes (`CR-03`), lifts via `Secp256k1Error::into_signature_error`, and emits a structured secret-free `tracing::warn!` outcome event inside the `concrete_signature_secp256k1` span.
//!   Dependency: `SignatureStagePlanParams::{declared_context_bounds, contains_disallowed_component_commitment}` and `SignatureByteWidthBounds::contains` from [`signature_port::declaration`], `Secp256k1Error::{new, into_signature_error}` from [`crate::error`], and `tracing`.
//!   Outcome: resolves to `Err(SignatureError)` carrying `SignatureDisposition::ValueRefusal`, `SignatureOperationKind::Verify`, `has_unconsumed_signing_material() == false`, and `downcast_member_source::<Secp256k1Error>()` recovering `DomainContextOutsideDeclaredBounds`, `DisallowedSignerKeyCommitment`, `SignerKeyCommitmentMismatch`, or `SignatureLayerOrContextMismatch`.
//! - `BRANCH-VERIFY-INVALID-KEY-OR-COMMITMENT-MISMATCH`: Condition: cross-slot checks pass, and either `verifying_key_view.public_key_bytes` fails `k256::ecdsa::VerifyingKey::from_sec1_bytes` decoding across `33`-byte compressed `SEC1`, `64`-byte raw `x || y` (prepended with `0x04_u8` on stack), or `65`-byte uncompressed `SEC1` encodings (`Secp256k1VerifyReason::InvalidVerifyingKeyEncoding { actual_bytes }`), or `verifying_key_view.key_commitment` disagrees in constant time with `cSHAKE256(SignatureSchemeId::Secp256k1.frame_commitment_preimage(&verifying_key_view.public_key_bytes), L = 512, N = b"", S = KEY_COMMITMENT_DOMAIN_TAG)` (`Secp256k1VerifyReason::VerifyingKeyCommitmentMismatch`).
//!   Decision: confines `k256` SEC1 verifying-key failure and `CT-KEY-COMMIT-V1` commitment mismatch to `Secp256k1VerifyReason` with zero vendor type leakage (`CR-03`, `LC-13`), lifts via `Secp256k1Error::into_signature_error`, and emits a structured secret-free `tracing::warn!` outcome event inside the `concrete_signature_secp256k1` span.
//!   Dependency: `SignatureSchemeId::frame_commitment_preimage` and `KEY_COMMITMENT_DOMAIN_TAG` from [`protocol_products::key_commitment`], private `k256::ecdsa::VerifyingKey::from_sec1_bytes`, private `tiny_keccak::CShake::v256`, `Secp256k1Error::{new, into_signature_error}` from [`crate::error`], and `tracing`.
//!   Outcome: resolves to `Err(SignatureError)` carrying `SignatureDisposition::ValueRefusal`, `SignatureOperationKind::Verify`, `has_unconsumed_signing_material() == false`, and `downcast_member_source::<Secp256k1Error>()` recovering `InvalidVerifyingKeyEncoding` or `VerifyingKeyCommitmentMismatch`.
//! - `BRANCH-VERIFY-INVALID-SIGNATURE-HIGH-S-OR-CRYPTO-REJECTED`: Condition: verifying-key decoding and `CT-KEY-COMMIT-V1` commitment binding pass, and either `signature_view.signature_bytes` fails length (`64..=65`), `65`-byte trailer (`SECP256K1_ADMITTED_SIGNATURE_TRAILER_BYTES`), or `k256::ecdsa::Signature::from_slice` parsing (`Secp256k1VerifyReason::InvalidSignatureEncoding { actual_bytes }`), carries malleable high-`s` (`s > n / 2`, `Secp256k1VerifyReason::NonCanonicalHighSSignature`), or fails `k256` `verify_prehash` over the derived `32`-byte message prehash (`Secp256k1VerifyReason::VerificationRejected`, including bit-flipped signatures, wrong keys, cross-domain, cross-layer, truncated-context, and replay-nonce substitutions).
//!   Decision: confines signature parsing, high-`s` malleability, and cryptographic verification failures to `Secp256k1VerifyReason` fail-closed with zero vendor type leakage and zero public-key recovery (`CR-03`, `X33`), lifts via `Secp256k1Error::into_signature_error`, and emits a structured secret-free `tracing::warn!` outcome event inside the `concrete_signature_secp256k1` span.
//!   Dependency: private `k256` (`ecdsa`, `sha256`), `Secp256k1Error::{new, into_signature_error}` from [`crate::error`], and `tracing`.
//!   Outcome: resolves to `Err(SignatureError)` carrying `SignatureDisposition::ValueRefusal`, `SignatureOperationKind::Verify`, `has_unconsumed_signing_material() == false`, and `downcast_member_source::<Secp256k1Error>()` recovering `InvalidSignatureEncoding`, `NonCanonicalHighSSignature`, or `VerificationRejected`.
//! - `BRANCH-VERIFY-VERIFICATION-PRODUCT-FAILURE`: Condition: cryptographic verification passes, and `SignatureVerificationProduct::try_new` returns `Err(err)`.
//!   Decision: wraps the intact `SignatureDeclarationError` into `Secp256k1VerifyReason::VerificationProduct(err)` (`SignaturePreEffectDisposition::PreEffectFailure`), lifts via `Secp256k1Error::into_signature_error`, and emits a structured secret-free `tracing::warn!` outcome event inside the `concrete_signature_secp256k1` span (`CR-03`).
//!   Dependency: `SignatureVerificationProduct::try_new` from [`signature_port::declaration`], `Secp256k1Error::{new, into_signature_error}` from [`crate::error`], and `tracing`.
//!   Outcome: resolves to `Err(SignatureError)` carrying `SignatureDisposition::PreEffectFailure`, `SignatureOperationKind::Verify`, `has_unconsumed_signing_material() == false`, and `downcast_member_source::<Secp256k1Error>()` recovering `VerificationProduct` whose `Error::source()` preserves `SignatureDeclarationError`.
//! - `BRANCH-VERIFY-SUCCESS`: Condition: pre-decode receipt acceptance, receipt decoding, runtime layer/context/bounds/exclusion and cross-slot checks, `k256` verifying-key decoding (`33`, `64`, or `65` bytes), `CT-KEY-COMMIT-V1` `cSHAKE256-512` commitment verification, `64`-byte compact or `65`-byte canonical-trailer (`v` in `SECP256K1_ADMITTED_SIGNATURE_TRAILER_BYTES`) low-`s` cryptographic verification over the exact `32`-byte `BaseChainEip712DigestIntent` digest or injective `CT-SECP256K1-CTX-V1` `SHA-256` prehash, and `SignatureVerificationProduct::try_new` all succeed.
//!   Decision: constructs signature-byte-free `SignatureVerificationProduct` under `SECP256K1_EMITTED_VERIFICATION_FORM` inheriting `SECP256K1_SCHEME_ID`, `verifying_key_view.key_commitment` (`BYTES64_IDENTIFIER_BYTES`), `message_view.layer_role`, `message_view.context_policy`, and explicit-nonce `message_view.replay_binding` (`IntentNonce` or `VoucherNonce`, omitting raw `signature_bytes` per `X33`), and emits a structured secret-free `tracing::info!` outcome event carrying `duration_micros`, `outcome = "ok"`, `emitted_form`, `scheme_id`, `layer_role`, `context_policy`, and `replay_binding_kind` inside the `concrete_signature_secp256k1` span (`CR-03`, `IW-07`, `LC-13`, `X33`).
//!   Dependency: `accept_signature_forms` from [`signature_port::acceptance`], `VerifyingKeyProduct::decode_receipt`, `SignatureMessageProduct::decode_receipt`, `DigitalSignatureProduct::decode_receipt`, and `SignatureVerificationProduct::try_new` from [`signature_port::declaration`], `SignatureSchemeId::frame_commitment_preimage` from [`protocol_products::key_commitment`], private `k256` (`ecdsa`, `sha256`), private `tiny_keccak::CShake::v256`, and `tracing` (`info_span!`, `info!`, `Instrument::instrument`).
//!   Outcome: resolves to `Ok(SignatureVerificationProduct)` carrying `SignatureVerificationFormDescriptor::Secp256k1`, `verified_key_commitment`, `layer_role`, `context_policy`, and explicit-nonce `replay_binding` with zero raw signature bytes.
//!
//! Branches (canonical total ordering of `Secp256k1ConcreteParams`):
//! - `BRANCH-CONCRETE-PARAMS-TOTAL-ORDER`: Condition: `Secp256k1ConcreteParams` values are compared through `PartialOrd` or `Ord` or stored in a `BTreeSet` or `BTreeMap`.
//!   Decision: derived `Ord` orders `Secp256k1ConcreteParams` deterministically by `declaration`.
//!   Dependency: `Ord::cmp` on `Secp256k1Declaration` from [`crate::declaration`].
//!   Outcome: returns `std::cmp::Ordering` consistent with `Eq` and `Hash` for deterministic ordered-set membership.
//!
//! Verification and contract-test proof obligations:
//! - Executes `run_signature_producer_contract` and `run_signature_consumer_contract` from [`signature_port::call`] over `SignatureCallDeps` wired with `Secp256k1Concrete` and real `k256` keypair fixtures carrying authentic `CT-KEY-COMMIT-V1` `cSHAKE256-512` `bytes64` commitments across all three `Secp256k1AcceptedMessageForm` variants, both `Persistent` and `SingleUse` signing-key custody, exact-bound and just-outside-bound checks, closed unaccepted form-descriptor refusals, malformed encodings, and single-use move recovery.
//! - Exercises Wycheproof `ecdsa_secp256k1_sha256` vectors (valid low-`s` canonical signatures, malleable high-`s` `s > n / 2` refusal as `NonCanonicalHighSSignature`, zero/out-of-range `r`/`s`, invalid `65`-byte trailers, off-curve/invalid-prefix verifying keys across `33`, `64`, and `65` byte encodings, and bit-flipped signatures), deterministic `RFC 6979` repeatability with zero `entropy-port` dependency, cross-domain, cross-layer, truncated-context, and explicit-nonce replay-binding substitutions, and `X33` `PqAnchorRotationAndMigration` refusal.
//! - Asserts direct `tracing` span fields and secret-free outcome events exclusively through `telemetry-capture` (`telemetry_capture::capture` in `[dev-dependencies]`, `features = ["test-support"]`, zero local `tracing::Subscriber`, `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache`, or local capture harness).

mod crypto;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod sign;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contract_and_vectors;
#[cfg(test)]
mod test_sign_branches;
#[cfg(test)]
mod test_sign_crypto_and_success;
#[cfg(test)]
mod test_sign_pre_effect_failures;
#[cfg(test)]
mod test_sign_validation_refusals;
#[cfg(test)]
mod test_substitutions;
#[cfg(test)]
mod test_verify_branches;
#[cfg(test)]
mod test_verify_crypto_and_success;
#[cfg(test)]
mod test_verify_validation_refusals;
mod verify;

use signature_port::declaration::{SignatureMemberDeclaration, SignatureOperationKind};
use signature_port::port::{
    ISignaturePort, SignatureSignFuture, SignatureSignParams, SignatureSignPayload,
    SignatureVerifyFuture, SignatureVerifyParams, SignatureVerifyPayload,
};
use tracing::Instrument;

use crate::declaration::{SECP256K1_MEMBER_IDENTIFIER, Secp256k1Declaration};
use crate::settings::Secp256k1Settings;

use self::telemetry::encode_lower_hex;

pub use self::interface::{
    SECP256K1_ADMITTED_SIGNATURE_TRAILER_BYTES, SECP256K1_CONTEXT_DIGEST_DOMAIN_TAG,
    SECP256K1_TRACING_TARGET, Secp256k1Concrete, Secp256k1ConcreteParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    Secp256k1ConcreteOverrides, Secp256k1ConcreteParamsOverrides, build_secp256k1_concrete,
    build_secp256k1_concrete_params,
};

impl Secp256k1Concrete {
    /// Infallibly seals an admitted [`Secp256k1Declaration`] into a stateless deterministic `RFC 6979` `secp256k1` concrete with zero `entropy-port` collaborators (`CR-03`, `IW-07`, `LC-13`, `X33`).
    #[must_use]
    pub fn new(params: Secp256k1ConcreteParams) -> Self {
        Self {
            declaration: params.declaration,
        }
    }

    /// Copies the admitted [`Secp256k1Settings`] sealed inside `self` (`CR-03`, `X33`).
    #[must_use]
    pub const fn settings(&self) -> Secp256k1Settings {
        self.declaration.settings()
    }

    /// Borrows the sealed [`Secp256k1Declaration`] without cloning (`CR-03`, `X33`).
    #[must_use]
    pub const fn declaration(&self) -> &Secp256k1Declaration {
        &self.declaration
    }

    /// Borrows the sealed [`SignatureMemberDeclaration`] without cloning (`CR-03`, `X33`).
    #[must_use]
    pub const fn member_declaration(&self) -> &SignatureMemberDeclaration {
        self.declaration.member_declaration()
    }
}

impl ISignaturePort for Secp256k1Concrete {
    fn sign<'a>(
        &'a self,
        params: SignatureSignParams,
        payload: SignatureSignPayload,
    ) -> SignatureSignFuture<'a> {
        let run_key_hex = encode_lower_hex(payload.idempotency_key.correlation_id());
        let stage_id_hex = encode_lower_hex(payload.idempotency_key.stage_identity_digest());
        let span = tracing::info_span!(
            target: SECP256K1_TRACING_TARGET,
            "concrete_signature_secp256k1",
            run_key = run_key_hex.as_str(),
            stage_id = stage_id_hex.as_str(),
            member_identifier = SECP256K1_MEMBER_IDENTIFIER.name(),
            operation = SignatureOperationKind::Sign.name(),
        );
        Box::pin(
            async move { self.execute_sign(params, payload).map_err(|boxed| *boxed) }
                .instrument(span),
        )
    }

    fn verify<'a>(
        &'a self,
        params: SignatureVerifyParams,
        payload: SignatureVerifyPayload,
    ) -> SignatureVerifyFuture<'a> {
        let run_key_hex = encode_lower_hex(payload.idempotency_key.correlation_id());
        let stage_id_hex = encode_lower_hex(payload.idempotency_key.stage_identity_digest());
        let span = tracing::info_span!(
            target: SECP256K1_TRACING_TARGET,
            "concrete_signature_secp256k1",
            run_key = run_key_hex.as_str(),
            stage_id = stage_id_hex.as_str(),
            member_identifier = SECP256K1_MEMBER_IDENTIFIER.name(),
            operation = SignatureOperationKind::Verify.name(),
        );
        Box::pin(
            async move { self.execute_verify(params, payload).map_err(|boxed| *boxed) }
                .instrument(span),
        )
    }
}
