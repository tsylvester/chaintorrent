//! Pure-Rust `tiny-keccak` (`kmac`) `NIST SP 800-185` `KMAC256` `IKdfPort` concrete implementation returning secret-wrapped derived key products over canonical domain-separated inputs, proven against NIST CAVP vectors and `kdf-port` contract runners over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`canonical_codec::field_frame`], [`canonical_codec::evm_abi`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::compatibility_suite`], [`kdf_port::declaration`], [`kdf_port::error`], [`kdf_port::port`], [`kdf_port::acceptance`], and [`kdf_port::call`].
//!
//! This entry concrete-package folder owns the post-fold `Kmac256Kdf` implementation of `IKdfPort` from [`kdf_port::port`] for the selectable `KdfIdentifier::Kmac256` (`NIST SP 800-185` Option H1) member in `concrete-kdf-kmac256`, holding zero `tiny-keccak` vendor types on its public surface, zero algebraic-capability or pairing dependencies, zero inner family selections, zero reference-shared `Arc` or `Rc` secret handles, and zero process-boundary dependencies, and consumed in production strictly by composition roots (and `[dev-dependencies]` contract-test targets of concretes declaring `Kmac256` as an inner KDF selection).
//! Rationale: keeping `tiny_keccak::Kmac` and `tiny_keccak::Hasher` (`Keccak-f[1600]` `cSHAKE256` / `KMAC256`) private inside `Kmac256Kdf` while enforcing pre-decode `accept_kdf` receipt validation from [`kdf_port::acceptance`], borrow-only input receipt decoding prior to single-use `OutputEmission` commit, injective canonical `FieldFrameCodec` / `EvmAbiCodec` structured-context framing and zeroizing `FieldFrame` wire-format dual-PRF key framing over [`canonical_codec::field_frame`] and [`canonical_codec::evm_abi`], and opaque `Kmac256Error` packaging from [`crate::error`] lets callers invoke Option H1 key derivation and dual-PRF combining exclusively through `call_kdf` in [`kdf_port::call`] with lossless pre-effect `KdfUnconsumedInputs` single-use move recovery and zero vendor leakage.
//!
//! Requirements:
//! - `CR-05`
//! - `CR-11`
//! - `E93`
//!
//! Architectural surface and owned types:
//! - Concrete constructor parameters, two-arm constructor return, and `IKdfPort` adapter struct (`interface.rs` and `mod.rs`, hosting zero standalone exported production functions beside `Kmac256Kdf`):
//!   - `Kmac256KdfConstructorParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, omitting `Default` in production; `pub member: KdfIdentifier` from [`kdf_port::declaration`] and `pub settings: Kmac256Settings` from [`crate::settings`], holding zero unused inner-family or process-boundary handles because `KMAC256_DECLARED_INNER_FAMILY_COUNT == 0`).
//!   - `Kmac256KdfTryNewReturn` (`Result<Kmac256Kdf, Kmac256Error>` over [`crate::error`]).
//!   - `Kmac256Kdf` (`Clone`, `PartialEq`, `Eq`, `Send + Sync + 'static`, omitting `Default` in production; private validated fields `settings: Kmac256Settings`, `static_declaration: Kmac256StaticDeclaration`, and `member_declaration: KdfMemberDeclaration` from [`crate::settings`], [`crate::declaration`], and [`kdf_port::declaration`]):
//!     - Constructed exclusively via `Kmac256Kdf::try_new(params: Kmac256KdfConstructorParams) -> Kmac256KdfTryNewReturn` delegating pre-fold declaration verification to `kmac256_declaration` in [`crate::declaration`].
//!     - Implements metadata-only `std::fmt::Debug` (formatting canonical `KdfIdentifier::name`, `SuiteKdfIdentifier::name` from [`protocol_products::compatibility_suite`], `SidecarWrapSuiteIdentifier::name` from [`protocol_products::capsule_and_key_forms`], and `declared_setting_count`) and synchronous `IKdfPort` (`fn derive(&self, params: KdfPortParams, payload: KdfPayload) -> KdfPortReturn`) from [`kdf_port::port`].
//!     - Exposes read-only metadata projections and collaborator-wiring conversion `const fn member(&self) -> KdfIdentifier`, `const fn settings(&self) -> Kmac256Settings`, `const fn static_declaration(&self) -> Kmac256StaticDeclaration`, `const fn member_declaration(&self) -> &KdfMemberDeclaration`, and `into_port_handle(self) -> KdfPortHandle` (`Arc::new(self)` producing `KdfPortHandle` from [`kdf_port::call`]).
//! - Private concrete framing, `NIST SP 800-185` `KMAC256` sponge mechanics, and zeroization discipline (confined inside `concrete` with checked integer arithmetic throughout and zero `unwrap`, `expect`, or `panic!` in production code):
//!   - Byte-transcript contexts (`BoundedPublicTranscript` bounded to `0..=KMAC256_MAX_CONTEXT_BYTES` and `PairwiseSessionTranscript` bounded to `1..=KMAC256_MAX_CONTEXT_BYTES`) absorb `ctx.transcript_bytes` directly as message `X` in `KMAC256(K, X, L, S)`, preserving exact bit-for-bit `NIST SP 800-185` Section 4.3 parity across Option H1 `PublisherRoot` (`X = ""`), `AssetSeed` (`X = plaintext_root`), `PlaintextRootVerificationKey` (`X = ""`), and frozen NIST CSRC `SP 800-185` / CAVP `KMAC256` vectors.
//!   - Structured product contexts (`DeploymentPieceGroup`, `SidecarParameterSetGroup`, and `DualKemCapsuleTranscript`) receipt-decode every carried boundary product (`DeploymentId` and `ParameterSetDigest` from [`protocol_products::deployment_identity`], `GroupIndexProduct` and `CounterLayout` from [`protocol_products::piece_geometry`], `CredentialForm` from [`protocol_products::credential_forms`], and `CapsuleProduct` and `SidecarWrapSuiteIdentifier` from [`protocol_products::capsule_and_key_forms`]).
//!     Each decoded context constructs a validated `FieldFrame` against its fixed `FieldFrameSchema` (`[Uint8(counter_layout), Bytes64(deployment_id), Uint64(group_index)]` on `DeploymentPieceGroup`; `[Uint8(wrap_suite), Uint8(counter_layout), Uint8(credential_form), Bytes64(deployment_id), Bytes64(parameter_set_digest), Uint64(group_index)]` on `SidecarParameterSetGroup`; `[Uint8(capsule_form), Bytes64(deployment_id), Bytes64(parameter_set_digest), Uint64(group_index), Bytes64(capsule_parameter_set_digest), Bytes(c_a), Bytes(c_u), Bytes(point_u_g2), Bytes(point_v_g1), Bytes(point_w_g1)]` on `DualKemCapsuleTranscript`) and encodes `X` via `FieldFrameCodec` or `EvmAbiCodec` (`ICanonicalWordCodec::encode_frame` from [`canonical_codec::field_frame`] and [`canonical_codec::evm_abi`]) selected by `GroupIndexForm::wire_encoding()`, packaging any codec failure into `Kmac256Error::TranscriptFraming`.
//!   - Single-key `KdfOperationMode::DomainSeparatedDerivation` initializes `tiny_keccak::Kmac::v256(primary_key_bytes, params.effective_customization_bytes())` directly from the borrow-decoded primary key slice, whereas two-key `KdfOperationMode::DualPrfCombine` frames `(primary_key_bytes, secondary_key_bytes)` injectively in canonical `FieldFrameCodec` wire order (`0x0002` two-field count followed by `0x0A || u32be(len) || key` in `(PrimaryKey, SecondaryKey)` slot order) directly into a pre-sized `zeroize::Zeroizing<Vec<u8>>` buffer `K_dual` without copying raw keys into an unzeroized `FieldFrame`, initializes `tiny_keccak::Kmac::v256(&K_dual, params.effective_customization_bytes())`, and immediately drops and scrubs `K_dual` in place.
//!   - Both modes enforce `KMAC256_MIN_OUTPUT_BYTES..=KMAC256_MAX_OUTPUT_BYTES` and checked `checked_mul(8)` `right_encode(L)` bit-length bounds (`<= KMAC256_MAX_OUTPUT_BITS`), absorb `X` via `Hasher::update`, and squeeze `params.output_width().byte_length()` bytes via `Hasher::finalize`.
//!     The squeezed bytes are encoded into the target `KdfOutput` across [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`protocol_products::capsule_and_key_forms`] (inheriting bound `(DeploymentId, GroupIndex, CounterLayout)` on `PieceGroupKeyProduct` / `SingleUsePieceGroupKeyProduct` and bound `ParameterSetDigest` on `EncapsulatedKeyProduct` / `SingleUseEncapsulatedKeyProduct` — or a deterministic public-only `KMAC256` transcript digest when `KemEncapsulatedKey` executes over `BoundedPublicTranscript` — while packaging any wrapper/product encoder refusal into `Kmac256Error::OutputEncode`), intermediate buffers are scrubbed on every exit path, and single-use key inputs commit under `SingleUseCommitMode::OutputEmission` strictly after output encoding succeeds.
//! - Direct workspace `tracing` instrumentation surface:
//!   - Enters an `info_span!("concrete_kdf_kmac256.derive", ...)` carrying lowercase hex `run_key` and `stage_id` plus `scope_kind` from `StageIdempotencyKey` in [`boundary_wrappers::idempotency_primitives`], `member_id` (`"kmac256"`), `operation_mode`, `domain_profile`, and `invocation_kind`, and emits one structured secret-free outcome event per invocation carrying elapsed `duration_nanos` (`u128`, `0_u128` on `wasm32`), `output_kind`, form-descriptor-only `output_form`, and `output_bytes` on success, or `KdfDisposition::name()`, `KdfCauseKind::name()`, `KdfRefusalKind::name()`, `Kmac256RefusalKind::name()`, secret-free `refusal_detail`, and unconsumed single-use counts on refusal.
//! - Test-support builders, CAVP and contract verification, and external `criterion` microbenchmark (`E93`):
//!   - Behind `#[cfg(any(test, feature = "test-support"))]`: `Kmac256KdfConstructorParamsOverrides`, `build_kmac256_kdf_constructor_params`, and `build_kmac256_kdf` constructing a real `Kmac256Kdf` instance with zero concrete-class mocks.
//!   - Unit and contract tests (`#[cfg(test)]`): frozen NIST CSRC `SP 800-185` and CAVP `KMAC256` known-answer vectors (`16`/`32`/`64`-byte keys, empty, single-block, and multi-block `> 136`-byte `Keccak[512]`-rate inputs, non-empty customization vectors through `IKdfPort::derive` and `call_kdf`, empty-customization `S = ""` CAVP sponge parity alongside boundary customization refusal, and `256`/`384`/`512`-bit plus multi-block `BoundedStream` outputs), Option H1 publisher hierarchy, sidecar key wrapping, `C12-MP` `FO` `KemEncapsulatedKey`, `Alternative D` and `Q17g` dual-PRF combiners, opaque `Kmac256Error` downcasting and constant-time by-move `KdfUnconsumedInputs` recovery, and reusable `run_kdf_producer_contract` and `run_kdf_consumer_contract` runners from [`kdf_port::call`].
//!   - External `criterion` microbenchmark target at `src/concrete/bench.rs` (`[[bench]]` with `harness = false`, `criterion` strictly in `dev-dependencies`, zero `mod bench;` in `mod.rs`, exercising public and `test-support` surfaces only) measuring synchronous `KMAC256` derivation latency and throughput across Option H1 `512`-bit publisher/piece-group derivations, `32`-byte sidecar wrapping masks, `Alternative D` dual-PRF capsule-transcript combining, and multi-kilobyte `BoundedStream` `[MP12]` setup expansion (`E93`).
//!
//! Branches (`Kmac256Kdf::try_new`, `Kmac256Kdf` metadata projections, `std::fmt::Debug`, `into_port_handle`, and `Kmac256KdfConstructorParams` canonical `Ord` ordering):
//! - `BRANCH-CONSTRUCTOR-MEMBER-MISMATCH`: Condition: `params.member` in `Kmac256Kdf::try_new` is `KdfIdentifier::Blake3Keyed` (`params.member != KdfIdentifier::Kmac256`).
//!   Decision: delegates member and settings verification to `kmac256_declaration(&Kmac256DeclarationDeps {}, Kmac256DeclarationParams { member: params.member }, Kmac256DeclarationPayload { admitted_settings: Some(params.settings) })`, converting the resulting `Kmac256DeclarationError::MemberMismatch` unchanged via `Kmac256Error::from` and emitting a secret-free `tracing` refusal event carrying `expected_member.name()` and `actual_member.name()`.
//!   Dependency: `kmac256_declaration` (`Kmac256DeclarationDeps`, `Kmac256DeclarationParams`, `Kmac256DeclarationPayload`) from [`crate::declaration`], `Kmac256Error::from` from [`crate::error`], and `KdfIdentifier::name` from [`kdf_port::declaration`].
//!   Outcome: returns `Err(Kmac256Error::Declaration(Kmac256DeclarationError::MemberMismatch { expected_member: KdfIdentifier::Kmac256, actual_member: KdfIdentifier::Blake3Keyed }))`.
//! - `BRANCH-CONSTRUCTOR-ADMITTED`: Condition: `params.member` in `Kmac256Kdf::try_new` is `KdfIdentifier::Kmac256` paired with admitted `params.settings`.
//!   Decision: collects `Kmac256DeclarationSuccessReturn { member_declaration, static_declaration }` via `kmac256_declaration` with `admitted_settings: Some(params.settings)`, stores private `(settings, static_declaration, member_declaration)` inside `Kmac256Kdf`, and emits a secret-free `tracing` construction event carrying `KdfIdentifier::Kmac256.name()` and `declared_setting_count = 0`.
//!   Dependency: `kmac256_declaration` from [`crate::declaration`], `Kmac256Settings::declared_setting_count` from [`crate::settings`], and `KdfIdentifier::name` from [`kdf_port::declaration`].
//!   Outcome: returns `Ok(Kmac256Kdf)` bound to `KdfIdentifier::Kmac256` and `params.settings`.
//! - `BRANCH-CONCRETE-METADATA-ACCESSORS-AND-HANDLE`: Condition: a constructed `Kmac256Kdf` is queried via `member(&self)`, `settings(&self)`, `static_declaration(&self)`, or `member_declaration(&self)`, formatted via `std::fmt::Debug`, converted via `into_port_handle(self)`, or `Kmac256KdfConstructorParams` values are compared through `PartialOrd` / `Ord` and `BTreeSet`.
//!   Decision: projects `KdfIdentifier::Kmac256`, `Kmac256Settings`, `Kmac256StaticDeclaration`, and `&KdfMemberDeclaration`, formats secret-free metadata (`member.name()`, `suite_kdf().name()`, `sidecar_wrap_suite().name()`, and `declared_setting_count()`) in `Debug::fmt`, boxes `self` into `Arc<dyn IKdfPort>` (`KdfPortHandle`) in `into_port_handle`, and orders `Kmac256KdfConstructorParams` deterministically by `(member, settings)` in ascending `Ord` order.
//!   Dependency: `KdfIdentifier::name` from [`kdf_port::declaration`], `SuiteKdfIdentifier::name` from [`protocol_products::compatibility_suite`], `SidecarWrapSuiteIdentifier::name` from [`protocol_products::capsule_and_key_forms`], `Kmac256Settings::declared_setting_count` from [`crate::settings`], and `std::sync::Arc::new`.
//!   Outcome: returns exact metadata projections, secret-free `Debug` output (`std::fmt::Result`), `KdfPortHandle`, and deterministic `std::cmp::Ordering`.
//!
//! Branches (`Kmac256Kdf::derive` for `IKdfPort::derive`):
//! - `BRANCH-DERIVE-RESUME-BY-KEY-REFUSED`: Condition: `payload.envelope` is `KdfInvocationEnvelope::ResumeByKey`.
//!   Decision: enters the `"concrete_kdf_kmac256.derive"` `tracing` span carrying `(run_key, stage_id, member_id)` from `payload.stage_key()` and `KdfIdentifier::Kmac256.name()`, refuses stateless key-only resume because `KMAC256` declares `KdfFinalityDeclaration::NoIrreversibleEffect` and `KdfCrashRepetition::StatelessDeterministic` with zero durable store custody, constructs `KdfError` directly via infallible `KdfError::pre_effect_protocol_refusal` (`KdfPreEffectDisposition::ValueRefusal`, `KdfPreEffectProtocolRefusalKind::KeyPayloadMismatch`, `KdfUnconsumedInputs::empty()`), and emits a structured secret-free refusal event in the span.
//!   Dependency: `StageIdempotencyKey::{scope_kind, correlation_id, stage_identity_digest}` from [`boundary_wrappers::idempotency_primitives`], `KdfPortParams::{operation_mode, domain_profile}` and `KdfPayload::{stage_key, invocation_kind}` from [`kdf_port::port`], `KdfError::pre_effect_protocol_refusal` (`KdfPreEffectDisposition`, `KdfPreEffectProtocolRefusalKind`, `KdfPreEffectProtocolRefusalParams`, `KdfUnconsumedInputs::empty`) from [`kdf_port::error`], and direct `tracing` span/event macros.
//!   Outcome: returns `Err(KdfError)` with `KdfDisposition::ValueRefusal`, `member() == Some(KdfIdentifier::Kmac256)`, `refusal_detail() == Some(&KdfRefusalDetail::KeyPayloadMismatch)`, and empty `KdfUnconsumedInputs`.
//! - `BRANCH-DERIVE-PRE-DECODE-ACCEPTANCE-REFUSAL`: Condition: `payload.envelope` is `KdfInvocationEnvelope::Fresh(input)` and `accept_kdf` rejects `(self.member_declaration, params.plan_params, input.slot_forms())` ahead of wrapper or product receipt decoding (covering unaccepted key or context descriptors, `PublicUnscoped` or `DecryptedCredential` key forms, key byte lengths outside `KMAC256_MIN_KEY_BYTES..=KMAC256_MAX_KEY_BYTES`, missing or unexpected `SecondaryKey`, profile context/output/custody/key-kind violations, classical `Blake3KeyedClassical` wrap-suite mismatch, or cross-slot relation and single-use scope-inheritance mismatches).
//!   Decision: checks `accept_kdf` over closed form descriptors alone without decoding any wrapper or committing any single-use input, maps the returned `KdfCompositionRefusal` exhaustively (with zero wildcard arms) onto its `(KdfInputSlot, KdfReceiptFormMismatch)` pair, moves all single-use `primary_key` and `secondary_key` inputs unchanged via `input.into_unconsumed_inputs()`, constructs `KdfError` via infallible `KdfError::receipt_form_refusal` under `KdfPreEffectDisposition::ValueRefusal`, and emits a structured secret-free refusal event in the span.
//!   Dependency: `accept_kdf` (`KdfAcceptanceDeps`, `KdfAcceptanceParams`, `KdfAcceptancePayload`) from [`kdf_port::acceptance`], `KdfInput::{slot_forms, into_unconsumed_inputs}` from [`kdf_port::port`], `KdfError::receipt_form_refusal` (`KdfPreEffectDisposition`, `KdfReceiptFormMismatch`, `KdfReceiptFormRefusalErrorParams`) from [`kdf_port::error`], and direct `tracing` span/event macros.
//!   Outcome: returns `Err(KdfError)` with `KdfDisposition::ValueRefusal`, `member() == Some(KdfIdentifier::Kmac256)`, `KdfRefusalDetail::ReceiptFormRefusal { expected_slot, mismatch }`, and all unconsumed single-use key wrappers recoverable by move via `KdfError::into_unconsumed_inputs`.
//! - `BRANCH-DERIVE-KEY-INPUT-RECEIPT-DECODE-REFUSAL`: Condition: `Fresh(input)` passes `accept_kdf`, and borrow-only receipt inspection or decoding of `input.primary_key` (`KdfInputSlot::PrimaryKey`, evaluated ahead of `SecondaryKey`) or `input.secondary_key` (`Some(secondary)` under `KdfInputSlot::SecondaryKey`) fails (`SingleUseWrapper::inspect_for_receipt` on `SingleUseSecret`, `EncapsulatedKeyProduct::decode_receipt` on `MultiUseEncapsulatedKey`, or `SingleUseEncapsulatedKeyProduct::decode_receipt` on `SingleUseEncapsulatedKey`).
//!   Decision: aborts derivation prior to sponge evaluation and prior to committing any single-use wrapper, boxes the callee's typed decode error unchanged inside `Kmac256Error::InputDecode { slot, source }` (`OpaqueKdfMemberError`, recoverable via `Kmac256Error::downcast_inner_source::<E>()`), moves all unconsumed single-use inputs via `input.into_unconsumed_inputs()` into infallible `KdfError::pre_effect_member_source` (`KdfPreEffectDisposition::ValueRefusal`), and emits a structured secret-free refusal event carrying `Kmac256RefusalKind::InputDecode.name()`.
//!   Dependency: `SingleUseWrapper::inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`], `{EncapsulatedKeyProduct, SingleUseEncapsulatedKeyProduct}::decode_receipt` from [`protocol_products::capsule_and_key_forms`], `Kmac256Error::into_opaque_member_error` and `Kmac256RefusalKind::name` from [`crate::error`], `KdfInput::into_unconsumed_inputs` from [`kdf_port::port`], `KdfError::pre_effect_member_source` from [`kdf_port::error`], and direct `tracing` span/event macros.
//!   Outcome: returns `Err(KdfError)` with `KdfDisposition::ValueRefusal`, `member() == Some(KdfIdentifier::Kmac256)`, `Kmac256Error::InputDecode` recoverable via `Kmac256Error::downcast_from_kdf_error`, and all unconsumed single-use key wrappers recoverable by move.
//! - `BRANCH-DERIVE-CONTEXT-EMPTY-OR-EXCEEDS-CEILING-REFUSAL`: Condition: `Fresh(input)` passes `accept_kdf` and key-slot receipt decoding, and `input.derivation_context` is `PairwiseSessionTranscript(ctx)` with `ctx.transcript_bytes.is_empty()` (`0` bytes) or is `BoundedPublicTranscript(ctx)` / `PairwiseSessionTranscript(ctx)` with `ctx.transcript_bytes.len() > KMAC256_MAX_CONTEXT_BYTES` (`262_144` bytes).
//!   Decision: refuses empty required session transcripts with `Kmac256Error::EmptyRequiredContext { domain_profile, context_kind: KdfContextKind::PairwiseSessionTranscript }` and oversized transcripts with `Kmac256Error::ContextLengthExceedsMaximum { context_kind, actual_bytes, max_bytes: KMAC256_MAX_CONTEXT_BYTES }` ahead of sponge absorption and single-use commit, zeroizing decoded key views on drop and moving all unconsumed single-use inputs into infallible `KdfError::pre_effect_member_source` (`KdfPreEffectDisposition::ValueRefusal`).
//!   Dependency: `BoundedPublicTranscriptContext::{byte_length, is_within_declared_ceiling}` and `PairwiseSessionTranscriptContext::{byte_length, is_non_empty_within_declared_ceiling}` from [`kdf_port::port`], `KMAC256_MAX_CONTEXT_BYTES` from [`crate::declaration`], `Kmac256Error::into_opaque_member_error` and `Kmac256RefusalKind::name` from [`crate::error`], `KdfError::pre_effect_member_source` from [`kdf_port::error`], and direct `tracing` span/event macros.
//!   Outcome: returns `Err(KdfError)` carrying `KdfDisposition::ValueRefusal`, `Kmac256Error::EmptyRequiredContext` or `Kmac256Error::ContextLengthExceedsMaximum` as `OpaqueMemberSource`, and all unconsumed single-use key wrappers by move.
//! - `BRANCH-DERIVE-STRUCTURED-CONTEXT-RECEIPT-DECODE-REFUSAL`: Condition: `Fresh(input)` passes `accept_kdf` and key-slot receipt decoding, `input.derivation_context` is `DeploymentPieceGroup`, `SidecarParameterSetGroup`, or `DualKemCapsuleTranscript`, and any carried boundary product (`DeploymentId::decode_receipt`, `ParameterSetDigest::decode_receipt`, `GroupIndexProduct::decode_receipt`, or `CapsuleProduct::decode_receipt`) fails receipt conformance.
//!   Decision: aborts derivation prior to transcript framing, sponge absorption, and single-use commit, wraps the product's typed conformance error (`DeploymentIdentityError`, `PieceGeometryError`, or `CapsuleAndKeyFormsError`) unchanged inside `Kmac256Error::InputDecode { slot: KdfInputSlot::DerivationContext, source }`, zeroizes decoded key views on drop, and returns all unconsumed single-use inputs by move inside infallible `KdfError::pre_effect_member_source` (`KdfPreEffectDisposition::ValueRefusal`).
//!   Dependency: `{DeploymentId, ParameterSetDigest}::decode_receipt` from [`protocol_products::deployment_identity`], `GroupIndexProduct::decode_receipt` from [`protocol_products::piece_geometry`], `CapsuleProduct::decode_receipt` from [`protocol_products::capsule_and_key_forms`], `Kmac256Error::into_opaque_member_error` from [`crate::error`], `KdfError::pre_effect_member_source` from [`kdf_port::error`], and direct `tracing` span/event macros.
//!   Outcome: returns `Err(KdfError)` carrying `KdfDisposition::ValueRefusal`, `Kmac256Error::InputDecode { slot: KdfInputSlot::DerivationContext, .. }` recoverable via `Kmac256Error::downcast_from_kdf_error` (with the inner product error recoverable via `Kmac256Error::downcast_inner_source`), and all unconsumed single-use key wrappers by move.
//! - `BRANCH-DERIVE-SINGLE-KEY-DOMAIN-SEPARATED-SUCCESS`: Condition: `Fresh(input)` passes `accept_kdf` under `KdfOperationMode::DomainSeparatedDerivation` (`secondary_key == None`), `primary_key` passes borrow-only receipt decoding within `KMAC256_MIN_KEY_BYTES..=KMAC256_MAX_KEY_BYTES`, and `derivation_context` passes byte-ceiling validation or structured-product receipt decoding and canonical `FieldFrameCodec` / `EvmAbiCodec` framing.
//!   Decision: evaluates pure-Rust `NIST SP 800-185` `KMAC256(K, X, L, S)` via `tiny_keccak::Kmac::v256(primary_key_bytes, params.effective_customization_bytes())`, `Hasher::update(&context_bytes)`, and `Hasher::finalize(&mut derived_bytes)` (`L = params.output_width().bit_length()` verified within `KMAC256_MAX_OUTPUT_BITS` via checked multiplication), encodes `derived_bytes` into the target `KdfOutput` wrapper or boundary product (`SecretWrapper::try_new`, `SingleUseWrapper::try_new`, `PieceGroupKeyProduct::try_new`, `SingleUsePieceGroupKeyProduct::try_new`, `EncapsulatedKeyProduct::try_new`, or `SingleUseEncapsulatedKeyProduct::try_new`, inheriting bound `(DeploymentId, GroupIndex, CounterLayout)` or `ParameterSetDigest` provenance), commits any single-use `primary_key` once under `SingleUseCommitMode::OutputEmission` strictly after output encoding succeeds, scrubs intermediate buffers, and emits a structured secret-free success event in the span.
//!   Dependency: `tiny_keccak::Kmac::v256` and `tiny_keccak::Hasher::{update, finalize}` (private to `concrete`), `FieldFrameCodec` and `ICanonicalWordCodec::encode_frame` from [`canonical_codec::field_frame`], `EvmAbiCodec` from [`canonical_codec::evm_abi`], `SecretWrapper::{expose_secret_bytes, try_new}` from [`boundary_wrappers::secret_wrapper`], `SingleUseWrapper::{try_new, commit}` (`SingleUseCommitMode::OutputEmission`) from [`boundary_wrappers::single_use_wrapper`], `{PieceGroupKeyProduct, SingleUsePieceGroupKeyProduct, EncapsulatedKeyProduct, SingleUseEncapsulatedKeyProduct}::try_new` and `SingleUseEncapsulatedKeyProduct::commit` from [`protocol_products::capsule_and_key_forms`], `ParameterSetDigest::try_new` from [`protocol_products::deployment_identity`], and direct `tracing` span/event macros.
//!   Outcome: returns `Ok(KdfOutput)` matching `params.target_output_form()` and `params.output_width().byte_length()` with bit-for-bit `NIST SP 800-185` `KMAC256` conformance and zero residual secret copies.
//! - `BRANCH-DERIVE-DUAL-PRF-COMBINE-SUCCESS`: Condition: `Fresh(input)` passes `accept_kdf` under `KdfOperationMode::DualPrfCombine` (`AlternativeDDualKem`, `Q17gHybridKem`, or `CustomDualPrfLabel`), both `primary_key` and `secondary_key` (`Some(secondary)`) pass borrow-only receipt decoding within `KMAC256_MIN_KEY_BYTES..=KMAC256_MAX_KEY_BYTES`, and `derivation_context` (`DualKemCapsuleTranscript` framed via `FieldFrameCodec` or `EvmAbiCodec` per `GroupIndexForm::wire_encoding()`, or non-empty `PairwiseSessionTranscript` within `KMAC256_MAX_CONTEXT_BYTES`) passes receipt decoding and framing.
//!   Decision: frames `(primary_key_bytes, secondary_key_bytes)` injectively in canonical `FieldFrameCodec` wire order (`0x0002` two-field count followed by `0x0A || u32be(len) || key` in `(PrimaryKey, SecondaryKey)` slot order) directly into a pre-sized `zeroize::Zeroizing<Vec<u8>>` buffer `K_dual` without copying raw keys into an unzeroized `FieldFrame`, initializes `tiny_keccak::Kmac::v256(&K_dual, params.effective_customization_bytes())` and immediately drops and scrubs `K_dual` in place, absorbs `&context_bytes` via `Hasher::update`, and squeezes `params.output_width().byte_length()` bytes (`right_encode(L)` with `L = params.output_width().bit_length()`) via `Hasher::finalize`.
//!   Encodes the target `KdfOutput` (inheriting bound `ParameterSetDigest` from `DualKemCapsuleTranscriptContext` on `AlternativeDDualEntitlement` encapsulated-key outputs), commits any single-use `primary_key` and `secondary_key` wrappers once under `SingleUseCommitMode::OutputEmission` strictly after output encoding succeeds, scrubs intermediate buffers, and emits a structured secret-free success event in the span.
//!   Dependency: `tiny_keccak::Kmac::v256` and `tiny_keccak::Hasher::{update, finalize}` (private to `concrete`), `zeroize::Zeroizing`, `FieldFrameCodec`, `CanonicalCodecError`, and `ICanonicalWordCodec::encode_frame` from [`canonical_codec::field_frame`], `EvmAbiCodec` from [`canonical_codec::evm_abi`], `SecretWrapper::{expose_secret_bytes, try_new}` from [`boundary_wrappers::secret_wrapper`], `SingleUseWrapper::{try_new, commit}` (`SingleUseCommitMode::OutputEmission`) from [`boundary_wrappers::single_use_wrapper`], `{EncapsulatedKeyProduct, SingleUseEncapsulatedKeyProduct}::try_new` and `SingleUseEncapsulatedKeyProduct::commit` from [`protocol_products::capsule_and_key_forms`], and direct `tracing` span/event macros.
//!   Outcome: returns `Ok(KdfOutput)` matching `params.target_output_form()` and `params.output_width().byte_length()`, preserving distinct outputs across swapped `(PrimaryKey, SecondaryKey)` halves and distinct domain customizations with zero residual secret copies.

mod framing;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod output_encode;
mod refusal_map;
mod sponge;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_cavp_and_profiles;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_dual_prf;
#[cfg(test)]
mod test_profiles;
#[cfg(test)]
mod test_refusals;
#[cfg(test)]
mod test_structured_refusals;

use std::fmt::{Debug, Formatter};
use std::sync::Arc;

use kdf_port::acceptance::{
    KdfAcceptanceDeps, KdfAcceptanceParams, KdfAcceptancePayload, accept_kdf,
};
use kdf_port::call::KdfPortHandle;
use kdf_port::declaration::{KdfIdentifier, KdfMemberDeclaration};
use kdf_port::error::{
    KdfError, KdfPreEffectDisposition, KdfPreEffectMemberErrorParams,
    KdfPreEffectProtocolRefusalKind, KdfPreEffectProtocolRefusalParams,
    KdfReceiptFormRefusalErrorParams, KdfRefusalKind, KdfUnconsumedInputs,
};
use kdf_port::port::{
    IKdfPort, KdfInput, KdfInvocationEnvelope, KdfPayload, KdfPortParams, KdfPortReturn,
};

use crate::declaration::{
    Kmac256DeclarationDeps, Kmac256DeclarationError, Kmac256DeclarationParams,
    Kmac256DeclarationPayload, Kmac256DeclarationSuccessReturn, Kmac256StaticDeclaration,
    kmac256_declaration,
};
use crate::error::Kmac256Error;
use crate::settings::Kmac256Settings;

pub use self::interface::{Kmac256Kdf, Kmac256KdfConstructorParams, Kmac256KdfTryNewReturn};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    Kmac256KdfConstructorParamsOverrides, build_kmac256_kdf, build_kmac256_kdf_constructor_params,
};

use self::framing::decode_and_frame_context;
use self::interface::EncodeTargetOutputParams;
use self::output_encode::{commit_single_use_inputs, encode_target_output};
use self::refusal_map::map_composition_refusal;
use self::sponge::{decode_key_input, decode_optional_secondary_key, evaluate_kmac256};

const LOWER_HEX_CHARS: [char; 16] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2_usize));
    for &byte in bytes {
        let high_nibble = byte.checked_shr(4_u32).unwrap_or(0_u8);
        let low_nibble = byte & 0x0F_u8;
        encoded.push(
            LOWER_HEX_CHARS
                .get(usize::from(high_nibble))
                .copied()
                .unwrap_or('0'),
        );
        encoded.push(
            LOWER_HEX_CHARS
                .get(usize::from(low_nibble))
                .copied()
                .unwrap_or('0'),
        );
    }
    encoded
}

fn build_member_source_kdf_error(
    params: &KdfPortParams,
    stage_key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
    error: Kmac256Error,
    unconsumed_inputs: KdfUnconsumedInputs,
) -> KdfError {
    let disposition = error.pre_effect_disposition();
    let member = error.member();
    KdfError::pre_effect_member_source(KdfPreEffectMemberErrorParams {
        disposition,
        member,
        domain_profile: Some(params.domain_profile()),
        stage_key: Some(stage_key),
        source: error.into_opaque_member_error(),
        unconsumed_inputs,
    })
}

fn emit_derive_failure_event(duration_nanos: u128, error: &KdfError) {
    let refusal_detail_text = error.refusal_detail().map(ToString::to_string);
    let member_refusal_kind =
        Kmac256Error::downcast_from_kdf_error(error).map(|member_err| member_err.kind().name());
    tracing::warn!(
        duration_nanos,
        member_id = KdfIdentifier::Kmac256.name(),
        disposition = error.disposition().name(),
        cause_kind = error.cause_kind().name(),
        refusal_kind = error.refusal_kind().map(KdfRefusalKind::name),
        member_refusal_kind,
        refusal_detail = refusal_detail_text.as_deref(),
        unconsumed_single_use_count = error.unconsumed_inputs().count(),
        "concrete_kdf_kmac256.derive refused"
    );
}

impl Kmac256Kdf {
    /// Constructs a post-fold [`Kmac256Kdf`] adapter bound to [`KdfIdentifier::Kmac256`] and pre-admitted [`Kmac256Settings`] (`CR-05`, `CR-11`).
    pub fn try_new(params: Kmac256KdfConstructorParams) -> Kmac256KdfTryNewReturn {
        let Kmac256DeclarationSuccessReturn {
            member_declaration,
            static_declaration,
        } = kmac256_declaration(
            &Kmac256DeclarationDeps {},
            Kmac256DeclarationParams {
                member: params.member,
            },
            Kmac256DeclarationPayload {
                admitted_settings: Some(params.settings),
            },
        )
        .map_err(|decl_err| {
            if let Kmac256DeclarationError::MemberMismatch {
                expected_member,
                actual_member,
            } = &decl_err
            {
                tracing::warn!(
                    expected_member = expected_member.name(),
                    actual_member = actual_member.name(),
                    "concrete_kdf_kmac256.try_new refused member mismatch"
                );
            }
            Kmac256Error::from(decl_err)
        })?;

        tracing::info!(
            member_id = KdfIdentifier::Kmac256.name(),
            declared_setting_count = params.settings.declared_setting_count(),
            "concrete_kdf_kmac256.try_new admitted"
        );

        Ok(Self {
            settings: params.settings,
            static_declaration,
            member_declaration,
        })
    }

    /// Returns the canonical `kdf-port` member identifier ([`KdfIdentifier::Kmac256`]).
    #[must_use]
    pub const fn member(&self) -> KdfIdentifier {
        self.static_declaration.member()
    }

    /// Returns the pre-admitted zero-setting [`Kmac256Settings`] bound to this concrete instance.
    #[must_use]
    pub const fn settings(&self) -> Kmac256Settings {
        self.settings
    }

    /// Returns the pre-fold [`Kmac256StaticDeclaration`] bound to this concrete instance.
    #[must_use]
    pub const fn static_declaration(&self) -> Kmac256StaticDeclaration {
        self.static_declaration
    }

    /// Borrows the canonical [`KdfMemberDeclaration`] bound to this concrete instance.
    #[must_use]
    pub const fn member_declaration(&self) -> &KdfMemberDeclaration {
        &self.member_declaration
    }

    /// Converts this constructed adapter into a thread-safe dynamically dispatched [`KdfPortHandle`].
    #[must_use]
    pub fn into_port_handle(self) -> KdfPortHandle {
        Arc::new(self)
    }

    fn execute_fresh(
        &self,
        params: &KdfPortParams,
        stage_key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
        input: KdfInput,
    ) -> KdfPortReturn {
        let slot_forms = input.slot_forms();
        if let Err(refusal) = accept_kdf(
            &KdfAcceptanceDeps,
            KdfAcceptanceParams {
                declaration: self.member_declaration.clone(),
                plan_params: params.plan_params.clone(),
                suite_posture: None,
            },
            KdfAcceptancePayload { slot_forms },
        ) {
            let mapped = map_composition_refusal(params, slot_forms, refusal);
            let unconsumed_inputs = input.into_unconsumed_inputs();
            return Err(KdfError::receipt_form_refusal(
                KdfReceiptFormRefusalErrorParams {
                    disposition: KdfPreEffectDisposition::ValueRefusal,
                    member: Some(KdfIdentifier::Kmac256),
                    domain_profile: Some(params.domain_profile()),
                    stage_key: Some(stage_key),
                    expected_slot: mapped.expected_slot,
                    mismatch: mapped.mismatch,
                    unconsumed_inputs,
                },
            ));
        }

        let encoded_output = {
            let primary = match decode_key_input(
                kdf_port::declaration::KdfInputSlot::PrimaryKey,
                &input.primary_key,
            ) {
                Ok(decoded) => decoded,
                Err(error) => {
                    return Err(build_member_source_kdf_error(
                        params,
                        stage_key,
                        error,
                        input.into_unconsumed_inputs(),
                    ));
                }
            };
            let secondary = match decode_optional_secondary_key(input.secondary_key.as_ref()) {
                Ok(decoded) => decoded,
                Err(error) => {
                    drop(primary);
                    return Err(build_member_source_kdf_error(
                        params,
                        stage_key,
                        error,
                        input.into_unconsumed_inputs(),
                    ));
                }
            };
            let framed_context = match decode_and_frame_context(
                params.domain_profile(),
                &input.derivation_context,
            ) {
                Ok(framed) => framed,
                Err(error) => {
                    drop(secondary);
                    drop(primary);
                    return Err(build_member_source_kdf_error(
                        params,
                        stage_key,
                        error,
                        input.into_unconsumed_inputs(),
                    ));
                }
            };

            let derived_bytes = match evaluate_kmac256(
                params,
                primary.as_bytes(),
                secondary.as_ref().map(|decoded| decoded.as_bytes()),
                framed_context.message_bytes.as_slice(),
            ) {
                Ok(bytes) => bytes,
                Err(error) => {
                    drop(framed_context);
                    drop(secondary);
                    drop(primary);
                    return Err(build_member_source_kdf_error(
                        params,
                        stage_key,
                        error,
                        input.into_unconsumed_inputs(),
                    ));
                }
            };

            let primary_key_digest = primary.parameter_set_digest().cloned();
            let encode_result = encode_target_output(
                EncodeTargetOutputParams {
                    port_params: params,
                    public_context_bytes: framed_context.message_bytes.as_slice(),
                    piece_group_provenance: framed_context.piece_group_provenance,
                    context_digest: framed_context.parameter_set_digest,
                    primary_key_digest,
                },
                derived_bytes,
            );
            match encode_result {
                Ok(output) => output,
                Err(error) => {
                    drop(secondary);
                    drop(primary);
                    return Err(build_member_source_kdf_error(
                        params,
                        stage_key,
                        error,
                        input.into_unconsumed_inputs(),
                    ));
                }
            }
        };

        if let Err(commit_failure) = commit_single_use_inputs(input) {
            return Err(build_member_source_kdf_error(
                params,
                stage_key,
                commit_failure.error,
                commit_failure.unconsumed_inputs,
            ));
        }

        Ok(encoded_output)
    }
}

impl Debug for Kmac256Kdf {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Kmac256Kdf")
            .field("member", &self.member().name())
            .field("suite_kdf", &self.static_declaration.suite_kdf().name())
            .field(
                "sidecar_wrap_suite",
                &self.static_declaration.sidecar_wrap_suite().name(),
            )
            .field(
                "declared_setting_count",
                &self.settings.declared_setting_count(),
            )
            .finish()
    }
}

impl IKdfPort for Kmac256Kdf {
    fn derive(&self, params: KdfPortParams, payload: KdfPayload) -> KdfPortReturn {
        let stage_key = *payload.stage_key();
        let run_key = encode_lower_hex(stage_key.correlation_id());
        let stage_id = encode_lower_hex(stage_key.stage_identity_digest());
        let scope_kind = stage_key.scope_kind().name();
        let invocation_kind = payload.invocation_kind().name();

        let span = tracing::info_span!(
            "concrete_kdf_kmac256.derive",
            run_key = %run_key,
            stage_id = %stage_id,
            scope_kind = scope_kind,
            member_id = KdfIdentifier::Kmac256.name(),
            operation_mode = params.operation_mode().name(),
            domain_profile = params.domain_profile().name(),
            invocation_kind = invocation_kind
        );
        let _entered = span.enter();
        #[cfg(not(target_arch = "wasm32"))]
        let started_at = std::time::Instant::now();

        let outcome = match payload.envelope {
            KdfInvocationEnvelope::ResumeByKey => Err(KdfError::pre_effect_protocol_refusal(
                KdfPreEffectProtocolRefusalParams {
                    disposition: KdfPreEffectDisposition::ValueRefusal,
                    member: Some(KdfIdentifier::Kmac256),
                    domain_profile: Some(params.domain_profile()),
                    stage_key: Some(stage_key),
                    refusal_kind: KdfPreEffectProtocolRefusalKind::KeyPayloadMismatch,
                    unconsumed_inputs: KdfUnconsumedInputs::empty(),
                },
            )),
            KdfInvocationEnvelope::Fresh(boxed_input) => {
                self.execute_fresh(&params, stage_key, *boxed_input)
            }
        };

        #[cfg(not(target_arch = "wasm32"))]
        let duration_nanos: u128 = started_at.elapsed().as_nanos();
        #[cfg(target_arch = "wasm32")]
        let duration_nanos: u128 = 0_u128;

        match outcome {
            Ok(output) => {
                tracing::info!(
                    duration_nanos,
                    member_id = KdfIdentifier::Kmac256.name(),
                    output_kind = output.kind().name(),
                    output_form = %output,
                    output_bytes = output.declared_output_byte_length(),
                    "concrete_kdf_kmac256.derive succeeded"
                );
                Ok(output)
            }
            Err(error) => {
                emit_derive_failure_event(duration_nanos, &error);
                Err(error)
            }
        }
    }
}
