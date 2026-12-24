//! Synchronous `IKdfPort` concrete implementation over private `blake3` keyed and context derivation and `canonical-codec` framing, verified via `kdf-port` contract runners and benchmarked via `criterion` (`bench.rs`), over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`canonical_codec::field_frame`], [`canonical_codec::evm_abi`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::compatibility_suite`], [`kdf_port::declaration`], [`kdf_port::error`], [`kdf_port::port`], [`kdf_port::acceptance`], and [`kdf_port::call`].
//!
//! This concrete entry folder implements `IKdfPort` from [`kdf_port::port`] whole for `KdfIdentifier::Blake3Keyed` with zero inner family selections (`Blake3KeyedInnerSelections::None` in [`crate::declaration`]), zero process-boundary dependencies, zero leaked `blake3` or `canonical-codec` vendor types on the public surface, zero raw secret bytes in errors or logs, and zero `Arc`/`Rc` handles on secret wrappers or member errors.
//! Construction binds a validated `Blake3KeyedKdfDeclaration` from [`crate::declaration`] (itself bound to an admitted zero-setting `Blake3KeyedSettings` from [`crate::settings`]), making unadmitted or non-classical concrete construction unrepresentable by type.
//! Every `IKdfPort::derive` invocation runs inside a direct workspace `tracing` span carrying `(run_key, stage_id, member_id)` and emits a structured secret-free outcome event, refusing `KdfInvocationEnvelope::ResumeByKey` immediately because `KdfIdentifier::Blake3Keyed` declares `KdfFinalityDeclaration::NoIrreversibleEffect` and `KdfCrashRepetition::StatelessDeterministic`.
//! Before touching any payload bytes, `derive` verifies pre-decode slot descriptors, classical single-key confinement (`KdfOperationMode::DomainSeparatedDerivation` and `BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES`, refusing `DualPrfCombine`, any `SecondaryKey`, post-quantum profiles, `DualKemCapsuleTranscript`, `PairwiseSessionTranscript`, lattice or `Alternative D` forms, and `SidecarWrapSuiteIdentifier::Kmac256OptionH1`), and output-target bounds exclusively via `accept_kdf` from [`kdf_port::acceptance`].
//! Accepted product contexts and encapsulated keys decode exclusively through their owning receipt decoders across [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], and [`protocol_products::capsule_and_key_forms`].
//! Private `EvmAbiCodec` from [`canonical_codec::evm_abi`] over `FieldFrameSchema` and `FieldFrame` from [`canonical_codec::field_frame`] canonically frames `DomainCustomization`, `PublicTranscript`, and `OutputDescriptor` transcripts, private `blake3::derive_key` extracts a `Zeroizing<[u8; 32]>` keyed root subkey, and private `Zeroizing<blake3::Hasher::new_keyed>` expands `32..=262_144`-byte outputs wrapped inside `SecretWrapper`, `SingleUseWrapper`, `PieceGroupKeyProduct`, or `SingleUsePieceGroupKeyProduct` before committing any single-use input, recovering all unconsumed single-use inputs intact by move inside `KdfError` from [`kdf_port::error`] on every refusal.
//!
//! Requirements:
//! - `CR-05`
//! - `CR-11`
//! - `E93`
//!
//! Architectural surface and owned types:
//! - Deterministic `BLAKE3` key-schedule and canonical `EvmAbiCodec` framing constants (declarative rationale: pinning exact key-schedule width, domain context string, and `32`-byte-word `EvmAbiCodec` frame ceilings keeps canonical transcript framing injective, bounded strictly below `MAX_FIELD_FRAME_BYTES`, and free of runtime allocation sizing arithmetic):
//!   - `BLAKE3_KEYED_SUBKEY_BYTES: usize` (`32`, fixed `256`-bit `BLAKE3` keyed-mode root key width passed into private `blake3::Hasher::new_keyed`).
//!   - `BLAKE3_KEYED_KEY_SCHEDULE_CONTEXT: &str` (`"chaintorrent.kdf.blake3-keyed.v1.key-schedule"`, fixed domain-separated UTF-8 context string for private `blake3::derive_key`, normalizing arbitrary `MIN_KDF_KEY_BYTES..=MAX_KDF_KEY_BYTES` (`16..=1_024` B) primary keys — including `32`-byte symmetric keys, `384`-byte `BN254` `Fp12` keys, and `576`-byte `BLS12-381` `Fp12` keys — into a uniform `32`-byte `Zeroizing<[u8; 32]>` keyed root).
//!   - `BLAKE3_KEYED_DOMAIN_FRAME_MAX_BYTES: usize` (`384`, exact `EvmAbiCodec` ceiling for `[Uint8(operation_mode), Uint8(domain_profile), Bytes(1..=256)(customization_label)]`: `96`-byte head plus `32`-byte length word and `256`-byte payload).
//!   - `BLAKE3_KEYED_PUBLIC_TRANSCRIPT_FRAME_MAX_BYTES: usize` (`262_240`, exact `EvmAbiCodec` ceiling for `BoundedPublicTranscript` `[Uint8(context_kind), Bytes(0..=262_144)(transcript_bytes)]`: `64`-byte head plus `32`-byte length word and `262_144`-byte payload).
//!   - `BLAKE3_KEYED_DEPLOYMENT_PIECE_GROUP_FRAME_BYTES: usize` (`160`, exact `EvmAbiCodec` static width for `DeploymentPieceGroup` `[Uint8(context_kind), Bytes64(deployment_id), Uint64(group_index), Uint8(counter_layout)]`).
//!   - `BLAKE3_KEYED_SIDECAR_GROUP_FRAME_BYTES: usize` (`288`, exact `EvmAbiCodec` static width for `SidecarParameterSetGroup` `[Uint8(context_kind), Bytes64(deployment_id), Bytes64(parameter_set_digest), Uint64(group_index), Uint8(counter_layout), Uint8(credential_form), Uint8(wrap_suite)]`).
//!   - `BLAKE3_KEYED_OUTPUT_DESCRIPTOR_FRAME_BYTES: usize` (`96`, exact `EvmAbiCodec` static width for `OutputDescriptor` `[Uint8(output_width_kind), Uint64(output_byte_length), Uint8(output_kind)]`).
//! - Owned concrete class and constructor-params surface (one class in this folder with zero standalone exported production functions beside it):
//!   - `Blake3KeyedKdfConstructorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub declaration: Blake3KeyedKdfDeclaration` from [`crate::declaration`], carrying validated classical `BLAKE3` declaration state bound to admitted `Blake3KeyedSettings` from [`crate::settings`] with zero process-boundary or inner family handles).
//!   - `Blake3KeyedKdf` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, private `declaration: Blake3KeyedKdfDeclaration` holding zero vendor types, zero mutable state, and zero `Arc`/`Rc` handles):
//!     - Infallible constructor `pub fn new(params: Blake3KeyedKdfConstructorParams) -> Self` (infallible because `Blake3KeyedKdfDeclaration` enforces prior zero-setting admission and classical `KdfIdentifier::Blake3Keyed` confinement by construction).
//!     - Read-only metadata accessors `pub const fn member(&self) -> KdfIdentifier`, `pub const fn settings(&self) -> Blake3KeyedSettings`, `pub const fn declaration(&self) -> &Blake3KeyedKdfDeclaration`, and `pub fn port_declaration(&self) -> &KdfMemberDeclaration`.
//!     - Cohesive port implementation `impl IKdfPort for Blake3KeyedKdf` from [`kdf_port::port`] exposing `fn derive(&self, params: KdfPortParams, payload: KdfPayload) -> KdfPortReturn` returning `KdfOutput` or `KdfError` directly with zero per-function return wrapper and zero `unwrap`/`expect`/`panic!`.
//! - Direct workspace `tracing` instrumentation:
//!   - Enters an `info_span!("concrete_kdf_blake3_keyed.derive", ...)` carrying `run_key` (`64`-character lowercase hexadecimal encoding of `payload.stage_key().correlation_id()` from [`boundary_wrappers::idempotency_primitives`] via nibble-table lookup with zero `as` casts and zero bare integer operators), `stage_id` (`128`-character lowercase hexadecimal encoding of `payload.stage_key().stage_identity_digest()`), `member_id` (`BLAKE3_KEYED_KDF_IDENTIFIER.name()`), `scope_kind` (`payload.stage_key().scope_kind().name()`), `operation_mode` (`params.operation_mode().name()`), `domain_profile` (`params.domain_profile().name()`), and `invocation_kind` (`payload.invocation_kind().name()`).
//!   - Records elapsed `duration_nanos` (`u128`, `#[cfg(not(target_arch = "wasm32"))]` `std::time::Instant::now().elapsed().as_nanos()` and `#[cfg(target_arch = "wasm32")]` `0_u128` as write-only telemetry with zero influence on branch decisions or `KdfPortReturn`).
//!   - Emits a structured outcome event inside that span carrying `duration_nanos`, `outcome = "derived"`, `output_kind` (`KdfOutputKind::name`), form-descriptor-only `output_form` (`Display` of `KdfOutput`), and `output_bytes` on `Ok(KdfOutput)`, or `duration_nanos`, `outcome = "refused"`, `disposition` (`KdfDisposition::name`), `cause_kind` (`KdfCauseKind::name`), `refusal_kind` (`Option<&'static str>`), secret-free `refusal_detail` (closed `KdfRefusalDetail` `Display` or `Blake3KeyedKdfErrorKind::name`), and `unconsumed_single_use_count` (`KdfUnconsumedInputs::count`) on `Err(KdfError)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (`mock.rs`):
//!   - Owned-object overrides and builders: `Blake3KeyedKdfConstructorParamsOverrides` (`#[derive(Default)]`, `pub declaration: Option<Blake3KeyedKdfDeclaration>`), `build_blake3_keyed_kdf_constructor_params`, and `build_blake3_keyed_kdf`.
//! - Verification, contract tests, instrumentation capture, and microbenchmark surface (`test.rs` / `test_*.rs` and external `bench.rs`):
//!   - Contract tests wire `Blake3KeyedKdf` into `KdfCallDeps` (`BTreeMap::from([(KdfIdentifier::Blake3Keyed, Arc::new(concrete))])`) and run both `run_kdf_producer_contract` and `run_kdf_consumer_contract` from [`kdf_port::call`] against `declaration.port_declaration().clone()` with persisted regression fixtures replayed ahead of seeded `proptest` samples, verifying conformance across [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], and [`protocol_products::compatibility_suite`].
//!   - Unit tests prove frozen known-answer vectors (`CR-11`), deterministic publisher-hierarchy reproducibility and domain separation across customization labels, `DeploymentId`, `ParameterSetDigest`, and `GroupIndex` (`CR-05`), classical confinement refusals (`DualPrfCombine`, post-quantum profiles, `SidecarWrapSuiteIdentifier::Kmac256OptionH1`, lattice and `Alternative D` forms), `ResumeByKey` refusal, oversized `BoundedPublicTranscript` refusal, malformed product receipt refusals, opaque-source reference downcasting via `KdfError::downcast_member_source::<Blake3KeyedKdfError>()`, lossless by-move `KdfUnconsumedInputs` recovery, and zero secret leakage.
//!   - Instrumentation tests capture and assert required spans, parent links, enter/exit counts, outcome fields, and secret redaction exclusively through `telemetry_capture::capture` (`[dev-dependencies]` with `features = ["test-support"]`, zero local `tracing::Subscriber`, `set_global_default`, `set_default`, `with_default`, `rebuild_interest_cache`, or capture harness).
//!   - External `criterion` microbenchmark target `src/concrete/bench.rs` (`[[bench]] name = "concrete"`, `path = "src/concrete/bench.rs"`, `harness = false`, `required-features = ["test-support"]`, never declared via `mod bench;` in `mod.rs`) measures classical `BLAKE3` keyed derivation throughput and latency strictly through the public and `test-support` surface (`admit_settings`, `declare_member`, `Blake3KeyedKdf::new`, `call_kdf`) across representative `PublisherPieceGroupKey` (`32` B), `SidecarWrappingMask` (`32` B over `576`-byte `BLS12-381` encapsulated key), and `PublisherRoot` / `PieceGroupCapsuleCoins` (`64` B) workloads (`E93`).
//!
//! Branches (`Blake3KeyedKdf::new`, `member`, `settings`, `declaration`, and `port_declaration`):
//! - `BRANCH-CONCRETE-CONSTRUCT-AND-ACCESSORS`: Condition: `Blake3KeyedKdf::new(params: Blake3KeyedKdfConstructorParams)` constructs a classical `BLAKE3` concrete from a validated `Blake3KeyedKdfDeclaration` from [`crate::declaration`], and callers query `member()`, `settings()`, `declaration()`, or `port_declaration()`.
//!   Decision: moves `params.declaration` directly into private immutable state with zero process-boundary I/O, zero inner family handles (`Blake3KeyedInnerSelections::None`), zero vendor types on the public surface, and zero runtime checks because `Blake3KeyedKdfDeclaration` enforces prior `admit_settings` and classical `KdfIdentifier::Blake3Keyed` confinement by construction; accessors project `KdfIdentifier::Blake3Keyed`, `Blake3KeyedSettings`, `&Blake3KeyedKdfDeclaration`, and `&KdfMemberDeclaration`.
//!   Dependency: `Blake3KeyedKdfDeclaration::{member, settings, port_declaration}` from [`crate::declaration`].
//!   Outcome: returns `Blake3KeyedKdf` implementing `IKdfPort` (`Send + Sync + 'static`) and exact read-only classical declaration metadata.
//!
//! Branches (`IKdfPort::derive` on `Blake3KeyedKdf`):
//! - `BRANCH-DERIVE-RESUME-BY-KEY-REFUSED`: Condition: `payload.envelope` is `KdfInvocationEnvelope::ResumeByKey`.
//!   Decision: enters the `"concrete_kdf_blake3_keyed.derive"` `tracing` span carrying `(run_key, stage_id, member_id, scope_kind, operation_mode, domain_profile, invocation_kind)`, refuses key-only resumption immediately without touching `blake3` or `canonical-codec` because `KdfIdentifier::Blake3Keyed` declares `KdfFinalityDeclaration::NoIrreversibleEffect` and `KdfCrashRepetition::StatelessDeterministic`, builds `KdfError::pre_effect_protocol_refusal` with `KdfPreEffectDisposition::ValueRefusal`, `member: Some(BLAKE3_KEYED_KDF_IDENTIFIER)`, `domain_profile: Some(params.domain_profile())`, `stage_key: Some(*payload.stage_key())`, `refusal_kind: KdfPreEffectProtocolRefusalKind::KeyPayloadMismatch`, and `KdfUnconsumedInputs::empty()`, and emits a structured secret-free failure event in the span.
//!   Dependency: `BLAKE3_KEYED_KDF_IDENTIFIER` from [`crate::declaration`], `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], `KdfPortParams::domain_profile` and `KdfPayload::{stage_key, invocation_kind}` from [`kdf_port::port`], `KdfError::pre_effect_protocol_refusal` (`KdfPreEffectDisposition`, `KdfPreEffectProtocolRefusalKind`, `KdfPreEffectProtocolRefusalParams`, `KdfUnconsumedInputs::empty`) from [`kdf_port::error`], and direct `tracing` span and event macros.
//!   Outcome: returns `Err(KdfError)` directly (`KdfDisposition::ValueRefusal`, `KdfCauseKind::FamilyRefusal`, `KdfRefusalKind::KeyPayloadMismatch`, `member() == Some(KdfIdentifier::Blake3Keyed)`, and empty `KdfUnconsumedInputs`).
//! - `BRANCH-DERIVE-PRE-DECODE-ACCEPTANCE-REFUSED`: Condition: `payload.envelope` is `KdfInvocationEnvelope::Fresh(input)` and `accept_kdf` from [`kdf_port::acceptance`] returns `Err(composition_refusal)` on borrowed `input.slot_forms()` against `self.declaration.port_declaration()`, `params.plan_params`, and `suite_posture: None` (covering `DualPrfCombine`, any `Some(secondary_key)`, post-quantum domain profiles, `DualKemCapsuleTranscript` or `PairwiseSessionTranscript`, lattice or `Alternative D` capability and credential forms, `SidecarWrapSuiteIdentifier::Kmac256OptionH1`, `DecryptedCredential` key slots, out-of-bound declared key/customization/output lengths, disallowed output kinds, custody-protected ephemeral outputs, piece-group layout mismatches, and single-use scope-inheritance mismatches).
//!   Decision: enters the `"concrete_kdf_blake3_keyed.derive"` `tracing` span, evaluates `accept_kdf` strictly on borrowed `KdfSlotForms` prior to decoding any product or inspecting any secret bytes, extracts all single-use key inputs intact by move via `input.into_unconsumed_inputs()`, maps `composition_refusal` exhaustively onto `(expected_slot: KdfInputSlot, mismatch: KdfReceiptFormMismatch)` without panicking, builds `KdfError::receipt_form_refusal` with `KdfPreEffectDisposition::ValueRefusal`, `member: Some(BLAKE3_KEYED_KDF_IDENTIFIER)`, `domain_profile: Some(params.domain_profile())`, `stage_key: Some(stage_key)`, `expected_slot`, `mismatch`, and `unconsumed_inputs`, and emits a structured secret-free failure event in the span.
//!   Dependency: `BLAKE3_KEYED_KDF_IDENTIFIER` and `Blake3KeyedKdfDeclaration::port_declaration` from [`crate::declaration`], `accept_kdf` (`KdfAcceptanceDeps`, `KdfAcceptanceParams`, `KdfAcceptancePayload`, `KdfCompositionRefusal`) from [`kdf_port::acceptance`], `KdfInput::{slot_forms, into_unconsumed_inputs}` from [`kdf_port::port`], `KdfError::receipt_form_refusal` (`KdfReceiptFormRefusalErrorParams`, `KdfReceiptFormMismatch`, `KdfPreEffectDisposition`) from [`kdf_port::error`], and direct `tracing` span and event macros.
//!   Outcome: returns `Err(KdfError)` directly (`KdfDisposition::ValueRefusal`, `KdfCauseKind::FamilyRefusal`, `KdfRefusalKind::ReceiptFormRefusal`, `member() == Some(KdfIdentifier::Blake3Keyed)`, preserving all unconsumed single-use inputs intact by move).
//! - `BRANCH-DERIVE-CONTEXT-OVER-CEILING-OR-MALFORMED-RECEIPT`: Condition: `accept_kdf` returns `Ok(accepted)` on `KdfInvocationEnvelope::Fresh(input)`, and runtime validation, receipt decoding, or canonical `EvmAbiCodec` framing of `input.derivation_context` fails (`BoundedPublicTranscriptContext::transcript_bytes.len() > self.declaration.port_declaration().max_context_bytes()`, `DeploymentId::decode_receipt` / `ParameterSetDigest::decode_receipt` / `GroupIndexProduct::decode_receipt` returns `Err(_)`, or `PublicTranscript` `EvmAbiCodec::encode_frame` returns `Err(_)`).
//!   Decision: refuses before committing any single-use key input, extracts `unconsumed_inputs = input.into_unconsumed_inputs()` by move, constructs `Blake3KeyedKdfError` carrying `Blake3KeyedKdfFailureDetail::DerivationContextOversized { actual_bytes, max_bytes }` (for oversized `BoundedPublicTranscript`) or `Blake3KeyedKdfFailureDetail::CanonicalFramingFailed { stage: Blake3KeyedFramingStage::PublicTranscript, reason, actual_bytes, max_bytes }` (for malformed product receipts or framing failures), splits via `Blake3KeyedKdfError::split_unconsumed_inputs`, boxes `split.member_error` as `OpaqueKdfMemberError`, lifts via `KdfError::pre_effect_member_source` with `KdfPreEffectDisposition::ValueRefusal`, `member: BLAKE3_KEYED_KDF_IDENTIFIER`, `domain_profile: Some(params.domain_profile())`, `stage_key: Some(stage_key)`, and `split.unconsumed_inputs`, and emits a structured secret-free failure event in the span.
//!   Dependency: `Blake3KeyedKdfError::{new, split_unconsumed_inputs}` (`Blake3KeyedKdfErrorParams`, `Blake3KeyedKdfFailureDetail`, `Blake3KeyedFramingStage`, `Blake3KeyedFramingReason`) from [`crate::error`], `DeploymentId::decode_receipt` and `ParameterSetDigest::decode_receipt` from [`protocol_products::deployment_identity`], `GroupIndexProduct::decode_receipt` from [`protocol_products::piece_geometry`], `FieldFrameSchema`, `FieldFrame`, and `ICanonicalWordCodec` from [`canonical_codec::field_frame`], `EvmAbiCodec` from [`canonical_codec::evm_abi`], `KdfInput::into_unconsumed_inputs` from [`kdf_port::port`], `KdfError::pre_effect_member_source` from [`kdf_port::error`], and direct `tracing` span and event macros.
//!   Outcome: returns `Err(KdfError)` directly (`KdfDisposition::ValueRefusal`, `KdfCauseKind::OpaqueMemberSource` recoverable by reference via `downcast_member_source::<Blake3KeyedKdfError>()`, preserving all unconsumed single-use inputs intact by move).
//! - `BRANCH-DERIVE-PRIMARY-KEY-RECEIPT-OR-BOUNDS-REFUSED`: Condition: `accept_kdf` succeeds and `input.derivation_context` decodes and frames cleanly, and non-consuming receipt inspection, decoding, or runtime byte-length validation of `input.primary_key` fails (`SingleUseWrapper::inspect_for_receipt` returns `Err(source)`, `EncapsulatedKeyProduct::decode_receipt` or `SingleUseEncapsulatedKeyProduct::decode_receipt` returns `Err(_)`, decoded key byte length falls outside `min_key_bytes..=max_key_bytes`, or `KeyMaterial` length-prefix framing fails).
//!   Decision: refuses before committing `input.primary_key`, extracts `unconsumed_inputs = input.into_unconsumed_inputs()` by move, constructs `Blake3KeyedKdfError` carrying `SingleUseBoundaryCustody { source }` (on `SingleUseWrapperError`), `CanonicalFramingFailed { stage: Blake3KeyedFramingStage::KeyMaterial, reason, actual_bytes, max_bytes }` (on malformed encapsulated-key receipts or length-prefix overflow), or `PrimaryKeyLengthInvalid { actual_bytes, min_bytes, max_bytes }`, splits via `Blake3KeyedKdfError::split_unconsumed_inputs`, lifts into `KdfError::pre_effect_member_source` with `KdfPreEffectDisposition::ValueRefusal` and `stage_key: Some(stage_key)`, and emits a structured secret-free failure event in the span.
//!   Dependency: `Blake3KeyedKdfError::{new, split_unconsumed_inputs}` from [`crate::error`], `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`], `SingleUseWrapper::inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`], `{EncapsulatedKeyProduct, SingleUseEncapsulatedKeyProduct}::decode_receipt` from [`protocol_products::capsule_and_key_forms`], `KdfInput::into_unconsumed_inputs` from [`kdf_port::port`], `KdfError::pre_effect_member_source` from [`kdf_port::error`], and direct `tracing` span and event macros.
//!   Outcome: returns `Err(KdfError)` directly (`KdfDisposition::ValueRefusal`, `KdfCauseKind::OpaqueMemberSource` recoverable by reference via `downcast_member_source::<Blake3KeyedKdfError>()`, preserving any single-use `primary_key` intact by move).
//! - `BRANCH-DERIVE-DOMAIN-OR-OUTPUT-CONSTRUCTION-OR-COMMIT-REFUSED`: Condition: `accept_kdf`, context decoding, and primary-key decoding succeed, and canonical `DomainCustomization` or `OutputDescriptor` `EvmAbiCodec` framing fails, key-schedule or XOF output width verification fails, `SecretWrapper::try_new` / `SingleUseWrapper::try_new` / `PieceGroupKeyProduct::try_new` / `SingleUsePieceGroupKeyProduct::try_new` returns `Err(_)`, an unreachable non-classical target output form is encountered, or post-construction single-use input commit (`SingleUseWrapper::commit` or `SingleUseEncapsulatedKeyProduct::commit` with `SingleUseCommitMode::OutputEmission`) returns `Err(commit_err)`.
//!   Decision: drops and scrubs all intermediate `Zeroizing` key-schedule, hasher, and derived-output buffers automatically, recovers any unconsumed single-use `primary_key` intact by move (via `input.into_unconsumed_inputs()` before commit or `commit_err.into_unconsumed()` on commit refusal), constructs `Blake3KeyedKdfError` carrying the matching `Blake3KeyedKdfFailureDetail` (`CustomizationLabelInvalid`, `OutputWidthInvalid`, `KeyMaterialScheduleFailed`, `CanonicalFramingFailed`, `SecretBoundaryCustody`, `SingleUseBoundaryCustody`, or `DomainProfileRefused`), lifts into `KdfError::pre_effect_member_source` with `KdfPreEffectDisposition::ValueRefusal` and `stage_key: Some(stage_key)`, and emits a structured secret-free failure event in the span.
//!   Dependency: `Blake3KeyedKdfError::{new, split_unconsumed_inputs}` from [`crate::error`], `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`], `SingleUseWrapper::{try_new, commit}` (`SingleUseCommitParams`, `SingleUseCommitMode`, `SingleUseCommitError::into_unconsumed`) from [`boundary_wrappers::single_use_wrapper`], `{PieceGroupKeyProduct, SingleUsePieceGroupKeyProduct}::try_new` and `SingleUseEncapsulatedKeyProduct::commit` from [`protocol_products::capsule_and_key_forms`], `EvmAbiCodec` from [`canonical_codec::evm_abi`], `KdfError::pre_effect_member_source` from [`kdf_port::error`], and direct `tracing` span and event macros.
//!   Outcome: returns `Err(KdfError)` directly (`KdfDisposition::ValueRefusal`, `KdfCauseKind::OpaqueMemberSource` recoverable by reference via `downcast_member_source::<Blake3KeyedKdfError>()`, zero leaked secret bytes, and all unconsumed single-use inputs recovered intact by move).
//! - `BRANCH-DERIVE-SECRET-OUTPUT-EMITTED`: Condition: `accept_kdf` returns `Ok(accepted)` with `accepted.output_form` equal to `KdfOutputFormDescriptor::MultiUseSecret { secret_form }` or `KdfOutputFormDescriptor::SingleUseSecret { single_use_form }` (covering classical single-key profiles `PublisherRoot`, `AssetSeed`, `ParameterSetIssuanceSeed`, `ParameterSetPublicCoins`, `PieceGroupCapsuleCoins`, `SidecarWrappingMask`, `PlaintextRootVerificationKey`, and `CustomDerivationLabel` across `32..=262_144` bytes), context and primary-key receipts decode and frame cleanly, and output wrapper construction plus single-use input commit succeed.
//!   Decision: frames `DomainCustomization` (ceiling `384` B), `PublicTranscript` (`BoundedPublicTranscript` ceiling `262_240` B, `DeploymentPieceGroup` `160` B, or `SidecarParameterSetGroup` `288` B), and `OutputDescriptor` (`96` B) via private `EvmAbiCodec` over `FieldFrameSchema` and `FieldFrame`, derives a `Zeroizing<[u8; 32]>` `BLAKE3` keyed subkey via `blake3::derive_key(BLAKE3_KEYED_KEY_SCHEDULE_CONTEXT, &framed_primary_key)` (`u64` big-endian length prefix followed by raw primary key bytes in `Zeroizing<Vec<u8>>`), and absorbs all three canonical frames in fixed order into `Zeroizing<blake3::Hasher::new_keyed(&subkey)>` expanding `requested_output_bytes` via `finalize_xof().fill(...)` into `Zeroizing<Vec<u8>>`.
//!   Wraps output bytes via `SecretWrapper::try_new` (and `SingleUseWrapper::try_new` on `SingleUseSecret`), commits any single-use `primary_key` with `SingleUseCommitMode::OutputEmission` (or drops multi-use keys with zeroize-on-drop), and emits a structured secret-free success event inside `"concrete_kdf_blake3_keyed.derive"` carrying `duration_nanos`, `outcome = "derived"`, `output_kind`, form-descriptor-only `output_form`, and `output_bytes`.
//!   Dependency: `accept_kdf` from [`kdf_port::acceptance`], `FieldFrameSchema`, `FieldFrame`, and `ICanonicalWordCodec` from [`canonical_codec::field_frame`], `EvmAbiCodec` from [`canonical_codec::evm_abi`], `DeploymentId::decode_receipt` and `ParameterSetDigest::decode_receipt` from [`protocol_products::deployment_identity`], `GroupIndexProduct::decode_receipt` from [`protocol_products::piece_geometry`], `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`], `SingleUseWrapper::{try_new, inspect_for_receipt, commit}` from [`boundary_wrappers::single_use_wrapper`], `{EncapsulatedKeyProduct, SingleUseEncapsulatedKeyProduct}::decode_receipt` and `SingleUseEncapsulatedKeyProduct::commit` from [`protocol_products::capsule_and_key_forms`], private `blake3` and `zeroize`, and direct `tracing` span and event macros.
//!   Outcome: returns `Ok(KdfOutput::MultiUseSecret(secret_wrapper))` or `Ok(KdfOutput::SingleUseSecret(single_use_wrapper))` directly matching `accepted.output_form` and `accepted.output_width`.
//! - `BRANCH-DERIVE-PIECE-GROUP-KEY-OUTPUT-EMITTED`: Condition: `accept_kdf` returns `Ok(accepted)` with `accepted.output_form` equal to `KdfOutputFormDescriptor::MultiUsePieceGroupKey { piece_group_key_form }` or `KdfOutputFormDescriptor::SingleUsePieceGroupKey { piece_group_key_form }` (`AES_256_PIECE_GROUP_KEY_BYTES = 32` B under `PublisherPieceGroupKey` or geometry-bound `CustomDerivationLabel` over `DeploymentPieceGroup` or `SidecarParameterSetGroup`), context and primary-key receipts decode and frame cleanly, and piece-group key product construction plus single-use input commit succeed.
//!   Decision: executes the canonical three-frame `EvmAbiCodec` transcript encoding (`DomainCustomization`, `PublicTranscript`, `OutputDescriptor`), `blake3::derive_key` `Zeroizing<[u8; 32]>` subkey extraction, and `Zeroizing<blake3::Hasher::new_keyed>` `32`-byte keyed expansion; wraps derived bytes in memory-only `SecretWrapper::try_new` (`SecretFormDescriptor::PieceGroupKey { declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES }`); encodes `PieceGroupKeyProduct::try_new` or `SingleUsePieceGroupKeyProduct::try_new` over `PieceGroupKeyView` binding the decoded `DeploymentId`, decoded `GroupIndex`, and matching `CounterLayout` inherited from `input.derivation_context` (`KdfInheritedSlotProperty::PieceGroupCounterLayoutAndIdentity`); commits any single-use `primary_key` with `SingleUseCommitMode::OutputEmission`; and emits a structured secret-free success event inside `"concrete_kdf_blake3_keyed.derive"`.
//!   Dependency: `accept_kdf` from [`kdf_port::acceptance`], `FieldFrameSchema`, `FieldFrame`, and `ICanonicalWordCodec` from [`canonical_codec::field_frame`], `EvmAbiCodec` from [`canonical_codec::evm_abi`], `DeploymentId::decode_receipt` and `ParameterSetDigest::decode_receipt` from [`protocol_products::deployment_identity`], `GroupIndexProduct::decode_receipt` from [`protocol_products::piece_geometry`], `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`], `SingleUseWrapper::{inspect_for_receipt, commit}` from [`boundary_wrappers::single_use_wrapper`], `{PieceGroupKeyProduct, SingleUsePieceGroupKeyProduct}::try_new`, `{EncapsulatedKeyProduct, SingleUseEncapsulatedKeyProduct}::decode_receipt`, and `SingleUseEncapsulatedKeyProduct::commit` from [`protocol_products::capsule_and_key_forms`], private `blake3` and `zeroize`, and direct `tracing` span and event macros.
//!   Outcome: returns `Ok(KdfOutput::MultiUsePieceGroupKey(product))` or `Ok(KdfOutput::SingleUsePieceGroupKey(product))` directly passing `PieceGroupKeyProduct::decode_receipt` or `SingleUsePieceGroupKeyProduct::decode_receipt` and preserving inherited `DeploymentId`, `GroupIndex`, and `CounterLayout` provenance.

mod derive_ops;
mod framing;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal_map;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_key_refusals;
#[cfg(test)]
mod test_refusals_and_telemetry;
#[cfg(test)]
mod test_telemetry;
#[cfg(test)]
mod test_vectors_and_outputs;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use kdf_port::acceptance::{
    KdfAcceptanceDeps, KdfAcceptanceParams, KdfAcceptancePayload, accept_kdf,
};
use kdf_port::declaration::{KdfDomainProfile, KdfIdentifier, KdfMemberDeclaration};
use kdf_port::error::{
    KdfError, KdfPreEffectDisposition, KdfPreEffectMemberErrorParams,
    KdfPreEffectProtocolRefusalKind, KdfPreEffectProtocolRefusalParams,
    KdfReceiptFormRefusalErrorParams, KdfUnconsumedInputs,
};
use kdf_port::port::{
    IKdfPort, KdfInput, KdfInvocationEnvelope, KdfPayload, KdfPortParams, KdfPortReturn,
};

use crate::declaration::{BLAKE3_KEYED_KDF_IDENTIFIER, Blake3KeyedKdfDeclaration};
use crate::error::{Blake3KeyedKdfError, Blake3KeyedKdfErrorParams, Blake3KeyedKdfFailureDetail};
use crate::settings::Blake3KeyedSettings;

use derive_ops::{build_target_output, commit_primary_key_input, derive_keyed_xof_bytes};
use framing::{
    decode_and_frame_context, decode_and_frame_primary_key, frame_domain_customization,
    frame_output_descriptor,
};
use interface::DeriveSuccessTelemetry;
use refusal_map::map_composition_refusal;
use telemetry::{
    TelemetryTimer, emit_derived_event, emit_refused_event, encode_run_key_hex, encode_stage_id_hex,
};

pub use interface::{
    BLAKE3_KEYED_DEPLOYMENT_PIECE_GROUP_FRAME_BYTES, BLAKE3_KEYED_DOMAIN_FRAME_MAX_BYTES,
    BLAKE3_KEYED_KEY_SCHEDULE_CONTEXT, BLAKE3_KEYED_OUTPUT_DESCRIPTOR_FRAME_BYTES,
    BLAKE3_KEYED_PUBLIC_TRANSCRIPT_FRAME_MAX_BYTES, BLAKE3_KEYED_SIDECAR_GROUP_FRAME_BYTES,
    BLAKE3_KEYED_SUBKEY_BYTES, Blake3KeyedKdf, Blake3KeyedKdfConstructorParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    Blake3KeyedKdfConstructorParamsOverrides, build_blake3_keyed_kdf,
    build_blake3_keyed_kdf_constructor_params,
};

fn lift_member_failure(
    detail: Blake3KeyedKdfFailureDetail,
    domain_profile: KdfDomainProfile,
    stage_key: StageIdempotencyKey,
    unconsumed_inputs: KdfUnconsumedInputs,
) -> KdfError {
    let member_error = Blake3KeyedKdfError::new(Blake3KeyedKdfErrorParams {
        domain_profile: Some(domain_profile),
        detail,
        unconsumed_inputs,
    });
    let split = member_error.split_unconsumed_inputs();
    KdfError::pre_effect_member_source(KdfPreEffectMemberErrorParams {
        disposition: KdfPreEffectDisposition::ValueRefusal,
        member: BLAKE3_KEYED_KDF_IDENTIFIER,
        domain_profile: Some(domain_profile),
        stage_key: Some(stage_key),
        source: Box::new(split.member_error),
        unconsumed_inputs: split.unconsumed_inputs,
    })
}

impl Blake3KeyedKdf {
    /// Infallibly constructs a classical `BLAKE3` keyed-derivation concrete from a validated
    /// [`Blake3KeyedKdfDeclaration`].
    #[must_use]
    pub fn new(params: Blake3KeyedKdfConstructorParams) -> Self {
        Self {
            declaration: params.declaration,
        }
    }

    /// Returns the fixed `kdf-port` member identifier ([`KdfIdentifier::Blake3Keyed`]).
    #[must_use]
    pub const fn member(&self) -> KdfIdentifier {
        self.declaration.member()
    }

    /// Returns the admitted zero-setting [`Blake3KeyedSettings`] bound at declaration time.
    #[must_use]
    pub const fn settings(&self) -> Blake3KeyedSettings {
        self.declaration.settings()
    }

    /// Borrows the validated classical [`Blake3KeyedKdfDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &Blake3KeyedKdfDeclaration {
        &self.declaration
    }

    /// Borrows the canonical [`KdfMemberDeclaration`] for [`KdfIdentifier::Blake3Keyed`].
    #[must_use]
    pub fn port_declaration(&self) -> &KdfMemberDeclaration {
        self.declaration.port_declaration()
    }

    fn derive_fresh(
        &self,
        params: &KdfPortParams,
        stage_key: StageIdempotencyKey,
        input: Box<KdfInput>,
    ) -> KdfPortReturn {
        let port_decl = self.declaration.port_declaration();
        let slot_forms = input.slot_forms();
        let accepted = match accept_kdf(
            &KdfAcceptanceDeps,
            KdfAcceptanceParams {
                declaration: port_decl.clone(),
                plan_params: params.plan_params.clone(),
                suite_posture: None,
            },
            KdfAcceptancePayload { slot_forms },
        ) {
            Ok(accepted) => accepted,
            Err(composition_refusal) => {
                let mapped =
                    map_composition_refusal(composition_refusal, &params.plan_params, slot_forms);
                return Err(KdfError::receipt_form_refusal(
                    KdfReceiptFormRefusalErrorParams {
                        disposition: KdfPreEffectDisposition::ValueRefusal,
                        member: Some(BLAKE3_KEYED_KDF_IDENTIFIER),
                        domain_profile: Some(params.domain_profile()),
                        stage_key: Some(stage_key),
                        expected_slot: mapped.expected_slot,
                        mismatch: mapped.mismatch,
                        unconsumed_inputs: input.into_unconsumed_inputs(),
                    },
                ));
            }
        };

        let context_kind = input.derivation_context.kind();
        let decoded_context = match decode_and_frame_context(
            &input.derivation_context,
            port_decl.max_context_bytes(),
        ) {
            Ok(decoded) => decoded,
            Err(detail) => {
                return Err(lift_member_failure(
                    detail,
                    params.domain_profile(),
                    stage_key,
                    input.into_unconsumed_inputs(),
                ));
            }
        };

        let framed_primary_key = match decode_and_frame_primary_key(
            &input.primary_key,
            port_decl.min_key_bytes(),
            port_decl.max_key_bytes(),
        ) {
            Ok(framed) => framed,
            Err(detail) => {
                return Err(lift_member_failure(
                    detail,
                    params.domain_profile(),
                    stage_key,
                    input.into_unconsumed_inputs(),
                ));
            }
        };

        let domain_frame = match frame_domain_customization(
            accepted.operation_mode,
            accepted.domain_profile,
            params.effective_customization_bytes(),
            port_decl.min_customization_bytes(),
            port_decl.max_customization_bytes(),
        ) {
            Ok(frame) => frame,
            Err(detail) => {
                return Err(lift_member_failure(
                    detail,
                    params.domain_profile(),
                    stage_key,
                    input.into_unconsumed_inputs(),
                ));
            }
        };

        let output_descriptor_frame = match frame_output_descriptor(
            accepted.output_width,
            accepted.output_form.kind(),
            port_decl.min_output_bytes(),
            port_decl.max_output_bytes(),
        ) {
            Ok(frame) => frame,
            Err(detail) => {
                return Err(lift_member_failure(
                    detail,
                    params.domain_profile(),
                    stage_key,
                    input.into_unconsumed_inputs(),
                ));
            }
        };

        let derived_bytes = match derive_keyed_xof_bytes(
            &framed_primary_key,
            &domain_frame,
            &decoded_context.frame,
            &output_descriptor_frame,
            accepted.output_width.byte_length(),
        ) {
            Ok(bytes) => bytes,
            Err(detail) => {
                return Err(lift_member_failure(
                    detail,
                    params.domain_profile(),
                    stage_key,
                    input.into_unconsumed_inputs(),
                ));
            }
        };
        drop(framed_primary_key);

        let output = match build_target_output(
            accepted.domain_profile,
            accepted.output_form,
            context_kind,
            decoded_context.piece_group_binding,
            derived_bytes,
        ) {
            Ok(output) => output,
            Err(detail) => {
                return Err(lift_member_failure(
                    detail,
                    params.domain_profile(),
                    stage_key,
                    input.into_unconsumed_inputs(),
                ));
            }
        };

        let KdfInput {
            primary_key,
            secondary_key: _,
            derivation_context: _,
        } = *input;
        if let Err(commit_failure) = commit_primary_key_input(primary_key) {
            return Err(lift_member_failure(
                commit_failure.detail,
                params.domain_profile(),
                stage_key,
                commit_failure.unconsumed_inputs,
            ));
        }

        Ok(output)
    }
}

impl IKdfPort for Blake3KeyedKdf {
    fn derive(&self, params: KdfPortParams, payload: KdfPayload) -> KdfPortReturn {
        let timer = TelemetryTimer::start();
        let stage_key = *payload.stage_key();
        let run_key = encode_run_key_hex(stage_key.correlation_id());
        let stage_id = encode_stage_id_hex(stage_key.stage_identity_digest());
        let span = tracing::info_span!(
            "concrete_kdf_blake3_keyed.derive",
            run_key = %run_key,
            stage_id = %stage_id,
            member_id = BLAKE3_KEYED_KDF_IDENTIFIER.name(),
            scope_kind = stage_key.scope_kind().name(),
            operation_mode = params.operation_mode().name(),
            domain_profile = params.domain_profile().name(),
            invocation_kind = payload.invocation_kind().name(),
        );
        let _entered = span.enter();

        let result = match payload.envelope {
            KdfInvocationEnvelope::ResumeByKey => Err(KdfError::pre_effect_protocol_refusal(
                KdfPreEffectProtocolRefusalParams {
                    disposition: KdfPreEffectDisposition::ValueRefusal,
                    member: Some(BLAKE3_KEYED_KDF_IDENTIFIER),
                    domain_profile: Some(params.domain_profile()),
                    stage_key: Some(stage_key),
                    refusal_kind: KdfPreEffectProtocolRefusalKind::KeyPayloadMismatch,
                    unconsumed_inputs: KdfUnconsumedInputs::empty(),
                },
            )),
            KdfInvocationEnvelope::Fresh(input) => self.derive_fresh(&params, stage_key, input),
        };

        let duration_nanos = timer.elapsed_nanos();
        match &result {
            Ok(output) => {
                let telemetry_info = DeriveSuccessTelemetry {
                    output_kind: output.kind(),
                    output_form: output.to_string(),
                    output_bytes: output.declared_output_byte_length(),
                };
                emit_derived_event(duration_nanos, &telemetry_info);
            }
            Err(error) => emit_refused_event(duration_nanos, error),
        }
        result
    }
}
