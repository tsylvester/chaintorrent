//! Synchronous checked-overflow `AES-256-CTR` payload-cipher concrete implementation and microbenchmark target over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::compatibility_suite`], [`cipher_port::declaration`], [`cipher_port::error`], [`cipher_port::port`], [`cipher_port::acceptance`], and [`cipher_port::call`].
//!
//! This concrete folder of `concrete-cipher-aes-256-ctr` implements the synchronous dynamically dispatchable `ICipherPort` trait from [`cipher_port::port`] for `CipherIdentifier::Aes256Ctr` (`AES-256-CTR` over disjoint `64`-bit IV ‖ `64`-bit big-endian checked-overflow block counters addressing up to `2^68` bytes = `256 EiB`, refusing `CounterLayout::NinetySixIvThirtyTwo`) with zero sibling-concrete production edges, zero inner family selections (`CipherInnerSelectionPolicy::None`), zero OS or external-service process-boundary I/O (`CipherEffectPosture::PureInProcessTransform`), and zero leaked RustCrypto `aes` or `ctr` vendor types on any public signature.
//! It binds pre-fold admitted `Aes256CtrSettings` from [`crate::settings`] and validated `Aes256CtrDeclaration` from [`crate::declaration`] at composition-root construction time, invokes pre-decode receipt form acceptance via `accept_cipher_forms` from [`cipher_port::acceptance`], decodes all four boundary input slots exclusively through their owning borrow-only receipt decoders (`decode_receipt`), validates cross-slot `DeploymentId`, `GroupIndex`, `16`-byte block alignment, piece-group containment, and checked `64`-bit counter bounds ahead of keystream generation, scrubs every temporary key, counter-block, keystream, and cipher-state buffer via `zeroize` on every exit path, commits move-only single-use key and initialization-vector wrappers strictly after output `CipherSliceProduct` encoding succeeds, and recovers every unconsumed single-use wrapper by move on every pre-effect refusal via [`crate::error`] and [`cipher_port::error`].
//!
//! Requirements:
//! - `CR-01`
//! - `CR-07`
//! - `E93`
//!
//! Architectural surface and owned types:
//! - Post-fold composition-root constructor parameters `Aes256CtrConcreteConstructorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Default`, zero `Arc`/`Rc` handles):
//!   - Holds `{ pub declaration: Aes256CtrDeclaration }` from [`crate::declaration`], with zero collaborator handles because `AES_256_CTR_INNER_SELECTION_POLICY` is `CipherInnerSelectionPolicy::None` and `AES_256_CTR_EFFECT_POSTURE` is `CipherEffectPosture::PureInProcessTransform`.
//!   - Taking `Aes256CtrDeclaration` (whose sole producer is `declare_aes_256_ctr` over pre-fold admitted `Aes256CtrSettings` from [`crate::settings`]) makes an unconfigured or non-`64/64` concrete unrepresentable at compile time and makes `Aes256CtrConcrete::new` total and infallible with zero runtime fallible checks, `unwrap`, `expect`, or `panic!`.
//! - Concrete `ICipherPort` struct `Aes256CtrConcrete` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Default`, zero `Arc`/`Rc` handles, zero mutable state, zero stored secret material, zero leaked RustCrypto `aes` or `ctr` vendor types):
//!   - Holds private `declaration: Aes256CtrDeclaration` from [`crate::declaration`], constructed once post-fold at a composition root via `pub fn new(params: Aes256CtrConcreteConstructorParams) -> Self` with zero standalone exported functions beside the class.
//!   - Exposes read-only accessors `pub const fn settings(&self) -> Aes256CtrSettings` (from [`crate::settings`]), `pub const fn member(&self) -> CipherIdentifier` (`AES_256_CTR_MEMBER_IDENTIFIER` = `CipherIdentifier::Aes256Ctr`), `pub const fn declaration(&self) -> &Aes256CtrDeclaration`, and handle conversion `pub fn into_port_handle(self) -> CipherPortHandle` (`Arc<dyn ICipherPort>` from [`cipher_port::call`]) coercing `Arc::new(self)` with zero casts.
//!   - Implements `ICipherPort` from [`cipher_port::port`] synchronously via `fn invoke(&self, params: CipherPortParams, payload: CipherPortPayload) -> CipherPortReturn` (`Result<CipherOutput, CipherError>` returned directly with no per-function return wrapper).
//! - Private concrete boundary types and zeroized transform core (strictly private to `concrete-cipher-aes-256-ctr`, never exported):
//!   - Private `Aes256CtrTransformInput` receiving decoded, cross-slot validated `CipherOperation`, `DeploymentId`, `GroupIndex`, `CipherCounterWindow`, memory-only `32`-byte `PieceGroupKey` (`SecretWrapper` from [`boundary_wrappers::secret_wrapper`]), and slice payload bytes, and private `Aes256CtrTransformOutput` returning length-preserving transformed slice bytes for `CipherSliceProduct::try_new` encoding.
//!   - Private `AES-256-CTR` keystream application over lockfile-pinned RustCrypto `aes` (`Aes256`) and `ctr` (`Ctr64BE<Aes256>`, both compiled with `features = ["zeroize"]`) using disjoint `128`-bit counter blocks `(IV << 64) | block_index` from `CipherCounterWindow` (zero whole-block carry into the high-order `64`-bit IV; supporting exact `u64::MAX` final blocks at `2^68` addressable bytes without counter wraparound via single-block `Aes256` encryption on the terminal `u64::MAX` block, and truncating the keystream to `1..=15` bytes on partial final deployment slices per `CR-01`).
//!   - Temporary key copies, counter-block buffers, keystream blocks, cipher state, and intermediate secret views are scrubbed via `zeroize` (`Zeroizing` / `ZeroizeOnDrop`) on every success and refusal path, and decoded `PieceGroupKeyView` drops immediately after keystream application completes ahead of output encoding (`CR-07`).
//! - Direct workspace instrumentation (`tracing`, zero logger or metrics adapter wrappers, zero raw secret key or payload bytes in any field):
//!   - Every `ICipherPort::invoke` call executes inside a `tracing::info_span!` carrying `correlation_id` (secret-free hex encoding of `payload.idempotency_key.correlation_id()`), `scope_kind = payload.idempotency_key.scope_kind().name()`, `stage_identity_digest` (secret-free hex encoding of `payload.idempotency_key.stage_identity_digest()`), `member = self.declaration.member().name()` (`"aes_256_ctr"`), and `operation = params.plan_params.operation.name()`.
//!   - Every exit emits a structured `tracing` outcome event inside that span carrying elapsed telemetry nanoseconds (`#[cfg(not(target_arch = "wasm32"))]` `std::time::Instant::now().elapsed().as_nanos()` and `#[cfg(target_arch = "wasm32")]` `0_u128` strictly for telemetry and never read by domain logic) together with `output_slice_form`, optional `committed_iv_form`, and single-use commit presence flags on `Ok`, or `disposition`, `cause_kind`, `refusal_kind` / `member_error_kind`, and form-descriptor-only unconsumed single-use recovery metadata on `Err`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` in `mock.rs`:
//!   - Owned-object `*Overrides` (`#[derive(Default)]`) and `build_*` builders for every owned struct: `Aes256CtrConcreteConstructorParamsOverrides` / `build_aes_256_ctr_concrete_constructor_params` (defaulting `declaration` via `build_aes_256_ctr_declaration` from [`crate::declaration`]) and `Aes256CtrConcreteOverrides` / `build_aes_256_ctr_concrete` (constructing a real `Aes256CtrConcrete::new`), plus `build_aes_256_ctr_port_handle` returning `CipherPortHandle` (`Arc<dyn ICipherPort>`).
//!   - Declares zero function mocks and zero `port_substitute` because this folder owns an in-process `ICipherPort` concrete struct rather than a standalone function type or an external-service port.
//! - Verification, contract-runner, instrumentation-capture, and microbenchmark obligations:
//!   - Public `///` executable documentation examples (`Covers: CR-01, CR-07`) and in-folder `#[cfg(test)]` tests (`test.rs`, split cleanly by behavior if needed below the 600-line ceiling) prove: NIST SP 800-38A F.5.5 `AES-256-CTR` specification vector bit-for-bit conformance (`64`-bit IV ‖ `64`-bit big-endian counter across a `2 GiB` piece group); random-access interior sub-slice consistency; `1`-byte and `1..=15`-byte keystream-truncated final deployment slices; piece-group boundaries and `u64::MAX` `2^68`-byte maximum-valid counter acceptance; checked counter-overflow, alignment, cross-slot, and `NinetySixIvThirtyTwo` refusals; opaque `CipherError::downcast_member_source_ref::<Aes256CtrError>()` and `std::error::Error::source()` recovery; constant-time single-use key and IV pre-effect recovery; and secret-free `Debug`/`Display` rendering.
//!   - Runs both reusable `cipher_port::call` contract runners (`run_cipher_producer_contract` and `run_cipher_consumer_contract`) against `build_aes_256_ctr_port_handle(Default::default())` (`CR-01`, `CR-07`).
//!   - Captures and asserts direct `tracing` spans, outcome events, field names, and secret exclusion exclusively through `telemetry_capture::capture` (`arm`, `ArmCaptureParams`, `CaptureGuard::finish`, declared strictly in `[dev-dependencies]` with `features = ["test-support"]`, zero local `tracing::Subscriber`, `set_global_default`, `set_default`, `with_default`, `rebuild_interest_cache`, or capture harness) (`CR-07`).
//!   - External `criterion` microbenchmark target `src/concrete/bench.rs` (`[[bench]] name = "concrete" path = "src/concrete/bench.rs" harness = false required-features = ["test-support"]`, never declared via `mod bench;` in `mod.rs`) exercising strictly the public and `test-support` surface across deterministic `16 KiB` (`CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES`) and `4 MiB` (`PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES` / `AES_256_CTR_MAX_SLICE_PAYLOAD_BYTES`) aligned piece-group encryption and decryption throughput with `criterion::Throughput::Bytes` (`E93`).
//!
//! Branches (`Aes256CtrConcrete::new`):
//! - `BRANCH-CONCRETE-CONSTRUCT`: Condition: `Aes256CtrConcrete::new(params)` receives an admitted `Aes256CtrDeclaration` in `params.declaration` (`declaration.member() == CipherIdentifier::Aes256Ctr`, `declaration.counter_layout() == CounterLayout::SixtyFourIvSixtyFour`).
//!   Decision: stores `params.declaration` privately in `Aes256CtrConcrete` with zero runtime validation failure paths (all pre-fold settings and declaration invariants already hold by construction on `Aes256CtrDeclaration`), zero mutable state, zero stored secret material, and zero inner collaborator handles (`CipherInnerSelectionPolicy::None`).
//!   Dependency: none.
//!   Outcome: returns `Aes256CtrConcrete`.
//!
//! Branches (`Aes256CtrConcrete::settings`, `Aes256CtrConcrete::member`, `Aes256CtrConcrete::declaration`, and `Aes256CtrConcrete::into_port_handle`):
//! - `BRANCH-CONCRETE-ACCESSORS-AND-HANDLE`: Condition: a constructed `Aes256CtrConcrete` is queried via `settings(&self)`, `member(&self)`, or `declaration(&self)`, or moved into `into_port_handle(self)`.
//!   Decision: delegates `settings` to `self.declaration.settings()`, `member` to `self.declaration.member()`, borrows `&self.declaration`, or allocates `Arc::new(self)` coercing directly to `CipherPortHandle` (`Arc<dyn ICipherPort>`) with zero casts and zero leaked vendor types.
//!   Dependency: `Aes256CtrDeclaration::settings` and `Aes256CtrDeclaration::member` from [`crate::declaration`], and `std::sync::Arc::new`.
//!   Outcome: returns `Aes256CtrSettings`, `CipherIdentifier::Aes256Ctr`, `&Aes256CtrDeclaration`, or `CipherPortHandle`.
//!
//! Branches (`ICipherPort::invoke` on `Aes256CtrConcrete`):
//! - `BRANCH-INVOKE-RESUME-BY-KEY-REFUSED`: Condition: `payload.envelope` is `CipherInvocationEnvelope::ResumeByKey`.
//!   Decision: enters the direct `tracing` span carrying `correlation_id`, `scope_kind`, `stage_identity_digest`, `member`, and `operation`; checks `AES_256_CTR_EFFECT_POSTURE` (`CipherEffectPosture::PureInProcessTransform`, zero durable idempotency store custody) and refuses key-only resumption fail-closed before any slot decoding or cryptographic work.
//!   Dependency: `AES_256_CTR_EFFECT_POSTURE` from [`crate::declaration`], `CipherError::from_valid` from [`cipher_port::error`], and direct `tracing` span and outcome-event instrumentation.
//!   Outcome: emits a structured secret-free error outcome event inside the span carrying elapsed telemetry nanoseconds, `disposition = "value_refusal"`, `cause_kind = "family_refusal"`, and `refusal_kind = "key_payload_mismatch"`, and returns `Err(CipherError)` (`ValueRefusal`, `KeyPayloadMismatch`, empty `CipherRecoveredSingleUseInputs`).
//! - `BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-REFUSED`: Condition: `payload.envelope` is `CipherInvocationEnvelope::Fresh(input)` and pre-decode `accept_cipher_forms` over `(self.declaration.member_declaration().clone(), params.plan_params)` and borrowed slot form descriptors (`suite_expectations: None`, `dag_provenance: None`, `declared_key_secret_form: None`, `declared_key_single_use_form: None`) returns `Err(composition_refusal)` (including any `CounterLayout::NinetySixIvThirtyTwo` layout or descriptor, `SingleUseAllocation` IV custody on `CipherOperation::Decrypt`, IV or key custody disagreement with `params.plan_params`, single-use IV wrapper form mismatch, or input-slice payload-kind mismatch with `params.plan_params.operation`).
//!   Decision: refuses unaccepted slot form descriptors ahead of every `decode_receipt` call, exhaustively maps `CipherCompositionRefusal` onto `(CipherInputSlot, CipherReceiptRefusalReason)` with zero wildcard arms, and moves all submitted `SingleUsePieceGroupKeyProduct` and `SingleUseCipherIvProduct` wrappers out of `input` into `CipherRecoveredSingleUseInputs` with zero secret copies.
//!   Dependency: `accept_cipher_forms` from [`cipher_port::acceptance`], `CipherError::from_valid` from [`cipher_port::error`], and direct `tracing` span and outcome-event instrumentation.
//!   Outcome: emits a structured secret-free error outcome event inside the span and returns `Err(CipherError)` (`ValueRefusal`, `ReceiptFormRefusal { slot, reason }`, carrying every unconsumed single-use input intact by move).
//! - `BRANCH-INVOKE-RECEIPT-DECODE-REFUSED`: Condition: `payload.envelope` is `CipherInvocationEnvelope::Fresh(input)`, pre-decode `accept_cipher_forms` returns `Ok(accepted_forms)`, and any slot's borrow-only receipt decoder fails (`PieceGeometryProduct::decode_receipt`, `CipherIvProduct::decode_receipt` / `SingleUseCipherIvProduct::decode_receipt`, `PieceGroupKeyProduct::decode_receipt` / `SingleUsePieceGroupKeyProduct::decode_receipt`, or `CipherSliceProduct::decode_receipt`), or decoded `PieceGroupKeyView` fails `self.declaration.admits_key_custody` (`SecretMaterialKind::PieceGroupKey` and `SecretCustodyClass::MemoryOnly`), `AES_256_CTR_KEY_BYTES` (`32`), or `AES_256_CTR_IV_BYTES` (`8`) validation.
//!   Decision: fails closed before counter-window resolution or keystream generation, drops and scrubs any decoded temporary secret views, builds `Aes256CtrError` via `Aes256CtrError::new` (`ReceiptRefusal`, `KeyLengthMismatch`, or `IvLengthMismatch`) or `Aes256CtrError::from_declaration_error` moving all unconsumed single-use key and IV wrappers into `CipherRecoveredSingleUseInputs`, and lifts it via `Aes256CtrError::into_cipher_error`.
//!   Dependency: `PieceGeometryProduct::decode_receipt` from [`protocol_products::piece_geometry`], `PieceGroupKeyProduct::decode_receipt` and `SingleUsePieceGroupKeyProduct::decode_receipt` from [`protocol_products::capsule_and_key_forms`], `CipherIvProduct::decode_receipt`, `SingleUseCipherIvProduct::decode_receipt`, and `CipherSliceProduct::decode_receipt` from [`cipher_port::declaration`], `Aes256CtrDeclaration::admits_key_custody` from [`crate::declaration`], `Aes256CtrError::new`, `Aes256CtrError::from_declaration_error`, and `Aes256CtrError::into_cipher_error` from [`crate::error`], and direct `tracing` span and outcome-event instrumentation.
//!   Outcome: emits a structured secret-free error outcome event inside the span carrying `disposition = "value_refusal"`, `cause_kind = "member_source"`, and `Aes256CtrErrorKind::name`, and returns `Err(CipherError)` (`ValueRefusal`, downcastable `MemberSource` carrying `Aes256CtrError`, with every unconsumed single-use input intact by move).
//! - `BRANCH-INVOKE-CROSS-SLOT-IDENTITY-OR-GROUP-MISMATCH`: Condition: all four slot receipts decode cleanly, and either `key_view.deployment_id != iv_view.deployment_id`, `slice_view.deployment_id != iv_view.deployment_id`, or `slice_view.group_index != key_view.group_index`.
//!   Decision: enforces `CipherCrossSlotRelation::MatchingDeploymentIdentity` and `CipherCrossSlotRelation::MatchingPieceGroupIndex` before keystream generation, drops and zeroizes `key_view`, builds `Aes256CtrError::new` with `Aes256CtrErrorReason::ReceiptRefusal` carrying `CrossSlotDeploymentIdMismatch` or `CrossSlotGroupIndexMismatch` and all unconsumed single-use wrappers by move, and lifts via `Aes256CtrError::into_cipher_error`.
//!   Dependency: `Aes256CtrError::new` and `Aes256CtrError::into_cipher_error` from [`crate::error`], and direct `tracing` span and outcome-event instrumentation.
//!   Outcome: emits a structured secret-free error outcome event inside the span and returns `Err(CipherError)` (`ValueRefusal`, downcastable `MemberSource` carrying `Aes256CtrError` with `Aes256CtrErrorKind::ReceiptRefusal`, and every unconsumed single-use input intact by move).
//! - `BRANCH-INVOKE-WINDOW-ALIGNMENT-OR-COUNTER-OVERFLOW-REFUSED`: Condition: all four slot receipts decode cleanly with matching `DeploymentId` and `GroupIndex`, and checked `u32::try_from(slice_view.slice_bytes.len())`, `CipherCounterWindow::resolve`, `CipherSliceView::validate_against_window`, or `CipherCounterWindow::initial_counter_block` / `counter_block_at` returns `Err(declaration_error)` (covering out-of-range `GroupIndex`, unaligned `16`-byte `group_byte_offset`, non-terminal partial block, piece-group boundary straddle, empty or `> 4 MiB` slice, counter-window mismatch, checked `64`-bit block-counter wraparound past `u64::MAX`, or `2^68` addressable-byte extent overflow).
//!   Decision: fails closed ahead of private `AES-256-CTR` keystream state initialization, drops and zeroizes `key_view`, classifies `declaration_error` via `Aes256CtrError::from_declaration_error` into `CounterOverflow` or `AlignmentRefusal` moving all unconsumed single-use wrappers into `CipherRecoveredSingleUseInputs`, and lifts via `Aes256CtrError::into_cipher_error`.
//!   Dependency: `CipherCounterWindow::resolve`, `CipherSliceView::validate_against_window`, `CipherCounterWindow::initial_counter_block`, and `CipherCounterWindow::counter_block_at` from [`cipher_port::declaration`], `Aes256CtrError::from_declaration_error` and `Aes256CtrError::into_cipher_error` from [`crate::error`], and direct `tracing` span and outcome-event instrumentation.
//!   Outcome: emits a structured secret-free error outcome event inside the span carrying `Aes256CtrErrorKind::CounterOverflow` or `Aes256CtrErrorKind::AlignmentRefusal`, and returns `Err(CipherError)` (`ValueRefusal`, downcastable `MemberSource` carrying `Aes256CtrError`, with every unconsumed single-use input intact by move).
//! - `BRANCH-INVOKE-KEYSTREAM-EXHAUSTION-OR-ENCODE-COMMIT-REFUSED`: Condition: receipt decoding, cross-slot checks, and counter-window validation succeed, and either private `AES-256-CTR` keystream application reports stream exhaustion (`KeystreamExhausted`), post-transform `CipherSliceProduct::try_new` returns `Err(declaration_error)`, or post-encode `SingleUseCipherIvProduct::commit` / `SingleUsePieceGroupKeyProduct::commit` returns `Err(commit_error)`.
//!   Decision: scrubs all temporary key, counter-block, keystream, and intermediate output buffers via `zeroize`, confines any private `ctr` error into `Aes256CtrErrorReason::KeystreamExhausted { operation, starting_block_index, slice_byte_length }` (zero vendor type leakage), builds `Aes256CtrError` carrying every still-unconsumed single-use wrapper by move (`commit_error.into_unconsumed()` paired with any uncommitted sibling wrapper), and lifts via `Aes256CtrError::into_cipher_error`.
//!   Dependency: private RustCrypto `aes`/`ctr` + `zeroize`, `CipherSliceProduct::try_new` and `SingleUseCipherIvProduct::commit` from [`cipher_port::declaration`], `SingleUsePieceGroupKeyProduct::commit` from [`protocol_products::capsule_and_key_forms`], `Aes256CtrError::new`, `Aes256CtrError::from_declaration_error`, and `Aes256CtrError::into_cipher_error` from [`crate::error`], and direct `tracing` span and outcome-event instrumentation.
//!   Outcome: emits a structured secret-free error outcome event inside the span and returns `Err(CipherError)` (`ValueRefusal`, downcastable `MemberSource` carrying `Aes256CtrError`, with unconsumed single-use inputs intact by move).
//! - `BRANCH-INVOKE-TRANSFORM-ENCRYPT-OR-DECRYPT-SUCCESS`: Condition: `payload.envelope` is `CipherInvocationEnvelope::Fresh(input)`, pre-decode `accept_cipher_forms` returns `Ok(accepted_forms)`, all four slots decode cleanly with valid `32`-byte `MemoryOnly` `PieceGroupKey` and `8`-byte `PayloadCipherIv`, cross-slot `DeploymentId` and `GroupIndex` agree, and `CipherCounterWindow::resolve` plus `CipherSliceView::validate_against_window` admit the aligned slice within its piece group and within the `2^68`-byte (`0..=u64::MAX` block) `CounterLayout::SixtyFourIvSixtyFour` extent (including `1..=15`-byte keystream-truncated final deployment slices and the exact `u64::MAX` maximum-valid final block).
//!   Decision: maps decoded views into private `Aes256CtrTransformInput`, applies synchronous `AES-256-CTR` keystream over disjoint `64`-bit IV ‖ `64`-bit big-endian block counter blocks (`(IV << 64) | block_index`, zero whole-block carry into the high `64`-bit IV) via private RustCrypto `aes` and `ctr` with `zeroize` scrubbing every temporary key, counter-block, keystream, and cipher-state buffer and dropping `key_view` immediately after transformation, and encodes `Aes256CtrTransformOutput` through `CipherSliceProduct::try_new` under `accepted_forms.emitted_output_slice_form` (`CiphertextSixtyFourIvSixtyFour` on `Encrypt`, `PlaintextSixtyFourIvSixtyFour` on `Decrypt`).
//!   Strictly after output encoding succeeds, commits any move-only `SingleUseCipherIvProduct` (producing `committed_cipher_iv = Some(cipher_iv)` and `initialization_vector_commit_receipt = Some(receipt)` solely on `Encrypt` with `SingleUseAllocation`, and `(None, None)` on `MultiUseDeployment`) and any move-only `SingleUsePieceGroupKeyProduct` (producing `piece_group_key_commit_receipt = Some(receipt)` on `SingleUseMoveOnly`, and `None` on `MultiUseInMemory`) under `SingleUseCommitMode::OutputEmission`.
//!   Dependency: `accept_cipher_forms` from [`cipher_port::acceptance`], `PieceGeometryProduct::decode_receipt` from [`protocol_products::piece_geometry`], `PieceGroupKeyProduct::decode_receipt`, `SingleUsePieceGroupKeyProduct::decode_receipt`, and `SingleUsePieceGroupKeyProduct::commit` from [`protocol_products::capsule_and_key_forms`], `CipherIvProduct::decode_receipt`, `SingleUseCipherIvProduct::decode_receipt`, `SingleUseCipherIvProduct::commit`, `CipherSliceProduct::decode_receipt`, `CipherCounterWindow::resolve`, `CipherSliceView::validate_against_window`, `CipherCounterWindow::initial_counter_block`, `CipherCounterWindow::counter_block_at`, and `CipherSliceProduct::try_new` from [`cipher_port::declaration`], private RustCrypto `aes`/`ctr` + `zeroize`, and direct `tracing` span and outcome-event instrumentation.
//!   Outcome: emits a structured secret-free success outcome event inside the span carrying elapsed telemetry nanoseconds, `output_slice_form`, optional `committed_iv_form`, and single-use commit presence flags, and returns `Ok(CipherOutput)` carrying `output_slice`, `committed_cipher_iv`, `piece_group_key_commit_receipt`, and `initialization_vector_commit_receipt`.

mod acceptance_mapping;
mod cipher_core;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod slot_ops;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_bounds_and_truncation;
#[cfg(test)]
mod test_contracts_and_telemetry;
#[cfg(test)]
mod test_refusals;
#[cfg(test)]
mod test_refusals_bounds_and_commit;

use std::sync::Arc;

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use cipher_port::acceptance::{
    AcceptCipherFormsDeps, AcceptCipherFormsParams, accept_cipher_forms,
};
use cipher_port::call::CipherPortHandle;
use cipher_port::declaration::{
    CipherEffectPosture, CipherIdentifier, CipherSliceProduct, CipherSliceProductConstructorParams,
    CipherSliceView,
};
use cipher_port::error::{
    CipherError, CipherRecoveredSingleUseInputs, CipherValidErrorParams, CipherValueRefusalCause,
};
use cipher_port::port::{
    CipherInput, CipherInvocationEnvelope, CipherOutput, CipherPortParams, CipherPortPayload,
    CipherPortReturn, ICipherPort,
};

use crate::declaration::{AES_256_CTR_EFFECT_POSTURE, Aes256CtrDeclaration};
use crate::error::{
    Aes256CtrDeclarationErrorParams, Aes256CtrError, Aes256CtrErrorConstructorParams,
};
use crate::settings::Aes256CtrSettings;

use self::acceptance_mapping::{
    build_pre_decode_accept_payload, extract_unconsumed_single_use_from_input,
    map_composition_refusal_to_value_cause,
};
use self::cipher_core::apply_aes_256_ctr_keystream;
use self::interface::{Aes256CtrTransformInput, DecodedCipherInputs};
#[cfg(test)]
use self::slot_ops::validate_decoded_key_and_iv_metadata;
use self::slot_ops::{
    commit_single_use_inputs_with_mode, decode_all_slots, resolve_and_validate_window,
    validate_cross_slot_identities,
};
use self::telemetry::{InvokeTimer, build_invoke_span, emit_outcome_event};

pub use self::interface::{Aes256CtrConcrete, Aes256CtrConcreteConstructorParams};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    Aes256CtrConcreteConstructorParamsOverrides, Aes256CtrConcreteOverrides,
    build_aes_256_ctr_concrete, build_aes_256_ctr_concrete_constructor_params,
    build_aes_256_ctr_port_handle,
};

impl Aes256CtrConcrete {
    /// Constructs the synchronous checked-overflow `AES-256-CTR` concrete [`ICipherPort`] member
    /// from a validated static `64/64` [`Aes256CtrDeclaration`] (`CR-01`).
    ///
    /// Total and infallible because all pre-fold settings and `64/64` capability invariants are
    /// proven by construction on [`Aes256CtrDeclaration`].
    #[must_use]
    pub fn new(params: Aes256CtrConcreteConstructorParams) -> Self {
        Self {
            declaration: params.declaration,
        }
    }

    /// Returns the bound pre-fold admitted [`Aes256CtrSettings`] (`CR-01`).
    #[must_use]
    pub const fn settings(&self) -> Aes256CtrSettings {
        self.declaration.settings()
    }

    /// Returns the fixed [`CipherIdentifier::Aes256Ctr`] member identifier (`CR-01`).
    #[must_use]
    pub const fn member(&self) -> CipherIdentifier {
        self.declaration.member()
    }

    /// Borrows the bound validated static [`Aes256CtrDeclaration`] (`CR-01`).
    #[must_use]
    pub const fn declaration(&self) -> &Aes256CtrDeclaration {
        &self.declaration
    }

    /// Moves `self` into a dynamically dispatchable [`CipherPortHandle`] (`Arc<dyn ICipherPort>`)
    /// with zero casts and zero leaked vendor types (`CR-01`).
    #[must_use]
    pub fn into_port_handle(self) -> CipherPortHandle {
        Arc::new(self)
    }
}

impl ICipherPort for Aes256CtrConcrete {
    fn invoke(&self, params: CipherPortParams, payload: CipherPortPayload) -> CipherPortReturn {
        let span = build_invoke_span(self.declaration.member().name(), &params, &payload);
        let _entered = span.enter();
        let timer = InvokeTimer::start();
        let outcome = self.execute_invoke(params, payload);
        emit_outcome_event(timer.elapsed_nanos(), &outcome);
        outcome
    }
}

impl Aes256CtrConcrete {
    fn execute_invoke(
        &self,
        params: CipherPortParams,
        payload: CipherPortPayload,
    ) -> CipherPortReturn {
        let CipherInvocationEnvelope::Fresh(boxed_input) = payload.envelope else {
            return match AES_256_CTR_EFFECT_POSTURE {
                CipherEffectPosture::PureInProcessTransform => Err(CipherError::from_valid(
                    CipherValidErrorParams::ValueRefusal {
                        cause: CipherValueRefusalCause::KeyPayloadMismatch,
                        unconsumed_inputs: CipherRecoveredSingleUseInputs {
                            piece_group_key: None,
                            initialization_vector: None,
                        },
                    },
                )),
            };
        };

        let input = *boxed_input;
        let accept_payload = build_pre_decode_accept_payload(&input);
        let accepted_forms = match accept_cipher_forms(
            &AcceptCipherFormsDeps {},
            AcceptCipherFormsParams {
                declaration: self.declaration.member_declaration().clone(),
                plan_params: params.plan_params,
                suite_expectations: None,
            },
            accept_payload,
        ) {
            Ok(forms) => forms,
            Err(refusal) => {
                let cause = map_composition_refusal_to_value_cause(
                    params.plan_params,
                    &accept_payload,
                    refusal,
                );
                let unconsumed_inputs = extract_unconsumed_single_use_from_input(input);
                return Err(CipherError::from_valid(
                    CipherValidErrorParams::ValueRefusal {
                        cause,
                        unconsumed_inputs,
                    },
                ));
            }
        };

        let decoded = match decode_all_slots(&self.declaration, &accepted_forms, &input) {
            Ok(views) => views,
            Err(reason) => {
                let unconsumed_inputs = extract_unconsumed_single_use_from_input(input);
                return Err(Aes256CtrError::new(Aes256CtrErrorConstructorParams {
                    reason,
                    unconsumed_inputs,
                })
                .into_cipher_error());
            }
        };

        let DecodedCipherInputs {
            geometry,
            iv_view,
            key_view,
            slice_view,
        } = decoded;

        if let Err(reason) = validate_cross_slot_identities(&iv_view, &key_view, &slice_view) {
            drop(key_view);
            let unconsumed_inputs = extract_unconsumed_single_use_from_input(input);
            return Err(Aes256CtrError::new(Aes256CtrErrorConstructorParams {
                reason,
                unconsumed_inputs,
            })
            .into_cipher_error());
        }

        let counter_window = match resolve_and_validate_window(
            &geometry,
            iv_view.initialization_vector,
            &slice_view,
        ) {
            Ok(window) => window,
            Err(declaration_error) => {
                drop(key_view);
                let unconsumed_inputs = extract_unconsumed_single_use_from_input(input);
                return Err(Aes256CtrError::from_declaration_error(
                    Aes256CtrDeclarationErrorParams {
                        error: declaration_error,
                        unconsumed_inputs,
                    },
                )
                .into_cipher_error());
            }
        };

        let CipherSliceView {
            payload_kind: _,
            counter_layout,
            deployment_id,
            group_index,
            group_byte_offset,
            starting_block_index,
            is_final_deployment_slice,
            slice_bytes,
        } = slice_view;

        let transform_input = Aes256CtrTransformInput {
            operation: accepted_forms.operation,
            deployment_id,
            group_index,
            counter_window,
            key_material: key_view.key_material,
            slice_bytes,
        };
        let mut transform_output = match apply_aes_256_ctr_keystream(transform_input) {
            Ok(output) => output,
            Err(reason) => {
                let unconsumed_inputs = extract_unconsumed_single_use_from_input(input);
                return Err(Aes256CtrError::new(Aes256CtrErrorConstructorParams {
                    reason,
                    unconsumed_inputs,
                })
                .into_cipher_error());
            }
        };

        let output_form = accepted_forms.emitted_output_slice_form;
        let transformed_slice_bytes = std::mem::take(&mut *transform_output.transformed_bytes);
        let output_deployment_id = transform_output.deployment_id;
        let output_group_index = transform_output.group_index;
        drop(transform_output.transformed_bytes);

        let output_slice = match CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
            form_descriptor: output_form,
            view: CipherSliceView {
                payload_kind: output_form.payload_kind(),
                counter_layout,
                deployment_id: output_deployment_id,
                group_index: output_group_index,
                group_byte_offset,
                starting_block_index,
                is_final_deployment_slice,
                slice_bytes: transformed_slice_bytes,
            },
        }) {
            Ok(slice) => slice,
            Err(declaration_error) => {
                let unconsumed_inputs = extract_unconsumed_single_use_from_input(input);
                return Err(Aes256CtrError::from_declaration_error(
                    Aes256CtrDeclarationErrorParams {
                        error: declaration_error,
                        unconsumed_inputs,
                    },
                )
                .into_cipher_error());
            }
        };

        let CipherInput {
            piece_geometry: _,
            initialization_vector: iv_slot,
            piece_group_key: key_slot,
            input_slice: _,
        } = input;

        let committed = match commit_single_use_inputs_with_mode(
            iv_slot,
            key_slot,
            SingleUseCommitMode::OutputEmission,
        ) {
            Ok(committed) => committed,
            Err(member_err) => return Err(member_err.into_cipher_error()),
        };

        Ok(CipherOutput {
            output_slice,
            committed_cipher_iv: committed.committed_cipher_iv,
            piece_group_key_commit_receipt: committed.piece_group_key_commit_receipt,
            initialization_vector_commit_receipt: committed.initialization_vector_commit_receipt,
        })
    }
}
