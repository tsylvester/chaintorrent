//! Public stateful [`EntropyPortSubstitute`] types, stream and history constants, fault-injection and observation records, typed administration and member errors, and re-exported port-contract runner types for [`super`].

use std::sync::Mutex;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretWrapperError;

use crate::declaration::{
    EntropyDeclaration, EntropyDeclarationError, EntropyDrawFormDescriptor, EntropyDrawProduct,
    EntropyHandleScope, EntropyPlanParams, EntropyRequestFormDescriptor,
};
use crate::error::EntropySlot;

pub use super::interface_contract::{
    DEFAULT_NON_REPETITION_PROBE_BYTE_LENGTH, ENTROPY_PORT_CONTRACT_CHILD_LABEL,
    ENTROPY_PORT_CONTRACT_FINGERPRINT_CUSTOMIZATION, ENTROPY_PORT_CONTRACT_FINGERPRINT_KEY,
    EntropyPortContractDeps, EntropyPortContractErrorReturn, EntropyPortContractFn,
    EntropyPortContractFuture, EntropyPortContractParams, EntropyPortContractPayload,
    EntropyPortContractReturn, EntropyPortContractSuccessReturn, EntropyPortDeterminismMode,
    EntropyPortFaultContractMode, MIN_NON_REPETITION_WINDOW_BYTE_LENGTH,
};

/// Default deterministic `64`-bit seed consumed exclusively by `mock.rs` builders so [`EntropyPortSubstitute::try_new`] requires an explicit initial state without hidden production defaults.
pub const DEFAULT_ENTROPY_SUBSTITUTE_SEED: u64 = 0x5EED_E770_C0DE_0001_u64;

/// `24`-byte domain prefix concatenated with `seed.to_le_bytes()` into a `32`-byte `KMAC256` key (`1..=MAX_DIGEST_KEY_BYTE_LENGTH`) for deterministic substitute draw derivation.
pub const ENTROPY_SUBSTITUTE_STREAM_KEY_PREFIX: &[u8; 24] = b"chaintorrent.ep.sub.key.";

/// `40`-byte `KMAC256` customization tag (`1..=MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH`) domain-separating deterministic substitute draw blocks.
pub const ENTROPY_SUBSTITUTE_STREAM_CUSTOMIZATION: &[u8; 40] =
    b"chaintorrent.entropy_port.substitute.v1.";

/// Fail-closed in-memory call-history capacity ceiling (`4096`) bounding retained [`EntropySubstituteCallRecord`] entries inside [`EntropyPortSubstitute`].
pub const MAX_ENTROPY_SUBSTITUTE_RECORDED_CALLS: usize = 4096;

/// Closed outer-edge pre-effect fault identifier simulated by [`EntropyPortSubstitute`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-FAULT-KIND-SPELLING, BRANCH-FAULT-KIND-DISPLAY
/// // Contract: EntropySubstituteFaultKind::name and Display map all three outer-edge fault variants to their canonical snake-case spellings.
/// // Arrange: OsSourceUnavailable, PreDrawDeadlineElapsed, and KernelReadInterrupted fault identifiers.
/// // Act: evaluate name() and std::fmt::Display formatting on each variant.
/// // Assert: spellings equal "os_source_unavailable", "pre_draw_deadline_elapsed", and "kernel_read_interrupted".
/// use entropy_port::port_substitute::EntropySubstituteFaultKind;
///
/// // Arrange
/// let unavailable = EntropySubstituteFaultKind::OsSourceUnavailable;
/// let deadline = EntropySubstituteFaultKind::PreDrawDeadlineElapsed;
/// let interrupted = EntropySubstituteFaultKind::KernelReadInterrupted;
///
/// // Act
/// let unavailable_name = unavailable.name();
/// let deadline_display = format!("{deadline}");
/// let interrupted_display = format!("{interrupted}");
///
/// // Assert
/// assert_eq!(unavailable_name, "os_source_unavailable");
/// assert_eq!(format!("{unavailable}"), "os_source_unavailable");
/// assert_eq!(deadline.name(), "pre_draw_deadline_elapsed");
/// assert_eq!(deadline_display, "pre_draw_deadline_elapsed");
/// assert_eq!(interrupted.name(), "kernel_read_interrupted");
/// assert_eq!(interrupted_display, "kernel_read_interrupted");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntropySubstituteFaultKind {
    /// Operating-system entropy source is unavailable or uninitialized (`"os_source_unavailable"`).
    OsSourceUnavailable,
    /// Pre-draw process-boundary deadline elapsed before randomness was read (`"pre_draw_deadline_elapsed"`).
    PreDrawDeadlineElapsed,
    /// Kernel entropy read failed or remained interrupted past bounded handling (`"kernel_read_interrupted"`).
    KernelReadInterrupted,
}

/// Explicit initial service state required by [`EntropyPortSubstitute::try_new`] with zero hidden defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntropySubstituteInitialState {
    /// Deterministic `KMAC256` draw mode keyed by `seed`.
    SeededHealthy {
        /// Deterministic `64`-bit stream seed.
        seed: u64,
    },
    /// Dedicated outer-edge persistent refusal state for [`EntropySubstituteFaultKind::OsSourceUnavailable`].
    AlwaysUnavailable,
    /// Dedicated outer-edge persistent refusal state for [`EntropySubstituteFaultKind::PreDrawDeadlineElapsed`].
    DeadlineAlwaysElapsed,
    /// Dedicated outer-edge persistent refusal state for [`EntropySubstituteFaultKind::KernelReadInterrupted`].
    ReadAlwaysInterrupted,
    /// Emits `healthy_draw_budget` deterministic draws from `seed` and latches `fault` persistently thereafter (`0` normalizes immediately to persistent `fault`).
    FailAfterHealthyDraws {
        /// Deterministic `64`-bit stream seed.
        seed: u64,
        /// Number of admitted draws permitted before `fault` latches.
        healthy_draw_budget: usize,
        /// Outer-edge fault latched once `healthy_draw_budget` reaches zero.
        fault: EntropySubstituteFaultKind,
    },
    /// Emits `remaining_fault_count` pre-effect `fault` failures on admitted requests before transitioning automatically to deterministic `seed` draws (`0` normalizes immediately to healthy).
    TransientFaultsThenHealthy {
        /// Deterministic `64`-bit stream seed used once transient faults clear.
        seed: u64,
        /// Number of admitted requests that fail before healthy draws begin.
        remaining_fault_count: usize,
        /// Outer-edge fault raised while `remaining_fault_count` remains nonzero.
        fault: EntropySubstituteFaultKind,
    },
}

/// Runtime fault-schedule control directive applied via [`EntropyPortSubstitute::inject_fault`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntropySubstituteFaultDirective {
    /// Clears any active fault schedule and restores deterministic seeded draw mode while preserving stream sequence and history.
    RestoreHealthy,
    /// Fails the next `count` (`>= 1`) admitted requests with `fault` before returning automatically to healthy mode.
    FailNextDraws {
        /// Nonzero number of admitted requests to fail (`0` is refused fail-closed).
        count: usize,
        /// Outer-edge fault raised during the countdown.
        fault: EntropySubstituteFaultKind,
    },
    /// Latches `fault` persistently for all subsequent admitted requests until reconfigured.
    LatchPersistentFault {
        /// Outer-edge fault latched persistently.
        fault: EntropySubstituteFaultKind,
    },
    /// Permits `healthy_draw_budget` admitted draws before latching `fault` persistently (`0` latches `fault` immediately).
    FailAfterRemainingHealthyDraws {
        /// Remaining admitted draws permitted before `fault` latches.
        healthy_draw_budget: usize,
        /// Outer-edge fault latched once the budget is exhausted.
        fault: EntropySubstituteFaultKind,
    },
}

/// Observable active fault-schedule state reported by [`EntropyPortSubstitute::inject_fault`] and [`EntropySubstituteSnapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntropySubstituteActiveMode {
    /// Emitting deterministic seeded draws on admitted requests.
    Healthy,
    /// Persistently failing admitted requests with `fault`.
    PersistentFault {
        /// Latched outer-edge fault kind.
        fault: EntropySubstituteFaultKind,
    },
    /// Failing the next `remaining_fault_count` admitted requests with `fault` before transitioning to [`Self::Healthy`].
    TransientFaultCountdown {
        /// Remaining admitted requests that will raise `fault`.
        remaining_fault_count: usize,
        /// Active transient outer-edge fault kind.
        fault: EntropySubstituteFaultKind,
    },
    /// Emitting `remaining_healthy_draws` deterministic draws before latching [`Self::PersistentFault`].
    HealthyDrawBudgetCountdown {
        /// Remaining admitted draws before `fault` latches.
        remaining_healthy_draws: usize,
        /// Outer-edge fault kind to latch upon budget exhaustion.
        fault: EntropySubstituteFaultKind,
    },
}

/// Secret-free per-call outcome recorded in [`EntropySubstituteCallRecord`] storing zero raw secret bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntropySubstituteRecordedOutcome {
    /// Emitted a deterministic draw at `draw_sequence` with secret-free `output_form`.
    EmittedDraw {
        /// Monotonic zero-based draw sequence index consumed for the emitted draw.
        draw_sequence: u64,
        /// Computed secret-free output draw form descriptor.
        output_form: EntropyDrawFormDescriptor,
    },
    /// Refused request prior to receipt decoding due to slot-form acceptance failure on `expected_slot`.
    ReceiptFormRejected {
        /// Boundary slot whose form descriptor or width relation failed acceptance.
        expected_slot: EntropySlot,
    },
    /// Refused request during receipt decoding due to malformed canonical encoding `error`.
    MalformedRequestRejected {
        /// Secret-free receipt-decoder validation error.
        error: EntropyDeclarationError,
    },
    /// Raised simulated pre-effect `fault` after receipt validation succeeded.
    FaultInjected {
        /// Simulated outer-edge fault kind.
        fault: EntropySubstituteFaultKind,
    },
}

/// Secret-free observation record of a single [`EntropyPortSubstitute`] invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntropySubstituteCallRecord {
    /// Zero-based monotonic invocation index within the substitute instance.
    pub call_index: u64,
    /// Per-run stage or child idempotency key supplied by the caller.
    pub idempotency_key: StageIdempotencyKey,
    /// Stage plan parameters supplied in [`crate::port::EntropyPortParams`].
    pub plan_params: EntropyPlanParams,
    /// Projected request form descriptor from the incoming [`crate::declaration::EntropyInput`].
    pub request_form: EntropyRequestFormDescriptor,
    /// Secret-free classification of the invocation outcome.
    pub outcome: EntropySubstituteRecordedOutcome,
}

/// Secret-free point-in-time state and call-history snapshot returned by [`EntropyPortSubstitute::snapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntropySubstituteSnapshot {
    /// Holder-scoped [`EntropyDeclaration`] enforced on receipt acceptance.
    pub effective_declaration: EntropyDeclaration,
    /// Holder [`EntropyHandleScope`] narrowing the member's draw-width interval.
    pub handle_scope: EntropyHandleScope,
    /// Active deterministic `64`-bit stream seed (`0` for unseeded dedicated refusal initial states).
    pub seed: u64,
    /// Total count of recorded port invocations (draws, receipt refusals, and injected faults).
    pub total_call_count: u64,
    /// Total count of emitted deterministic draws.
    pub emitted_draw_count: u64,
    /// Next zero-based draw sequence counter to consume on an emitted draw.
    pub next_draw_sequence: u64,
    /// Current fault-schedule mode.
    pub active_mode: EntropySubstituteActiveMode,
    /// Ordered secret-free invocation history bounded by [`MAX_ENTROPY_SUBSTITUTE_RECORDED_CALLS`].
    pub recorded_calls: Vec<EntropySubstituteCallRecord>,
}

/// Secret-free direct administration error returned by [`EntropyPortSubstitute::try_new`], [`EntropyPortSubstitute::inject_fault`], and [`EntropyPortSubstitute::snapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntropySubstituteError {
    /// Supplied [`EntropyHandleScope`] widened beyond [`EntropyPortSubstituteConstructorParams::declaration`].
    HandleScopeValidation(EntropyDeclarationError),
    /// [`EntropySubstituteFaultDirective::FailNextDraws`] specified `count == 0`.
    ZeroInjectedFaultCount,
    /// Internal substitute [`Mutex`] was poisoned by a panicked holder thread.
    StateLockPoisoned,
}

/// Secret-free opaque member error boxed inside [`crate::error::EntropyError`] by [`EntropyPortSubstitute`] and recoverable via [`crate::error::EntropyError::downcast_member_source`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntropySubstituteMemberError {
    /// Accepted request slot failed canonical receipt decoding via [`crate::declaration::EntropyRequestProduct::decode_receipt`].
    MalformedRequestReceipt(EntropyDeclarationError),
    /// Simulated outer-edge pre-effect `fault` fired at `call_index`.
    InjectedFault {
        /// Simulated outer-edge fault kind.
        fault: EntropySubstituteFaultKind,
        /// Zero-based invocation index at which the fault fired.
        call_index: u64,
    },
    /// Retained call history reached [`MAX_ENTROPY_SUBSTITUTE_RECORDED_CALLS`] fail-closed.
    CallHistoryCapacityReached {
        /// Maximum retained call-history capacity (`4096`).
        max_recorded_calls: usize,
    },
    /// Checked `u64` counter, block-index, or `u32` draw-width conversion overflowed.
    SequenceCounterOverflow,
    /// Deterministic `KMAC256` block derivation or [`boundary_wrappers::secret_wrapper::SecretWrapper`] construction failed.
    StreamDerivation(SecretWrapperError),
    /// Encoding [`EntropyDrawProduct`] over derived random bytes failed.
    DrawEncoding(EntropyDeclarationError),
    /// Internal substitute [`Mutex`] was poisoned prior to draw execution.
    StateLockPoisoned,
}

/// Constructor input configuring [`EntropyPortSubstitute::try_new`] with member declaration, holder handle scope, and explicit initial service state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntropyPortSubstituteConstructorParams {
    /// Member declaration supplying base identifier, draw bounds, slot relation, and output inheritance.
    pub declaration: EntropyDeclaration,
    /// Holder-scoped least-authority draw-width interval narrowing `declaration`.
    pub handle_scope: EntropyHandleScope,
    /// Explicit initial healthy or faulted service state (zero hidden defaults).
    pub initial_state: EntropySubstituteInitialState,
}

/// Private single-lock mutable state owned by [`EntropyPortSubstitute`].
pub(super) struct EntropySubstituteMutableState {
    pub(super) seed: u64,
    pub(super) total_call_count: u64,
    pub(super) emitted_draw_count: u64,
    pub(super) next_draw_sequence: u64,
    pub(super) active_mode: EntropySubstituteActiveMode,
    pub(super) recorded_calls: Vec<EntropySubstituteCallRecord>,
}

/// Internal deterministic `KMAC256` stream and draw-encoding parameters for [`EntropyPortSubstitute`].
#[derive(Clone, Copy)]
pub(super) struct EntropySubstituteStreamConfig<'a> {
    pub(super) customization: &'a [u8],
    pub(super) output_form_override: Option<EntropyDrawFormDescriptor>,
}

/// Named outcome of deterministic substitute stream derivation and draw-product encoding.
pub(super) type DerivedStreamProductReturn =
    Result<EntropyDrawProduct, EntropySubstituteMemberError>;

/// Deterministic seeded and fault-injectable stateful in-memory [`crate::port::IEntropyPort`] substitute.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-SUBSTITUTE-TRY-NEW-SEEDED-HEALTHY, BRANCH-SUBSTITUTE-INSPECT-DECLARATION-AND-SCOPE, BRANCH-SUBSTITUTE-INVOKE-SEEDED-DRAW-SUCCESS, BRANCH-SUBSTITUTE-SNAPSHOT-SECRET-FREE
/// // Contract: EntropyPortSubstitute narrows its declaration to the holder's EntropyHandleScope, emits deterministic non-repeating KMAC256 draws on admitted widths, refuses out-of-scope widths with ValueRefusal ReceiptFormRefusal, and records secret-free call history in snapshot().
/// // Arrange: an EntropyDeclaration over [1, 4096], a narrowed holder EntropyHandleScope over [16, 32], a SeededHealthy substitute constructed via EntropyPortSubstitute::try_new, two 16-byte draw requests, and an out-of-scope 64-byte draw request.
/// // Act: inspect effective_declaration and handle_scope, poll two consecutive 16-byte draws and one out-of-scope 64-byte draw, and read snapshot().
/// // Assert: effective_declaration bounds equal [16, 32], the two 16-byte draws decode to distinct 16-byte secret slices, the 64-byte draw fails with ValueRefusal ReceiptFormRefusal(Request), and snapshot records 3 calls and 2 emitted draws with zero raw secret bytes.
/// use std::task::{Context, Poll, Waker};
/// use entropy_port::declaration::{
///     EncodeEntropyRequestParamsOverrides, EntropyDeclarationConstructorParamsOverrides,
///     EntropyDrawBoundsConstructorParamsOverrides, EntropyDrawFormDescriptorOverrides,
///     EntropyHandleScopeConstructorParamsOverrides, EntropyInputOverrides,
///     EntropyPlanParamsOverrides, EntropyRequestFormDescriptorOverrides,
///     build_entropy_declaration, build_entropy_draw_bounds,
///     build_entropy_draw_form_descriptor, build_entropy_handle_scope, build_entropy_input,
///     build_entropy_plan_params, build_entropy_request_form_descriptor,
///     build_entropy_request_product,
/// };
/// use entropy_port::error::{
///     EntropyDisposition, EntropyError, EntropyRefusalDetail, EntropyRefusalParamsOverrides,
///     EntropySlot, build_entropy_refusal_params,
/// };
/// use entropy_port::port::{
///     EntropyInvocationEnvelope, EntropyPortParamsOverrides, EntropyPortPayloadOverrides,
///     IEntropyPort, build_entropy_port_params, build_entropy_port_payload,
/// };
/// use entropy_port::port_substitute::{
///     EntropyPortSubstitute, EntropyPortSubstituteConstructorParamsOverrides,
///     EntropySubstituteActiveMode, EntropySubstituteInitialState,
///     EntropySubstituteRecordedOutcome, build_entropy_port_substitute_constructor_params,
/// };
///
/// // Arrange
/// let declaration = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default());
/// let narrowed_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
///     min_draw_byte_length: Some(16),
///     max_draw_byte_length: Some(32),
/// });
/// let handle_scope = build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides {
///     member_draw_bounds: Some(declaration.draw_bounds()),
///     holder_draw_bounds: Some(narrowed_bounds),
/// });
/// let substitute = EntropyPortSubstitute::try_new(
///     build_entropy_port_substitute_constructor_params(
///         EntropyPortSubstituteConstructorParamsOverrides {
///             declaration: Some(declaration),
///             handle_scope: Some(handle_scope),
///             initial_state: Some(EntropySubstituteInitialState::SeededHealthy { seed: 77 }),
///         },
///     ),
/// )?;
/// let params_16 = build_entropy_port_params(EntropyPortParamsOverrides {
///     plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
///         draw_byte_length: Some(16),
///     })),
/// });
/// let req_16 = build_entropy_request_product(EncodeEntropyRequestParamsOverrides {
///     form_descriptor: Some(build_entropy_request_form_descriptor(
///         EntropyRequestFormDescriptorOverrides {
///             draw_byte_length: Some(16),
///         },
///     )),
///     ..Default::default()
/// });
/// let payload_16_a = build_entropy_port_payload(EntropyPortPayloadOverrides {
///     envelope: Some(EntropyInvocationEnvelope::Fresh(build_entropy_input(
///         EntropyInputOverrides {
///             request: Some(req_16.clone()),
///         },
///     ))),
///     ..Default::default()
/// });
/// let payload_16_b = payload_16_a.clone();
/// let params_64 = build_entropy_port_params(EntropyPortParamsOverrides {
///     plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
///         draw_byte_length: Some(64),
///     })),
/// });
/// let req_64 = build_entropy_request_product(EncodeEntropyRequestParamsOverrides {
///     form_descriptor: Some(build_entropy_request_form_descriptor(
///         EntropyRequestFormDescriptorOverrides {
///             draw_byte_length: Some(64),
///         },
///     )),
///     ..Default::default()
/// });
/// let payload_64 = build_entropy_port_payload(EntropyPortPayloadOverrides {
///     envelope: Some(EntropyInvocationEnvelope::Fresh(build_entropy_input(
///         EntropyInputOverrides {
///             request: Some(req_64),
///         },
///     ))),
///     ..Default::default()
/// });
///
/// // Act
/// let mut cx = Context::from_waker(Waker::noop());
/// let first_poll = substitute.invoke(params_16, payload_16_a).as_mut().poll(&mut cx);
/// let second_poll = substitute.invoke(params_16, payload_16_b).as_mut().poll(&mut cx);
/// let out_of_scope_poll = substitute.invoke(params_64, payload_64).as_mut().poll(&mut cx);
/// let snap = substitute.snapshot()?;
///
/// // Assert
/// assert_eq!(substitute.effective_declaration().draw_bounds(), narrowed_bounds);
/// assert_eq!(substitute.handle_scope(), handle_scope);
/// let draw_form_16 = build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
///     draw_byte_length: Some(16),
/// });
/// assert!(matches!((&first_poll, &second_poll), (Poll::Ready(Ok(_)), Poll::Ready(Ok(_)))));
/// if let (Poll::Ready(Ok(first_out)), Poll::Ready(Ok(second_out))) = (first_poll, second_poll) {
///     assert_ne!(first_out, second_out);
///     let first_view = first_out.random_bytes.decode_receipt(draw_form_16)?;
///     let second_view = second_out.random_bytes.decode_receipt(draw_form_16)?;
///     assert_eq!(first_view.random_bytes.expose_secret_bytes().len(), 16);
///     assert_eq!(second_view.random_bytes.expose_secret_bytes().len(), 16);
///     assert_ne!(
///         first_view.random_bytes.expose_secret_bytes(),
///         second_view.random_bytes.expose_secret_bytes()
///     );
/// }
/// let expected_refusal = EntropyError::from_refusal_detail(build_entropy_refusal_params(
///     EntropyRefusalParamsOverrides {
///         disposition: Some(EntropyDisposition::ValueRefusal),
///         detail: Some(EntropyRefusalDetail::ReceiptFormRefusal {
///             expected_slot: EntropySlot::Request,
///         }),
///     },
/// ));
/// assert_eq!(out_of_scope_poll, Poll::Ready(Err(expected_refusal)));
/// assert_eq!(snap.total_call_count, 3);
/// assert_eq!(snap.emitted_draw_count, 2);
/// assert_eq!(snap.next_draw_sequence, 2);
/// assert_eq!(snap.active_mode, EntropySubstituteActiveMode::Healthy);
/// assert_eq!(
///     snap.recorded_calls[0].outcome,
///     EntropySubstituteRecordedOutcome::EmittedDraw {
///         draw_sequence: 0,
///         output_form: build_entropy_draw_form_descriptor(
///             EntropyDrawFormDescriptorOverrides {
///                 draw_byte_length: Some(16),
///             }
///         ),
///     }
/// );
/// assert_eq!(
///     snap.recorded_calls[2].outcome,
///     EntropySubstituteRecordedOutcome::ReceiptFormRejected {
///         expected_slot: EntropySlot::Request,
///     }
/// );
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct EntropyPortSubstitute {
    pub(super) effective_declaration: EntropyDeclaration,
    pub(super) handle_scope: EntropyHandleScope,
    pub(super) state: Mutex<EntropySubstituteMutableState>,
}

/// Direct two-arm outcome of [`EntropyPortSubstitute::try_new`].
pub type EntropyPortSubstituteReturn = Result<EntropyPortSubstitute, EntropySubstituteError>;

/// Direct two-arm outcome of [`EntropyPortSubstitute::inject_fault`].
pub type EntropySubstituteControlReturn =
    Result<EntropySubstituteActiveMode, EntropySubstituteError>;

/// Direct two-arm outcome of [`EntropyPortSubstitute::snapshot`].
pub type EntropySubstituteSnapshotReturn =
    Result<EntropySubstituteSnapshot, EntropySubstituteError>;
