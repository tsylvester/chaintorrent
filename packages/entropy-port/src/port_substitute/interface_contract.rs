//! Public port-contract runner constants, verification-mode descriptors, four-slot collaborator/parameter/payload types, two-arm outcome and future aliases, and internal execution signatures for [`super`].

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{IdempotencyPrimitiveError, StageIdempotencyKey};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyBytesReturn, SecretFormDescriptor, SecretWrapper, SecretWrapperError,
};

use crate::call::{
    EntropyCallFn, EntropyConsumerContractErrorReturn, EntropyProducerContractErrorReturn,
};
use crate::declaration::{
    EntropyDeclaration, EntropyDeclarationError, EntropyDrawBounds, EntropyDrawFormDescriptor,
    EntropyHandleScope, EntropyIdentifier, EntropyOutputForms, EntropyRequestFormDescriptor,
    EntropyRequestProduct,
};
use crate::error::EntropyError;
use crate::port::IEntropyPort;

/// Minimum aggregate byte width (`16` bytes, `128` bits) collected per consecutive non-repetition window so live OS random collision probability never exceeds `2^-128` even for `1`-byte draw bounds.
pub const MIN_NON_REPETITION_WINDOW_BYTE_LENGTH: usize = 16;

/// Target single-draw probe byte width (`32` bytes, `256` bits) clamped into the member's declared [`EntropyDrawBounds`].
pub const DEFAULT_NON_REPETITION_PROBE_BYTE_LENGTH: usize = 32;

/// Non-empty domain-separated child label (`35` bytes, within `1..=MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH`) consumed by [`StageIdempotencyKey::derive_child`] during port-contract child-key verification.
pub const ENTROPY_PORT_CONTRACT_CHILD_LABEL: &[u8; 35] = b"chaintorrent.entropy_port.contract.";

/// Non-empty `32`-byte `KMAC256` key consumed by [`crate::declaration::EntropyDrawProduct::keyed_digest`] and [`boundary_wrappers::idempotency_primitives::InputFingerprint::from_secret_wrapper`] during port-contract verification.
pub const ENTROPY_PORT_CONTRACT_FINGERPRINT_KEY: &[u8; 32] = b"chaintorrent.ep.contract.fp.key.";

/// Non-empty `38`-byte `KMAC256` customization string consumed during port-contract draw digest and input-fingerprint verification.
pub const ENTROPY_PORT_CONTRACT_FINGERPRINT_CUSTOMIZATION: &[u8; 38] =
    b"chaintorrent.entropy_port.contract.fp.";

/// Closed determinism verification mode selecting either lockstep seeded replay parity or live non-repeating entropy verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntropyPortDeterminismMode {
    /// Verifies lockstep deterministic output parity between `active_member` and an independent identically seeded `deterministic_replay_peer` prior to producer and consumer sweeps.
    VerifySeededReplayParity,
    /// Verifies live non-repeating entropy without a deterministic replay peer (`deterministic_replay_peer` must be `None`).
    LiveNonRepeatingEntropy,
}

impl EntropyPortDeterminismMode {
    /// Complete ordered array of both closed [`EntropyPortDeterminismMode`] variants.
    pub const ALL: [Self; 2] = [
        Self::VerifySeededReplayParity,
        Self::LiveNonRepeatingEntropy,
    ];
}

/// Closed fault-contract verification mode selecting either pre-effect fault-member verification or omission for live OS verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntropyPortFaultContractMode {
    /// Verifies pre-draw receipt boundary precedence and `PreEffectFailure` opaque member-source preservation over `pre_effect_fault_member`.
    VerifyPreEffectMemberFault,
    /// Omits fault-injected collaborator verification during live OS adapter verification (`pre_effect_fault_member` must be `None`).
    OmitLiveFaultInjection,
}

impl EntropyPortFaultContractMode {
    /// Complete ordered array of both closed [`EntropyPortFaultContractMode`] variants.
    pub const ALL: [Self; 2] = [
        Self::VerifyPreEffectMemberFault,
        Self::OmitLiveFaultInjection,
    ];
}

/// Four-slot collaborator struct supplying dynamically dispatchable [`IEntropyPort`] handles to [`super::run_entropy_port_contract`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-PORT-CONTRACT-DEPS-DEBUG-PRESENCE-ONLY
/// // Contract: EntropyPortContractDeps formats only boolean collaborator-presence flags in Debug without requiring Debug on dyn IEntropyPort or leaking member state.
/// // Arrange: an active EntropyPortSubstitute handle built with build_entropy_port_substitute and wrapped via build_entropy_port_contract_deps with default None optional handles and with a populated pre-effect fault handle.
/// // Act: format both EntropyPortContractDeps instances via std::fmt::Debug.
/// // Assert: Debug emits exact has_* boolean presence flags and omits seed and internal member fields.
/// use std::sync::Arc;
/// use entropy_port::port::IEntropyPort;
/// use entropy_port::port_substitute::{
///     EntropyPortContractDepsOverrides, EntropyPortSubstituteConstructorParamsOverrides,
///     EntropySubstituteInitialState, build_entropy_port_contract_deps,
///     build_entropy_port_substitute,
/// };
///
/// // Arrange
/// let active: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
///     EntropyPortSubstituteConstructorParamsOverrides::default(),
/// ));
/// let fault: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
///     EntropyPortSubstituteConstructorParamsOverrides {
///         initial_state: Some(EntropySubstituteInitialState::AlwaysUnavailable),
///         ..Default::default()
///     },
/// ));
/// let minimal_deps = build_entropy_port_contract_deps(
///     Arc::clone(&active),
///     EntropyPortContractDepsOverrides::default(),
/// );
/// let fault_deps = build_entropy_port_contract_deps(
///     active,
///     EntropyPortContractDepsOverrides {
///         pre_effect_fault_member: Some(fault),
///         ..Default::default()
///     },
/// );
///
/// // Act
/// let minimal_debug = format!("{minimal_deps:?}");
/// let fault_debug = format!("{fault_deps:?}");
///
/// // Assert
/// assert_eq!(
///     minimal_debug,
///     "EntropyPortContractDeps { has_active_member: true, has_narrowed_scope_member: false, has_pre_effect_fault_member: false, has_deterministic_replay_peer: false }"
/// );
/// assert_eq!(
///     fault_debug,
///     "EntropyPortContractDeps { has_active_member: true, has_narrowed_scope_member: false, has_pre_effect_fault_member: true, has_deterministic_replay_peer: false }"
/// );
/// ```
#[derive(Clone)]
pub struct EntropyPortContractDeps {
    /// Primary healthy [`IEntropyPort`] handle under contract verification.
    pub active_member: Arc<dyn IEntropyPort>,
    /// Optional holder-scoped [`IEntropyPort`] handle verified when [`EntropyPortContractParams::narrowed_handle_scope`] is `Some`.
    pub narrowed_scope_member: Option<Arc<dyn IEntropyPort>>,
    /// Optional outer-edge faulted [`IEntropyPort`] handle verified under [`EntropyPortFaultContractMode::VerifyPreEffectMemberFault`].
    pub pre_effect_fault_member: Option<Arc<dyn IEntropyPort>>,
    /// Optional independent identically seeded [`IEntropyPort`] peer verified in lockstep under [`EntropyPortDeterminismMode::VerifySeededReplayParity`].
    pub deterministic_replay_peer: Option<Arc<dyn IEntropyPort>>,
}

/// Parameter slot configuring member declaration, deterministic sample seed, interior sample count, optional narrowed handle scope, determinism mode, and fault mode for [`super::run_entropy_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntropyPortContractParams {
    /// Validated member declaration under test.
    pub declaration: EntropyDeclaration,
    /// Deterministic PRNG seed driving seeded interior draw-width and malformed-encoding generation.
    pub seed: u64,
    /// Requested interior draw-width sample count bounded to `0..=MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT`.
    pub interior_sample_count: usize,
    /// Optional strictly narrower [`EntropyHandleScope`] paired with [`EntropyPortContractDeps::narrowed_scope_member`].
    pub narrowed_handle_scope: Option<EntropyHandleScope>,
    /// Closed determinism verification mode paired with [`EntropyPortContractDeps::deterministic_replay_peer`].
    pub determinism_mode: EntropyPortDeterminismMode,
    /// Closed fault-contract verification mode paired with [`EntropyPortContractDeps::pre_effect_fault_member`].
    pub fault_mode: EntropyPortFaultContractMode,
}

/// Per-run execution payload carrying the stage [`StageIdempotencyKey`] into [`super::run_entropy_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntropyPortContractPayload {
    /// Per-run stage idempotency key forwarded into port-contract probes and child-key derivation.
    pub idempotency_key: StageIdempotencyKey,
}

/// Port-contract verification summary reporting checked counts across producer, consumer, non-repetition, narrowed-scope, pre-effect fault, and replay-parity probes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntropyPortContractSuccessReturn {
    /// Count of boundary and seeded interior samples verified by [`crate::call::run_entropy_producer_contract`].
    pub verified_producer_sample_count: usize,
    /// Count of accepted draw-width samples verified by [`crate::call::run_entropy_consumer_contract`].
    pub verified_consumer_accepted_count: usize,
    /// Count of boundary and cross-slot receipt refusals verified by [`crate::call::run_entropy_consumer_contract`].
    pub verified_consumer_boundary_refusal_count: usize,
    /// Count of malformed canonical request-frame refusals verified by [`crate::call::run_entropy_consumer_contract`].
    pub verified_consumer_malformed_refusal_count: usize,
    /// Total count of draw calls collected across the two `128+`-bit consecutive non-repetition windows.
    pub verified_non_repetition_window_draws: usize,
    /// Count of in-bounds and excluded-endpoint narrowed [`EntropyHandleScope`] checks verified (`0` when omitted).
    pub verified_narrowed_scope_checks: usize,
    /// Count of fault-member boundary-precedence and `PreEffectFailure` opaque-source checks verified (`0` when omitted).
    pub verified_pre_effect_fault_checks: usize,
    /// Count of lockstep seeded replay-parity draws verified (`0` under [`EntropyPortDeterminismMode::LiveNonRepeatingEntropy`]).
    pub verified_replay_parity_draws: usize,
}

/// Secret-free, uniquely owned failure returned by [`super::run_entropy_port_contract`].
#[derive(Debug, PartialEq, Eq)]
pub enum EntropyPortContractErrorReturn {
    /// Requested `interior_sample_count` exceeded [`crate::call::MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT`].
    InteriorSampleCountExceedsMaximum {
        /// Requested interior sample count.
        requested_count: usize,
        /// Maximum permitted interior sample count.
        max_count: usize,
    },
    /// Supplied narrowed [`EntropyHandleScope`] widened beyond [`EntropyPortContractParams::declaration`].
    InvalidNarrowedHandleScope(EntropyDeclarationError),
    /// Supplied narrowed [`EntropyHandleScope`] left [`EntropyPortContractParams::declaration`] draw bounds unrestricted.
    NarrowedScopeDoesNotRestrictDeclaration {
        /// Unrestricted member draw bounds matched by the vacuous narrowed scope.
        declaration_bounds: EntropyDrawBounds,
    },
    /// [`EntropyPortContractParams::narrowed_handle_scope`] was `Some`, while [`EntropyPortContractDeps::narrowed_scope_member`] was `None`.
    MissingNarrowedScopeMember,
    /// [`EntropyPortContractParams::narrowed_handle_scope`] was `None`, while [`EntropyPortContractDeps::narrowed_scope_member`] was `Some`.
    UnexpectedNarrowedScopeMember,
    /// [`EntropyPortDeterminismMode::VerifySeededReplayParity`] was selected without a [`EntropyPortContractDeps::deterministic_replay_peer`].
    MissingReplayPeerMember,
    /// [`EntropyPortDeterminismMode::LiveNonRepeatingEntropy`] was selected while [`EntropyPortContractDeps::deterministic_replay_peer`] was `Some`.
    UnexpectedReplayPeerForLiveMode,
    /// [`EntropyPortContractDeps::deterministic_replay_peer`] aliased [`EntropyPortContractDeps::active_member`] via the same [`Arc`] allocation.
    AliasedReplayPeerHandle,
    /// [`EntropyPortFaultContractMode::VerifyPreEffectMemberFault`] was selected without a [`EntropyPortContractDeps::pre_effect_fault_member`].
    MissingPreEffectFaultMember,
    /// [`EntropyPortFaultContractMode::OmitLiveFaultInjection`] was selected while [`EntropyPortContractDeps::pre_effect_fault_member`] was `Some`.
    UnexpectedFaultMemberWhenOmitted,
    /// Dispatching [`crate::call::call_entropy`] over an empty member map unexpectedly returned `Ok`.
    UnselectedDispatchAccepted {
        /// Member identifier erroneously accepted from an empty member map.
        identifier: EntropyIdentifier,
        /// Secret-free output forms projected prior to dropping the unexpected output.
        output_forms: EntropyOutputForms,
    },
    /// Dispatching [`crate::call::call_entropy`] over an empty member map returned an unexpected error disposition or refusal detail.
    UnexpectedUnselectedDispatchError {
        /// Unselected member identifier under test.
        identifier: EntropyIdentifier,
        /// Intact non-conformant [`EntropyError`].
        error: EntropyError,
    },
    /// Lockstep [`EntropyPortContractDeps::deterministic_replay_peer`] failed while [`EntropyPortContractDeps::active_member`] succeeded.
    ReplayPeerCall {
        /// Draw byte width at which the replay peer failed.
        draw_byte_length: usize,
        /// Intact [`EntropyError`] returned by the replay peer.
        error: EntropyError,
    },
    /// Lockstep seeded replay outputs diverged between [`EntropyPortContractDeps::active_member`] and [`EntropyPortContractDeps::deterministic_replay_peer`].
    ReplayPeerOutputMismatch {
        /// Zero-based lockstep replay probe index at which outputs diverged.
        draw_index: usize,
        /// Secret-free form descriptor of the active member's draw product.
        expected_form: EntropyDrawFormDescriptor,
        /// Secret-free form descriptor of the replay peer's draw product.
        actual_form: EntropyDrawFormDescriptor,
    },
    /// Delegated [`crate::call::run_entropy_producer_contract`] failed on [`EntropyPortContractDeps::active_member`].
    ProducerContract(EntropyProducerContractErrorReturn),
    /// Delegated [`crate::call::run_entropy_consumer_contract`] failed on [`EntropyPortContractDeps::active_member`].
    ConsumerContract(EntropyConsumerContractErrorReturn),
    /// Encoding an in-bounds [`EntropyRequestProduct`] probe fixture returned [`EntropyDeclarationError`].
    ProbeFixtureEncoding(EntropyDeclarationError),
    /// Deriving the child [`StageIdempotencyKey`] for inner-call verification returned [`IdempotencyPrimitiveError`].
    ChildKeyDerivation(IdempotencyPrimitiveError),
    /// Invoking [`EntropyPortContractDeps::active_member`] during replay-parity, child-key, or non-repetition probing returned [`EntropyError`].
    ActiveMemberProbeCall {
        /// Draw byte width of the failing active-member probe call.
        draw_byte_length: usize,
        /// Intact [`EntropyError`] returned by the active member.
        error: EntropyError,
    },
    /// Decoding [`crate::declaration::EntropyDrawProduct`] returned by [`EntropyPortContractDeps::active_member`] failed receipt conformance.
    ActiveMemberReceiptDecode {
        /// Expected secret draw form descriptor.
        expected_form: EntropyDrawFormDescriptor,
        /// Intact receipt-decoder [`EntropyDeclarationError`].
        error: EntropyDeclarationError,
    },
    /// [`SecretWrapper::expose_for_custody`] unexpectedly admitted persistence of memory-only entropy draw bytes.
    MemoryOnlyCustodyUnexpectedlyAdmitted {
        /// Secret form descriptor whose memory-only persistence check erroneously returned `Ok`.
        form_descriptor: SecretFormDescriptor,
    },
    /// [`SecretWrapper::expose_for_custody`] returned an unexpected [`SecretWrapperError`] variant for memory-only entropy draw bytes.
    UnexpectedMemoryOnlyCustodyError {
        /// Secret form descriptor inspected on the decoded draw wrapper.
        form_descriptor: SecretFormDescriptor,
        /// Intact unexpected [`SecretWrapperError`].
        error: SecretWrapperError,
    },
    /// [`crate::declaration::EntropyDrawProduct::keyed_digest`] failed on a valid decoded draw product.
    DrawKeyedDigest(EntropyDeclarationError),
    /// [`boundary_wrappers::idempotency_primitives::InputFingerprint::from_secret_wrapper`] failed on a valid decoded draw wrapper.
    DrawInputFingerprint(IdempotencyPrimitiveError),
    /// Two consecutive `128+`-bit aggregate draw windows repeated identical secret byte sequences under identical [`StageIdempotencyKey`] inputs.
    RepeatedConsecutiveDrawWindow {
        /// Aggregate byte length collected per consecutive window (`>= MIN_NON_REPETITION_WINDOW_BYTE_LENGTH`).
        window_byte_length: usize,
        /// Number of draw calls assembled into each window.
        draws_per_window: usize,
    },
    /// [`EntropyPortContractDeps::narrowed_scope_member`] failed an admitted in-scope draw width.
    NarrowedScopeInBoundsCall {
        /// Admitted in-scope draw byte width that failed.
        draw_byte_length: usize,
        /// Intact [`EntropyError`] returned by the narrowed member.
        error: EntropyError,
    },
    /// [`EntropyPortContractDeps::narrowed_scope_member`] returned a draw product that failed receipt decoding on an in-scope draw width.
    NarrowedScopeInBoundsReceiptDecode {
        /// Expected in-scope draw form descriptor.
        expected_form: EntropyDrawFormDescriptor,
        /// Intact receipt-decoder [`EntropyDeclarationError`].
        error: EntropyDeclarationError,
    },
    /// [`EntropyPortContractDeps::narrowed_scope_member`] unexpectedly accepted a parent-admitted width outside its narrowed [`EntropyHandleScope`].
    NarrowedScopeOutOfScopeAccepted {
        /// Excluded draw byte width erroneously accepted by the narrowed member.
        excluded_draw_byte_length: usize,
        /// Holder-scoped draw bounds that excluded `excluded_draw_byte_length`.
        allowed_bounds: EntropyDrawBounds,
        /// Secret-free output forms projected before dropping the unexpected output.
        output_forms: EntropyOutputForms,
    },
    /// [`EntropyPortContractDeps::narrowed_scope_member`] refused an excluded width with a non-conformant disposition or refusal detail.
    UnexpectedNarrowedScopeRefusal {
        /// Excluded draw byte width under test.
        excluded_draw_byte_length: usize,
        /// Holder-scoped draw bounds enforced on the narrowed member.
        allowed_bounds: EntropyDrawBounds,
        /// Intact non-conformant [`EntropyError`].
        error: EntropyError,
    },
    /// [`EntropyPortContractDeps::pre_effect_fault_member`] unexpectedly returned `Ok` on an out-of-bounds `0`-byte plan parameter receipt check.
    FaultMemberBoundaryAccepted {
        /// Request form descriptor submitted alongside the `0`-byte plan parameter.
        request_form: EntropyRequestFormDescriptor,
        /// Secret-free output forms projected before dropping the unexpected output.
        output_forms: EntropyOutputForms,
    },
    /// [`EntropyPortContractDeps::pre_effect_fault_member`] surfaced a fault ahead of pre-draw receipt slot-form acceptance on a `0`-byte plan parameter.
    UnexpectedFaultMemberBoundaryError {
        /// Request form descriptor submitted alongside the `0`-byte plan parameter.
        request_form: EntropyRequestFormDescriptor,
        /// Intact out-of-order or non-conformant [`EntropyError`].
        error: EntropyError,
    },
    /// [`EntropyPortContractDeps::pre_effect_fault_member`] unexpectedly returned `Ok` on an accepted request instead of surfacing a pre-effect fault.
    PreEffectFaultUnexpectedlySucceeded {
        /// Accepted request form descriptor that unexpectedly succeeded.
        request_form: EntropyRequestFormDescriptor,
        /// Secret-free output forms projected before dropping the unexpected output.
        output_forms: EntropyOutputForms,
    },
    /// [`EntropyPortContractDeps::pre_effect_fault_member`] failed with a non-`PreEffectFailure` disposition or lost its opaque member error source.
    UnexpectedPreEffectFaultError {
        /// Accepted request form descriptor submitted to the faulted member.
        request_form: EntropyRequestFormDescriptor,
        /// Intact non-conformant [`EntropyError`].
        error: EntropyError,
    },
    /// Checked `usize` window or verification-tally arithmetic overflowed.
    SampleCounterOverflow,
}

/// Two-arm outcome returned by [`super::run_entropy_port_contract`].
pub type EntropyPortContractReturn =
    Result<EntropyPortContractSuccessReturn, EntropyPortContractErrorReturn>;

/// Heap-allocated, sendable future resolving to [`EntropyPortContractReturn`].
pub type EntropyPortContractFuture<'a> =
    Pin<Box<dyn Future<Output = EntropyPortContractReturn> + Send + 'a>>;

/// Higher-ranked standalone four-slot function-pointer signature of [`super::run_entropy_port_contract`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-PORT-CONTRACT-ALL-CHECKS-VERIFIED, BRANCH-PORT-CONTRACT-SAMPLE-COUNT-EXCEEDS-MAXIMUM
/// // Contract: run_entropy_port_contract and mock_run_entropy_port_contract satisfy EntropyPortContractFn, verifying producer, consumer, custody, fingerprint, and non-repetition checks on a healthy member and rejecting interior_sample_count > MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT.
/// // Arrange: an active EntropyPortSubstitute built with build_entropy_port_substitute, default EntropyPortContractDeps, default EntropyPortContractParams, oversized EntropyPortContractParams (65 interior samples), and default EntropyPortContractPayload.
/// // Act: poll run_entropy_port_contract on valid and oversized params and poll mock_run_entropy_port_contract.
/// // Assert: valid run and mock resolve to default EntropyPortContractSuccessReturn (10, 10, 3, 13, 2, 0, 0, 0), and oversized params resolve to Err(InteriorSampleCountExceedsMaximum { requested_count: 65, max_count: 64 }).
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use entropy_port::call::MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT;
/// use entropy_port::port::IEntropyPort;
/// use entropy_port::port_substitute::{
///     EntropyPortContractDepsOverrides, EntropyPortContractErrorReturn, EntropyPortContractFn,
///     EntropyPortContractParamsOverrides, EntropyPortContractPayloadOverrides,
///     EntropyPortContractSuccessReturnOverrides,
///     EntropyPortSubstituteConstructorParamsOverrides, build_entropy_port_contract_deps,
///     build_entropy_port_contract_params, build_entropy_port_contract_payload,
///     build_entropy_port_contract_success_return, build_entropy_port_substitute,
///     mock_run_entropy_port_contract, run_entropy_port_contract,
/// };
///
/// // Arrange
/// let runner_fn: EntropyPortContractFn = run_entropy_port_contract;
/// let mock_fn: EntropyPortContractFn = mock_run_entropy_port_contract;
/// let active: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
///     EntropyPortSubstituteConstructorParamsOverrides::default(),
/// ));
/// let deps = build_entropy_port_contract_deps(active, EntropyPortContractDepsOverrides::default());
/// let valid_params = build_entropy_port_contract_params(EntropyPortContractParamsOverrides::default());
/// let oversized_params = build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
///     interior_sample_count: Some(MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT.saturating_add(1)),
///     ..Default::default()
/// });
/// let payload = build_entropy_port_contract_payload(EntropyPortContractPayloadOverrides::default());
///
/// // Act
/// let mut cx = Context::from_waker(Waker::noop());
/// let ok_poll = runner_fn(&deps, valid_params, payload).as_mut().poll(&mut cx);
/// let mock_poll = mock_fn(&deps, valid_params, payload).as_mut().poll(&mut cx);
/// let err_poll = runner_fn(&deps, oversized_params, payload).as_mut().poll(&mut cx);
///
/// // Assert
/// let expected_ok = build_entropy_port_contract_success_return(
///     EntropyPortContractSuccessReturnOverrides::default(),
/// );
/// assert_eq!(ok_poll, Poll::Ready(Ok(expected_ok)));
/// assert_eq!(mock_poll, Poll::Ready(Ok(expected_ok)));
/// assert_eq!(
///     err_poll,
///     Poll::Ready(Err(
///         EntropyPortContractErrorReturn::InteriorSampleCountExceedsMaximum {
///             requested_count: 65,
///             max_count: MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT,
///         }
///     ))
/// );
/// ```
pub type EntropyPortContractFn = for<'a> fn(
    &'a EntropyPortContractDeps,
    EntropyPortContractParams,
    EntropyPortContractPayload,
) -> EntropyPortContractFuture<'a>;

/// Higher-ranked custody-persistence inspection hook used by [`super::port_contract::execute_entropy_port_contract`].
pub(super) type InspectSecretCustodyFn =
    for<'a> fn(&'a SecretWrapper) -> SecretCustodyBytesReturn<'a>;

/// Internal execution configuration driving [`super::port_contract::execute_entropy_port_contract`].
#[derive(Clone, Copy)]
pub(super) struct PortContractExecutionConfig {
    pub(super) dispatch_call: EntropyCallFn,
    pub(super) inspect_custody: InspectSecretCustodyFn,
    pub(super) probe_encode_width_override: Option<usize>,
    pub(super) child_identity_label: &'static [u8],
    pub(super) draw_digest_key: &'static [u8],
    pub(super) fingerprint_digest_key: &'static [u8],
    pub(super) window_min_byte_length: usize,
    pub(super) initial_counter_offset: usize,
}

/// Named outcome of pre-flight collaborator and parameter validation.
pub(super) type PreflightCheckReturn = Result<(), EntropyPortContractErrorReturn>;

/// Named outcome of empty-map unselected-identifier dispatch verification.
pub(super) type UnselectedDispatchCheckReturn = Result<(), EntropyPortContractErrorReturn>;

/// Named outcome of child-key custody and fingerprinting probe verification.
pub(super) type ChildKeyProbeCheckReturn = Result<(), EntropyPortContractErrorReturn>;

/// Named outcome of encoding an in-bounds [`EntropyRequestProduct`] probe fixture.
pub(super) type ProbeRequestProductReturn =
    Result<EntropyRequestProduct, EntropyPortContractErrorReturn>;

/// Named outcome of checked verification-counter addition.
pub(super) type CountUpdateReturn = Result<usize, EntropyPortContractErrorReturn>;

/// Named outcome of lockstep seeded replay-parity verification returning verified draw count.
pub(super) type ReplayVerificationReturn = Result<usize, EntropyPortContractErrorReturn>;

/// Named outcome of consecutive non-repetition window verification returning verified window draw count.
pub(super) type WindowVerificationReturn = Result<usize, EntropyPortContractErrorReturn>;

/// Named outcome of narrowed handle-scope verification returning verified check count.
pub(super) type ScopeVerificationReturn = Result<usize, EntropyPortContractErrorReturn>;

/// Named outcome of pre-effect fault-member verification returning verified check count.
pub(super) type FaultVerificationReturn = Result<usize, EntropyPortContractErrorReturn>;
