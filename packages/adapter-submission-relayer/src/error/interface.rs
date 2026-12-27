//! Public closed error-classification identifiers, cause sum, typed-state outcome, constructor parameters, recovery split, and uniquely owned [`RelayerSubmissionError`] for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use chain_forms_port::declaration::ChainFormsOperationKind;
use chain_forms_port::error::ChainFormsError;
use chain_port::declaration::ChainOperation;
use chain_port::error::ChainError;
use clock_port::declaration::ClockOperationKind;
use clock_port::error::ClockError;
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::IdempotencyStoreError;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentNonce, SignedIntentProduct,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
};
use signature_port::declaration::SignatureOperationKind;
use signature_port::error::SignatureError;
use submission_port::declaration::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor, SubmissionOperationKind,
};
use submission_port::error::{
    AmbiguousInFlightRecoveryAction, NonzeroPaidPaymentClassForm, PreEffectRecoveryAction,
    SettledPostEffectRecoveryAction, UnsponsorableIntentAction, ValueRefusalRecoveryAction,
};

use crate::declaration::RelayerDeclarationError;

/// Closed domain tag typing unknown-spelling and unknown-wire-code refusals across relayer error identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RelayerErrorDomain {
    /// [`RelayerErrorDomain`] closed set.
    Domain,
    /// [`RelayerFailureCategory`] closed set.
    FailureCategory,
    /// [`RelayerTransportStage`] closed set.
    TransportStage,
    /// [`RelayerWireResponseRejection`] closed set.
    WireResponseRejection,
    /// [`RelayerInnerPortFamily`] closed set.
    InnerPortFamily,
}

/// Closed copyable failure classification for relayer adapter diagnostics and structured telemetry events.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RelayerFailureCategory {
    /// `0-RTT`-rejecting `XA-11` TLS 1.3 or pinned pure `ML-DSA-87` server-authentication violation.
    TlsChannelViolation,
    /// Local HTTP/`rustls` transport exchange fault or retry budget exhaustion (`RO-01`, `XA-11`).
    TransportExchange,
    /// Untrusted relayer HTTP/JSON wire response failed framing, syntax, schema, or commitment checks (`LC-13`, `LC07`, `XA-04`).
    WireResponseMalformed,
    /// Sponsorship policy refused a nonzero paid intent, unsponsorable action, or disallowed sponsorship form (`RO-01`, `RO-02`, `LC07`).
    SponsorshipPolicyRefusal,
    /// Requested sponsor units exceeded configured per-intent or quota liability ceilings (`RO-01`, `LC07`).
    LiabilityCeilingExceeded,
    /// Explicit monotonic `IntentNonce` replay protection rejected a replay or non-`IntentCounter` mode (`X33`, `LC-13`).
    NonceReplayConflict,
    /// Declared inner family port (`clock`, `idempotency_store`, `signature`, `chain_forms`, or `chain`) raised a preserved error.
    InnerPortFailure,
    /// Static member declaration check failed with a preserved [`RelayerDeclarationError`].
    DeclarationMismatch,
}

/// Closed transport-stage identifier confining private HTTP/`rustls` transport failure points locally without vendor types (`XA-11`, `RO-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RelayerTransportStage {
    /// TLS 1.3 handshake negotiation stage.
    TlsHandshake,
    /// Pinned pure `ML-DSA-87` server-key verification stage.
    PinnedMlDsa87Verify,
    /// `0-RTT` early-data rejection probe stage.
    ZeroRttProbe,
    /// Outbound HTTP request write stage.
    HttpRequestWrite,
    /// Inbound HTTP response header/status read stage.
    HttpResponseRead,
    /// Bounded HTTP response body byte ceiling enforcement stage.
    ResponseBodyCeiling,
    /// Bounded transport retry budget exhaustion stage.
    RetryBudgetExhausted,
}

/// Closed classification of untrusted relayer HTTP/JSON wire-response rejections without exposing raw wire bytes (`LC-13`, `LC07`, `XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RelayerWireResponseRejection {
    /// Response body was empty.
    EmptyBody,
    /// Response body exceeded the configured byte ceiling.
    BodyExceedsLimit,
    /// Response body failed strict JSON syntax parsing.
    InvalidJsonSyntax,
    /// Parsed JSON root did not match the expected relayer envelope object shape.
    UnexpectedEnvelopeShape,
    /// Parsed relayer envelope omitted a required field.
    MissingRequiredField,
    /// Parsed relayer envelope carried an unrecognized closed-set field code or spelling.
    UnknownFieldCode,
    /// Returned receipt commitment disagreed with the submitted intent or sponsorship commitment.
    ReceiptCommitmentMismatch,
    /// Relayer returned a non-success HTTP status code.
    HttpStatusFailure,
}

/// Closed identifier naming which declared inner family port raised a preserved inner family error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RelayerInnerPortFamily {
    /// `clock-port` family.
    Clock,
    /// `idempotency-store-port` family.
    IdempotencyStore,
    /// `signature-port` family.
    Signature,
    /// `chain-forms-port` family.
    ChainForms,
    /// `chain-port` family.
    Chain,
}

/// Secret-free uniquely owned boundary admission refusal for relayer error closed-set identifiers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayerErrorIdentifierRefusal {
    /// Boundary text did not match any canonical spelling in `domain`.
    UnrecognizedName {
        /// Closed identifier domain whose spelling admission failed.
        domain: RelayerErrorDomain,
        /// Rejected boundary text spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code (including reserved `0_u8`) matched no variant in `domain`.
    InvalidWireCode {
        /// Closed identifier domain whose wire-code admission failed.
        domain: RelayerErrorDomain,
        /// Rejected `u8` wire code.
        wire_code: u8,
    },
}

/// Named two-arm return alias for [`RelayerErrorDomain`] boundary admission.
pub type RelayerErrorDomainAdmissionReturn =
    Result<RelayerErrorDomain, RelayerErrorIdentifierRefusal>;

/// Named two-arm return alias for [`RelayerFailureCategory`] boundary admission.
pub type RelayerFailureCategoryAdmissionReturn =
    Result<RelayerFailureCategory, RelayerErrorIdentifierRefusal>;

/// Named two-arm return alias for [`RelayerTransportStage`] boundary admission.
pub type RelayerTransportStageAdmissionReturn =
    Result<RelayerTransportStage, RelayerErrorIdentifierRefusal>;

/// Named two-arm return alias for [`RelayerWireResponseRejection`] boundary admission.
pub type RelayerWireResponseRejectionAdmissionReturn =
    Result<RelayerWireResponseRejection, RelayerErrorIdentifierRefusal>;

/// Named two-arm return alias for [`RelayerInnerPortFamily`] boundary admission.
pub type RelayerInnerPortFamilyAdmissionReturn =
    Result<RelayerInnerPortFamily, RelayerErrorIdentifierRefusal>;

/// Move-only closed relayer failure cause confining HTTP/`rustls` handles locally and preserving inner family errors unchanged.
pub enum RelayerSubmissionCause {
    /// `0-RTT`-rejecting `XA-11` TLS 1.3 or pinned pure `ML-DSA-87` server-authentication rejection.
    TlsChannelRejected {
        /// Transport stage at which the TLS channel policy rejected the peer.
        stage: RelayerTransportStage,
        /// Refused or expected TLS 1.3 profile form descriptor.
        profile_form: TlsProfileDescriptorFormDescriptor,
    },
    /// Local HTTP/`rustls` transport exchange fault with bounded secret-free diagnostic metadata (`RO-01`, `XA-11`).
    TransportFault {
        /// Transport stage at which the fault occurred.
        stage: RelayerTransportStage,
        /// Optional observed HTTP status code if response headers were received.
        http_status_code: Option<u16>,
        /// Optional bounded `Retry-After` duration in seconds if signaled.
        retry_after_seconds: Option<u64>,
        /// Number of bounded transport attempts made.
        attempts_made: u8,
    },
    /// Untrusted relayer HTTP/JSON wire response rejected without exposing raw wire bytes (`LC-13`, `LC07`, `XA-04`).
    WireResponseRejected {
        /// Closed wire-response rejection classification.
        rejection: RelayerWireResponseRejection,
        /// Optional observed HTTP status code.
        http_status_code: Option<u16>,
        /// Observed wire response body byte length.
        observed_body_bytes: usize,
    },
    /// Nonzero paid intent refused on the sponsored relayer path (`RO-02`).
    NonzeroPaidIntentRefused {
        /// Narrowed nonzero paid payment-class form (`ZeroPricedFreePath` unrepresentable).
        payment_class: NonzeroPaidPaymentClassForm,
    },
    /// Paid-escrow or otherwise unsponsorable action refused on the free-path relayer (`RO-02`, `LC07`).
    UnsponsorableActionRefused {
        /// Narrowed unsponsorable intent action (`IntentActionKind::Lock`).
        action_kind: UnsponsorableIntentAction,
    },
    /// Requested sponsorship units breached configured liability or quota ceilings (`RO-01`, `LC07`).
    LiabilityCeilingBreached {
        /// Sponsor units requested by the intent or envelope.
        requested_sponsor_units: u64,
        /// Maximum permitted sponsor units ceiling.
        ceiling_sponsor_units: u64,
        /// Optional quota allowance form descriptor implicated by the breach.
        quota_form: Option<QuotaAllowanceFormDescriptor>,
    },
    /// Explicit monotonic `IntentNonce` replay protection rejected a replay or non-`IntentCounter` mode (`X33`, `LC-13`).
    NonceReplayRejected {
        /// Replay keying mode observed or enforced.
        replay_mode: ReplayKeyingModeIdentifier,
        /// CAIP-2 chain namespace of the rejected intent.
        chain_namespace: Caip2ChainNamespace,
        /// Optional rejected explicit `IntentNonce`.
        intent_nonce: Option<IntentNonce>,
    },
    /// Sponsorship envelope or quota allowance form rejected by relayer policy (`LC07`, `RO-01`).
    SponsorshipFormRejected {
        /// Optional rejected sponsorship envelope form descriptor.
        envelope_form: Option<SponsorshipEnvelopeFormDescriptor>,
        /// Optional rejected quota allowance form descriptor.
        quota_form: Option<QuotaAllowanceFormDescriptor>,
        /// CAIP-2 chain namespace of the rejected sponsorship form.
        chain_namespace: Caip2ChainNamespace,
    },
    /// Preserved static member-declaration error from [`crate::declaration`].
    DeclarationMismatch(RelayerDeclarationError),
    /// Preserved `clock-port` family error raised during an inner clock operation.
    ClockPort {
        /// Clock operation during which the inner error occurred.
        operation: ClockOperationKind,
        /// Boxed preserved [`ClockError`] unchanged.
        source: Box<ClockError>,
    },
    /// Preserved `idempotency-store-port` family error raised during an inner store operation.
    IdempotencyStorePort {
        /// Idempotency-store operation during which the inner error occurred.
        operation: IdempotencyStoreOperationKind,
        /// Boxed preserved [`IdempotencyStoreError`] unchanged.
        source: Box<IdempotencyStoreError>,
    },
    /// Preserved `signature-port` family error raised during an inner signature operation.
    SignaturePort {
        /// Signature operation during which the inner error occurred.
        operation: SignatureOperationKind,
        /// Boxed preserved [`SignatureError`] unchanged.
        source: Box<SignatureError>,
    },
    /// Preserved `chain-forms-port` family error raised during an inner chain-forms operation.
    ChainFormsPort {
        /// Chain-forms operation during which the inner error occurred.
        operation: ChainFormsOperationKind,
        /// Boxed preserved [`ChainFormsError`] unchanged.
        source: Box<ChainFormsError>,
    },
    /// Preserved `chain-port` family error raised during an inner chain operation.
    ChainPort {
        /// Chain operation during which the inner error occurred.
        operation: ChainOperation,
        /// Boxed preserved [`ChainError`] unchanged.
        source: Box<ChainError>,
    },
}

/// Move-only compile-time-valid outcome pairing a narrowed recovery action with pre-effect-only single-use [`SignedIntentProduct`] recovery.
pub enum RelayerSubmissionErrorOutcome {
    /// Pre-dispatch value refusal permitting optional move-only [`SignedIntentProduct`] recovery.
    ValueRefusal {
        /// Narrowed `ValueRefusal` recovery action from [`submission_port::error`].
        recovery_action: ValueRefusalRecoveryAction,
        /// Optional unconsumed move-only [`SignedIntentProduct`].
        unconsumed_signed_intent: Option<SignedIntentProduct>,
    },
    /// Pre-effect failure permitting optional move-only [`SignedIntentProduct`] recovery.
    PreEffectFailure {
        /// Narrowed `PreEffectFailure` recovery action from [`submission_port::error`].
        recovery_action: PreEffectRecoveryAction,
        /// Optional unconsumed move-only [`SignedIntentProduct`].
        unconsumed_signed_intent: Option<SignedIntentProduct>,
    },
    /// Settled post-effect failure carrying zero unconsumed [`SignedIntentProduct`].
    SettledPostEffectFailure {
        /// Narrowed `SettledPostEffectFailure` recovery action from [`submission_port::error`].
        recovery_action: SettledPostEffectRecoveryAction,
    },
    /// Ambiguous in-flight failure carrying zero unconsumed [`SignedIntentProduct`].
    AmbiguousInFlightFailure {
        /// Narrowed `AmbiguousInFlightFailure` recovery action from [`submission_port::error`].
        recovery_action: AmbiguousInFlightRecoveryAction,
    },
}

/// Move-only constructor parameters for [`RelayerSubmissionError::new`].
pub struct RelayerSubmissionErrorParams {
    /// Submission operation during which the relayer error occurred.
    pub operation: SubmissionOperationKind,
    /// Optional stage idempotency key bound to the submission attempt.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Closed relayer cause preserving local diagnostics or inner family errors unchanged.
    pub cause: RelayerSubmissionCause,
    /// Compile-time-valid disposition, narrowed recovery action, and pre-effect single-use recovery payload.
    pub outcome: RelayerSubmissionErrorOutcome,
}

/// Move-only consuming split returned by [`RelayerSubmissionError::into_recovery_split`].
pub struct RelayerSubmissionErrorRecoverySplit {
    /// Preserved [`RelayerSubmissionError`] with `unconsumed_signed_intent` cleared to `None`.
    pub error_without_input: RelayerSubmissionError,
    /// Moved unconsumed single-use [`SignedIntentProduct`] if one was held prior to splitting.
    pub unconsumed_signed_intent: Option<SignedIntentProduct>,
}

/// Private narrowed disposition-and-action tag keeping valid pairings unbreakable inside [`RelayerSubmissionErrorInner`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RelayerSubmissionDispositionAndAction {
    ValueRefusal(ValueRefusalRecoveryAction),
    PreEffectFailure(PreEffectRecoveryAction),
    SettledPostEffectFailure(SettledPostEffectRecoveryAction),
    AmbiguousInFlightFailure(AmbiguousInFlightRecoveryAction),
}

/// Private boxed payload of [`RelayerSubmissionError`] keeping the outer error pointer-sized (`std::mem::size_of::<usize>()`).
pub(super) struct RelayerSubmissionErrorInner {
    pub(super) operation: SubmissionOperationKind,
    pub(super) stage_idempotency_key: Option<StageIdempotencyKey>,
    pub(super) disposition_and_action: RelayerSubmissionDispositionAndAction,
    pub(super) cause: RelayerSubmissionCause,
    pub(super) unconsumed_signed_intent: Option<Box<SignedIntentProduct>>,
}

/// Uniquely owned, pointer-sized, thread-safe, move-only member error for `adapter-submission-relayer` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`).
pub struct RelayerSubmissionError {
    pub(super) inner: Box<RelayerSubmissionErrorInner>,
}
