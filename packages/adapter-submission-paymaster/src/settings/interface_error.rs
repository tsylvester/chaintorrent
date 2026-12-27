//! Distinct pre-fold configuration refusal [`PaymasterSettingsConfigurationRefusal`] for [`super`].

use protocol_products::intent_and_voucher_forms::{IntentActionKind, IntentAndVoucherFormsError};
use protocol_products::key_commitment::{KeyCommitmentError, ReplayKeyingModeIdentifier};
use submission_port::declaration::SubmissionDeclarationError;

use super::interface::{PaymasterSettingKey, PaymasterSettingsDomain};

/// Distinct, uniquely owned, thread-safe, secret-free pre-fold configuration refusal (`Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymasterSettingsConfigurationRefusal {
    /// Upstream [`KeyCommitmentError`] propagated from `TlsProfileDescriptor` or `ReplayKeyingModeIdentifier` admission.
    KeyCommitment(KeyCommitmentError),
    /// Upstream [`IntentAndVoucherFormsError`] propagated from `Caip2ChainId` or `IntentActionKind` admission.
    IntentAndVoucherForms(IntentAndVoucherFormsError),
    /// Upstream [`SubmissionDeclarationError`] propagated from `QuotaAllowanceFormDescriptor` admission.
    SubmissionDeclaration(SubmissionDeclarationError),
    /// Raw JSON configuration byte slice was empty (`XA-01`).
    EmptyDocument,
    /// Raw JSON configuration byte slice exceeded `MAX_SETTINGS_DOCUMENT_BYTES` (`XA-01`).
    DocumentExceedsMaxBytes {
        /// Actual byte length of the untrusted configuration document.
        actual_bytes: usize,
        /// Inclusive maximum admitted byte length.
        max_bytes: usize,
    },
    /// Raw configuration bytes failed UTF-8 or JSON syntax parsing (`XA-01`).
    InvalidJsonSyntax {
        /// Byte length of the malformed input buffer.
        byte_length: usize,
    },
    /// Top-level JSON document was not a JSON object (`XA-01`).
    RootNotJsonObject,
    /// Top-level JSON object contained a key not present in [`PaymasterSettingKey`] (`XA-01`).
    UnknownSettingKey {
        /// Unrecognized JSON key spelling.
        unrecognized_key: String,
    },
    /// Required JSON configuration key was absent.
    MissingRequiredField {
        /// Closed key identifier of the missing required field.
        field: PaymasterSettingKey,
    },
    /// Present JSON field carried an incompatible JSON value type or out-of-range integer.
    InvalidFieldType {
        /// Closed key identifier of the mistyped field.
        field: PaymasterSettingKey,
    },
    /// Boundary string did not match any closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain that refused the spelling.
        domain: PaymasterSettingsDomain,
        /// Unrecognized boundary string.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code did not match any closed variant in `domain`.
    UnknownWireCode {
        /// Closed identifier domain that refused the wire code.
        domain: PaymasterSettingsDomain,
        /// Unrecognized boundary wire code (`0_u8` or out of range).
        wire_code: u8,
    },
    /// `schema_version` string was not recognized by [`super::PaymasterSettingsSchemaVersion`].
    UnsupportedSchemaVersion {
        /// Unrecognized schema-version spelling.
        unrecognized_version: String,
    },
    /// Endpoint URL byte length fell outside `MIN_ENDPOINT_URL_BYTES..=MAX_ENDPOINT_URL_BYTES` (`XA-01`).
    EndpointUrlLengthOutOfBounds {
        /// Actual endpoint URL byte length.
        actual_bytes: usize,
        /// Inclusive minimum admitted byte length.
        min_bytes: usize,
        /// Inclusive maximum admitted byte length.
        max_bytes: usize,
    },
    /// Endpoint URL did not begin with mandatory lowercase `"https://"` scheme (`XA-11`).
    EndpointUrlRequiresHttpsScheme,
    /// Endpoint URL contained whitespace, ASCII control bytes, userinfo `'@'`, query `'?'`, or fragment `'#'` (`XA-01`, `RO-01`).
    EndpointUrlContainsForbiddenComponent,
    /// Endpoint URL authority carried an empty, over-length, or syntactically invalid DNS/IPv6 host.
    EndpointUrlInvalidHost,
    /// Endpoint URL authority carried an empty, non-decimal, zero, or out-of-range port.
    EndpointUrlInvalidPort,
    /// Endpoint URL path carried invalid characters or a `".."` traversal segment.
    EndpointUrlInvalidPath,
    /// Configuration attempted to enable TLS 1.3 `0-RTT` early data (`XA-11`).
    ZeroRttForbidden,
    /// `pinned_mldsa87_key_commitment_hex` was not a valid `128`-character lowercase hex string.
    InvalidPinnedKeyCommitmentHex {
        /// Actual byte length of the invalid hex string.
        byte_length: usize,
    },
    /// `admitted_chain_ids` was empty (`LC-13`, `LC07`).
    EmptyAdmittedChainIds,
    /// `admitted_chain_ids` exceeded `MAX_ADMITTED_CHAIN_IDS`.
    AdmittedChainIdsExceedMaximum {
        /// Actual count of configured `CAIP-2` chain identifiers.
        actual_count: usize,
        /// Inclusive maximum count of configured chain identifiers.
        max_count: usize,
    },
    /// `ChainPq` namespace was admitted without any `QuotaAllowanceFormDescriptor` (`LC07`).
    MissingQuotaFormsForChainPq,
    /// `QuotaAllowanceFormDescriptor` entries were configured without admitting `ChainPq` (`LC07`).
    UnexpectedQuotaFormsWithoutChainPq,
    /// `accepted_actions` was empty (`LC-13`).
    EmptyAcceptedActions,
    /// `accepted_actions` exceeded `MAX_QUOTA_ALLOWED_ACTIONS`.
    AcceptedActionsExceedMaximum {
        /// Actual count of configured actions.
        actual_count: usize,
        /// Inclusive maximum count of free-path sponsorable actions.
        max_count: usize,
    },
    /// Action kind is excluded from free-path sponsorship (such as `IntentActionKind::Lock`, `RO-02`).
    UnsponsorableActionRefused {
        /// Refused action kind.
        action_kind: IntentActionKind,
    },
    /// Configuration attempted to enable nonzero paid sponsorship (`RO-02`).
    NonzeroPaidSponsorshipForbidden,
    /// `replay_keying_mode` did not equal [`ReplayKeyingModeIdentifier::IntentCounter`] (`X33`).
    InvalidReplayKeyingMode {
        /// Actual replay-keying mode supplied.
        actual_mode: ReplayKeyingModeIdentifier,
    },
    /// `max_call_payload_bytes` fell outside `MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES` (`XA-01`, `LC-13`).
    CallPayloadBoundOutOfBounds {
        /// Actual configured call payload ceiling.
        actual_bytes: usize,
        /// Inclusive minimum ceiling.
        min_bytes: usize,
        /// Inclusive maximum ceiling.
        max_bytes: usize,
    },
    /// `max_wire_response_bytes` fell outside `MIN_WIRE_RESPONSE_BYTES..=MAX_WIRE_RESPONSE_BYTES` (`XA-01`).
    WireResponseBoundOutOfBounds {
        /// Actual configured wire-response ceiling.
        actual_bytes: usize,
        /// Inclusive minimum ceiling.
        min_bytes: usize,
        /// Inclusive maximum ceiling.
        max_bytes: usize,
    },
    /// Sponsorship unit ceiling fell outside its declared `[min_units, max_units]` bounds (`LC-10`).
    SponsorUnitsOutOfBounds {
        /// Closed setting key of the out-of-bounds sponsorship limit.
        field: PaymasterSettingKey,
        /// Actual configured units.
        actual_units: u64,
        /// Inclusive minimum units.
        min_units: u64,
        /// Inclusive maximum units.
        max_units: u64,
    },
    /// `max_sponsor_units_per_identity_window` fell below `max_sponsor_units_per_intent` (`LC-10`).
    IdentityWindowLimitBelowIntentLimit {
        /// Configured per-intent sponsorship limit.
        intent_limit_units: u64,
        /// Configured per-identity window sponsorship limit.
        identity_window_limit_units: u64,
    },
    /// `max_global_sponsor_units_per_window` fell below `max_sponsor_units_per_identity_window` (`LC-10`).
    GlobalWindowLimitBelowIdentityLimit {
        /// Configured per-identity window sponsorship limit.
        identity_window_limit_units: u64,
        /// Configured global window sponsorship limit.
        global_window_limit_units: u64,
    },
    /// `liability_window_seconds` fell outside `MIN_QUOTA_PERIOD_DURATION_SECONDS..=MAX_QUOTA_PERIOD_DURATION_SECONDS` (`LC-10`).
    LiabilityWindowDurationOutOfBounds {
        /// Actual configured window duration in seconds.
        actual_seconds: u64,
        /// Inclusive minimum duration in seconds.
        min_seconds: u64,
        /// Inclusive maximum duration in seconds.
        max_seconds: u64,
    },
    /// `max_sponsored_intents_per_identity_window` fell outside `1..=MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW` (`LC-10`).
    MaxIntentsPerIdentityWindowOutOfBounds {
        /// Actual configured intent count per identity window.
        actual_count: u32,
        /// Inclusive minimum count (`1`).
        min_count: u32,
        /// Inclusive maximum count.
        max_count: u32,
    },
    /// Checked multiplication `max_intents * max_units_per_intent` overflowed `u64` (`LC-10`).
    LiabilityExposureOverflow {
        /// Configured maximum intents per identity window.
        max_intents: u32,
        /// Configured maximum sponsor units per intent.
        max_units_per_intent: u64,
    },
    /// `call_deadline_millis` fell outside `MIN_SUBMISSION_DEADLINE_MILLIS..=MAX_SUBMISSION_DEADLINE_MILLIS` (`XA-01`, `RO-01`).
    CallDeadlineOutOfBounds {
        /// Actual configured deadline in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum deadline in milliseconds.
        min_millis: u64,
        /// Inclusive maximum deadline in milliseconds.
        max_millis: u64,
    },
    /// `max_retry_attempts` exceeded `MAX_RETRY_ATTEMPTS`.
    MaxRetryAttemptsOutOfBounds {
        /// Actual configured retry attempts.
        actual_attempts: u8,
        /// Inclusive maximum retry attempts.
        max_attempts: u8,
    },
    /// `initial_backoff_millis` fell outside `MIN_INITIAL_BACKOFF_MILLIS..=MAX_INITIAL_BACKOFF_MILLIS`.
    InitialBackoffOutOfBounds {
        /// Actual configured initial backoff in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum initial backoff in milliseconds.
        min_millis: u64,
        /// Inclusive maximum initial backoff in milliseconds.
        max_millis: u64,
    },
    /// `max_backoff_millis` fell outside `MIN_INITIAL_BACKOFF_MILLIS..=MAX_BACKOFF_MILLIS`.
    MaxBackoffOutOfBounds {
        /// Actual configured maximum backoff in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum backoff in milliseconds.
        min_millis: u64,
        /// Inclusive maximum backoff in milliseconds.
        max_millis: u64,
    },
    /// `max_backoff_millis` fell below `initial_backoff_millis`.
    MaxBackoffBelowInitialBackoff {
        /// Configured initial backoff in milliseconds.
        initial_millis: u64,
        /// Configured maximum backoff in milliseconds.
        max_millis: u64,
    },
    /// `max_backoff_millis` exceeded `call_deadline_millis`.
    MaxBackoffExceedsCallDeadline {
        /// Configured maximum backoff in milliseconds.
        max_backoff_millis: u64,
        /// Configured call deadline in milliseconds.
        call_deadline_millis: u64,
    },
}
