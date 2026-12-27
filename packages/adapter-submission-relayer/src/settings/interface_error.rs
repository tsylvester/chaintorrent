//! Secret-free uniquely owned pre-fold configuration refusal error [`RelayerSubmissionSettingsError`] and admission return aliases for [`super`].

use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::intent_and_voucher_forms::{IntentActionKind, IntentAndVoucherFormsError};
use protocol_products::key_commitment::{KeyCommitmentError, TlsProfileDescriptorFormDescriptor};
use submission_port::declaration::SubmissionDeclarationError;

use super::interface::{
    RelayerEndpointUrl, RelayerLiabilityCeilings, RelayerRetryBackoffPolicy, RelayerSettingsDomain,
    RelayerSettingsField, RelayerSettingsJsonValueType, RelayerSettingsSchemaVersion,
    RelayerSubmissionSettings,
};

/// Two-arm boundary admission return type for [`RelayerSettingsDomain`].
pub type RelayerSettingsDomainAdmissionReturn =
    Result<RelayerSettingsDomain, RelayerSubmissionSettingsError>;

/// Two-arm boundary admission return type for [`RelayerSettingsSchemaVersion`].
pub type RelayerSettingsSchemaVersionAdmissionReturn =
    Result<RelayerSettingsSchemaVersion, RelayerSubmissionSettingsError>;

/// Two-arm boundary admission return type for [`RelayerSettingsField`].
pub type RelayerSettingsFieldAdmissionReturn =
    Result<RelayerSettingsField, RelayerSubmissionSettingsError>;

/// Two-arm boundary admission return type for [`RelayerSettingsJsonValueType`].
pub type RelayerSettingsJsonValueTypeAdmissionReturn =
    Result<RelayerSettingsJsonValueType, RelayerSubmissionSettingsError>;

/// Two-arm boundary admission return type for [`RelayerEndpointUrl::try_new`].
pub type RelayerEndpointUrlAdmissionReturn =
    Result<RelayerEndpointUrl, RelayerSubmissionSettingsError>;

/// Two-arm boundary admission return type for [`RelayerLiabilityCeilings::try_new`].
pub type RelayerLiabilityCeilingsAdmissionReturn =
    Result<RelayerLiabilityCeilings, RelayerSubmissionSettingsError>;

/// Two-arm boundary admission return type for [`RelayerRetryBackoffPolicy::try_new`].
pub type RelayerRetryBackoffPolicyAdmissionReturn =
    Result<RelayerRetryBackoffPolicy, RelayerSubmissionSettingsError>;

/// Two-arm pre-fold settings admission return type for [`RelayerSubmissionSettings::try_new`], [`super::admit_relayer_submission_settings`], and [`super::admit_relayer_submission_settings_bytes`].
pub type RelayerSettingsAdmissionReturn =
    Result<RelayerSubmissionSettings, RelayerSubmissionSettingsError>;

/// Secret-free uniquely owned pre-fold configuration refusal error returned across [`super`] (`Send + Sync + 'static`, zero `Arc`/`Rc`, zero HTTP/TLS crate errors).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayerSubmissionSettingsError {
    /// Upstream [`DeploymentIdentityError`] propagated from settlement-tier admission.
    DeploymentIdentity(DeploymentIdentityError),
    /// Upstream [`KeyCommitmentError`] propagated from TLS group or profile admission/receipt decode.
    KeyCommitment(KeyCommitmentError),
    /// Upstream [`IntentAndVoucherFormsError`] propagated from `CAIP-2` namespace or action admission.
    IntentAndVoucherForms(IntentAndVoucherFormsError),
    /// Upstream [`SubmissionDeclarationError`] propagated from sponsorship or quota form admission.
    SubmissionDeclaration(SubmissionDeclarationError),
    /// Boundary text did not match any closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain whose spelling table refused the input.
        domain: RelayerSettingsDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code did not match any closed variant in `domain`.
    UnknownWireCode {
        /// Closed identifier domain whose wire-code table refused the input.
        domain: RelayerSettingsDomain,
        /// Unrecognized wire code (`0_u8` or out-of-range).
        wire_code: u8,
    },
    /// Caller-supplied `max_document_bytes` fell outside `1..=MAX_RELAYER_SETTINGS_JSON_BYTES`.
    InvalidMaxDocumentBytes {
        /// Actual configured document byte ceiling.
        actual_bytes: usize,
        /// Inclusive maximum admitted document byte ceiling.
        max_bytes: usize,
    },
    /// Raw JSON settings document byte slice was empty.
    EmptySettingsDocument,
    /// Raw JSON settings document exceeded `max_document_bytes` ahead of UTF-8/JSON parsing (`XA-01`).
    SettingsDocumentExceedsMaximum {
        /// Actual raw JSON byte length.
        actual_bytes: usize,
        /// Enforced maximum document byte length.
        max_bytes: usize,
    },
    /// Raw JSON settings bytes failed `serde_json::from_slice` syntax parsing.
    InvalidSettingsJsonSyntax,
    /// Top-level JSON settings document was not a JSON object.
    SettingsDocumentNotObject,
    /// JSON settings object carried an unrecognized or forbidden field name.
    UnknownSettingsField {
        /// Unrecognized or forbidden JSON object key.
        field_name: String,
    },
    /// Mandatory JSON settings field was absent from the configuration object.
    MissingRequiredSettingsField {
        /// Missing mandatory settings field identifier.
        field: RelayerSettingsField,
    },
    /// JSON settings field held a JSON value type disagreeing with its schema.
    InvalidSettingsFieldType {
        /// Settings field whose value type failed narrowing.
        field: RelayerSettingsField,
        /// Expected JSON value shape.
        expected_type: RelayerSettingsJsonValueType,
    },
    /// String-array settings field contained a duplicate closed-set spelling.
    DuplicateArrayEntry {
        /// Settings field containing the duplicate array element.
        field: RelayerSettingsField,
        /// Duplicate closed-set spelling encountered.
        entry_name: String,
    },
    /// `pinned_mldsa87_key_commitment_hex` failed exact `128`-character lowercase hexadecimal decoding.
    InvalidPinnedKeyCommitmentHex {
        /// Actual byte length of the supplied hex string.
        byte_length: usize,
    },
    /// Endpoint URL length fell outside `min_bytes..=max_bytes` (`XA-01`).
    EndpointUrlLengthOutOfBounds {
        /// Actual URL byte length.
        actual_bytes: usize,
        /// Inclusive minimum URL byte length.
        min_bytes: usize,
        /// Inclusive maximum URL byte length.
        max_bytes: usize,
    },
    /// Endpoint URL did not begin with exact lowercase `"https://"` (`XA-11`).
    EndpointUrlRequiresHttpsScheme,
    /// Endpoint URL contained non-ASCII, whitespace, or control bytes.
    EndpointUrlContainsForbiddenCharacter,
    /// Endpoint URL authority contained embedded userinfo (`'@'`) credentials.
    EndpointUrlContainsUserinfo,
    /// Endpoint URL contained a query (`'?'`) or fragment (`'#'`) component.
    EndpointUrlContainsQueryOrFragment,
    /// Endpoint URL authority held an empty or syntactically invalid host.
    EndpointUrlInvalidAuthority,
    /// Endpoint URL authority held an invalid port (`0`, `> 65_535`, non-digit, or leading zero).
    EndpointUrlInvalidPort,
    /// Endpoint URL path contained a `.` or `..` traversal segment.
    EndpointUrlInvalidPathTraversal,
    /// TLS profile descriptor did not use [`TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel`] (`XA-11`).
    TlsProfileRequiresPinnedMlDsa87Channel {
        /// Actual TLS profile form descriptor supplied.
        actual_form: TlsProfileDescriptorFormDescriptor,
    },
    /// `accepted_chain_namespaces` was empty.
    EmptyAcceptedChainNamespaces,
    /// `accepted_sponsorship_envelope_forms` was empty.
    EmptyAcceptedSponsorshipEnvelopeForms,
    /// Set of `form.caip2_namespace()` across `accepted_sponsorship_envelope_forms` disagreed with `accepted_chain_namespaces`.
    SponsorshipNamespaceSetMismatch,
    /// `accepted_chain_namespaces` included `ChainPq` while `accepted_quota_allowance_forms` was empty (`LC07`).
    MissingQuotaAllowanceFormsForChainPq,
    /// `accepted_chain_namespaces` excluded `ChainPq` while `accepted_quota_allowance_forms` was non-empty (`LC07`).
    UnexpectedQuotaAllowanceFormsWithoutChainPq,
    /// `accepted_actions` was empty.
    EmptyAcceptedActions,
    /// `accepted_actions` exceeded `MAX_QUOTA_ALLOWED_ACTIONS`.
    AcceptedActionCountExceedsMaximum {
        /// Actual number of actions supplied.
        actual_count: usize,
        /// Inclusive maximum sponsorable action count.
        max_count: usize,
    },
    /// `accepted_actions` contained an unsponsorable action such as `IntentActionKind::Lock` (`RO-02`).
    UnsponsorableActionRefused {
        /// Refused unsponsorable action kind.
        action_kind: IntentActionKind,
    },
    /// `supported_confirmation_tiers` was empty.
    EmptySupportedConfirmationTiers,
    /// `max_call_payload_bytes` fell outside `min_bytes..=max_bytes` (`XA-01`).
    CallPayloadBoundOutOfBounds {
        /// Actual call payload byte ceiling.
        actual_bytes: usize,
        /// Inclusive minimum call payload byte ceiling.
        min_bytes: usize,
        /// Inclusive maximum call payload byte ceiling.
        max_bytes: usize,
    },
    /// `max_response_body_bytes` fell outside `min_bytes..=max_bytes` (`XA-01`).
    ResponseBodyBoundOutOfBounds {
        /// Actual response body byte ceiling.
        actual_bytes: usize,
        /// Inclusive minimum response body byte ceiling.
        min_bytes: usize,
        /// Inclusive maximum response body byte ceiling.
        max_bytes: usize,
    },
    /// `max_per_intent_sponsor_units` fell outside `min_units..=max_units` (`LC-10`).
    PerIntentSponsorUnitsOutOfBounds {
        /// Actual per-intent sponsor units.
        actual_units: u64,
        /// Inclusive minimum sponsor units.
        min_units: u64,
        /// Inclusive maximum sponsor units.
        max_units: u64,
    },
    /// `max_per_identity_window_units` fell outside `min_units..=max_units` (`LC-10`).
    PerIdentityWindowUnitsOutOfBounds {
        /// Actual per-identity window units.
        actual_units: u64,
        /// Inclusive minimum quota allowance units.
        min_units: u64,
        /// Inclusive maximum quota allowance units.
        max_units: u64,
    },
    /// `max_global_window_units` fell outside `min_units..=max_units` (`LC-10`).
    GlobalWindowUnitsOutOfBounds {
        /// Actual global window units.
        actual_units: u64,
        /// Inclusive minimum quota allowance units.
        min_units: u64,
        /// Inclusive maximum quota allowance units.
        max_units: u64,
    },
    /// `max_per_intent_sponsor_units` exceeded `max_per_identity_window_units` (`LC-10`).
    PerIntentExceedsPerIdentityCeiling {
        /// Per-intent sponsor unit ceiling.
        per_intent_units: u64,
        /// Per-identity window unit ceiling.
        per_identity_units: u64,
    },
    /// `max_per_identity_window_units` exceeded `max_global_window_units` (`LC-10`).
    PerIdentityExceedsGlobalCeiling {
        /// Per-identity window unit ceiling.
        per_identity_units: u64,
        /// Global window unit ceiling.
        global_units: u64,
    },
    /// `quota_window_duration_seconds` fell outside `min_seconds..=max_seconds` (`LC07`).
    QuotaWindowDurationOutOfBounds {
        /// Actual quota window duration in seconds.
        actual_seconds: u64,
        /// Inclusive minimum duration in seconds.
        min_seconds: u64,
        /// Inclusive maximum duration in seconds.
        max_seconds: u64,
    },
    /// `max_intents_per_identity_per_window` fell outside `min_count..=max_count` (`LC-10`).
    IntentsPerIdentityWindowOutOfBounds {
        /// Actual per-identity intent count ceiling.
        actual_count: u32,
        /// Inclusive minimum per-identity intent count.
        min_count: u32,
        /// Inclusive maximum per-identity intent count.
        max_count: u32,
    },
    /// Checked `max_per_intent_sponsor_units * max_intents_per_identity_per_window` overflowed or exceeded `max_exposure_units` (`LC-10`).
    IdentityWindowExposureExceedsCeiling {
        /// Per-intent sponsor unit ceiling.
        per_intent_units: u64,
        /// Per-identity intent count ceiling.
        max_intents: u32,
        /// Maximum admitted worst-case per-identity window exposure.
        max_exposure_units: u64,
    },
    /// `request_deadline_millis` fell outside `min_millis..=max_millis` (`XA-01`, `XA-11`).
    RequestDeadlineOutOfBounds {
        /// Actual request deadline in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum deadline in milliseconds.
        min_millis: u64,
        /// Inclusive maximum deadline in milliseconds.
        max_millis: u64,
    },
    /// `max_retry_attempts` exceeded `max_attempts`.
    RetryAttemptsExceedsMaximum {
        /// Actual retry attempt count.
        actual_attempts: u8,
        /// Inclusive maximum retry attempt count.
        max_attempts: u8,
    },
    /// `initial_backoff_millis` or `max_backoff_millis` fell outside `min_millis..=max_millis`.
    BackoffMillisOutOfBounds {
        /// Actual backoff duration in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum backoff duration in milliseconds.
        min_millis: u64,
        /// Inclusive maximum backoff duration in milliseconds.
        max_millis: u64,
    },
    /// `initial_backoff_millis` exceeded `max_backoff_millis`.
    InitialBackoffExceedsMaxBackoff {
        /// Initial backoff duration in milliseconds.
        initial_millis: u64,
        /// Maximum backoff duration in milliseconds.
        max_millis: u64,
    },
    /// `max_backoff_millis` exceeded `request_deadline_millis`.
    MaxBackoffExceedsRequestDeadline {
        /// Maximum backoff duration in milliseconds.
        max_backoff_millis: u64,
        /// Request deadline in milliseconds.
        request_deadline_millis: u64,
    },
    /// `backoff_multiplier` fell outside `min_multiplier..=max_multiplier`.
    BackoffMultiplierOutOfBounds {
        /// Actual exponential backoff multiplier.
        actual_multiplier: u8,
        /// Inclusive minimum multiplier.
        min_multiplier: u8,
        /// Inclusive maximum multiplier.
        max_multiplier: u8,
    },
}
