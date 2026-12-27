//! Owned-object `test-support` builders, standalone function mocks, and fuzz-regression fixtures for [`super`].

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, IntentActionKind, SignedIntentFormDescriptor,
    ValidatedCaip2ChainIdParams,
};
use protocol_products::key_commitment::{
    TlsProfileDescriptor, TlsProfileDescriptorConstructorParamsOverrides,
    build_tls_profile_descriptor,
};
use submission_port::declaration::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor,
    is_action_sponsorable_on_free_path,
};

use super::interface::{
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_HTTPS_PORT, DEFAULT_INITIAL_BACKOFF_MILLIS,
    DEFAULT_LIABILITY_WINDOW_SECONDS, DEFAULT_MAX_BACKOFF_MILLIS, DEFAULT_MAX_CALL_PAYLOAD_BYTES,
    DEFAULT_MAX_GLOBAL_SPONSOR_UNITS_PER_WINDOW, DEFAULT_MAX_RETRY_ATTEMPTS,
    DEFAULT_MAX_SPONSOR_UNITS_PER_IDENTITY_WINDOW, DEFAULT_MAX_SPONSOR_UNITS_PER_INTENT,
    DEFAULT_MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW, DEFAULT_MAX_WIRE_RESPONSE_BYTES,
    PaymasterEndpointUrl, PaymasterEndpointUrlConstructorParams, PaymasterLiabilityBounds,
    PaymasterLiabilityBoundsConstructorParams, PaymasterRetryBackoffPolicy,
    PaymasterRetryBackoffPolicyConstructorParams, PaymasterSettingsAdmissionReturn,
    PaymasterSettingsFuzzRegressionCase, PaymasterSettingsSchemaVersion,
    PaymasterSubmissionSettings, PaymasterSubmissionSettingsConstructorParams,
};

/// Field overrides for [`build_paymaster_endpoint_url_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymasterEndpointUrlConstructorParamsOverrides {
    /// Override for `raw_url`.
    pub raw_url: Option<String>,
}

/// Builds a valid default [`PaymasterEndpointUrlConstructorParams`] with optional overrides.
pub fn build_paymaster_endpoint_url_constructor_params(
    overrides: PaymasterEndpointUrlConstructorParamsOverrides,
) -> PaymasterEndpointUrlConstructorParams {
    PaymasterEndpointUrlConstructorParams {
        raw_url: overrides
            .raw_url
            .unwrap_or_else(|| "https://paymaster.example.invalid/v1/rpc".to_owned()),
    }
}

/// Field overrides for [`build_paymaster_endpoint_url`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymasterEndpointUrlOverrides {
    /// Override for the raw URL passed to [`PaymasterEndpointUrl::try_new`].
    pub raw_url: Option<String>,
}

/// Builds a valid [`PaymasterEndpointUrl`] with optional overrides.
pub fn build_paymaster_endpoint_url(
    overrides: PaymasterEndpointUrlOverrides,
) -> PaymasterEndpointUrl {
    let params = build_paymaster_endpoint_url_constructor_params(
        PaymasterEndpointUrlConstructorParamsOverrides {
            raw_url: overrides.raw_url,
        },
    );
    match PaymasterEndpointUrl::try_new(params) {
        Ok(url) => url,
        Err(_) => PaymasterEndpointUrl {
            normalized_url: "https://paymaster.example.invalid/v1/rpc".to_owned(),
            host: "paymaster.example.invalid".to_owned(),
            port: DEFAULT_HTTPS_PORT,
            path: "/v1/rpc".to_owned(),
        },
    }
}

/// Field overrides for [`build_paymaster_liability_bounds_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PaymasterLiabilityBoundsConstructorParamsOverrides {
    /// Override for `max_sponsor_units_per_intent`.
    pub max_sponsor_units_per_intent: Option<u64>,
    /// Override for `max_sponsor_units_per_identity_window`.
    pub max_sponsor_units_per_identity_window: Option<u64>,
    /// Override for `max_global_sponsor_units_per_window`.
    pub max_global_sponsor_units_per_window: Option<u64>,
    /// Override for `liability_window_seconds`.
    pub liability_window_seconds: Option<u64>,
    /// Override for `max_sponsored_intents_per_identity_window`.
    pub max_sponsored_intents_per_identity_window: Option<u32>,
}

/// Builds a valid default [`PaymasterLiabilityBoundsConstructorParams`] with optional overrides.
pub fn build_paymaster_liability_bounds_constructor_params(
    overrides: PaymasterLiabilityBoundsConstructorParamsOverrides,
) -> PaymasterLiabilityBoundsConstructorParams {
    PaymasterLiabilityBoundsConstructorParams {
        max_sponsor_units_per_intent: overrides
            .max_sponsor_units_per_intent
            .unwrap_or(DEFAULT_MAX_SPONSOR_UNITS_PER_INTENT),
        max_sponsor_units_per_identity_window: overrides
            .max_sponsor_units_per_identity_window
            .unwrap_or(DEFAULT_MAX_SPONSOR_UNITS_PER_IDENTITY_WINDOW),
        max_global_sponsor_units_per_window: overrides
            .max_global_sponsor_units_per_window
            .unwrap_or(DEFAULT_MAX_GLOBAL_SPONSOR_UNITS_PER_WINDOW),
        liability_window_seconds: overrides
            .liability_window_seconds
            .unwrap_or(DEFAULT_LIABILITY_WINDOW_SECONDS),
        max_sponsored_intents_per_identity_window: overrides
            .max_sponsored_intents_per_identity_window
            .unwrap_or(DEFAULT_MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW),
    }
}

/// Field overrides for [`build_paymaster_liability_bounds`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PaymasterLiabilityBoundsOverrides {
    /// Override for `max_sponsor_units_per_intent`.
    pub max_sponsor_units_per_intent: Option<u64>,
    /// Override for `max_sponsor_units_per_identity_window`.
    pub max_sponsor_units_per_identity_window: Option<u64>,
    /// Override for `max_global_sponsor_units_per_window`.
    pub max_global_sponsor_units_per_window: Option<u64>,
    /// Override for `liability_window_seconds`.
    pub liability_window_seconds: Option<u64>,
    /// Override for `max_sponsored_intents_per_identity_window`.
    pub max_sponsored_intents_per_identity_window: Option<u32>,
}

/// Builds a valid [`PaymasterLiabilityBounds`] with optional overrides.
pub fn build_paymaster_liability_bounds(
    overrides: PaymasterLiabilityBoundsOverrides,
) -> PaymasterLiabilityBounds {
    let params = build_paymaster_liability_bounds_constructor_params(
        PaymasterLiabilityBoundsConstructorParamsOverrides {
            max_sponsor_units_per_intent: overrides.max_sponsor_units_per_intent,
            max_sponsor_units_per_identity_window: overrides.max_sponsor_units_per_identity_window,
            max_global_sponsor_units_per_window: overrides.max_global_sponsor_units_per_window,
            liability_window_seconds: overrides.liability_window_seconds,
            max_sponsored_intents_per_identity_window: overrides
                .max_sponsored_intents_per_identity_window,
        },
    );
    match PaymasterLiabilityBounds::try_new(params) {
        Ok(bounds) => bounds,
        Err(_) => PaymasterLiabilityBounds {
            max_sponsor_units_per_intent: DEFAULT_MAX_SPONSOR_UNITS_PER_INTENT,
            max_sponsor_units_per_identity_window: DEFAULT_MAX_SPONSOR_UNITS_PER_IDENTITY_WINDOW,
            max_global_sponsor_units_per_window: DEFAULT_MAX_GLOBAL_SPONSOR_UNITS_PER_WINDOW,
            liability_window_seconds: DEFAULT_LIABILITY_WINDOW_SECONDS,
            max_sponsored_intents_per_identity_window:
                DEFAULT_MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW,
            max_nominal_identity_exposure_units: u64::from(
                DEFAULT_MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW,
            )
            .saturating_mul(DEFAULT_MAX_SPONSOR_UNITS_PER_INTENT),
        },
    }
}

/// Field overrides for [`build_paymaster_retry_backoff_policy_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PaymasterRetryBackoffPolicyConstructorParamsOverrides {
    /// Override for `call_deadline_millis`.
    pub call_deadline_millis: Option<u64>,
    /// Override for `max_retry_attempts`.
    pub max_retry_attempts: Option<u8>,
    /// Override for `initial_backoff_millis`.
    pub initial_backoff_millis: Option<u64>,
    /// Override for `max_backoff_millis`.
    pub max_backoff_millis: Option<u64>,
}

/// Builds a valid default [`PaymasterRetryBackoffPolicyConstructorParams`] with optional overrides.
pub fn build_paymaster_retry_backoff_policy_constructor_params(
    overrides: PaymasterRetryBackoffPolicyConstructorParamsOverrides,
) -> PaymasterRetryBackoffPolicyConstructorParams {
    PaymasterRetryBackoffPolicyConstructorParams {
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS),
        max_retry_attempts: overrides
            .max_retry_attempts
            .unwrap_or(DEFAULT_MAX_RETRY_ATTEMPTS),
        initial_backoff_millis: overrides
            .initial_backoff_millis
            .unwrap_or(DEFAULT_INITIAL_BACKOFF_MILLIS),
        max_backoff_millis: overrides
            .max_backoff_millis
            .unwrap_or(DEFAULT_MAX_BACKOFF_MILLIS),
    }
}

/// Field overrides for [`build_paymaster_retry_backoff_policy`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PaymasterRetryBackoffPolicyOverrides {
    /// Override for `call_deadline_millis`.
    pub call_deadline_millis: Option<u64>,
    /// Override for `max_retry_attempts`.
    pub max_retry_attempts: Option<u8>,
    /// Override for `initial_backoff_millis`.
    pub initial_backoff_millis: Option<u64>,
    /// Override for `max_backoff_millis`.
    pub max_backoff_millis: Option<u64>,
}

/// Builds a valid [`PaymasterRetryBackoffPolicy`] with optional overrides.
pub fn build_paymaster_retry_backoff_policy(
    overrides: PaymasterRetryBackoffPolicyOverrides,
) -> PaymasterRetryBackoffPolicy {
    let params = build_paymaster_retry_backoff_policy_constructor_params(
        PaymasterRetryBackoffPolicyConstructorParamsOverrides {
            call_deadline_millis: overrides.call_deadline_millis,
            max_retry_attempts: overrides.max_retry_attempts,
            initial_backoff_millis: overrides.initial_backoff_millis,
            max_backoff_millis: overrides.max_backoff_millis,
        },
    );
    match PaymasterRetryBackoffPolicy::try_new(params) {
        Ok(policy) => policy,
        Err(_) => PaymasterRetryBackoffPolicy {
            call_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS,
            max_retry_attempts: DEFAULT_MAX_RETRY_ATTEMPTS,
            initial_backoff_millis: DEFAULT_INITIAL_BACKOFF_MILLIS,
            max_backoff_millis: DEFAULT_MAX_BACKOFF_MILLIS,
        },
    }
}

pub(super) fn default_base_chain_id() -> Caip2ChainId {
    Caip2ChainId::from_validated(ValidatedCaip2ChainIdParams {
        namespace: Caip2ChainNamespace::Eip155,
        chain_id: NonZeroU64::new(8_453).unwrap_or(NonZeroU64::MIN),
    })
}

pub(super) fn default_chain_pq_chain_id() -> Caip2ChainId {
    Caip2ChainId::from_validated(ValidatedCaip2ChainIdParams {
        namespace: Caip2ChainNamespace::ChainPq,
        chain_id: NonZeroU64::new(512_001).unwrap_or(NonZeroU64::MIN),
    })
}

pub(super) fn default_sponsorable_actions() -> BTreeSet<IntentActionKind> {
    IntentActionKind::ALL
        .into_iter()
        .filter(|&action| is_action_sponsorable_on_free_path(action))
        .collect()
}

/// Field overrides for [`build_paymaster_submission_settings_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymasterSubmissionSettingsConstructorParamsOverrides {
    /// Override for `schema_version`.
    pub schema_version: Option<PaymasterSettingsSchemaVersion>,
    /// Override for `endpoint_url`.
    pub endpoint_url: Option<PaymasterEndpointUrl>,
    /// Override for `tls_profile`.
    pub tls_profile: Option<TlsProfileDescriptor>,
    /// Override for `admitted_chain_ids`.
    pub admitted_chain_ids: Option<BTreeSet<Caip2ChainId>>,
    /// Override for `accepted_quota_allowance_forms`.
    pub accepted_quota_allowance_forms: Option<BTreeSet<QuotaAllowanceFormDescriptor>>,
    /// Override for `accepted_actions`.
    pub accepted_actions: Option<BTreeSet<IntentActionKind>>,
    /// Override for `max_call_payload_bytes`.
    pub max_call_payload_bytes: Option<usize>,
    /// Override for `max_wire_response_bytes`.
    pub max_wire_response_bytes: Option<usize>,
    /// Override for `liability_bounds`.
    pub liability_bounds: Option<PaymasterLiabilityBounds>,
    /// Override for `retry_backoff`.
    pub retry_backoff: Option<PaymasterRetryBackoffPolicy>,
}

/// Builds a valid default [`PaymasterSubmissionSettingsConstructorParams`] with optional overrides.
pub fn build_paymaster_submission_settings_constructor_params(
    overrides: PaymasterSubmissionSettingsConstructorParamsOverrides,
) -> PaymasterSubmissionSettingsConstructorParams {
    let admitted_chain_ids = overrides
        .admitted_chain_ids
        .unwrap_or_else(|| BTreeSet::from([default_base_chain_id(), default_chain_pq_chain_id()]));
    let has_chain_pq = admitted_chain_ids
        .iter()
        .any(|id| id.namespace() == Caip2ChainNamespace::ChainPq);
    let accepted_quota_allowance_forms =
        overrides.accepted_quota_allowance_forms.unwrap_or_else(|| {
            if has_chain_pq {
                QuotaAllowanceFormDescriptor::ALL.into_iter().collect()
            } else {
                BTreeSet::new()
            }
        });
    PaymasterSubmissionSettingsConstructorParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(PaymasterSettingsSchemaVersion::V1),
        endpoint_url: overrides.endpoint_url.unwrap_or_else(|| {
            build_paymaster_endpoint_url(PaymasterEndpointUrlOverrides::default())
        }),
        tls_profile: overrides.tls_profile.unwrap_or_else(|| {
            build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides::default())
        }),
        admitted_chain_ids,
        accepted_quota_allowance_forms,
        accepted_actions: overrides
            .accepted_actions
            .unwrap_or_else(default_sponsorable_actions),
        max_call_payload_bytes: overrides
            .max_call_payload_bytes
            .unwrap_or(DEFAULT_MAX_CALL_PAYLOAD_BYTES),
        max_wire_response_bytes: overrides
            .max_wire_response_bytes
            .unwrap_or(DEFAULT_MAX_WIRE_RESPONSE_BYTES),
        liability_bounds: overrides.liability_bounds.unwrap_or_else(|| {
            build_paymaster_liability_bounds(PaymasterLiabilityBoundsOverrides::default())
        }),
        retry_backoff: overrides.retry_backoff.unwrap_or_else(|| {
            build_paymaster_retry_backoff_policy(PaymasterRetryBackoffPolicyOverrides::default())
        }),
    }
}

/// Field overrides for [`build_paymaster_submission_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymasterSubmissionSettingsOverrides {
    /// Override for `schema_version`.
    pub schema_version: Option<PaymasterSettingsSchemaVersion>,
    /// Override for `endpoint_url`.
    pub endpoint_url: Option<PaymasterEndpointUrl>,
    /// Override for `tls_profile`.
    pub tls_profile: Option<TlsProfileDescriptor>,
    /// Override for `admitted_chain_ids`.
    pub admitted_chain_ids: Option<BTreeSet<Caip2ChainId>>,
    /// Override for `accepted_quota_allowance_forms`.
    pub accepted_quota_allowance_forms: Option<BTreeSet<QuotaAllowanceFormDescriptor>>,
    /// Override for `accepted_actions`.
    pub accepted_actions: Option<BTreeSet<IntentActionKind>>,
    /// Override for `max_call_payload_bytes`.
    pub max_call_payload_bytes: Option<usize>,
    /// Override for `max_wire_response_bytes`.
    pub max_wire_response_bytes: Option<usize>,
    /// Override for `liability_bounds`.
    pub liability_bounds: Option<PaymasterLiabilityBounds>,
    /// Override for `retry_backoff`.
    pub retry_backoff: Option<PaymasterRetryBackoffPolicy>,
}

/// Builds a valid [`PaymasterSubmissionSettings`] with optional overrides.
pub fn build_paymaster_submission_settings(
    overrides: PaymasterSubmissionSettingsOverrides,
) -> PaymasterSubmissionSettings {
    let params = build_paymaster_submission_settings_constructor_params(
        PaymasterSubmissionSettingsConstructorParamsOverrides {
            schema_version: overrides.schema_version,
            endpoint_url: overrides.endpoint_url,
            tls_profile: overrides.tls_profile,
            admitted_chain_ids: overrides.admitted_chain_ids,
            accepted_quota_allowance_forms: overrides.accepted_quota_allowance_forms,
            accepted_actions: overrides.accepted_actions,
            max_call_payload_bytes: overrides.max_call_payload_bytes,
            max_wire_response_bytes: overrides.max_wire_response_bytes,
            liability_bounds: overrides.liability_bounds,
            retry_backoff: overrides.retry_backoff,
        },
    );
    match PaymasterSubmissionSettings::try_new(params) {
        Ok(settings) => settings,
        Err(_) => PaymasterSubmissionSettings {
            schema_version: PaymasterSettingsSchemaVersion::V1,
            endpoint_url: build_paymaster_endpoint_url(PaymasterEndpointUrlOverrides::default()),
            tls_profile: build_tls_profile_descriptor(
                TlsProfileDescriptorConstructorParamsOverrides::default(),
            ),
            admitted_chain_ids: BTreeSet::from([
                default_base_chain_id(),
                default_chain_pq_chain_id(),
            ]),
            accepted_chain_namespaces: BTreeSet::from([
                Caip2ChainNamespace::Eip155,
                Caip2ChainNamespace::ChainPq,
            ]),
            accepted_signed_intent_forms: BTreeSet::from([
                SignedIntentFormDescriptor::EvmEip712,
                SignedIntentFormDescriptor::PqNativeMlDsa87,
            ]),
            accepted_sponsorship_envelope_forms: BTreeSet::from([
                SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87,
            ]),
            accepted_quota_allowance_forms: QuotaAllowanceFormDescriptor::ALL.into_iter().collect(),
            accepted_actions: default_sponsorable_actions(),
            max_call_payload_bytes: DEFAULT_MAX_CALL_PAYLOAD_BYTES,
            max_wire_response_bytes: DEFAULT_MAX_WIRE_RESPONSE_BYTES,
            liability_bounds: build_paymaster_liability_bounds(
                PaymasterLiabilityBoundsOverrides::default(),
            ),
            retry_backoff: build_paymaster_retry_backoff_policy(
                PaymasterRetryBackoffPolicyOverrides::default(),
            ),
        },
    }
}

/// Field overrides for [`build_paymaster_settings_fuzz_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymasterSettingsFuzzRegressionCaseOverrides {
    /// Override for `label`.
    pub label: Option<&'static str>,
    /// Override for `raw_input`.
    pub raw_input: Option<Vec<u8>>,
}

/// Builds a [`PaymasterSettingsFuzzRegressionCase`] with optional overrides.
pub fn build_paymaster_settings_fuzz_regression_case(
    overrides: PaymasterSettingsFuzzRegressionCaseOverrides,
) -> PaymasterSettingsFuzzRegressionCase {
    PaymasterSettingsFuzzRegressionCase {
        label: overrides.label.unwrap_or("empty_document"),
        raw_input: overrides.raw_input.unwrap_or_default(),
    }
}

/// Returns the persisted fuzz-regression fixtures replayed by unit tests against [`super::admit_paymaster_settings_from_bytes`].
pub fn paymaster_settings_fuzz_regression_cases() -> Vec<PaymasterSettingsFuzzRegressionCase> {
    vec![
        build_paymaster_settings_fuzz_regression_case(
            PaymasterSettingsFuzzRegressionCaseOverrides {
                label: Some("empty_bytes"),
                raw_input: Some(Vec::new()),
            },
        ),
        build_paymaster_settings_fuzz_regression_case(
            PaymasterSettingsFuzzRegressionCaseOverrides {
                label: Some("oversized_bytes"),
                raw_input: Some(vec![b' '; 16_385]),
            },
        ),
        build_paymaster_settings_fuzz_regression_case(
            PaymasterSettingsFuzzRegressionCaseOverrides {
                label: Some("invalid_utf8_json"),
                raw_input: Some(vec![0xFF_u8, 0xFE_u8, b'{']),
            },
        ),
        build_paymaster_settings_fuzz_regression_case(
            PaymasterSettingsFuzzRegressionCaseOverrides {
                label: Some("non_object_root_array"),
                raw_input: Some(b"[1,2,3]".to_vec()),
            },
        ),
        build_paymaster_settings_fuzz_regression_case(
            PaymasterSettingsFuzzRegressionCaseOverrides {
                label: Some("zero_rtt_true"),
                raw_input: Some(
                    br#"{"schema_version":"v1","endpoint_url":"https://pm.example.invalid","admitted_chain_ids":["eip155:8453"],"zero_rtt_early_data_enabled":true}"#.to_vec(),
                ),
            },
        ),
        build_paymaster_settings_fuzz_regression_case(
            PaymasterSettingsFuzzRegressionCaseOverrides {
                label: Some("lock_action_refused"),
                raw_input: Some(
                    br#"{"schema_version":"v1","endpoint_url":"https://pm.example.invalid","admitted_chain_ids":["eip155:8453"],"accepted_actions":["lock"]}"#.to_vec(),
                ),
            },
        ),
    ]
}

/// Standalone function mock matching [`super::AdmitPaymasterSettingsFromBytesFn`].
pub fn mock_admit_paymaster_settings_from_bytes(
    _raw_json: &[u8],
) -> PaymasterSettingsAdmissionReturn {
    Ok(build_paymaster_submission_settings(
        PaymasterSubmissionSettingsOverrides::default(),
    ))
}

/// Standalone function mock matching [`super::AdmitPaymasterSettingsFromValueFn`].
pub fn mock_admit_paymaster_settings_from_value(
    _document: &serde_json::Value,
) -> PaymasterSettingsAdmissionReturn {
    Ok(build_paymaster_submission_settings(
        PaymasterSubmissionSettingsOverrides::default(),
    ))
}
