//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, standalone function mocks, and persisted fuzz regression fixtures for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, MAX_INTENT_CALL_PAYLOAD_BYTES,
};
use protocol_products::key_commitment::{
    TlsProfileDescriptor, TlsProfileDescriptorConstructorParamsOverrides,
    TlsProfileDescriptorFormDescriptor, build_tls_profile_descriptor,
};
use submission_port::declaration::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor,
    is_action_sponsorable_on_free_path,
};

use super::interface::{
    DEFAULT_BACKOFF_MULTIPLIER, DEFAULT_INITIAL_BACKOFF_MILLIS, DEFAULT_MAX_BACKOFF_MILLIS,
    DEFAULT_MAX_GLOBAL_WINDOW_UNITS, DEFAULT_MAX_INTENTS_PER_IDENTITY_WINDOW,
    DEFAULT_MAX_PER_IDENTITY_WINDOW_UNITS, DEFAULT_MAX_PER_INTENT_SPONSOR_UNITS,
    DEFAULT_QUOTA_WINDOW_DURATION_SECONDS, DEFAULT_RELAYER_REQUEST_DEADLINE_MILLIS,
    DEFAULT_RELAYER_RESPONSE_BODY_BYTES, DEFAULT_RELAYER_RETRY_ATTEMPTS,
    MAX_RELAYER_SETTINGS_JSON_BYTES, RelayerEndpointUrl, RelayerEndpointUrlConstructorParams,
    RelayerLiabilityCeilings, RelayerLiabilityCeilingsConstructorParams, RelayerRetryBackoffPolicy,
    RelayerRetryBackoffPolicyConstructorParams, RelayerSettingsAdmissionDeps,
    RelayerSettingsAdmissionParams, RelayerSettingsAdmissionPayload,
    RelayerSettingsAdmissionReturn, RelayerSettingsRawBytesPayload, RelayerSettingsSchemaVersion,
    RelayerSubmissionSettings, RelayerSubmissionSettingsConstructorParams,
};

/// Default valid `https://` relayer endpoint URL used by builders.
pub(super) const DEFAULT_RELAYER_ENDPOINT_URL: &str =
    "https://relayer.chaintorrent.example/v1/submit";

/// Default valid `128`-char lowercase hex pinned pure `ML-DSA-87` key commitment used by JSON builders and fixtures.
pub(super) const DEFAULT_PINNED_COMMITMENT_HEX: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";

/// Optional field overrides for [`build_relayer_endpoint_url_constructor_params`] and [`build_relayer_endpoint_url`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RelayerEndpointUrlConstructorParamsOverrides {
    /// Optional replacement untrusted URL string.
    pub raw_url: Option<String>,
}

/// Builds valid [`RelayerEndpointUrlConstructorParams`].
pub fn build_relayer_endpoint_url_constructor_params(
    overrides: RelayerEndpointUrlConstructorParamsOverrides,
) -> RelayerEndpointUrlConstructorParams {
    RelayerEndpointUrlConstructorParams {
        raw_url: overrides
            .raw_url
            .unwrap_or_else(|| DEFAULT_RELAYER_ENDPOINT_URL.to_owned()),
    }
}

/// Builds a real [`RelayerEndpointUrl`] via [`RelayerEndpointUrl::try_new`].
pub fn build_relayer_endpoint_url(
    overrides: RelayerEndpointUrlConstructorParamsOverrides,
) -> RelayerEndpointUrl {
    RelayerEndpointUrl::try_new(build_relayer_endpoint_url_constructor_params(overrides))
        .expect("built RelayerEndpointUrlConstructorParams satisfy RelayerEndpointUrl invariants")
}

/// Optional field overrides for [`build_relayer_liability_ceilings_constructor_params`] and [`build_relayer_liability_ceilings`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RelayerLiabilityCeilingsConstructorParamsOverrides {
    /// Optional replacement per-intent sponsor unit ceiling.
    pub max_per_intent_sponsor_units: Option<u64>,
    /// Optional replacement per-identity window unit ceiling.
    pub max_per_identity_window_units: Option<u64>,
    /// Optional replacement global window unit ceiling.
    pub max_global_window_units: Option<u64>,
    /// Optional replacement quota window duration in seconds.
    pub quota_window_duration_seconds: Option<u64>,
    /// Optional replacement per-identity intent count ceiling.
    pub max_intents_per_identity_per_window: Option<u32>,
}

/// Builds valid [`RelayerLiabilityCeilingsConstructorParams`].
pub fn build_relayer_liability_ceilings_constructor_params(
    overrides: RelayerLiabilityCeilingsConstructorParamsOverrides,
) -> RelayerLiabilityCeilingsConstructorParams {
    RelayerLiabilityCeilingsConstructorParams {
        max_per_intent_sponsor_units: overrides
            .max_per_intent_sponsor_units
            .unwrap_or(DEFAULT_MAX_PER_INTENT_SPONSOR_UNITS),
        max_per_identity_window_units: overrides
            .max_per_identity_window_units
            .unwrap_or(DEFAULT_MAX_PER_IDENTITY_WINDOW_UNITS),
        max_global_window_units: overrides
            .max_global_window_units
            .unwrap_or(DEFAULT_MAX_GLOBAL_WINDOW_UNITS),
        quota_window_duration_seconds: overrides
            .quota_window_duration_seconds
            .unwrap_or(DEFAULT_QUOTA_WINDOW_DURATION_SECONDS),
        max_intents_per_identity_per_window: overrides
            .max_intents_per_identity_per_window
            .unwrap_or(DEFAULT_MAX_INTENTS_PER_IDENTITY_WINDOW),
    }
}

/// Builds a real [`RelayerLiabilityCeilings`] via [`RelayerLiabilityCeilings::try_new`].
pub fn build_relayer_liability_ceilings(
    overrides: RelayerLiabilityCeilingsConstructorParamsOverrides,
) -> RelayerLiabilityCeilings {
    RelayerLiabilityCeilings::try_new(build_relayer_liability_ceilings_constructor_params(
        overrides,
    ))
    .expect(
        "built RelayerLiabilityCeilingsConstructorParams satisfy RelayerLiabilityCeilings invariants",
    )
}

/// Optional field overrides for [`build_relayer_retry_backoff_policy_constructor_params`] and [`build_relayer_retry_backoff_policy`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RelayerRetryBackoffPolicyConstructorParamsOverrides {
    /// Optional replacement request deadline in milliseconds.
    pub request_deadline_millis: Option<u64>,
    /// Optional replacement maximum retry attempts.
    pub max_retry_attempts: Option<u8>,
    /// Optional replacement initial backoff in milliseconds.
    pub initial_backoff_millis: Option<u64>,
    /// Optional replacement maximum backoff in milliseconds.
    pub max_backoff_millis: Option<u64>,
    /// Optional replacement exponential backoff multiplier.
    pub backoff_multiplier: Option<u8>,
}

/// Builds valid [`RelayerRetryBackoffPolicyConstructorParams`].
pub fn build_relayer_retry_backoff_policy_constructor_params(
    overrides: RelayerRetryBackoffPolicyConstructorParamsOverrides,
) -> RelayerRetryBackoffPolicyConstructorParams {
    RelayerRetryBackoffPolicyConstructorParams {
        request_deadline_millis: overrides
            .request_deadline_millis
            .unwrap_or(DEFAULT_RELAYER_REQUEST_DEADLINE_MILLIS),
        max_retry_attempts: overrides
            .max_retry_attempts
            .unwrap_or(DEFAULT_RELAYER_RETRY_ATTEMPTS),
        initial_backoff_millis: overrides
            .initial_backoff_millis
            .unwrap_or(DEFAULT_INITIAL_BACKOFF_MILLIS),
        max_backoff_millis: overrides
            .max_backoff_millis
            .unwrap_or(DEFAULT_MAX_BACKOFF_MILLIS),
        backoff_multiplier: overrides
            .backoff_multiplier
            .unwrap_or(DEFAULT_BACKOFF_MULTIPLIER),
    }
}

/// Builds a real [`RelayerRetryBackoffPolicy`] via [`RelayerRetryBackoffPolicy::try_new`].
pub fn build_relayer_retry_backoff_policy(
    overrides: RelayerRetryBackoffPolicyConstructorParamsOverrides,
) -> RelayerRetryBackoffPolicy {
    RelayerRetryBackoffPolicy::try_new(build_relayer_retry_backoff_policy_constructor_params(
        overrides,
    ))
    .expect(
        "built RelayerRetryBackoffPolicyConstructorParams satisfy RelayerRetryBackoffPolicy invariants",
    )
}

/// Optional field overrides for [`build_relayer_submission_settings_constructor_params`] and [`build_relayer_submission_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayerSubmissionSettingsConstructorParamsOverrides {
    /// Optional replacement schema version.
    pub schema_version: Option<RelayerSettingsSchemaVersion>,
    /// Optional replacement endpoint URL.
    pub endpoint_url: Option<RelayerEndpointUrl>,
    /// Optional replacement TLS 1.3 profile descriptor.
    pub tls_profile: Option<TlsProfileDescriptor>,
    /// Optional replacement accepted chain namespaces.
    pub accepted_chain_namespaces: Option<BTreeSet<Caip2ChainNamespace>>,
    /// Optional replacement accepted sponsorship envelope forms.
    pub accepted_sponsorship_envelope_forms: Option<BTreeSet<SponsorshipEnvelopeFormDescriptor>>,
    /// Optional replacement accepted quota allowance forms.
    pub accepted_quota_allowance_forms: Option<BTreeSet<QuotaAllowanceFormDescriptor>>,
    /// Optional replacement accepted sponsorable actions.
    pub accepted_actions: Option<BTreeSet<IntentActionKind>>,
    /// Optional replacement supported confirmation tiers.
    pub supported_confirmation_tiers: Option<BTreeSet<SettlementTierIdentifier>>,
    /// Optional replacement liability ceilings.
    pub liability_ceilings: Option<RelayerLiabilityCeilings>,
    /// Optional replacement retry/backoff policy.
    pub retry_backoff: Option<RelayerRetryBackoffPolicy>,
    /// Optional replacement call payload byte ceiling.
    pub max_call_payload_bytes: Option<usize>,
    /// Optional replacement response body byte ceiling.
    pub max_response_body_bytes: Option<usize>,
}

/// Builds valid [`RelayerSubmissionSettingsConstructorParams`].
pub fn build_relayer_submission_settings_constructor_params(
    overrides: RelayerSubmissionSettingsConstructorParamsOverrides,
) -> RelayerSubmissionSettingsConstructorParams {
    let accepted_chain_namespaces = overrides.accepted_chain_namespaces.unwrap_or_else(|| {
        BTreeSet::from([Caip2ChainNamespace::Eip155, Caip2ChainNamespace::ChainPq])
    });
    let accepted_sponsorship_envelope_forms = overrides
        .accepted_sponsorship_envelope_forms
        .unwrap_or_else(|| {
            let mut forms = BTreeSet::new();
            if accepted_chain_namespaces.contains(&Caip2ChainNamespace::Eip155) {
                forms.insert(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster);
            }
            if accepted_chain_namespaces.contains(&Caip2ChainNamespace::ChainPq) {
                forms.insert(SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87);
            }
            forms
        });
    let accepted_quota_allowance_forms =
        overrides.accepted_quota_allowance_forms.unwrap_or_else(|| {
            if accepted_chain_namespaces.contains(&Caip2ChainNamespace::ChainPq) {
                BTreeSet::from(QuotaAllowanceFormDescriptor::ALL)
            } else {
                BTreeSet::new()
            }
        });
    let accepted_actions = overrides.accepted_actions.unwrap_or_else(|| {
        IntentActionKind::ALL
            .into_iter()
            .filter(|&action| is_action_sponsorable_on_free_path(action))
            .collect()
    });
    RelayerSubmissionSettingsConstructorParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(RelayerSettingsSchemaVersion::V1),
        endpoint_url: overrides.endpoint_url.unwrap_or_else(|| {
            build_relayer_endpoint_url(RelayerEndpointUrlConstructorParamsOverrides::default())
        }),
        tls_profile: overrides.tls_profile.unwrap_or_else(|| {
            build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides {
                form_descriptor: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
                view: None,
            })
        }),
        accepted_chain_namespaces,
        accepted_sponsorship_envelope_forms,
        accepted_quota_allowance_forms,
        accepted_actions,
        supported_confirmation_tiers: overrides
            .supported_confirmation_tiers
            .unwrap_or_else(|| BTreeSet::from(SettlementTierIdentifier::ALL)),
        liability_ceilings: overrides.liability_ceilings.unwrap_or_else(|| {
            build_relayer_liability_ceilings(
                RelayerLiabilityCeilingsConstructorParamsOverrides::default(),
            )
        }),
        retry_backoff: overrides.retry_backoff.unwrap_or_else(|| {
            build_relayer_retry_backoff_policy(
                RelayerRetryBackoffPolicyConstructorParamsOverrides::default(),
            )
        }),
        max_call_payload_bytes: overrides
            .max_call_payload_bytes
            .unwrap_or(MAX_INTENT_CALL_PAYLOAD_BYTES),
        max_response_body_bytes: overrides
            .max_response_body_bytes
            .unwrap_or(DEFAULT_RELAYER_RESPONSE_BODY_BYTES),
    }
}

/// Builds a real [`RelayerSubmissionSettings`] via [`RelayerSubmissionSettings::try_new`].
pub fn build_relayer_submission_settings(
    overrides: RelayerSubmissionSettingsConstructorParamsOverrides,
) -> RelayerSubmissionSettings {
    RelayerSubmissionSettings::try_new(build_relayer_submission_settings_constructor_params(
        overrides,
    ))
    .expect(
        "built RelayerSubmissionSettingsConstructorParams satisfy RelayerSubmissionSettings invariants",
    )
}

/// Optional field overrides for [`build_relayer_settings_admission_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayerSettingsAdmissionDepsOverrides {}

/// Builds [`RelayerSettingsAdmissionDeps`].
pub fn build_relayer_settings_admission_deps(
    _overrides: RelayerSettingsAdmissionDepsOverrides,
) -> RelayerSettingsAdmissionDeps {
    RelayerSettingsAdmissionDeps {}
}

/// Optional field overrides for [`build_relayer_settings_admission_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RelayerSettingsAdmissionParamsOverrides {
    /// Optional replacement maximum raw JSON document byte ceiling.
    pub max_document_bytes: Option<usize>,
}

/// Builds valid [`RelayerSettingsAdmissionParams`].
pub fn build_relayer_settings_admission_params(
    overrides: RelayerSettingsAdmissionParamsOverrides,
) -> RelayerSettingsAdmissionParams {
    RelayerSettingsAdmissionParams {
        max_document_bytes: overrides
            .max_document_bytes
            .unwrap_or(MAX_RELAYER_SETTINGS_JSON_BYTES),
    }
}

/// Optional field overrides for [`build_relayer_settings_admission_payload`] (zero overridable fields because `document` is handed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayerSettingsAdmissionPayloadOverrides {}

/// Builds [`RelayerSettingsAdmissionPayload`] over a handed JSON document borrow.
pub fn build_relayer_settings_admission_payload<'a>(
    document: &'a serde_json::Value,
    _overrides: RelayerSettingsAdmissionPayloadOverrides,
) -> RelayerSettingsAdmissionPayload<'a> {
    RelayerSettingsAdmissionPayload { document }
}

/// Optional field overrides for [`build_relayer_settings_raw_bytes_payload`] (zero overridable fields because `raw_json` is handed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayerSettingsRawBytesPayloadOverrides {}

/// Builds [`RelayerSettingsRawBytesPayload`] over a handed raw JSON byte slice borrow.
pub fn build_relayer_settings_raw_bytes_payload<'a>(
    raw_json: &'a [u8],
    _overrides: RelayerSettingsRawBytesPayloadOverrides,
) -> RelayerSettingsRawBytesPayload<'a> {
    RelayerSettingsRawBytesPayload { raw_json }
}

/// Standalone function mock matching [`super::interface::AdmitRelayerSubmissionSettingsFn`].
pub fn mock_admit_relayer_submission_settings(
    _deps: &RelayerSettingsAdmissionDeps,
    _params: RelayerSettingsAdmissionParams,
    _payload: RelayerSettingsAdmissionPayload<'_>,
) -> RelayerSettingsAdmissionReturn {
    Ok(build_relayer_submission_settings(
        RelayerSubmissionSettingsConstructorParamsOverrides::default(),
    ))
}

/// Standalone function mock matching [`super::interface::AdmitRelayerSubmissionSettingsBytesFn`].
pub fn mock_admit_relayer_submission_settings_bytes(
    _deps: &RelayerSettingsAdmissionDeps,
    _params: RelayerSettingsAdmissionParams,
    _payload: RelayerSettingsRawBytesPayload<'_>,
) -> RelayerSettingsAdmissionReturn {
    Ok(build_relayer_submission_settings(
        RelayerSubmissionSettingsConstructorParamsOverrides::default(),
    ))
}

/// Persisted reduced failing fuzz input replayed by unit tests and fuzz targets (`XA-01`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RelayerSettingsFuzzRegressionCase {
    /// Minimal malformed raw JSON settings input bytes that must be refused.
    pub raw_input: Vec<u8>,
}

/// Optional field overrides for [`build_relayer_settings_fuzz_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RelayerSettingsFuzzRegressionCaseOverrides {
    /// Optional replacement raw malformed input bytes.
    pub raw_input: Option<Vec<u8>>,
}

/// Builds a [`RelayerSettingsFuzzRegressionCase`].
pub fn build_relayer_settings_fuzz_regression_case(
    overrides: RelayerSettingsFuzzRegressionCaseOverrides,
) -> RelayerSettingsFuzzRegressionCase {
    RelayerSettingsFuzzRegressionCase {
        raw_input: overrides.raw_input.unwrap_or_else(|| b"{}".to_vec()),
    }
}

/// Returns persisted reduced fuzz regression inputs that must fail closed under `admit_relayer_submission_settings_bytes`.
pub fn relayer_settings_fuzz_regression_cases() -> Vec<RelayerSettingsFuzzRegressionCase> {
    vec![
        build_relayer_settings_fuzz_regression_case(RelayerSettingsFuzzRegressionCaseOverrides {
            raw_input: Some(Vec::new()),
        }),
        build_relayer_settings_fuzz_regression_case(RelayerSettingsFuzzRegressionCaseOverrides {
            raw_input: Some(b"[]".to_vec()),
        }),
        build_relayer_settings_fuzz_regression_case(RelayerSettingsFuzzRegressionCaseOverrides {
            raw_input: Some(b"{not-json".to_vec()),
        }),
        build_relayer_settings_fuzz_regression_case(RelayerSettingsFuzzRegressionCaseOverrides {
            raw_input: Some(
                format!(
                    r#"{{"schema_version":"v1","endpoint_url":"http://relayer.example/v1","pinned_mldsa87_key_commitment_hex":"{DEFAULT_PINNED_COMMITMENT_HEX}"}}"#
                )
                .into_bytes(),
            ),
        }),
        build_relayer_settings_fuzz_regression_case(RelayerSettingsFuzzRegressionCaseOverrides {
            raw_input: Some(
                format!(
                    r#"{{"schema_version":"v1","endpoint_url":"https://user:pass@relayer.example/v1","pinned_mldsa87_key_commitment_hex":"{DEFAULT_PINNED_COMMITMENT_HEX}"}}"#
                )
                .into_bytes(),
            ),
        }),
        build_relayer_settings_fuzz_regression_case(RelayerSettingsFuzzRegressionCaseOverrides {
            raw_input: Some(
                format!(
                    r#"{{"schema_version":"v1","endpoint_url":"https://relayer.example/v1","pinned_mldsa87_key_commitment_hex":"{DEFAULT_PINNED_COMMITMENT_HEX}","zero_rtt_early_data_enabled":true}}"#
                )
                .into_bytes(),
            ),
        }),
        build_relayer_settings_fuzz_regression_case(RelayerSettingsFuzzRegressionCaseOverrides {
            raw_input: Some(
                format!(
                    r#"{{"schema_version":"v1","endpoint_url":"https://relayer.example/v1","pinned_mldsa87_key_commitment_hex":"{DEFAULT_PINNED_COMMITMENT_HEX}","accepted_actions":["grant","lock"]}}"#
                )
                .into_bytes(),
            ),
        }),
        build_relayer_settings_fuzz_regression_case(RelayerSettingsFuzzRegressionCaseOverrides {
            raw_input: Some(vec![b' '; MAX_RELAYER_SETTINGS_JSON_BYTES.saturating_add(1)]),
        }),
    ]
}
