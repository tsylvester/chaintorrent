//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`].

use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, FencingTokenConstructorParamsOverrides, InputFingerprint,
    InputFingerprintConstructorParamsOverrides, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_fencing_token, build_input_fingerprint, build_observed_service_settlement,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentProduct, build_signed_intent_product,
};
use protocol_products::key_commitment::{
    TlsProfileDescriptor, TlsProfileDescriptorConstructorParamsOverrides,
    build_tls_profile_descriptor,
};

use crate::declaration::{
    QuotaAllowance, SponsorshipEnvelope, SubmissionDeduplicationKey,
    SubmissionDeduplicationKeyConstructorParamsOverrides, SubmissionIdentifier,
    SubmissionPlanParameters, SubmissionPlanParametersConstructorParamsOverrides,
    build_submission_deduplication_key, build_submission_plan_parameters,
};

use super::interface::{
    SubmissionAbsentStatus, SubmissionFreshInput, SubmissionInvocationEnvelope,
    SubmissionKeyedRequest, SubmissionObservedRefusal, SubmissionPendingStatus,
    SubmissionPortParams, SubmissionPortPayload,
};

const DEFAULT_OBSERVED_AT_UNIX_MILLIS: NonZeroU64 =
    NonZeroU64::MIN.saturating_add(1_700_000_009_999);

/// Optional field overrides for [`build_submission_port_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionPortParamsOverrides {
    /// Optional replacement pre-validated [`SubmissionPlanParameters`].
    pub plan_params: Option<SubmissionPlanParameters>,
}

/// Builds valid [`SubmissionPortParams`] defaulting to `SelfFunded` `Base` `Terminal` `SubmitIntent`.
#[must_use]
pub fn build_submission_port_params(
    overrides: SubmissionPortParamsOverrides,
) -> SubmissionPortParams {
    SubmissionPortParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_submission_fresh_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SubmissionFreshInputOverrides {
    /// Optional replacement move-only [`SignedIntentProduct`].
    pub signed_intent: Option<SignedIntentProduct>,
    /// Optional replacement `XA-11` [`TlsProfileDescriptor`].
    pub tls_profile: Option<TlsProfileDescriptor>,
    /// Optional replacement [`SponsorshipEnvelope`] (`Some(None)` clears it).
    pub sponsorship_envelope: Option<Option<SponsorshipEnvelope>>,
    /// Optional replacement [`QuotaAllowance`] (`Some(None)` clears it).
    pub quota_allowance: Option<Option<QuotaAllowance>>,
}

/// Builds a valid move-only [`SubmissionFreshInput`] aligned with default `SelfFunded` `Base` `EvmEip712` plan parameters.
#[must_use]
pub fn build_submission_fresh_input(
    overrides: SubmissionFreshInputOverrides,
) -> SubmissionFreshInput {
    SubmissionFreshInput {
        signed_intent: overrides.signed_intent.unwrap_or_else(|| {
            build_signed_intent_product(SignedIntentConstructorParamsOverrides::default())
        }),
        tls_profile: overrides.tls_profile.unwrap_or_else(|| {
            build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides::default())
        }),
        sponsorship_envelope: overrides.sponsorship_envelope.unwrap_or(None),
        quota_allowance: overrides.quota_allowance.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_submission_keyed_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionKeyedRequestOverrides {
    /// Optional replacement explicit-`IntentNonce` [`SubmissionDeduplicationKey`].
    pub deduplication_key: Option<SubmissionDeduplicationKey>,
    /// Optional replacement `XA-11` [`TlsProfileDescriptor`].
    pub tls_profile: Option<TlsProfileDescriptor>,
}

/// Builds a valid [`SubmissionKeyedRequest`] aligned with default `Base` deduplication key and pinned `ML-DSA-87` TLS profile.
#[must_use]
pub fn build_submission_keyed_request(
    overrides: SubmissionKeyedRequestOverrides,
) -> SubmissionKeyedRequest {
    SubmissionKeyedRequest {
        deduplication_key: overrides.deduplication_key.unwrap_or_else(|| {
            build_submission_deduplication_key(
                SubmissionDeduplicationKeyConstructorParamsOverrides::default(),
            )
        }),
        tls_profile: overrides.tls_profile.unwrap_or_else(|| {
            build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_submission_port_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SubmissionPortPayloadOverrides {
    /// Optional replacement narrowed [`ExecutionStageIdempotencyKey`].
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement [`FencingToken`] (`Some(None)` clears it for unleased `QueryReceipt`).
    pub fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement secret-safe [`InputFingerprint`] (`Some(None)` clears it).
    pub input_fingerprint: Option<Option<InputFingerprint>>,
    /// Optional replacement [`SubmissionInvocationEnvelope`].
    pub envelope: Option<SubmissionInvocationEnvelope>,
}

/// Builds a valid move-only [`SubmissionPortPayload`] defaulting to a lease-fenced [`SubmissionInvocationEnvelope::Fresh`] submission.
#[must_use]
pub fn build_submission_port_payload(
    overrides: SubmissionPortPayloadOverrides,
) -> SubmissionPortPayload {
    SubmissionPortPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides::default(),
            ))
        }),
        input_fingerprint: overrides.input_fingerprint.unwrap_or_else(|| {
            Some(build_input_fingerprint(
                InputFingerprintConstructorParamsOverrides::default(),
            ))
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            SubmissionInvocationEnvelope::Fresh(build_submission_fresh_input(
                SubmissionFreshInputOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_submission_pending_status`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionPendingStatusOverrides {
    /// Optional replacement [`SubmissionIdentifier`].
    pub identifier: Option<SubmissionIdentifier>,
    /// Optional replacement explicit-`IntentNonce` [`SubmissionDeduplicationKey`].
    pub deduplication_key: Option<SubmissionDeduplicationKey>,
    /// Optional replacement observed confirmation tier (`Some(None)` clears it ahead of `Included`).
    pub observed_tier: Option<Option<SettlementTierIdentifier>>,
    /// Optional replacement strictly nonzero observation timestamp in Unix milliseconds.
    pub observed_at_unix_millis: Option<NonZeroU64>,
}

/// Builds a valid [`SubmissionPendingStatus`] defaulting to `SelfFunded` observed at `Included`.
#[must_use]
pub fn build_submission_pending_status(
    overrides: SubmissionPendingStatusOverrides,
) -> SubmissionPendingStatus {
    SubmissionPendingStatus {
        identifier: overrides
            .identifier
            .unwrap_or(SubmissionIdentifier::SelfFunded),
        deduplication_key: overrides.deduplication_key.unwrap_or_else(|| {
            build_submission_deduplication_key(
                SubmissionDeduplicationKeyConstructorParamsOverrides::default(),
            )
        }),
        observed_tier: overrides
            .observed_tier
            .unwrap_or(Some(SettlementTierIdentifier::Included)),
        observed_at_unix_millis: overrides
            .observed_at_unix_millis
            .unwrap_or(DEFAULT_OBSERVED_AT_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_submission_absent_status`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionAbsentStatusOverrides {
    /// Optional replacement [`SubmissionIdentifier`].
    pub identifier: Option<SubmissionIdentifier>,
    /// Optional replacement explicit-`IntentNonce` [`SubmissionDeduplicationKey`].
    pub deduplication_key: Option<SubmissionDeduplicationKey>,
    /// Optional replacement strictly nonzero observation timestamp in Unix milliseconds.
    pub observed_at_unix_millis: Option<NonZeroU64>,
}

/// Builds a valid [`SubmissionAbsentStatus`] defaulting to `SelfFunded`.
#[must_use]
pub fn build_submission_absent_status(
    overrides: SubmissionAbsentStatusOverrides,
) -> SubmissionAbsentStatus {
    SubmissionAbsentStatus {
        identifier: overrides
            .identifier
            .unwrap_or(SubmissionIdentifier::SelfFunded),
        deduplication_key: overrides.deduplication_key.unwrap_or_else(|| {
            build_submission_deduplication_key(
                SubmissionDeduplicationKeyConstructorParamsOverrides::default(),
            )
        }),
        observed_at_unix_millis: overrides
            .observed_at_unix_millis
            .unwrap_or(DEFAULT_OBSERVED_AT_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_submission_observed_refusal`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionObservedRefusalOverrides {
    /// Optional replacement [`SubmissionIdentifier`].
    pub identifier: Option<SubmissionIdentifier>,
    /// Optional replacement explicit-`IntentNonce` [`SubmissionDeduplicationKey`].
    pub deduplication_key: Option<SubmissionDeduplicationKey>,
    /// Optional replacement data-only [`ObservedServiceSettlement`].
    pub observation: Option<ObservedServiceSettlement>,
}

/// Builds a valid [`SubmissionObservedRefusal`] defaulting to `SelfFunded` with a data-only `NoEffectObserved` settlement observation.
#[must_use]
pub fn build_submission_observed_refusal(
    overrides: SubmissionObservedRefusalOverrides,
) -> SubmissionObservedRefusal {
    SubmissionObservedRefusal {
        identifier: overrides
            .identifier
            .unwrap_or(SubmissionIdentifier::SelfFunded),
        deduplication_key: overrides.deduplication_key.unwrap_or_else(|| {
            build_submission_deduplication_key(
                SubmissionDeduplicationKeyConstructorParamsOverrides::default(),
            )
        }),
        observation: overrides.observation.unwrap_or_else(|| {
            build_observed_service_settlement(
                ObservedServiceSettlementConstructorParamsOverrides::default(),
            )
        }),
    }
}
