//! Unit tests proving `test-support` owned-object `Overrides` and `build_*` builders in [`super`].

use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingTokenConstructorParamsOverrides, InputFingerprintConstructorParamsOverrides,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    build_execution_stage_idempotency_key, build_fencing_token, build_input_fingerprint,
    build_observed_service_settlement,
};
use boundary_wrappers::secret_wrapper::{KeyedDigestOverrides, build_keyed_digest};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, IntentNonceConstructorParamsOverrides,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_intent_nonce,
    build_signed_intent_product,
};
use protocol_products::key_commitment::{
    TlsProfileDescriptorConstructorParamsOverrides, TlsProfileDescriptorFormDescriptor,
    build_tls_profile_descriptor,
};

use crate::declaration::{
    QuotaAllowanceConstructorParamsOverrides, SponsorshipEnvelopeConstructorParamsOverrides,
    SubmissionDeduplicationKeyConstructorParamsOverrides, SubmissionFinalityMode,
    SubmissionFundingMode, SubmissionIdentifier, SubmissionOperationKind,
    SubmissionPlanParametersConstructorParamsOverrides, build_quota_allowance,
    build_sponsorship_envelope, build_submission_deduplication_key,
    build_submission_plan_parameters,
};

use super::interface::SubmissionInvocationEnvelope;
use super::mock::{
    SubmissionAbsentStatusOverrides, SubmissionFreshInputOverrides,
    SubmissionKeyedRequestOverrides, SubmissionObservedRefusalOverrides,
    SubmissionPendingStatusOverrides, SubmissionPortParamsOverrides,
    SubmissionPortPayloadOverrides, build_submission_absent_status, build_submission_fresh_input,
    build_submission_keyed_request, build_submission_observed_refusal,
    build_submission_pending_status, build_submission_port_params, build_submission_port_payload,
};

/// Covers: LC-13, LC07, RO-01, RO-02, XA-11, X33
/// Contract: all seven `test-support` builders construct valid mutually consistent defaults under `Default::default()` and apply every field override including `Some(None)` clearing and `Some(Some(...))` replacement.
/// Arrange: distinct replacement values for every field across all seven owned structs in `submission-port/port`.
/// Act: invoke each `build_*` function once with `Default::default()` and once with every field overridden.
/// Assert: default instances carry mutually aligned `SelfFunded` `Base` values and nonzero observation timestamps, and overridden instances reflect every supplied override exactly.
#[test]
fn test_support_builders_produce_valid_defaults_and_apply_all_field_overrides() {
    // Arrange
    let custom_plan =
        build_submission_plan_parameters(SubmissionPlanParametersConstructorParamsOverrides {
            operation_kind: Some(SubmissionOperationKind::FinalizeProvisional),
            finality_mode: Some(SubmissionFinalityMode::Compensable),
            ..Default::default()
        });
    let custom_tls = build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides {
        form_descriptor: Some(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint),
        view: None,
    });
    let custom_sponsorship =
        build_sponsorship_envelope(SponsorshipEnvelopeConstructorParamsOverrides::default());
    let custom_quota = build_quota_allowance(QuotaAllowanceConstructorParamsOverrides::default());
    let custom_dedup =
        build_submission_deduplication_key(SubmissionDeduplicationKeyConstructorParamsOverrides {
            action_kind: Some(IntentActionKind::RequestGrants),
            intent_nonce: Some(build_intent_nonce(IntentNonceConstructorParamsOverrides {
                counter: Some(42),
                ..Default::default()
            })),
            ..Default::default()
        });
    let custom_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            ..Default::default()
        },
    );
    let custom_token =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(9) });
    let custom_fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0x5A_u8; 64]),
        })),
    });
    let custom_timestamp = NonZeroU64::MIN.saturating_add(1_800_000_000_000);
    let custom_observation =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
            ..Default::default()
        });

    // Act
    let default_params = build_submission_port_params(SubmissionPortParamsOverrides::default());
    let custom_params = build_submission_port_params(SubmissionPortParamsOverrides {
        plan_params: Some(custom_plan.clone()),
    });
    let default_fresh = build_submission_fresh_input(SubmissionFreshInputOverrides::default());
    let custom_fresh = build_submission_fresh_input(SubmissionFreshInputOverrides {
        signed_intent: Some(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                view: None,
            },
        )),
        tls_profile: Some(custom_tls.clone()),
        sponsorship_envelope: Some(Some(custom_sponsorship.clone())),
        quota_allowance: Some(Some(custom_quota.clone())),
    });
    let cleared_fresh = build_submission_fresh_input(SubmissionFreshInputOverrides {
        sponsorship_envelope: Some(None),
        quota_allowance: Some(None),
        ..Default::default()
    });
    let default_keyed = build_submission_keyed_request(SubmissionKeyedRequestOverrides::default());
    let custom_keyed = build_submission_keyed_request(SubmissionKeyedRequestOverrides {
        deduplication_key: Some(custom_dedup.clone()),
        tls_profile: Some(custom_tls.clone()),
    });
    let default_payload = build_submission_port_payload(SubmissionPortPayloadOverrides::default());
    let custom_payload = build_submission_port_payload(SubmissionPortPayloadOverrides {
        idempotency_key: Some(custom_key),
        fencing_token: Some(Some(custom_token)),
        input_fingerprint: Some(Some(custom_fp)),
        envelope: Some(SubmissionInvocationEnvelope::ResumeByKey(
            custom_keyed.clone(),
        )),
    });
    let cleared_payload = build_submission_port_payload(SubmissionPortPayloadOverrides {
        fencing_token: Some(None),
        input_fingerprint: Some(None),
        ..Default::default()
    });
    let default_pending =
        build_submission_pending_status(SubmissionPendingStatusOverrides::default());
    let custom_pending = build_submission_pending_status(SubmissionPendingStatusOverrides {
        identifier: Some(SubmissionIdentifier::Paymaster),
        deduplication_key: Some(custom_dedup.clone()),
        observed_tier: Some(Some(SettlementTierIdentifier::Soft)),
        observed_at_unix_millis: Some(custom_timestamp),
    });
    let cleared_pending = build_submission_pending_status(SubmissionPendingStatusOverrides {
        observed_tier: Some(None),
        ..Default::default()
    });
    let default_absent = build_submission_absent_status(SubmissionAbsentStatusOverrides::default());
    let custom_absent = build_submission_absent_status(SubmissionAbsentStatusOverrides {
        identifier: Some(SubmissionIdentifier::Relayer),
        deduplication_key: Some(custom_dedup.clone()),
        observed_at_unix_millis: Some(custom_timestamp),
    });
    let default_refusal =
        build_submission_observed_refusal(SubmissionObservedRefusalOverrides::default());
    let custom_refusal = build_submission_observed_refusal(SubmissionObservedRefusalOverrides {
        identifier: Some(SubmissionIdentifier::Relayer),
        deduplication_key: Some(custom_dedup.clone()),
        observation: Some(custom_observation.clone()),
    });

    // Assert
    assert_eq!(
        default_params.plan_params.funding_mode(),
        SubmissionFundingMode::SelfFunded
    );
    assert_eq!(
        default_params.plan_params.target_chain_id().namespace(),
        Caip2ChainNamespace::Eip155
    );
    assert_eq!(
        default_params.plan_params.target_chain_id().chain_id(),
        8_453
    );
    assert_eq!(custom_params.plan_params, custom_plan);
    assert_eq!(
        default_fresh.signed_intent.form_descriptor(),
        default_params.plan_params.signed_intent_form()
    );
    assert_eq!(
        default_fresh.tls_profile.form_descriptor(),
        default_params.plan_params.tls_profile_form()
    );
    assert_eq!(default_fresh.sponsorship_envelope, None);
    assert_eq!(default_fresh.quota_allowance, None);
    assert_eq!(
        custom_fresh.signed_intent.form_descriptor(),
        SignedIntentFormDescriptor::PqNativeMlDsa87
    );
    assert_eq!(custom_fresh.tls_profile, custom_tls);
    assert_eq!(custom_fresh.sponsorship_envelope, Some(custom_sponsorship));
    assert_eq!(custom_fresh.quota_allowance, Some(custom_quota));
    assert_eq!(cleared_fresh.sponsorship_envelope, None);
    assert_eq!(cleared_fresh.quota_allowance, None);
    assert_eq!(
        default_keyed.tls_profile.form_descriptor(),
        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel
    );
    assert_eq!(custom_keyed.deduplication_key, custom_dedup);
    assert_eq!(custom_keyed.tls_profile, custom_tls);
    assert!(default_payload.fencing_token.is_some());
    assert!(default_payload.input_fingerprint.is_some());
    assert_eq!(custom_payload.idempotency_key, custom_key);
    assert_eq!(custom_payload.fencing_token, Some(custom_token));
    assert_eq!(custom_payload.input_fingerprint, Some(custom_fp));
    assert_eq!(
        custom_payload.envelope,
        SubmissionInvocationEnvelope::ResumeByKey(custom_keyed)
    );
    assert_eq!(cleared_payload.fencing_token, None);
    assert_eq!(cleared_payload.input_fingerprint, None);
    assert_eq!(default_pending.identifier, SubmissionIdentifier::SelfFunded);
    assert_eq!(
        default_pending.observed_tier,
        Some(SettlementTierIdentifier::Included)
    );
    assert_eq!(
        default_pending.observed_at_unix_millis.get(),
        1_700_000_010_000
    );
    assert_eq!(custom_pending.identifier, SubmissionIdentifier::Paymaster);
    assert_eq!(custom_pending.deduplication_key, custom_dedup);
    assert_eq!(
        custom_pending.observed_tier,
        Some(SettlementTierIdentifier::Soft)
    );
    assert_eq!(custom_pending.observed_at_unix_millis, custom_timestamp);
    assert_eq!(cleared_pending.observed_tier, None);
    assert_eq!(default_absent.identifier, SubmissionIdentifier::SelfFunded);
    assert_eq!(
        default_absent.observed_at_unix_millis.get(),
        1_700_000_010_000
    );
    assert_eq!(custom_absent.identifier, SubmissionIdentifier::Relayer);
    assert_eq!(custom_absent.deduplication_key, custom_dedup);
    assert_eq!(custom_absent.observed_at_unix_millis, custom_timestamp);
    assert_eq!(default_refusal.identifier, SubmissionIdentifier::SelfFunded);
    assert_eq!(custom_refusal.identifier, SubmissionIdentifier::Relayer);
    assert_eq!(custom_refusal.deduplication_key, custom_dedup);
    assert_eq!(custom_refusal.observation, custom_observation);
} // test_support_builders_produce_valid_defaults_and_apply_all_field_overrides
