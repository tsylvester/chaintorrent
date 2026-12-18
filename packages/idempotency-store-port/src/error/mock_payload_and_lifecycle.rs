//! Reusable `test-support` builders for deduplication projections, key-payload mismatch, record-not-found, and record-not-settled refusal contexts in [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, InputFingerprint,
    InputFingerprintConstructorParamsOverrides, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_input_fingerprint,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, build_keyed_digest,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    IdempotencyNamespace, IdempotencyRecordTableKind, InFlightStageLease, NamespacedRecordKey,
    ServiceDeduplicationForm, ServiceDeduplicationIdentity, StagePayloadMismatchWitness,
    build_idempotency_namespace, build_in_flight_stage_lease, build_namespaced_record_key,
    build_stage_payload_mismatch_witness,
};

use super::interface::{
    DeduplicationConflictProjection, DeduplicationDescriptorSummary, KeyPayloadMismatchContext,
    KeyPayloadMismatchContextConstructorParams, KeyPayloadMismatchFromWitnessParams,
    RecordNotFoundContext, RecordNotFoundContextConstructorParams, RecordNotFoundFromKeyParams,
    RecordNotSettledContext, RecordNotSettledContextConstructorParams,
    RecordNotSettledFromStageLeaseParams,
};
use super::mock_lease_and_receipt::align_table_and_stage_key;

pub(super) fn build_stage_only_key(
    key_override: Option<StageIdempotencyKey>,
) -> StageIdempotencyKey {
    key_override.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::StageExecution),
            ..Default::default()
        })
    })
}

/// Optional field overrides for [`build_deduplication_descriptor_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeduplicationDescriptorSummaryOverrides {
    /// Optional replacement [`ServiceDeduplicationForm`].
    pub deduplication_form: Option<ServiceDeduplicationForm>,
    /// Optional explicit `Option<ReplayKeyingModeIdentifier>`.
    pub replay_keying_mode: Option<Option<ReplayKeyingModeIdentifier>>,
    /// Optional explicit `Option<Caip2ChainNamespace>`.
    pub caip2_namespace: Option<Option<Caip2ChainNamespace>>,
    /// Optional explicit `Option<PrincipalIdFormDescriptor>`.
    pub principal_form: Option<Option<PrincipalIdFormDescriptor>>,
    /// Optional explicit `Option<DeploymentIdFormDescriptor>`.
    pub deployment_id_form: Option<Option<DeploymentIdFormDescriptor>>,
    /// Optional explicit `Option<SettlementTierIdentifier>`.
    pub minimum_settlement_tier: Option<Option<SettlementTierIdentifier>>,
    /// Optional explicit `Option<PqKeyCommitmentFormDescriptor>`.
    pub pq_commitment_form: Option<Option<PqKeyCommitmentFormDescriptor>>,
    /// Optional explicit `Option<SignatureSchemeId>`.
    pub rotation_signer_scheme: Option<Option<SignatureSchemeId>>,
    /// Optional explicit `Option<CommitmentSchemeId>`.
    pub commitment_scheme: Option<Option<CommitmentSchemeId>>,
}

/// Builds a valid [`DeduplicationDescriptorSummary`].
#[must_use]
pub fn build_deduplication_descriptor_summary(
    overrides: DeduplicationDescriptorSummaryOverrides,
) -> DeduplicationDescriptorSummary {
    DeduplicationDescriptorSummary {
        deduplication_form: overrides
            .deduplication_form
            .unwrap_or(ServiceDeduplicationForm::HostScopedLabel),
        replay_keying_mode: overrides.replay_keying_mode.unwrap_or(None),
        caip2_namespace: overrides.caip2_namespace.unwrap_or(None),
        principal_form: overrides.principal_form.unwrap_or(None),
        deployment_id_form: overrides.deployment_id_form.unwrap_or(None),
        minimum_settlement_tier: overrides.minimum_settlement_tier.unwrap_or(None),
        pq_commitment_form: overrides.pq_commitment_form.unwrap_or(None),
        rotation_signer_scheme: overrides.rotation_signer_scheme.unwrap_or(None),
        commitment_scheme: overrides.commitment_scheme.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_deduplication_conflict_projection`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeduplicationConflictProjectionOverrides {
    /// Optional explicit `Option<DeduplicationDescriptorSummary>` for `recorded`.
    pub recorded: Option<Option<DeduplicationDescriptorSummary>>,
    /// Optional explicit `Option<DeduplicationDescriptorSummary>` for `presented`.
    pub presented: Option<Option<DeduplicationDescriptorSummary>>,
}

/// Builds a valid [`DeduplicationConflictProjection`].
#[must_use]
pub fn build_deduplication_conflict_projection(
    overrides: DeduplicationConflictProjectionOverrides,
) -> DeduplicationConflictProjection {
    DeduplicationConflictProjection {
        recorded: overrides
            .recorded
            .unwrap_or_else(|| Some(build_deduplication_descriptor_summary(Default::default()))),
        presented: overrides.presented.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_key_payload_mismatch_from_witness_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyPayloadMismatchFromWitnessParamsOverrides {
    /// Optional replacement [`StagePayloadMismatchWitness`].
    pub witness: Option<StagePayloadMismatchWitness>,
}

/// Builds a valid [`KeyPayloadMismatchFromWitnessParams`].
#[must_use]
pub fn build_key_payload_mismatch_from_witness_params(
    overrides: KeyPayloadMismatchFromWitnessParamsOverrides,
) -> KeyPayloadMismatchFromWitnessParams {
    KeyPayloadMismatchFromWitnessParams {
        witness: overrides
            .witness
            .unwrap_or_else(|| build_stage_payload_mismatch_witness(Default::default())),
    }
}

/// Optional field overrides for [`build_key_payload_mismatch_context_constructor_params`] and [`build_key_payload_mismatch_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyPayloadMismatchContextConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement recorded [`InputFingerprint`].
    pub recorded_fingerprint: Option<InputFingerprint>,
    /// Optional replacement presented [`InputFingerprint`].
    pub presented_fingerprint: Option<InputFingerprint>,
    /// Optional explicit `Option<ServiceDeduplicationIdentity>` for `recorded_deduplication`.
    pub recorded_deduplication: Option<Option<ServiceDeduplicationIdentity>>,
    /// Optional explicit `Option<ServiceDeduplicationIdentity>` for `presented_deduplication`.
    pub presented_deduplication: Option<Option<ServiceDeduplicationIdentity>>,
}

/// Alias for [`KeyPayloadMismatchContextConstructorParamsOverrides`].
pub type KeyPayloadMismatchContextOverrides = KeyPayloadMismatchContextConstructorParamsOverrides;

fn build_distinct_fingerprint(existing: InputFingerprint) -> InputFingerprint {
    let candidate = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0xD4_u8; KEYED_DIGEST_BYTE_LENGTH]),
        })),
    });
    if candidate == existing {
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0xE5_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
        })
    } else {
        candidate
    }
}

/// Builds [`KeyPayloadMismatchContextConstructorParams`].
#[must_use]
pub fn build_key_payload_mismatch_context_constructor_params(
    overrides: KeyPayloadMismatchContextConstructorParamsOverrides,
) -> KeyPayloadMismatchContextConstructorParams {
    let recorded_fingerprint = overrides
        .recorded_fingerprint
        .unwrap_or_else(|| build_input_fingerprint(Default::default()));
    let presented_fingerprint = overrides
        .presented_fingerprint
        .unwrap_or_else(|| build_distinct_fingerprint(recorded_fingerprint));
    KeyPayloadMismatchContextConstructorParams {
        namespace: overrides
            .namespace
            .unwrap_or_else(|| build_idempotency_namespace(Default::default())),
        stage_key: build_stage_only_key(overrides.stage_key),
        recorded_fingerprint,
        presented_fingerprint,
        recorded_deduplication: overrides.recorded_deduplication.unwrap_or(None),
        presented_deduplication: overrides.presented_deduplication.unwrap_or(None),
    }
}

/// Builds a valid [`KeyPayloadMismatchContext`].
#[must_use]
pub fn build_key_payload_mismatch_context(
    overrides: KeyPayloadMismatchContextOverrides,
) -> KeyPayloadMismatchContext {
    let params = build_key_payload_mismatch_context_constructor_params(overrides);
    let stage_key = if IdempotencyRecordTableKind::StageLeasesAndOutcomes
        .admits_scope_kind(params.stage_key.scope_kind())
    {
        params.stage_key
    } else {
        build_stage_only_key(None)
    };
    let presented_fingerprint = if params.recorded_fingerprint == params.presented_fingerprint
        && params.recorded_deduplication == params.presented_deduplication
    {
        build_distinct_fingerprint(params.recorded_fingerprint)
    } else {
        params.presented_fingerprint
    };
    KeyPayloadMismatchContext {
        namespace: params.namespace,
        stage_key,
        recorded_fingerprint: params.recorded_fingerprint,
        presented_fingerprint,
        recorded_deduplication: params.recorded_deduplication,
        presented_deduplication: params.presented_deduplication,
    }
}

/// Optional field overrides for [`build_record_not_found_from_key_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecordNotFoundFromKeyParamsOverrides {
    /// Optional replacement [`NamespacedRecordKey`].
    pub record_key: Option<NamespacedRecordKey>,
}

/// Builds a valid [`RecordNotFoundFromKeyParams`].
#[must_use]
pub fn build_record_not_found_from_key_params(
    overrides: RecordNotFoundFromKeyParamsOverrides,
) -> RecordNotFoundFromKeyParams {
    RecordNotFoundFromKeyParams {
        record_key: overrides
            .record_key
            .unwrap_or_else(|| build_namespaced_record_key(Default::default())),
    }
}

/// Optional field overrides for [`build_record_not_found_context_constructor_params`] and [`build_record_not_found_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordNotFoundContextConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`IdempotencyRecordTableKind`].
    pub table_kind: Option<IdempotencyRecordTableKind>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
}

/// Alias for [`RecordNotFoundContextConstructorParamsOverrides`].
pub type RecordNotFoundContextOverrides = RecordNotFoundContextConstructorParamsOverrides;

/// Builds [`RecordNotFoundContextConstructorParams`].
#[must_use]
pub fn build_record_not_found_context_constructor_params(
    overrides: RecordNotFoundContextConstructorParamsOverrides,
) -> RecordNotFoundContextConstructorParams {
    let aligned = align_table_and_stage_key(overrides.table_kind, overrides.stage_key);
    RecordNotFoundContextConstructorParams {
        namespace: overrides
            .namespace
            .unwrap_or_else(|| build_idempotency_namespace(Default::default())),
        table_kind: aligned.table_kind,
        stage_key: aligned.stage_key,
    }
}

/// Builds a valid [`RecordNotFoundContext`].
#[must_use]
pub fn build_record_not_found_context(
    overrides: RecordNotFoundContextOverrides,
) -> RecordNotFoundContext {
    let params = build_record_not_found_context_constructor_params(overrides);
    let table_kind = if params
        .table_kind
        .admits_scope_kind(params.stage_key.scope_kind())
    {
        params.table_kind
    } else {
        IdempotencyRecordTableKind::for_scope_kind(params.stage_key.scope_kind())
    };
    RecordNotFoundContext {
        namespace: params.namespace,
        table_kind,
        stage_key: params.stage_key,
    }
}

/// Optional field overrides for [`build_record_not_settled_from_stage_lease_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordNotSettledFromStageLeaseParamsOverrides {
    /// Optional replacement [`InFlightStageLease`].
    pub lease: Option<InFlightStageLease>,
}

/// Builds a valid [`RecordNotSettledFromStageLeaseParams`].
#[must_use]
pub fn build_record_not_settled_from_stage_lease_params(
    overrides: RecordNotSettledFromStageLeaseParamsOverrides,
) -> RecordNotSettledFromStageLeaseParams {
    RecordNotSettledFromStageLeaseParams {
        lease: overrides
            .lease
            .unwrap_or_else(|| build_in_flight_stage_lease(Default::default())),
    }
}

/// Optional field overrides for [`build_record_not_settled_context_constructor_params`] and [`build_record_not_settled_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordNotSettledContextConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement current grant [`FencingToken`].
    pub current_grant: Option<FencingToken>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
}

/// Alias for [`RecordNotSettledContextConstructorParamsOverrides`].
pub type RecordNotSettledContextOverrides = RecordNotSettledContextConstructorParamsOverrides;

/// Builds [`RecordNotSettledContextConstructorParams`].
#[must_use]
pub fn build_record_not_settled_context_constructor_params(
    overrides: RecordNotSettledContextConstructorParamsOverrides,
) -> RecordNotSettledContextConstructorParams {
    let stage_key = build_stage_only_key(overrides.stage_key);
    let lease_expires_at_unix_millis = overrides
        .lease_expires_at_unix_millis
        .unwrap_or_else(|| stage_key.issued_at_unix_millis().saturating_add(5_000));
    RecordNotSettledContextConstructorParams {
        namespace: overrides
            .namespace
            .unwrap_or_else(|| build_idempotency_namespace(Default::default())),
        stage_key,
        current_grant: overrides.current_grant.unwrap_or(FencingToken::initial()),
        lease_expires_at_unix_millis,
    }
}

/// Builds a valid [`RecordNotSettledContext`].
#[must_use]
pub fn build_record_not_settled_context(
    overrides: RecordNotSettledContextOverrides,
) -> RecordNotSettledContext {
    let params = build_record_not_settled_context_constructor_params(overrides);
    let stage_key = if IdempotencyRecordTableKind::StageLeasesAndOutcomes
        .admits_scope_kind(params.stage_key.scope_kind())
    {
        params.stage_key
    } else {
        build_stage_only_key(None)
    };
    let min_expiry = stage_key.issued_at_unix_millis().saturating_add(1);
    RecordNotSettledContext {
        namespace: params.namespace,
        stage_key,
        current_grant: params.current_grant,
        lease_expires_at_unix_millis: params.lease_expires_at_unix_millis.max(min_expiry),
    }
}
