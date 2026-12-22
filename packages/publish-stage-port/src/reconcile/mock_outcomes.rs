//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders for reconciled outcome structs in [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, FencingTokenConstructorParamsOverrides, InputFingerprint,
    InputFingerprintConstructorParamsOverrides, ObservedSettlementOutcome,
    ObservedSettlementOutcomeConstructorParamsOverrides, SettlementOutcomeKind,
    build_execution_stage_idempotency_key, build_fencing_token, build_input_fingerprint,
    build_observed_settlement_outcome,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitReceipt, SingleUseCommitReceiptOverrides, build_single_use_commit_receipt,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordOverrides, build_idempotency_outcome_record,
};
use idempotency_store_port::error::DeduplicationDescriptorSummary;
use idempotency_store_port::port::{
    SettledStageReplay, SettledStageReplayOverrides, StageOutcomeSettledResponse,
    StageOutcomeSettledResponseOverrides, build_settled_stage_replay,
    build_stage_outcome_settled_response,
};
use protocol_products::credential_forms::{
    ParameterSetFormDescriptor, ParameterSetProduct, ParameterSetProductConstructorParamsOverrides,
    build_parameter_set_product,
};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, build_deployment_id,
};

use crate::declaration::{
    PublishStageFinalityMode, PublishStageIdentifier, PublishStageOperationKind,
};
use crate::port::{
    DerivedPieceGroupKeyMaterial, DerivedPieceGroupKeyMaterialOverrides,
    PublishDeploymentOutputOverrides, PublishStageOutput, build_derived_piece_group_key_material,
    build_publish_deployment_output,
};

use super::interface::{
    PublishStageAlreadySettledReplay, PublishStageEscalationReason, PublishStageEscalationReport,
    PublishStageObservedOutputSettled, PublishStageObservedRefusalSettled,
    PublishStageReconciledOutputPayload, PublishStageReexecutedAndSettled,
    PublishStageReexecutionTrigger, ReconciledDerivePublisherKeysCustody,
};

struct ReclaimedAndPreviousTokens {
    reclaimed: FencingToken,
    previous: FencingToken,
}

fn default_reclaimed_and_previous_tokens(
    reclaimed_override: Option<FencingToken>,
    previous_override: Option<FencingToken>,
) -> ReclaimedAndPreviousTokens {
    let previous = previous_override.unwrap_or_else(|| {
        build_fencing_token(FencingTokenConstructorParamsOverrides {
            sequence: Some(1_u64),
        })
    });
    let reclaimed = reclaimed_override.unwrap_or_else(|| {
        build_fencing_token(FencingTokenConstructorParamsOverrides {
            sequence: Some(previous.sequence().saturating_add(1_u64)),
        })
    });
    ReclaimedAndPreviousTokens {
        reclaimed,
        previous,
    }
}

/// Optional field overrides for [`build_reconciled_derive_publisher_keys_custody`].
#[derive(Default)]
pub struct ReconciledDerivePublisherKeysCustodyOverrides {
    /// Optional replacement allocated [`DeploymentId`].
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement single-use deployment allocation [`SingleUseCommitReceipt`].
    pub deployment_allocation_receipt: Option<SingleUseCommitReceipt>,
    /// Optional replacement derived [`ParameterSetProduct`].
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement ordered per-group derived key material list.
    pub derived_group_keys: Option<Vec<DerivedPieceGroupKeyMaterial>>,
}

/// Builds a valid move-only [`ReconciledDerivePublisherKeysCustody`] coherent on `C12MpCat5Asset`.
#[must_use]
pub fn build_reconciled_derive_publisher_keys_custody(
    overrides: ReconciledDerivePublisherKeysCustodyOverrides,
) -> ReconciledDerivePublisherKeysCustody {
    ReconciledDerivePublisherKeysCustody {
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        deployment_allocation_receipt: overrides.deployment_allocation_receipt.unwrap_or_else(
            || build_single_use_commit_receipt(SingleUseCommitReceiptOverrides::default()),
        ),
        parameter_set: overrides.parameter_set.unwrap_or_else(|| {
            build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
                form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
                view: None,
            })
        }),
        derived_group_keys: overrides.derived_group_keys.unwrap_or_else(|| {
            vec![build_derived_piece_group_key_material(
                DerivedPieceGroupKeyMaterialOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_publish_stage_already_settled_replay`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublishStageAlreadySettledReplayOverrides {
    /// Optional replacement narrowed [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement [`SettledStageReplay`].
    pub settled_replay: Option<SettledStageReplay>,
}

/// Builds a valid [`PublishStageAlreadySettledReplay`] aligning `settled_replay`'s record key with `stage_key`.
#[must_use]
pub fn build_publish_stage_already_settled_replay(
    overrides: PublishStageAlreadySettledReplayOverrides,
) -> PublishStageAlreadySettledReplay {
    let stage_key = overrides.stage_key.unwrap_or_else(|| {
        build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
        )
    });
    let settled_replay = overrides.settled_replay.unwrap_or_else(|| {
        let outcome_record = build_idempotency_outcome_record(IdempotencyOutcomeRecordOverrides {
            stage_key: Some(stage_key.into_stage_idempotency_key()),
            ..Default::default()
        });
        build_settled_stage_replay(SettledStageReplayOverrides {
            outcome_record: Some(outcome_record),
            ..Default::default()
        })
    });
    PublishStageAlreadySettledReplay {
        stage_key,
        settled_replay,
    }
}

/// Optional field overrides for [`build_publish_stage_observed_output_settled`].
#[derive(Default)]
pub struct PublishStageObservedOutputSettledOverrides {
    /// Optional replacement narrowed [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement reclaimed authoritative [`FencingToken`].
    pub reclaimed_fencing_token: Option<FencingToken>,
    /// Optional replacement prior lapsed [`FencingToken`].
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement reconciled output payload.
    pub settled_output: Option<PublishStageReconciledOutputPayload>,
    /// Optional replacement store settlement response.
    pub settled_response: Option<StageOutcomeSettledResponse>,
}

/// Builds a valid move-only [`PublishStageObservedOutputSettled`] defaulting to `Complete(PublishDeployment)`.
#[must_use]
pub fn build_publish_stage_observed_output_settled(
    overrides: PublishStageObservedOutputSettledOverrides,
) -> PublishStageObservedOutputSettled {
    let stage_key = overrides.stage_key.unwrap_or_else(|| {
        build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
        )
    });
    let ReclaimedAndPreviousTokens {
        reclaimed: reclaimed_fencing_token,
        previous: previous_lapsed_token,
    } = default_reclaimed_and_previous_tokens(
        overrides.reclaimed_fencing_token,
        overrides.previous_lapsed_token,
    );
    let settled_output = overrides.settled_output.unwrap_or_else(|| {
        PublishStageReconciledOutputPayload::Complete(Box::new(
            PublishStageOutput::PublishDeployment(Box::new(build_publish_deployment_output(
                PublishDeploymentOutputOverrides::default(),
            ))),
        ))
    });
    let settled_response = overrides.settled_response.unwrap_or_else(|| {
        build_stage_outcome_settled_response(StageOutcomeSettledResponseOverrides {
            stage_key: Some(stage_key.into_stage_idempotency_key()),
            settled_fencing_token: Some(reclaimed_fencing_token),
            outcome_kind: Some(SettlementOutcomeKind::OutputProducts),
            ..Default::default()
        })
    });
    PublishStageObservedOutputSettled {
        stage_key,
        reclaimed_fencing_token,
        previous_lapsed_token,
        settled_output,
        settled_response,
    }
}

/// Optional field overrides for [`build_publish_stage_observed_refusal_settled`].
#[derive(Default)]
pub struct PublishStageObservedRefusalSettledOverrides {
    /// Optional replacement narrowed [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement reclaimed authoritative [`FencingToken`].
    pub reclaimed_fencing_token: Option<FencingToken>,
    /// Optional replacement prior lapsed [`FencingToken`].
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement data-only [`ObservedSettlementOutcome`].
    pub observed_outcome: Option<ObservedSettlementOutcome>,
    /// Optional replacement store settlement response.
    pub settled_response: Option<StageOutcomeSettledResponse>,
}

/// Builds a valid move-only [`PublishStageObservedRefusalSettled`] aligned on `ObservedServiceSettlement`.
#[must_use]
pub fn build_publish_stage_observed_refusal_settled(
    overrides: PublishStageObservedRefusalSettledOverrides,
) -> PublishStageObservedRefusalSettled {
    let stage_key = overrides.stage_key.unwrap_or_else(|| {
        build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
        )
    });
    let ReclaimedAndPreviousTokens {
        reclaimed: reclaimed_fencing_token,
        previous: previous_lapsed_token,
    } = default_reclaimed_and_previous_tokens(
        overrides.reclaimed_fencing_token,
        overrides.previous_lapsed_token,
    );
    let observed_outcome = overrides.observed_outcome.unwrap_or_else(|| {
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            fencing_token: Some(reclaimed_fencing_token),
            ..Default::default()
        })
    });
    let settled_response = overrides.settled_response.unwrap_or_else(|| {
        build_stage_outcome_settled_response(StageOutcomeSettledResponseOverrides {
            stage_key: Some(stage_key.into_stage_idempotency_key()),
            settled_fencing_token: Some(reclaimed_fencing_token),
            outcome_kind: Some(SettlementOutcomeKind::ObservedServiceSettlement),
            observed_fact_kind: Some(Some(observed_outcome.observation().fact_kind())),
            ..Default::default()
        })
    });
    PublishStageObservedRefusalSettled {
        stage_key,
        reclaimed_fencing_token,
        previous_lapsed_token,
        observed_outcome,
        settled_response,
    }
}

/// Optional field overrides for [`build_publish_stage_reexecuted_and_settled`].
#[derive(Default)]
pub struct PublishStageReexecutedAndSettledOverrides {
    /// Optional replacement narrowed [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement reclaimed authoritative [`FencingToken`].
    pub reclaimed_fencing_token: Option<FencingToken>,
    /// Optional replacement prior lapsed [`FencingToken`].
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement [`PublishStageReexecutionTrigger`].
    pub trigger: Option<PublishStageReexecutionTrigger>,
    /// Optional replacement reconciled output payload.
    pub reexecuted_output: Option<PublishStageReconciledOutputPayload>,
    /// Optional replacement `Option<StageOutcomeSettledResponse>`.
    pub settled_response: Option<Option<StageOutcomeSettledResponse>>,
}

/// Builds a valid move-only [`PublishStageReexecutedAndSettled`] defaulting to `NoEffectRecorded` and `Some(settled_response)`.
#[must_use]
pub fn build_publish_stage_reexecuted_and_settled(
    overrides: PublishStageReexecutedAndSettledOverrides,
) -> PublishStageReexecutedAndSettled {
    let stage_key = overrides.stage_key.unwrap_or_else(|| {
        build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
        )
    });
    let ReclaimedAndPreviousTokens {
        reclaimed: reclaimed_fencing_token,
        previous: previous_lapsed_token,
    } = default_reclaimed_and_previous_tokens(
        overrides.reclaimed_fencing_token,
        overrides.previous_lapsed_token,
    );
    let trigger = overrides
        .trigger
        .unwrap_or(PublishStageReexecutionTrigger::NoEffectRecorded);
    let reexecuted_output = overrides.reexecuted_output.unwrap_or_else(|| {
        PublishStageReconciledOutputPayload::Complete(Box::new(
            PublishStageOutput::PublishDeployment(Box::new(build_publish_deployment_output(
                PublishDeploymentOutputOverrides::default(),
            ))),
        ))
    });
    let settled_response = overrides.settled_response.unwrap_or_else(|| {
        Some(build_stage_outcome_settled_response(
            StageOutcomeSettledResponseOverrides {
                stage_key: Some(stage_key.into_stage_idempotency_key()),
                settled_fencing_token: Some(reclaimed_fencing_token),
                outcome_kind: Some(SettlementOutcomeKind::OutputProducts),
                ..Default::default()
            },
        ))
    });
    PublishStageReexecutedAndSettled {
        stage_key,
        reclaimed_fencing_token,
        previous_lapsed_token,
        trigger,
        reexecuted_output,
        settled_response,
    }
}

/// Optional field overrides for [`build_publish_stage_escalation_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublishStageEscalationReportOverrides {
    /// Optional replacement narrowed [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement [`PublishStageOperationKind`].
    pub operation: Option<PublishStageOperationKind>,
    /// Optional replacement [`PublishStageIdentifier`].
    pub member_identifier: Option<PublishStageIdentifier>,
    /// Optional replacement [`PublishStageFinalityMode`].
    pub finality_mode: Option<PublishStageFinalityMode>,
    /// Optional replacement reclaimed authoritative [`FencingToken`].
    pub reclaimed_fencing_token: Option<FencingToken>,
    /// Optional replacement prior lapsed [`FencingToken`].
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement recorded composite [`InputFingerprint`].
    pub recorded_input_fingerprint: Option<InputFingerprint>,
    /// Optional replacement secret-free [`DeduplicationDescriptorSummary`].
    pub recorded_deduplication_summary: Option<Option<DeduplicationDescriptorSummary>>,
    /// Optional replacement [`PublishStageEscalationReason`].
    pub reason: Option<PublishStageEscalationReason>,
}

/// Builds a valid secret-free [`PublishStageEscalationReport`].
#[must_use]
pub fn build_publish_stage_escalation_report(
    overrides: PublishStageEscalationReportOverrides,
) -> PublishStageEscalationReport {
    let ReclaimedAndPreviousTokens {
        reclaimed: reclaimed_fencing_token,
        previous: previous_lapsed_token,
    } = default_reclaimed_and_previous_tokens(
        overrides.reclaimed_fencing_token,
        overrides.previous_lapsed_token,
    );
    PublishStageEscalationReport {
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        operation: overrides
            .operation
            .unwrap_or(PublishStageOperationKind::PublishDeployment),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(PublishStageIdentifier::ExplicitPublisher),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(PublishStageFinalityMode::Compensable),
        reclaimed_fencing_token,
        previous_lapsed_token,
        recorded_input_fingerprint: overrides.recorded_input_fingerprint.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default())
        }),
        recorded_deduplication_summary: overrides.recorded_deduplication_summary.unwrap_or(None),
        reason: overrides
            .reason
            .unwrap_or(PublishStageEscalationReason::UnqueryableWithoutCrashRepetitionAdmission),
    }
}
