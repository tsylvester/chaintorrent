//! Unit tests proving `dyn IDeliveryStagePort` object safety, `BTreeMap` dispatch, `Send` futures, and full operation-arm coverage in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    build_execution_stage_idempotency_key, build_observed_service_settlement,
};
use protocol_products::credential_forms::CredentialForm;

use crate::declaration::{
    DeliveryStageIdentifier, DeliveryStageOperationKind, DeliveryStageOutputSlot,
};
use crate::error::{
    AlreadyClaimedSingleUseOutputErrorParams, DeliveryStageCapabilityIdentifier,
    DeliveryStageError, DeliveryStageRecoveredInputs, DeliveryStageRecoveredInputsParams,
    DeliveryStageRecoveryAction, EntitlementScopeGrantRefusalErrorParams,
    PreEffectDeliveryDisposition, PreEffectMemberErrorParams,
};

use super::interface::{
    ArchiveEnvelopePickupInput, ArchiveEnvelopePickupOutput, AssetScopeGrantInput,
    AssetScopeGrantOutput, ChainedEnvelopeInput, ClaimLineageInput, ClaimLineageOutput,
    DeliveryStageAbsentStatus, DeliveryStageFreshInput, DeliveryStageInvocationEnvelope,
    DeliveryStageObservedRefusal, DeliveryStageOutput, DeliveryStagePendingStatus,
    DeliveryStagePortFuture, DeliveryStagePortParams, DeliveryStagePortPayload,
    DeliveryStagePortReturn, DeliveryStageResumeByKeyRequest, DeliveryStageSagaHookReceipt,
    DeliveryStageSettledSnapshot, DeliveryStageSettlementQuery, DeliveryStageSettlementQueryFuture,
    DeliveryStageSettlementQueryReturn, DeliveryStageSettlementSnapshot, IDeliveryStagePort,
    IssuanceSecretHandoverInput, IssuanceSecretHandoverOutput, MintDeliveryInput,
    MintDeliveryOutput, ParameterSetRetirementInput, ParameterSetRetirementOutput,
    ResaleTransferInput, ResaleTransferOutput, SidecarAdditionInput, SidecarAdditionOutput,
    VoluntaryReplacementInput, VoluntaryReplacementOutput,
};
use super::mock::{
    ArchiveEnvelopePickupInputOverrides, ArchiveEnvelopePickupOutputOverrides,
    AssetScopeGrantInputOverrides, AssetScopeGrantOutputOverrides,
    DeliveryStageAbsentStatusOverrides, DeliveryStageObservedRefusalOverrides,
    DeliveryStagePendingStatusOverrides, DeliveryStagePortParamsOverrides,
    DeliveryStagePortPayloadOverrides, DeliveryStageResumeByKeyRequestOverrides,
    DeliveryStageSagaHookReceiptOverrides, DeliveryStageSettledSnapshotOverrides,
    IssuanceSecretHandoverInputOverrides, IssuanceSecretHandoverOutputOverrides,
    MintDeliveryOutputOverrides, ParameterSetRetirementInputOverrides,
    ParameterSetRetirementOutputOverrides, ResaleTransferInputOverrides,
    ResaleTransferOutputOverrides, SidecarAdditionInputOverrides, SidecarAdditionOutputOverrides,
    VoluntaryReplacementInputOverrides, VoluntaryReplacementOutputOverrides,
    build_archive_envelope_pickup_input, build_archive_envelope_pickup_output,
    build_asset_scope_grant_input, build_asset_scope_grant_output,
    build_delivery_stage_absent_status, build_delivery_stage_observed_refusal,
    build_delivery_stage_pending_status, build_delivery_stage_port_params,
    build_delivery_stage_port_payload, build_delivery_stage_resume_by_key_request,
    build_delivery_stage_saga_hook_receipt, build_delivery_stage_settled_snapshot,
    build_issuance_secret_handover_input, build_issuance_secret_handover_output,
    build_mint_delivery_output, build_parameter_set_retirement_input,
    build_parameter_set_retirement_output, build_resale_transfer_input,
    build_resale_transfer_output, build_sidecar_addition_input, build_sidecar_addition_output,
    build_voluntary_replacement_input, build_voluntary_replacement_output,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn assert_send<T: Send>() {}

pub(super) fn poll_port_ready(mut future: DeliveryStagePortFuture<'_>) -> DeliveryStagePortReturn {
    assert_send::<DeliveryStagePortFuture<'_>>();
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(outcome) => outcome,
        Poll::Pending => unreachable!("synchronous test port future resolves immediately"),
    }
}

pub(super) fn poll_query_ready(
    mut future: DeliveryStageSettlementQueryFuture<'_>,
) -> DeliveryStageSettlementQueryReturn {
    assert_send::<DeliveryStageSettlementQueryFuture<'_>>();
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(outcome) => outcome,
        Poll::Pending => unreachable!("synchronous test query future resolves immediately"),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SampleConcreteDeliveryError {
    pub(super) code: u32,
}

impl Display for SampleConcreteDeliveryError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "sample concrete delivery error {}", self.code)
    }
}

impl Error for SampleConcreteDeliveryError {}

pub(super) struct DispatchProbeStagePort {
    pub(super) refuse_mint_with_member_code: Option<u32>,
    pub(super) refuse_grant_as_entitlement_scope: bool,
    pub(super) refuse_handover_as_already_claimed: bool,
}

impl IDeliveryStagePort for DispatchProbeStagePort {
    fn invoke<'a>(
        &'a self,
        _params: DeliveryStagePortParams,
        payload: DeliveryStagePortPayload,
    ) -> DeliveryStagePortFuture<'a> {
        Box::pin(async move {
            match payload.envelope {
                DeliveryStageInvocationEnvelope::Fresh(fresh) => match fresh {
                    DeliveryStageFreshInput::Mint(input) => {
                        if let Some(code) = self.refuse_mint_with_member_code {
                            let MintDeliveryInput {
                                issuance_secret,
                                reissue_witness,
                                wrap_coins,
                                signed_intent,
                                ..
                            } = *input;
                            let recovered = DeliveryStageRecoveredInputs::from_params(
                                DeliveryStageRecoveredInputsParams {
                                    issuance_secret: Some(issuance_secret),
                                    holder_credential: None,
                                    reissue_witness: Some(reissue_witness),
                                    wrap_coins: Some(wrap_coins),
                                    signed_intent: Some(signed_intent),
                                    claim_voucher: None,
                                },
                            );
                            return Err(DeliveryStageError::from_pre_effect_member_source(
                                PreEffectMemberErrorParams {
                                    disposition: PreEffectDeliveryDisposition::PreEffectFailure,
                                    operation_kind: DeliveryStageOperationKind::Mint,
                                    failed_capability:
                                        DeliveryStageCapabilityIdentifier::DeliveryProof,
                                    recovery_action:
                                        DeliveryStageRecoveryAction::VerifyRecipientKeysAndStatement,
                                    source: Box::new(SampleConcreteDeliveryError { code }),
                                    unconsumed_inputs: Some(recovered),
                                },
                            ));
                        }
                        Ok(DeliveryStageOutput::Mint(Box::new(
                            build_mint_delivery_output(MintDeliveryOutputOverrides::default()),
                        )))
                    }
                    DeliveryStageFreshInput::ResaleTransfer(_) => {
                        Ok(DeliveryStageOutput::ResaleTransfer(Box::new(
                            build_resale_transfer_output(ResaleTransferOutputOverrides::default()),
                        )))
                    }
                    DeliveryStageFreshInput::AssetScopeGrant(input) => {
                        if self.refuse_grant_as_entitlement_scope {
                            let AssetScopeGrantInput {
                                holder_credential,
                                reissue_witness,
                                wrap_coins,
                                signed_intent,
                                ..
                            } = *input;
                            let recovered = DeliveryStageRecoveredInputs::from_params(
                                DeliveryStageRecoveredInputsParams {
                                    issuance_secret: None,
                                    holder_credential: Some(holder_credential),
                                    reissue_witness: Some(reissue_witness),
                                    wrap_coins: Some(wrap_coins),
                                    signed_intent: Some(signed_intent),
                                    claim_voucher: None,
                                },
                            );
                            return Err(DeliveryStageError::from_entitlement_scope_grant_refusal(
                                EntitlementScopeGrantRefusalErrorParams {
                                    credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
                                    unconsumed_inputs: Some(recovered),
                                },
                            ));
                        }
                        Ok(DeliveryStageOutput::AssetScopeGrant(Box::new(
                            build_asset_scope_grant_output(
                                AssetScopeGrantOutputOverrides::default(),
                            ),
                        )))
                    }
                    DeliveryStageFreshInput::ArchiveEnvelopePickup(_) => {
                        Ok(DeliveryStageOutput::ArchiveEnvelopePickup(Box::new(
                            build_archive_envelope_pickup_output(
                                ArchiveEnvelopePickupOutputOverrides::default(),
                            ),
                        )))
                    }
                    DeliveryStageFreshInput::ClaimLineage(lineage) => match *lineage {
                        ClaimLineageInput::SidecarAddition(_) => {
                            Ok(DeliveryStageOutput::ClaimLineage(Box::new(
                                ClaimLineageOutput::SidecarAddition(build_sidecar_addition_output(
                                    SidecarAdditionOutputOverrides::default(),
                                )),
                            )))
                        }
                        ClaimLineageInput::IssuanceSecretHandover(_) => {
                            if self.refuse_handover_as_already_claimed {
                                return Err(
                                    DeliveryStageError::from_already_claimed_single_use_output(
                                        AlreadyClaimedSingleUseOutputErrorParams {
                                            operation_kind:
                                                DeliveryStageOperationKind::ClaimLineage,
                                            output_slot:
                                                DeliveryStageOutputSlot::HandedOverIssuanceSecret,
                                        },
                                    ),
                                );
                            }
                            Ok(DeliveryStageOutput::ClaimLineage(Box::new(
                                ClaimLineageOutput::IssuanceSecretHandover(
                                    build_issuance_secret_handover_output(
                                        IssuanceSecretHandoverOutputOverrides::default(),
                                    ),
                                ),
                            )))
                        }
                        ClaimLineageInput::VoluntaryReplacement(_) => {
                            Ok(DeliveryStageOutput::ClaimLineage(Box::new(
                                ClaimLineageOutput::VoluntaryReplacement(
                                    build_voluntary_replacement_output(
                                        VoluntaryReplacementOutputOverrides::default(),
                                    ),
                                ),
                            )))
                        }
                        ClaimLineageInput::ParameterSetRetirement(_) => {
                            Ok(DeliveryStageOutput::ClaimLineage(Box::new(
                                ClaimLineageOutput::ParameterSetRetirement(
                                    build_parameter_set_retirement_output(
                                        ParameterSetRetirementOutputOverrides::default(),
                                    ),
                                ),
                            )))
                        }
                    },
                },
                DeliveryStageInvocationEnvelope::ResumeByKey(req) => {
                    let receipt = build_delivery_stage_saga_hook_receipt(
                        DeliveryStageSagaHookReceiptOverrides {
                            operation_kind: Some(req.operation_kind),
                            ..DeliveryStageSagaHookReceiptOverrides::default()
                        },
                    );
                    match payload.idempotency_key.execution_scope_kind() {
                        ExecutionIdempotencyScopeKind::SagaCompensation => {
                            Ok(DeliveryStageOutput::Compensated(Box::new(receipt)))
                        }
                        ExecutionIdempotencyScopeKind::StageExecution
                        | ExecutionIdempotencyScopeKind::InnerFamilyCall
                        | ExecutionIdempotencyScopeKind::SagaFinalizer => {
                            Ok(DeliveryStageOutput::Finalized(Box::new(receipt)))
                        }
                    }
                }
            }
        })
    }

    fn inspect_settlement<'a>(
        &'a self,
        _params: DeliveryStagePortParams,
        payload: DeliveryStageSettlementQuery,
    ) -> DeliveryStageSettlementQueryFuture<'a> {
        Box::pin(async move {
            let snapshot = match payload.operation_kind {
                DeliveryStageOperationKind::Mint => DeliveryStageSettlementSnapshot::Settled(
                    Box::new(build_delivery_stage_settled_snapshot(
                        DeliveryStageSettledSnapshotOverrides {
                            operation_kind: Some(payload.operation_kind),
                            ..DeliveryStageSettledSnapshotOverrides::default()
                        },
                    )),
                ),
                DeliveryStageOperationKind::ResaleTransfer => {
                    DeliveryStageSettlementSnapshot::ObservedRefusal(
                        build_delivery_stage_observed_refusal(
                            DeliveryStageObservedRefusalOverrides {
                                operation_kind: Some(payload.operation_kind),
                                observation: Some(build_observed_service_settlement(
                                    ObservedServiceSettlementConstructorParamsOverrides {
                                        fact_kind: Some(
                                            ObservedSettlementFactKind::DeadlineElapsedUnfulfilled,
                                        ),
                                        ..ObservedServiceSettlementConstructorParamsOverrides::default()
                                    },
                                )),
                            },
                        ),
                    )
                }
                DeliveryStageOperationKind::AssetScopeGrant => {
                    DeliveryStageSettlementSnapshot::Pending(build_delivery_stage_pending_status(
                        DeliveryStagePendingStatusOverrides {
                            operation_kind: Some(payload.operation_kind),
                            ..DeliveryStagePendingStatusOverrides::default()
                        },
                    ))
                }
                DeliveryStageOperationKind::ArchiveEnvelopePickup
                | DeliveryStageOperationKind::ClaimLineage => {
                    DeliveryStageSettlementSnapshot::Absent(build_delivery_stage_absent_status(
                        DeliveryStageAbsentStatusOverrides {
                            operation_kind: Some(payload.operation_kind),
                            ..DeliveryStageAbsentStatusOverrides::default()
                        },
                    ))
                }
            };
            Ok(snapshot)
        })
    }
}

/// Covers: CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, CD-08, LC-05, LC-11
/// Contract: `IDeliveryStagePort` composes behind `BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>>`, every exported port type satisfies `Send + Sync + 'static`, and `invoke` dispatches all five fresh operations (including all four claim-lineage modes) plus `ResumeByKey` finalization and compensation through `Send` futures.
/// Arrange: a `BTreeMap` mapping `SettlementDelivery` to `Box<dyn IDeliveryStagePort>`, default `DeliveryStagePortParams`, fresh payloads across all eight fresh operation variants, and `SagaFinalizer`/`SagaCompensation` `ResumeByKey` payloads.
/// Act: assert `Send + Sync + 'static` across every exported type and invoke all ten payloads through `&dyn IDeliveryStagePort`.
/// Assert: every `Send` future resolves to its exact expected `DeliveryStageOutput` variant (`Mint`, `ResaleTransfer`, `AssetScopeGrant`, `ArchiveEnvelopePickup`, all four `ClaimLineage` variants, `Finalized`, and `Compensated`).
#[test]
fn dyn_delivery_stage_port_dispatches_across_btreemap_and_all_operations() {
    // Arrange
    assert_send_sync_static::<Box<dyn IDeliveryStagePort>>();
    assert_send_sync_static::<DeliveryStagePortParams>();
    assert_send_sync_static::<ChainedEnvelopeInput>();
    assert_send_sync_static::<MintDeliveryInput>();
    assert_send_sync_static::<ResaleTransferInput>();
    assert_send_sync_static::<AssetScopeGrantInput>();
    assert_send_sync_static::<ArchiveEnvelopePickupInput>();
    assert_send_sync_static::<SidecarAdditionInput>();
    assert_send_sync_static::<IssuanceSecretHandoverInput>();
    assert_send_sync_static::<VoluntaryReplacementInput>();
    assert_send_sync_static::<ParameterSetRetirementInput>();
    assert_send_sync_static::<ClaimLineageInput>();
    assert_send_sync_static::<DeliveryStageFreshInput>();
    assert_send_sync_static::<DeliveryStageResumeByKeyRequest>();
    assert_send_sync_static::<DeliveryStageInvocationEnvelope>();
    assert_send_sync_static::<DeliveryStagePortPayload>();
    assert_send_sync_static::<DeliveryStageSettlementQuery>();
    assert_send_sync_static::<MintDeliveryOutput>();
    assert_send_sync_static::<ResaleTransferOutput>();
    assert_send_sync_static::<AssetScopeGrantOutput>();
    assert_send_sync_static::<ArchiveEnvelopePickupOutput>();
    assert_send_sync_static::<SidecarAdditionOutput>();
    assert_send_sync_static::<IssuanceSecretHandoverOutput>();
    assert_send_sync_static::<VoluntaryReplacementOutput>();
    assert_send_sync_static::<ParameterSetRetirementOutput>();
    assert_send_sync_static::<ClaimLineageOutput>();
    assert_send_sync_static::<DeliveryStageSagaHookReceipt>();
    assert_send_sync_static::<DeliveryStageOutput>();
    assert_send_sync_static::<DeliveryStageSettledSnapshot>();
    assert_send_sync_static::<DeliveryStagePendingStatus>();
    assert_send_sync_static::<DeliveryStageAbsentStatus>();
    assert_send_sync_static::<DeliveryStageObservedRefusal>();
    assert_send_sync_static::<DeliveryStageSettlementSnapshot>();

    let mut dispatch: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    dispatch.insert(
        DeliveryStageIdentifier::SettlementDelivery,
        Box::new(DispatchProbeStagePort {
            refuse_mint_with_member_code: None,
            refuse_grant_as_entitlement_scope: false,
            refuse_handover_as_already_claimed: false,
        }),
    );
    let port: &dyn IDeliveryStagePort = dispatch
        .get(&DeliveryStageIdentifier::SettlementDelivery)
        .expect("SettlementDelivery is registered")
        .as_ref();
    let params = build_delivery_stage_port_params(DeliveryStagePortParamsOverrides::default());

    let cases = [
        (
            "fresh_mint",
            build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides::default()),
            DeliveryStageOutput::Mint(Box::new(build_mint_delivery_output(
                MintDeliveryOutputOverrides::default(),
            ))),
        ),
        (
            "fresh_resale_transfer",
            build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
                envelope: Some(DeliveryStageInvocationEnvelope::Fresh(
                    DeliveryStageFreshInput::ResaleTransfer(Box::new(build_resale_transfer_input(
                        ResaleTransferInputOverrides::default(),
                    ))),
                )),
                ..DeliveryStagePortPayloadOverrides::default()
            }),
            DeliveryStageOutput::ResaleTransfer(Box::new(build_resale_transfer_output(
                ResaleTransferOutputOverrides::default(),
            ))),
        ),
        (
            "fresh_asset_scope_grant",
            build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
                envelope: Some(DeliveryStageInvocationEnvelope::Fresh(
                    DeliveryStageFreshInput::AssetScopeGrant(Box::new(
                        build_asset_scope_grant_input(AssetScopeGrantInputOverrides::default()),
                    )),
                )),
                ..DeliveryStagePortPayloadOverrides::default()
            }),
            DeliveryStageOutput::AssetScopeGrant(Box::new(build_asset_scope_grant_output(
                AssetScopeGrantOutputOverrides::default(),
            ))),
        ),
        (
            "fresh_archive_envelope_pickup",
            build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
                envelope: Some(DeliveryStageInvocationEnvelope::Fresh(
                    DeliveryStageFreshInput::ArchiveEnvelopePickup(Box::new(
                        build_archive_envelope_pickup_input(
                            ArchiveEnvelopePickupInputOverrides::default(),
                        ),
                    )),
                )),
                ..DeliveryStagePortPayloadOverrides::default()
            }),
            DeliveryStageOutput::ArchiveEnvelopePickup(Box::new(
                build_archive_envelope_pickup_output(
                    ArchiveEnvelopePickupOutputOverrides::default(),
                ),
            )),
        ),
        (
            "fresh_claim_lineage_sidecar_addition",
            build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
                envelope: Some(DeliveryStageInvocationEnvelope::Fresh(
                    DeliveryStageFreshInput::ClaimLineage(Box::new(
                        ClaimLineageInput::SidecarAddition(build_sidecar_addition_input(
                            SidecarAdditionInputOverrides::default(),
                        )),
                    )),
                )),
                ..DeliveryStagePortPayloadOverrides::default()
            }),
            DeliveryStageOutput::ClaimLineage(Box::new(ClaimLineageOutput::SidecarAddition(
                build_sidecar_addition_output(SidecarAdditionOutputOverrides::default()),
            ))),
        ),
        (
            "fresh_claim_lineage_issuance_secret_handover",
            build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
                envelope: Some(DeliveryStageInvocationEnvelope::Fresh(
                    DeliveryStageFreshInput::ClaimLineage(Box::new(
                        ClaimLineageInput::IssuanceSecretHandover(
                            build_issuance_secret_handover_input(
                                IssuanceSecretHandoverInputOverrides::default(),
                            ),
                        ),
                    )),
                )),
                ..DeliveryStagePortPayloadOverrides::default()
            }),
            DeliveryStageOutput::ClaimLineage(Box::new(
                ClaimLineageOutput::IssuanceSecretHandover(build_issuance_secret_handover_output(
                    IssuanceSecretHandoverOutputOverrides::default(),
                )),
            )),
        ),
        (
            "fresh_claim_lineage_voluntary_replacement",
            build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
                envelope: Some(DeliveryStageInvocationEnvelope::Fresh(
                    DeliveryStageFreshInput::ClaimLineage(Box::new(
                        ClaimLineageInput::VoluntaryReplacement(build_voluntary_replacement_input(
                            VoluntaryReplacementInputOverrides::default(),
                        )),
                    )),
                )),
                ..DeliveryStagePortPayloadOverrides::default()
            }),
            DeliveryStageOutput::ClaimLineage(Box::new(ClaimLineageOutput::VoluntaryReplacement(
                build_voluntary_replacement_output(VoluntaryReplacementOutputOverrides::default()),
            ))),
        ),
        (
            "fresh_claim_lineage_parameter_set_retirement",
            build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
                envelope: Some(DeliveryStageInvocationEnvelope::Fresh(
                    DeliveryStageFreshInput::ClaimLineage(Box::new(
                        ClaimLineageInput::ParameterSetRetirement(
                            build_parameter_set_retirement_input(
                                ParameterSetRetirementInputOverrides::default(),
                            ),
                        ),
                    )),
                )),
                ..DeliveryStagePortPayloadOverrides::default()
            }),
            DeliveryStageOutput::ClaimLineage(Box::new(
                ClaimLineageOutput::ParameterSetRetirement(build_parameter_set_retirement_output(
                    ParameterSetRetirementOutputOverrides::default(),
                )),
            )),
        ),
        (
            "resume_by_key_saga_finalizer",
            build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
                idempotency_key: Some(build_execution_stage_idempotency_key(
                    ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                        ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
                    },
                )),
                envelope: Some(DeliveryStageInvocationEnvelope::ResumeByKey(
                    build_delivery_stage_resume_by_key_request(
                        DeliveryStageResumeByKeyRequestOverrides {
                            operation_kind: Some(DeliveryStageOperationKind::ResaleTransfer),
                            ..DeliveryStageResumeByKeyRequestOverrides::default()
                        },
                    ),
                )),
                ..DeliveryStagePortPayloadOverrides::default()
            }),
            DeliveryStageOutput::Finalized(Box::new(build_delivery_stage_saga_hook_receipt(
                DeliveryStageSagaHookReceiptOverrides {
                    operation_kind: Some(DeliveryStageOperationKind::ResaleTransfer),
                    ..DeliveryStageSagaHookReceiptOverrides::default()
                },
            ))),
        ),
        (
            "resume_by_key_saga_compensation",
            build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
                idempotency_key: Some(build_execution_stage_idempotency_key(
                    ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                        ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
                    },
                )),
                envelope: Some(DeliveryStageInvocationEnvelope::ResumeByKey(
                    build_delivery_stage_resume_by_key_request(
                        DeliveryStageResumeByKeyRequestOverrides {
                            operation_kind: Some(DeliveryStageOperationKind::ResaleTransfer),
                            ..DeliveryStageResumeByKeyRequestOverrides::default()
                        },
                    ),
                )),
                ..DeliveryStagePortPayloadOverrides::default()
            }),
            DeliveryStageOutput::Compensated(Box::new(build_delivery_stage_saga_hook_receipt(
                DeliveryStageSagaHookReceiptOverrides {
                    operation_kind: Some(DeliveryStageOperationKind::ResaleTransfer),
                    ..DeliveryStageSagaHookReceiptOverrides::default()
                },
            ))),
        ),
    ];

    // Act
    let results: Vec<(&'static str, DeliveryStagePortReturn, DeliveryStageOutput)> = cases
        .into_iter()
        .map(|(case_name, payload, expected_output)| {
            (
                case_name,
                poll_port_ready(port.invoke(params, payload)),
                expected_output,
            )
        })
        .collect();

    // Assert
    for (case_name, actual, expected_output) in results {
        assert_eq!(actual, Ok(expected_output), "case {case_name}");
    }
} // dyn_delivery_stage_port_dispatches_across_btreemap_and_all_operations
