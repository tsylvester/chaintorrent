//! Unit tests proving `dyn IIdempotencyStorePort` object-safe dispatchability, closed-set ordering, move-only custody across all five single-use product kinds, and form-descriptor-only `Debug` rendering in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, IdempotencyScopeKind, ObservedSettlementFactKind,
    OutputSlotCustodyMode, SettlementOutcomeKind, build_fencing_token,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};

use crate::declaration::{
    IdempotencyNamespaceOverrides, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStoreOutputForm, IdempotencyStorePlanParamsOverrides,
    OutcomeOutputSlotDeclarationOverrides, SingleUseCustodySlotForm, SingleUseCustodySlotOverrides,
    SingleUseCustodyValue, SingleUseCustodyValueOverrides, build_idempotency_namespace,
    build_idempotency_store_plan_params, build_outcome_output_slot_declaration,
    build_single_use_custody_slot, build_single_use_custody_value,
};
use crate::error::{
    BoxedMemberError, IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    PreCustodyMemberErrorParams, RecoveredSingleUseInputs, SampleIdempotencyMemberError,
    SampleIdempotencyMemberErrorOverrides, build_sample_idempotency_member_error,
};

use super::interface::{
    AcquireStageLeaseRequest, IIdempotencyStorePort, IdempotencyStoreCallFuture,
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    IdempotencyStorePortParams, IdempotencyStorePortReturn, ResumedInFlightStage,
    SettleStageOutcomeRequest, SettledOutputSlotClaimEntry, SettledOutputSlotStatus,
    SingleUseOutputsClaimedResponse, StageOutcomeSettledResponse, StageResumeDecision,
    StageResumedOrReplayResponse,
};
use super::mock::{
    AcquireStageLeaseRequestOverrides, IdempotencyStorePayloadOverrides,
    IdempotencyStorePortParamsOverrides, RenewStageLeaseRequestOverrides,
    ResumedInFlightStageOverrides, SettleStageOutcomeRequestOverrides,
    SettledOutputSlotClaimEntryOverrides, SingleUseOutputsClaimedResponseOverrides,
    StageLeaseRenewedResponseOverrides, StageOutcomeSettledResponseOverrides,
    StageResumedOrReplayResponseOverrides, build_acquire_stage_lease_request,
    build_idempotency_store_payload, build_idempotency_store_port_params,
    build_renew_stage_lease_request, build_resumed_in_flight_stage,
    build_settle_stage_outcome_request, build_settled_output_slot_claim_entry,
    build_single_use_outputs_claimed_response, build_stage_lease_renewed_response,
    build_stage_outcome_settled_response, build_stage_resumed_or_replay_response,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn assert_send<T: Send>() {}

fn poll_ready(mut future: IdempotencyStoreCallFuture<'_>) -> IdempotencyStorePortReturn {
    assert_send::<IdempotencyStoreCallFuture<'_>>();
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(outcome) => outcome,
        Poll::Pending => unreachable!("synchronous test port future resolves immediately"),
    }
}

struct DispatchProbePort {
    renewed_at_unix_millis: u64,
    member_failure: SampleIdempotencyMemberError,
}

impl IIdempotencyStorePort for DispatchProbePort {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        Box::pin(async move {
            match payload.input {
                IdempotencyStoreInput::RenewStageLease(req) => {
                    let lease_expires_at_unix_millis = self
                        .renewed_at_unix_millis
                        .saturating_add(params.plan_params.timing_policy().lease_duration_millis());
                    Ok(IdempotencyStoreOutput::StageLeaseRenewed(Box::new(
                        build_stage_lease_renewed_response(StageLeaseRenewedResponseOverrides {
                            output_form: Some(IdempotencyStoreOutputForm::StageLeaseRenewed {
                                namespace: params.plan_params.namespace().clone(),
                                scope_kind: req.stage_key.scope_kind(),
                            }),
                            stage_key: Some(req.stage_key),
                            active_fencing_token: Some(req.fencing_token),
                            renewed_at_unix_millis: Some(self.renewed_at_unix_millis),
                            lease_expires_at_unix_millis: Some(lease_expires_at_unix_millis),
                        }),
                    )))
                }
                IdempotencyStoreInput::AcquireStageLease(req) => {
                    let boxed: BoxedMemberError = Box::new(self.member_failure.clone());
                    Err(IdempotencyStoreError::from_pre_custody_member(
                        PreCustodyMemberErrorParams {
                            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                            source: boxed,
                            unconsumed_single_use_slots: req.single_use_custody_inputs,
                        },
                    ))
                }
                IdempotencyStoreInput::ResumeStageByKey(_)
                | IdempotencyStoreInput::SettleStageOutcome(_)
                | IdempotencyStoreInput::ClaimSingleUseOutputs(_)
                | IdempotencyStoreInput::CheckpointSagaRun(_)
                | IdempotencyStoreInput::ListLapsedRecords(_)
                | IdempotencyStoreInput::PurgeExpiredRecords(_) => {
                    let boxed: BoxedMemberError = Box::new(self.member_failure.clone());
                    Err(IdempotencyStoreError::from_pre_custody_member(
                        PreCustodyMemberErrorParams {
                            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                            operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
                            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                            source: boxed,
                            unconsumed_single_use_slots: Vec::new(),
                        },
                    ))
                }
            }
        })
    }
}

/// Covers: XA-03
/// Contract: `IIdempotencyStorePort` is `dyn`-compatible behind `Arc<dyn IIdempotencyStorePort>`, enforces `Send + Sync + 'static` across move-only boundary payloads and outputs, and returns direct `IdempotencyStorePortReturn` outcomes preserving opaque member errors and unconsumed single-use custody slots.
/// Arrange: a `DispatchProbePort` wrapped in `Arc<dyn IIdempotencyStorePort>`, holder-scoped `IdempotencyStorePortParams`, a `RenewStageLease` payload with token `3`, and an `AcquireStageLease` payload carrying a move-only `SingleUseCustodySlot`.
/// Act: invoke `Arc<dyn IIdempotencyStorePort>` with both payloads and poll each returned `Send` future to completion.
/// Assert: thread-safety bounds hold for `Arc<dyn IIdempotencyStorePort>` and all ten move-only types, the renewal call returns the exact `StageLeaseRenewed` output, and the failing acquisition call equals the expected `IdempotencyStoreError`, downcasts `SampleIdempotencyMemberError` by reference, and recovers the intact unconsumed `SingleUseCustodySlot` by move.
#[test]
fn dyn_idempotency_store_port_dispatches_across_arc_and_send_futures() {
    // Arrange
    let member_failure =
        build_sample_idempotency_member_error(SampleIdempotencyMemberErrorOverrides {
            code: Some(77_u32),
            detail: Some("simulated pre-write storage fault".to_owned()),
        });
    let port: Arc<dyn IIdempotencyStorePort> = Arc::new(DispatchProbePort {
        renewed_at_unix_millis: 1_700_000_003_500,
        member_failure: member_failure.clone(),
    });
    let namespace = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("holder.settlement.stage".to_owned()),
    });
    let plan_params = build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides {
        namespace: Some(namespace.clone()),
        ..Default::default()
    });
    let port_params = build_idempotency_store_port_params(IdempotencyStorePortParamsOverrides {
        plan_params: Some(plan_params),
    });
    let token_three = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(3_u64),
    });
    let renew_req = build_renew_stage_lease_request(RenewStageLeaseRequestOverrides {
        fencing_token: Some(token_three),
        ..Default::default()
    });
    let renew_stage_key = renew_req.stage_key;
    let renew_payload = build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
        input_form: None,
        input: Some(IdempotencyStoreInput::RenewStageLease(renew_req)),
    });

    let custody_form = SingleUseCustodySlotForm::IssuanceSecret(
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
    );
    let input_slot = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(0_u16),
        slot_form: Some(custody_form),
        value: None,
    });
    let expected_slot = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(0_u16),
        slot_form: Some(custody_form),
        value: None,
    });
    let expected_error_slot = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(0_u16),
        slot_form: Some(custody_form),
        value: None,
    });
    let acquire_req = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
        single_use_custody_inputs: Some(vec![input_slot]),
        ..Default::default()
    });
    let acquire_payload = build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
        input_form: None,
        input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
            acquire_req,
        ))),
    });
    let expected_error =
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(member_failure.clone()),
            unconsumed_single_use_slots: vec![expected_error_slot],
        });

    // Act
    let renew_outcome = poll_ready(port.invoke(port_params.clone(), renew_payload));
    let acquire_outcome = poll_ready(port.invoke(port_params, acquire_payload));

    // Assert
    assert_send_sync_static::<Arc<dyn IIdempotencyStorePort>>();
    assert_send_sync_static::<IdempotencyStorePayload>();
    assert_send_sync_static::<AcquireStageLeaseRequest>();
    assert_send_sync_static::<ResumedInFlightStage>();
    assert_send_sync_static::<StageResumeDecision>();
    assert_send_sync_static::<StageResumedOrReplayResponse>();
    assert_send_sync_static::<SettleStageOutcomeRequest>();
    assert_send_sync_static::<StageOutcomeSettledResponse>();
    assert_send_sync_static::<SingleUseOutputsClaimedResponse>();
    assert_send_sync_static::<IdempotencyStoreInput>();
    assert_send_sync_static::<IdempotencyStoreOutput>();
    let expected_renew = IdempotencyStoreOutput::StageLeaseRenewed(Box::new(
        build_stage_lease_renewed_response(StageLeaseRenewedResponseOverrides {
            output_form: Some(IdempotencyStoreOutputForm::StageLeaseRenewed {
                namespace,
                scope_kind: IdempotencyScopeKind::StageExecution,
            }),
            stage_key: Some(renew_stage_key),
            active_fencing_token: Some(token_three),
            renewed_at_unix_millis: Some(1_700_000_003_500),
            lease_expires_at_unix_millis: Some(1_700_000_008_500),
        }),
    ));
    assert_eq!(renew_outcome, Ok(expected_renew));
    let actual_error = acquire_outcome.expect_err("simulated pre-write fault returns Err");
    assert_eq!(actual_error, expected_error);
    assert_eq!(
        actual_error.downcast_member_source::<SampleIdempotencyMemberError>(),
        Some(&member_failure)
    );
    assert_eq!(
        actual_error.into_unconsumed_single_use_slots(),
        vec![expected_slot]
    );
} // dyn_idempotency_store_port_dispatches_across_arc_and_send_futures

/// Covers: XA-03
/// Contract: `SettledOutputSlotStatus::ALL` is strictly ascending under `Ord`, matches `BTreeSet` iteration order, and orders `SettledOutputSlotClaimEntry` lexicographically by `declaration` then `status`.
/// Arrange: `SettledOutputSlotStatus::ALL` in reverse order, two `SettledOutputSlotClaimEntry` instances on slot `0` differing only in `status`, and a third `SettledOutputSlotClaimEntry` on slot `1` with `MultiUseAvailable`.
/// Act: insert the reversed status variants and unordered claim entries into `BTreeSet` collections and evaluate adjacent `Ord` comparisons.
/// Assert: every adjacent pair in `SettledOutputSlotStatus::ALL` is strictly ascending, `BTreeSet` iteration matches `SettledOutputSlotStatus::ALL`, same-declaration claim entries order by `status`, and lower `slot_index` orders ahead of higher `slot_index` regardless of `status`.
#[test]
fn settled_output_slot_status_and_claim_entry_preserve_strict_total_order() {
    // Arrange
    let reversed_statuses = [
        SettledOutputSlotStatus::SingleUseAlreadyClaimed,
        SettledOutputSlotStatus::SingleUseUnclaimed,
        SettledOutputSlotStatus::MultiUseAvailable,
    ];
    let slot_zero_decl =
        build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
            slot_index: Some(0_u16),
            custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
            single_use_custody_form: None,
        });
    let slot_one_decl =
        build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
            slot_index: Some(1_u16),
            custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
            single_use_custody_form: None,
        });
    let slot_zero_unclaimed =
        build_settled_output_slot_claim_entry(SettledOutputSlotClaimEntryOverrides {
            declaration: Some(slot_zero_decl),
            status: Some(SettledOutputSlotStatus::SingleUseUnclaimed),
        });
    let slot_zero_claimed =
        build_settled_output_slot_claim_entry(SettledOutputSlotClaimEntryOverrides {
            declaration: Some(slot_zero_decl),
            status: Some(SettledOutputSlotStatus::SingleUseAlreadyClaimed),
        });
    let slot_one_multi =
        build_settled_output_slot_claim_entry(SettledOutputSlotClaimEntryOverrides {
            declaration: Some(slot_one_decl),
            status: Some(SettledOutputSlotStatus::MultiUseAvailable),
        });

    // Act
    let ordered_statuses: Vec<SettledOutputSlotStatus> = reversed_statuses
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_entries: Vec<SettledOutputSlotClaimEntry> =
        [slot_one_multi, slot_zero_claimed, slot_zero_unclaimed]
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

    // Assert
    assert!(
        SettledOutputSlotStatus::ALL
            .windows(2)
            .all(|pair| matches!(pair, [lhs, rhs] if lhs < rhs))
    );
    assert_eq!(
        ordered_statuses.as_slice(),
        SettledOutputSlotStatus::ALL.as_slice()
    );
    assert!(slot_zero_unclaimed < slot_zero_claimed);
    assert!(slot_zero_claimed < slot_one_multi);
    assert_eq!(
        ordered_entries,
        vec![slot_zero_unclaimed, slot_zero_claimed, slot_one_multi]
    );
} // settled_output_slot_status_and_claim_entry_preserve_strict_total_order

/// Covers: XA-03
/// Contract: Move-only stage custody requests and responses transfer `RawWrapper`, `DeploymentAllocation`, `IssuanceSecret`, `SignedIntent`, and `ClaimVoucher` custody slots by move without cloning and partition them intact into `RecoveredSingleUseInputs`.
/// Arrange: three independent five-slot batches covering all five `SingleUseCustodySlotForm` variants at ascending `slot_index` `0..=4`.
/// Act: move the first batch through `AcquireStageLeaseRequest`, `StageResumedOrReplayResponse`, `SettleStageOutcomeRequest`, and `StageOutcomeSettledResponse`, and move the third batch into `SingleUseOutputsClaimedResponse`.
/// Assert: `StageOutcomeSettledResponse::released_unconsumed_inputs` and `SingleUseOutputsClaimedResponse::claimed_outputs` each carry `5` non-empty partitioned slots at indices `0..=4` matching the second independently built `RecoveredSingleUseInputs` bundle.
#[test]
fn move_only_custody_requests_and_responses_preserve_all_five_single_use_product_kinds() {
    // Arrange
    let raw_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 32,
        },
    };
    let forms = [
        (0_u16, SingleUseCustodySlotForm::RawWrapper(raw_form)),
        (
            1_u16,
            SingleUseCustodySlotForm::DeploymentAllocation(
                DeploymentIdFormDescriptor::CanonicalBytes64,
            ),
        ),
        (
            2_u16,
            SingleUseCustodySlotForm::IssuanceSecret(
                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
            ),
        ),
        (
            3_u16,
            SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712),
        ),
        (
            4_u16,
            SingleUseCustodySlotForm::ClaimVoucher(ClaimVoucherFormDescriptor::BaseDualSigned),
        ),
    ];
    let [acquire_slots, expected_slots, claimed_slots] = std::array::from_fn(|_| {
        forms
            .into_iter()
            .map(|(slot_index, slot_form)| {
                build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                    slot_index: Some(slot_index),
                    slot_form: Some(slot_form),
                    value: None,
                })
            })
            .collect::<Vec<_>>()
    });
    let acquire_req = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
        single_use_custody_inputs: Some(acquire_slots),
        ..Default::default()
    });
    let expected_bundle = RecoveredSingleUseInputs::from_custody_slots(expected_slots);

    // Act
    let resumed_resp =
        build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
            output_form: None,
            decision: Some(StageResumeDecision::ReclaimedInFlight(Box::new(
                build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
                    in_flight_custody_slots: Some(acquire_req.single_use_custody_inputs),
                    ..Default::default()
                }),
            ))),
        });
    let extracted_from_resume = match resumed_resp.decision {
        StageResumeDecision::ReclaimedInFlight(resumed) => resumed.in_flight_custody_slots,
        StageResumeDecision::SettledReplay(_) => {
            unreachable!("arranged ReclaimedInFlight decision")
        }
    };
    let settle_req = build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
        single_use_output_custody: Some(extracted_from_resume),
        ..Default::default()
    });
    let settled_resp = build_stage_outcome_settled_response(StageOutcomeSettledResponseOverrides {
        outcome_kind: Some(SettlementOutcomeKind::ObservedServiceSettlement),
        observed_fact_kind: Some(Some(ObservedSettlementFactKind::NoEffectObserved)),
        released_unconsumed_inputs: Some(RecoveredSingleUseInputs::from_custody_slots(
            settle_req.single_use_output_custody,
        )),
        ..Default::default()
    });
    let claimed_resp =
        build_single_use_outputs_claimed_response(SingleUseOutputsClaimedResponseOverrides {
            claimed_outputs: Some(RecoveredSingleUseInputs::from_custody_slots(claimed_slots)),
            ..Default::default()
        });

    // Assert
    assert!(!settled_resp.released_unconsumed_inputs.is_empty());
    assert_eq!(
        settled_resp.released_unconsumed_inputs.total_slot_count(),
        5
    );
    assert_eq!(
        settled_resp.released_unconsumed_inputs.raw_wrappers[0].slot_index,
        0
    );
    assert_eq!(
        settled_resp
            .released_unconsumed_inputs
            .deployment_allocations[0]
            .slot_index,
        1
    );
    assert_eq!(
        settled_resp.released_unconsumed_inputs.issuance_secrets[0].slot_index,
        2
    );
    assert_eq!(
        settled_resp.released_unconsumed_inputs.signed_intents[0].slot_index,
        3
    );
    assert_eq!(
        settled_resp.released_unconsumed_inputs.claim_vouchers[0].slot_index,
        4
    );
    assert_eq!(settled_resp.released_unconsumed_inputs, expected_bundle);
    assert_eq!(claimed_resp.claimed_outputs, expected_bundle);
} // move_only_custody_requests_and_responses_preserve_all_five_single_use_product_kinds

/// Covers: XA-03
/// Contract: `Debug` formatting on move-only `IdempotencyStorePayload`, `IdempotencyStoreInput`, `IdempotencyStoreOutput`, and custody-bearing request and response structs renders closed form descriptors alone and omits raw secret and single-use payload bytes.
/// Arrange: sentinel secret (`"TOP_SECRET_CUSTODY_KEY_BYTES_32!"`), public single-use (`"PUBLIC_SINGLE_USE_NONCE_BYTES_32"`), and `IssuanceSecret` custody slots embedded across `IdempotencyStorePayload`, `StageResumedOrReplayResponse`, `SettleStageOutcomeRequest`, `StageOutcomeSettledResponse`, and `IdempotencyStoreOutput::SingleUseOutputsClaimed`.
/// Act: format each boundary envelope, request, and response via `std::fmt::Debug`.
/// Assert: every `Debug` output includes `"IdentitySigningKey"`, `"PresenceConfirmationNonce"`, and `"BonehBoyenBls12_381Asset"` while excluding `"TOP_SECRET_CUSTODY"`, `"PUBLIC_SINGLE_USE"`, `"84, 79, 80, 95"`, and `"80, 85, 66, 76"`.
#[test]
fn debug_formatting_renders_form_descriptors_without_exposing_secret_or_single_use_bytes() {
    // Arrange
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let secret_su_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let public_su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let [
        acquire_slots,
        resumed_slots,
        settle_slots,
        settled_slots,
        claimed_slots,
    ] = std::array::from_fn(|_| {
        let secret_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(secret_su_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(b"TOP_SECRET_CUSTODY_KEY_BYTES_32!".to_vec()),
                },
            ))),
        });
        let public_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(public_su_form),
            material: Some(SingleUseMaterial::Public(
                b"PUBLIC_SINGLE_USE_NONCE_BYTES_32".to_vec(),
            )),
        });
        vec![
            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                slot_index: Some(0_u16),
                slot_form: Some(SingleUseCustodySlotForm::RawWrapper(secret_su_form)),
                value: Some(SingleUseCustodyValue::RawWrapper(secret_wrapper)),
            }),
            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                slot_index: Some(1_u16),
                slot_form: Some(SingleUseCustodySlotForm::RawWrapper(public_su_form)),
                value: Some(SingleUseCustodyValue::RawWrapper(public_wrapper)),
            }),
            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                slot_index: Some(2_u16),
                slot_form: None,
                value: Some(build_single_use_custody_value(
                    SingleUseCustodyValueOverrides {
                        slot_form: Some(SingleUseCustodySlotForm::IssuanceSecret(
                            IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
                        )),
                        value: None,
                    },
                )),
            }),
        ]
    });
    let acquire_payload = build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
        input_form: None,
        input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
            build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                single_use_custody_inputs: Some(acquire_slots),
                ..Default::default()
            }),
        ))),
    });
    let resumed_output = IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
        build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
            output_form: None,
            decision: Some(StageResumeDecision::ReclaimedInFlight(Box::new(
                build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
                    in_flight_custody_slots: Some(resumed_slots),
                    ..Default::default()
                }),
            ))),
        }),
    ));
    let settle_input = IdempotencyStoreInput::SettleStageOutcome(Box::new(
        build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
            single_use_output_custody: Some(settle_slots),
            ..Default::default()
        }),
    ));
    let settled_output = IdempotencyStoreOutput::StageOutcomeSettled(Box::new(
        build_stage_outcome_settled_response(StageOutcomeSettledResponseOverrides {
            outcome_kind: Some(SettlementOutcomeKind::ObservedServiceSettlement),
            observed_fact_kind: Some(Some(ObservedSettlementFactKind::NoEffectObserved)),
            released_unconsumed_inputs: Some(RecoveredSingleUseInputs::from_custody_slots(
                settled_slots,
            )),
            ..Default::default()
        }),
    ));
    let claimed_output = IdempotencyStoreOutput::SingleUseOutputsClaimed(Box::new(
        build_single_use_outputs_claimed_response(SingleUseOutputsClaimedResponseOverrides {
            claimed_outputs: Some(RecoveredSingleUseInputs::from_custody_slots(claimed_slots)),
            ..Default::default()
        }),
    ));

    // Act
    let rendered_cases = [
        ("IdempotencyStorePayload", format!("{acquire_payload:?}")),
        ("StageResumedOrReplay", format!("{resumed_output:?}")),
        ("SettleStageOutcome", format!("{settle_input:?}")),
        ("StageOutcomeSettled", format!("{settled_output:?}")),
        ("SingleUseOutputsClaimed", format!("{claimed_output:?}")),
    ];

    // Assert
    for (case_name, rendered) in rendered_cases {
        assert!(
            rendered.contains("IdentitySigningKey"),
            "{case_name} missing secret form descriptor: {rendered}"
        );
        assert!(
            rendered.contains("PresenceConfirmationNonce"),
            "{case_name} missing public single-use form descriptor: {rendered}"
        );
        assert!(
            rendered.contains("BonehBoyenBls12_381Asset"),
            "{case_name} missing issuance-secret form descriptor: {rendered}"
        );
        for forbidden in [
            "TOP_SECRET_CUSTODY",
            "PUBLIC_SINGLE_USE",
            "84, 79, 80, 95",
            "80, 85, 66, 76",
        ] {
            assert!(
                !rendered.contains(forbidden),
                "{case_name} leaked raw payload bytes ({forbidden}): {rendered}"
            );
        }
    }
} // debug_formatting_renders_form_descriptors_without_exposing_secret_or_single_use_bytes
