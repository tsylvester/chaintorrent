//! Internal default in-memory `IIdempotencyStorePort` stub and store-call parameter builder supporting [`super::mock`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::FencingToken;
use boundary_wrappers::secret_wrapper::{KeyedDigest, build_keyed_digest};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceiptOverrides, build_single_use_commit_receipt,
};
use firewall_port::call::{
    FirewallCallDeps, FirewallCallDepsConstructorParamsOverrides, FirewallPortHandle,
    build_firewall_call_deps, build_firewall_call_params, build_firewall_registered_member,
};
use firewall_port::port::{
    FirewallPortFuture, FirewallPortParams, FirewallPortPayload, IFirewallPort,
    build_firewall_output,
};
use idempotency_store_port::call::IdempotencyStoreCallParams;
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStoreOutputForm, IdempotencyStorePlanParams, RetentionAndLeasePolicy,
    RetentionAndLeasePolicyConstructorParams, SingleUseCustodySlotForm,
    build_idempotency_namespace, build_idempotency_outcome_record_form,
    build_input_fingerprint_record, build_retention_and_lease_policy,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, PreCustodyRefusalErrorParams, RecoveredSingleUseInputs,
};
use idempotency_store_port::port::{
    CustodyCommitConfirmation, IIdempotencyStorePort, IdempotencyStoreCallFuture,
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    IdempotencyStorePortParams, ResumedInFlightStage, StageLeaseAcquisitionDecision,
    StageLeaseGrant, StageLeaseOrReplayResponse, StageOutcomeSettledResponse, StageResumeDecision,
    StageResumedOrReplayResponse,
};

pub(super) const DEFAULT_CALL_STARTED_AT_UNIX_MILLIS: u64 = 1_740_000_000_000_u64;
const DEFAULT_RETENTION_DURATION_MILLIS: u64 = 600_000_u64;

pub(super) struct MockCoordinatorIdempotencyStorePort;

impl IIdempotencyStorePort for MockCoordinatorIdempotencyStorePort {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        Box::pin(async move {
            let namespace = params.plan_params.namespace().clone();
            let lease_ttl = params.plan_params.timing_policy().lease_duration_millis();
            let retention = params
                .plan_params
                .timing_policy()
                .retention_duration_millis();
            match payload.input {
                IdempotencyStoreInput::AcquireStageLease(req) => {
                    let granted_at = req
                        .stage_key
                        .issued_at_unix_millis()
                        .max(DEFAULT_CALL_STARTED_AT_UNIX_MILLIS);
                    let mut custody_confirmations =
                        Vec::with_capacity(req.single_use_custody_inputs.len());
                    let mut custody_slots = Vec::with_capacity(req.single_use_custody_inputs.len());
                    for slot in req.single_use_custody_inputs {
                        let slot_index = slot.slot_index();
                        let slot_form = slot.slot_form();
                        custody_slots.push(slot_form);
                        let payload_digest: KeyedDigest = build_keyed_digest(Default::default());
                        let form_descriptor = match slot_form {
                            SingleUseCustodySlotForm::RawWrapper(f) => Some(f),
                            SingleUseCustodySlotForm::DeploymentAllocation(_)
                            | SingleUseCustodySlotForm::IssuanceSecret(_)
                            | SingleUseCustodySlotForm::SignedIntent(_)
                            | SingleUseCustodySlotForm::ClaimVoucher(_) => None,
                        };
                        custody_confirmations.push(CustodyCommitConfirmation {
                            slot_index,
                            slot_form,
                            payload_digest,
                            commit_receipt: build_single_use_commit_receipt(
                                SingleUseCommitReceiptOverrides {
                                    form_descriptor,
                                    commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
                                },
                            ),
                            encrypted_at_rest: slot_form.requires_at_rest_encryption(),
                        });
                    }
                    let output_form = IdempotencyStoreOutputForm::StageLeaseOrReplay {
                        namespace,
                        scope_kind: req.stage_key.scope_kind(),
                        custody_slots,
                        expected_outcome_form: req.expected_outcome_form,
                    };
                    Ok(IdempotencyStoreOutput::StageLeaseOrReplay(Box::new(
                        StageLeaseOrReplayResponse {
                            output_form,
                            decision: StageLeaseAcquisitionDecision::LeaseGranted(Box::new(
                                StageLeaseGrant {
                                    stage_key: req.stage_key,
                                    active_fencing_token: FencingToken::initial(),
                                    previous_lapsed_token: None,
                                    granted_at_unix_millis: granted_at,
                                    lease_expires_at_unix_millis: granted_at
                                        .saturating_add(lease_ttl),
                                    custody_confirmations,
                                },
                            )),
                        },
                    )))
                }
                IdempotencyStoreInput::ResumeStageByKey(req) => {
                    let granted_at = req
                        .stage_key
                        .issued_at_unix_millis()
                        .max(DEFAULT_CALL_STARTED_AT_UNIX_MILLIS);
                    let previous_lapsed_token = FencingToken::initial();
                    let active_fencing_token = previous_lapsed_token
                        .advance()
                        .unwrap_or(previous_lapsed_token);
                    let expected_outcome_form = req.expected_outcome_form.unwrap_or_else(|| {
                        build_idempotency_outcome_record_form(Default::default())
                    });
                    let output_form = IdempotencyStoreOutputForm::StageResumedOrReplay {
                        namespace,
                        scope_kind: req.stage_key.scope_kind(),
                        custodied_input_slots: Vec::new(),
                        expected_outcome_form,
                    };
                    Ok(IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
                        StageResumedOrReplayResponse {
                            output_form,
                            decision: StageResumeDecision::ReclaimedInFlight(Box::new(
                                ResumedInFlightStage {
                                    stage_key: req.stage_key,
                                    active_fencing_token,
                                    previous_lapsed_token,
                                    granted_at_unix_millis: granted_at,
                                    lease_expires_at_unix_millis: granted_at
                                        .saturating_add(lease_ttl),
                                    recorded_fingerprint: build_input_fingerprint_record(
                                        Default::default(),
                                    ),
                                    recorded_deduplication: None,
                                    in_flight_custody_slots: Vec::new(),
                                },
                            )),
                        },
                    )))
                }
                IdempotencyStoreInput::SettleStageOutcome(req) => {
                    let stage_key = req.outcome_record.stage_key();
                    let outcome_kind = req.outcome_record.outcome_kind();
                    let settled_at = req.outcome_record.settled_at_unix_millis();
                    let output_form = IdempotencyStoreOutputForm::StageOutcomeSettled {
                        namespace,
                        scope_kind: stage_key.scope_kind(),
                        record_version: req.outcome_record.record_version(),
                        outcome_form: build_idempotency_outcome_record_form(Default::default()),
                    };
                    Ok(IdempotencyStoreOutput::StageOutcomeSettled(Box::new(
                        StageOutcomeSettledResponse {
                            output_form,
                            stage_key,
                            settled_fencing_token: req.fencing_token,
                            outcome_kind,
                            observed_fact_kind: None,
                            settled_at_unix_millis: settled_at,
                            retention_expires_at_unix_millis: settled_at.saturating_add(retention),
                            output_custody_confirmations: Vec::new(),
                            released_unconsumed_inputs:
                                RecoveredSingleUseInputs::from_custody_slots(Vec::new()),
                        },
                    )))
                }
                IdempotencyStoreInput::RenewStageLease(_)
                | IdempotencyStoreInput::ClaimSingleUseOutputs(_)
                | IdempotencyStoreInput::CheckpointSagaRun(_)
                | IdempotencyStoreInput::ListLapsedRecords(_)
                | IdempotencyStoreInput::PurgeExpiredRecords(_) => Err(
                    IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                        operation_kind: payload.input_form.operation_kind(),
                        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                        refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                            identifier: IdempotencyStoreIdentifier::Redb,
                        },
                        unconsumed_single_use_slots: Vec::new(),
                    }),
                ),
            }
        })
    }
}

pub(super) fn default_idempotency_store_call_params(
    lease_duration_millis: u64,
) -> IdempotencyStoreCallParams {
    let namespace = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
        namespace: "install.coordinator.stage".to_owned(),
    })
    .unwrap_or_else(|_| build_idempotency_namespace(Default::default()));
    let timing_policy =
        RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
            lease_duration_millis,
            retention_duration_millis: DEFAULT_RETENTION_DURATION_MILLIS.max(lease_duration_millis),
        })
        .unwrap_or_else(|_| build_retention_and_lease_policy(Default::default()));
    let plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace,
        timing_policy,
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
        additional_operations: BTreeSet::from([
            IdempotencyStoreOperationKind::ResumeStageByKey,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        ]),
    });
    IdempotencyStoreCallParams {
        identifier: IdempotencyStoreIdentifier::Redb,
        plan_params,
    }
}

struct MockCoordinatorFirewallPort;

impl IFirewallPort for MockCoordinatorFirewallPort {
    fn invoke<'a>(
        &'a self,
        _params: FirewallPortParams,
        _payload: FirewallPortPayload,
    ) -> FirewallPortFuture<'a> {
        Box::pin(async move { Ok(build_firewall_output(Default::default())) })
    }
}

pub(super) fn default_firewall_call_deps() -> FirewallCallDeps {
    let handle: FirewallPortHandle = Arc::new(MockCoordinatorFirewallPort);
    let member = build_firewall_registered_member(handle, Default::default());
    let default_id = build_firewall_call_params(Default::default()).identifier;
    build_firewall_call_deps(
        BTreeMap::from([(default_id, member)]),
        FirewallCallDepsConstructorParamsOverrides,
    )
}
