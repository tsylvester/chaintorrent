//! Shared test primitives (`poll_ready`, `ScriptedFilesystemPort`, `NoEffectStoreWrapper`) plus closed-identifier and ordering unit tests for [`super`].

use std::collections::{BTreeSet, VecDeque};
use std::fmt::Debug;
use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedSettlementFactKind, SettlementOutcomeKind, SettlementOutcomePayload,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespaceOverrides, IdempotencyOutcomeRecordForm, IdempotencyStoreOutputForm,
    IdempotencyStorePlanParamsConstructorParamsOverrides, ObservedSettlementOutcomeFormParams,
    SingleUseCustodySlot, build_idempotency_namespace, build_idempotency_store_plan_params,
};
use idempotency_store_port::error::RecoveredSingleUseInputs;
use idempotency_store_port::port::{
    IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStoreInput,
    IdempotencyStoreOutput, IdempotencyStorePayload, IdempotencyStorePortParams,
    StageOutcomeSettledResponse,
};
use idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute;
use protocol_products::merkle_commitment::MERKLE_ROOT_BYTE_LENGTH;

use crate::declaration::FilesystemOperationKind;
use crate::port::{
    FilesystemPortCallFuture, FilesystemPortCallParams, FilesystemPortCallPayload,
    FilesystemPortCallResult, IFilesystemPort,
};

use super::{
    FILESYSTEM_MERKLE_OUTCOME_SUMMARY_BYTES, FILESYSTEM_NO_EFFECT_OBSERVED_FACT_BYTES,
    FILESYSTEM_OUTCOME_FACT_FRAME_VERSION, FILESYSTEM_PUBLIC_OUTCOME_SUMMARY_BYTES,
    FILESYSTEM_SETTLED_OUTPUT_SLOT_INDEX, FilesystemNoEffectSettlementPolicy,
    FilesystemReconcileContextError, FilesystemReconcileDisposition, FilesystemReconcileDomain,
    FilesystemReconcileOutcomeKind, FilesystemTargetProbeState,
    FilesystemTargetProbeSummaryOverrides, ReconcileFilesystemStageParamsOverrides,
    build_filesystem_target_probe_summary, build_reconcile_filesystem_stage_params,
};

pub(super) fn poll_ready<F: Future>(future: F) -> F::Output {
    let mut pinned = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("reconcile unit-test future unexpectedly yielded Poll::Pending"),
    }
}

#[derive(Clone, Debug)]
pub(super) struct RecordedFsCall {
    pub(super) operation_kind: FilesystemOperationKind,
    pub(super) optional_fencing_token: Option<FencingToken>,
    pub(super) is_resume: bool,
}

pub(super) struct ScriptedFilesystemPort {
    responses: Mutex<VecDeque<FilesystemPortCallResult>>,
    calls: Mutex<Vec<RecordedFsCall>>,
}

impl ScriptedFilesystemPort {
    pub(super) fn new(responses: Vec<FilesystemPortCallResult>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(VecDeque::from(responses)),
            calls: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn recorded_calls(&self) -> Vec<RecordedFsCall> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl IFilesystemPort for ScriptedFilesystemPort {
    fn invoke<'a>(
        &'a self,
        params: FilesystemPortCallParams,
        payload: FilesystemPortCallPayload,
    ) -> FilesystemPortCallFuture<'a> {
        let is_resume = match payload.envelope {
            crate::port::FilesystemInvocationEnvelope::Fresh(_) => false,
            crate::port::FilesystemInvocationEnvelope::ResumeByKey(_) => true,
        };
        self.calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(RecordedFsCall {
                operation_kind: params.plan_params.operation_kind(),
                optional_fencing_token: payload.optional_fencing_token,
                is_resume,
            });
        let next = self
            .responses
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
            .expect("scripted filesystem port has a queued response for every invocation");
        Box::pin(std::future::ready(next))
    }
}

pub(super) struct NoEffectStoreWrapper {
    inner: IdempotencyStorePortSubstitute,
    released_slots: Mutex<Vec<SingleUseCustodySlot>>,
    settled_observed_bytes: Mutex<Option<Vec<u8>>>,
}

impl NoEffectStoreWrapper {
    pub(super) fn new(
        inner: IdempotencyStorePortSubstitute,
        released_slots: Vec<SingleUseCustodySlot>,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner,
            released_slots: Mutex::new(released_slots),
            settled_observed_bytes: Mutex::new(None),
        })
    }

    pub(super) fn captured_observed_fact_bytes(&self) -> Option<Vec<u8>> {
        self.settled_observed_bytes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl IIdempotencyStorePort for NoEffectStoreWrapper {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        match &payload.input {
            IdempotencyStoreInput::SettleStageOutcome(req) => {
                match req.outcome_record.envelope().payload() {
                    SettlementOutcomePayload::ObservedSettlement(obs)
                        if obs.fact_kind() == ObservedSettlementFactKind::NoEffectObserved =>
                    {
                        *self
                            .settled_observed_bytes
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) =
                            Some(obs.observed_fact_bytes().to_vec());
                        let slots: Vec<SingleUseCustodySlot> = self
                            .released_slots
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .drain(..)
                            .collect();
                        let settled_at = req.outcome_record.settled_at_unix_millis();
                        let retention_expires = settled_at.saturating_add(
                            params
                                .plan_params
                                .timing_policy()
                                .retention_duration_millis(),
                        );
                        let resp = StageOutcomeSettledResponse {
                            output_form: IdempotencyStoreOutputForm::StageOutcomeSettled {
                                namespace: params.plan_params.namespace().clone(),
                                scope_kind: req.outcome_record.stage_key().scope_kind(),
                                record_version: req.outcome_record.record_version(),
                                outcome_form:
                                    IdempotencyOutcomeRecordForm::from_observed_settlement_form(
                                        ObservedSettlementOutcomeFormParams {
                                            minimum_record_version: req
                                                .outcome_record
                                                .record_version(),
                                            allowed_fact_kind: Some(
                                                ObservedSettlementFactKind::NoEffectObserved,
                                            ),
                                        },
                                    ),
                            },
                            stage_key: req.outcome_record.stage_key(),
                            settled_fencing_token: req.fencing_token,
                            outcome_kind: SettlementOutcomeKind::ObservedServiceSettlement,
                            observed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
                            settled_at_unix_millis: settled_at,
                            retention_expires_at_unix_millis: retention_expires,
                            output_custody_confirmations: Vec::new(),
                            released_unconsumed_inputs:
                                RecoveredSingleUseInputs::from_custody_slots(slots),
                        };
                        return Box::pin(std::future::ready(Ok(
                            IdempotencyStoreOutput::StageOutcomeSettled(Box::new(resp)),
                        )));
                    }
                    SettlementOutcomePayload::ObservedSettlement(_)
                    | SettlementOutcomePayload::OutputProducts { .. } => {}
                }
            }
            IdempotencyStoreInput::AcquireStageLease(_)
            | IdempotencyStoreInput::ResumeStageByKey(_)
            | IdempotencyStoreInput::RenewStageLease(_)
            | IdempotencyStoreInput::ClaimSingleUseOutputs(_)
            | IdempotencyStoreInput::CheckpointSagaRun(_)
            | IdempotencyStoreInput::ListLapsedRecords(_)
            | IdempotencyStoreInput::PurgeExpiredRecords(_) => {}
        }
        self.inner.invoke(params, payload)
    }
}

/// Covers: XA-03@v2, BRANCH-RECONCILE-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-RECONCILE-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-RECONCILE-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-RECONCILE-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-RECONCILE-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE, BRANCH-CLOSED-SET-ORDER
/// Contract: Every closed reconcile identifier enum maps distinct canonical snake-case names and strictly ascending nonzero wire codes matching ALL and BTreeSet order, round-trips via try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>, and refuses unknown names and zero/out-of-range wire codes with typed domain errors.
/// Arrange: all five closed reconcile identifier ALL slices alongside unknown names and invalid wire codes (0 and max+1).
/// Act: inspect name(), wire_code(), try_from_name, TryFrom<&str>, try_from_wire_code, TryFrom<u8>, and BTreeSet ordering across all five domains, plus framing width constants.
/// Assert: all five domains satisfy strict Ord/wire_code bijection, valid admissions succeed, invalid admissions equal exact UnknownIdentifierName/UnknownWireCode errors, and framing constants match their declared widths.
#[test]
fn closed_reconcile_identifiers_round_trip_refuse_unknowns_and_order_deterministically() {
    // Arrange
    assert_eq!(FILESYSTEM_SETTLED_OUTPUT_SLOT_INDEX, 0_u16);
    assert_eq!(FILESYSTEM_OUTCOME_FACT_FRAME_VERSION, 1_u8);
    assert_eq!(FILESYSTEM_PUBLIC_OUTCOME_SUMMARY_BYTES, 24_usize);
    assert_eq!(
        FILESYSTEM_MERKLE_OUTCOME_SUMMARY_BYTES,
        24_usize + MERKLE_ROOT_BYTE_LENGTH
    );
    assert_eq!(FILESYSTEM_NO_EFFECT_OBSERVED_FACT_BYTES, 16_usize);

    fn assert_domain_contract<T>(
        domain: FilesystemReconcileDomain,
        all: &[T],
        expected_names: &[&'static str],
        name_fn: fn(T) -> &'static str,
        code_fn: fn(T) -> u8,
        from_name: fn(&str) -> Result<T, FilesystemReconcileContextError>,
        from_code: fn(u8) -> Result<T, FilesystemReconcileContextError>,
    ) where
        T: Copy
            + Ord
            + Debug
            + TryFrom<&'static str, Error = FilesystemReconcileContextError>
            + TryFrom<u8, Error = FilesystemReconcileContextError>,
    {
        assert_eq!(all.len(), expected_names.len());
        let ordered: Vec<T> = all
            .iter()
            .rev()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        assert_eq!(ordered.as_slice(), all);
        for (idx, (&variant, &expected_name)) in all.iter().zip(expected_names.iter()).enumerate() {
            let expected_code = u8::try_from(idx + 1).expect("variant count fits u8");
            assert_eq!(name_fn(variant), expected_name);
            assert_eq!(code_fn(variant), expected_code);
            assert_eq!(from_name(expected_name), Ok(variant));
            assert_eq!(T::try_from(expected_name), Ok(variant));
            assert_eq!(from_code(expected_code), Ok(variant));
            assert_eq!(T::try_from(expected_code), Ok(variant));
        }
        assert_eq!(
            from_name("unrecognized_variant"),
            Err(FilesystemReconcileContextError::UnknownIdentifierName {
                domain,
                unrecognized_name: "unrecognized_variant".to_owned(),
            })
        );
        assert_eq!(
            T::try_from("unrecognized_variant"),
            Err(FilesystemReconcileContextError::UnknownIdentifierName {
                domain,
                unrecognized_name: "unrecognized_variant".to_owned(),
            })
        );
        assert_eq!(
            from_code(0_u8),
            Err(FilesystemReconcileContextError::UnknownWireCode {
                domain,
                wire_code: 0_u8,
            })
        );
        assert_eq!(
            T::try_from(0_u8),
            Err(FilesystemReconcileContextError::UnknownWireCode {
                domain,
                wire_code: 0_u8,
            })
        );
        let too_high = u8::try_from(all.len() + 1).expect("max+1 fits u8");
        assert_eq!(
            from_code(too_high),
            Err(FilesystemReconcileContextError::UnknownWireCode {
                domain,
                wire_code: too_high,
            })
        );
        assert_eq!(
            T::try_from(too_high),
            Err(FilesystemReconcileContextError::UnknownWireCode {
                domain,
                wire_code: too_high,
            })
        );
    }

    // Act & Assert
    assert_domain_contract(
        FilesystemReconcileDomain::Domain,
        &FilesystemReconcileDomain::ALL,
        &[
            "domain",
            "no_effect_policy",
            "outcome_flavor",
            "failure_disposition",
            "target_observation",
        ],
        FilesystemReconcileDomain::name,
        FilesystemReconcileDomain::wire_code,
        FilesystemReconcileDomain::try_from_name,
        FilesystemReconcileDomain::try_from_wire_code,
    );
    assert_domain_contract(
        FilesystemReconcileDomain::NoEffectPolicy,
        &FilesystemNoEffectSettlementPolicy::ALL,
        &[
            "retain_in_flight_for_retry_or_escalation",
            "settle_observed_no_effect_on_value_refusal",
        ],
        FilesystemNoEffectSettlementPolicy::name,
        FilesystemNoEffectSettlementPolicy::wire_code,
        FilesystemNoEffectSettlementPolicy::try_from_name,
        FilesystemNoEffectSettlementPolicy::try_from_wire_code,
    );
    assert_domain_contract(
        FilesystemReconcileDomain::OutcomeFlavor,
        &FilesystemReconcileOutcomeKind::ALL,
        &[
            "already_settled_replay",
            "reconciled_committed",
            "settled_no_effect",
        ],
        FilesystemReconcileOutcomeKind::name,
        FilesystemReconcileOutcomeKind::wire_code,
        FilesystemReconcileOutcomeKind::try_from_name,
        FilesystemReconcileOutcomeKind::try_from_wire_code,
    );
    assert_domain_contract(
        FilesystemReconcileDomain::FailureDisposition,
        &FilesystemReconcileDisposition::ALL,
        &[
            "pre_reclamation_refusal",
            "active_lease_conflict",
            "retryable_transient",
            "unresolvable_escalation_required",
        ],
        FilesystemReconcileDisposition::name,
        FilesystemReconcileDisposition::wire_code,
        FilesystemReconcileDisposition::try_from_name,
        FilesystemReconcileDisposition::try_from_wire_code,
    );
    assert_domain_contract(
        FilesystemReconcileDomain::TargetObservation,
        &FilesystemTargetProbeState::ALL,
        &["not_probed", "observed_absent", "observed_present"],
        FilesystemTargetProbeState::name,
        FilesystemTargetProbeState::wire_code,
        FilesystemTargetProbeState::try_from_name,
        FilesystemTargetProbeState::try_from_wire_code,
    );
} // closed_reconcile_identifiers_round_trip_refuse_unknowns_and_order_deterministically

/// Covers: XA-03@v2, BRANCH-RECONCILE-DISPOSITION-ESCALATION-FLAG, BRANCH-CLOSED-SET-ORDER
/// Contract: FilesystemReconcileDisposition::requires_operator_escalation returns true solely on UnresolvableEscalationRequired, and ReconcileFilesystemStageParams and FilesystemTargetProbeSummary order deterministically in BTreeSet.
/// Arrange: all four FilesystemReconcileDisposition variants, two ReconcileFilesystemStageParams differing in store namespace, and two FilesystemTargetProbeSummary values differing in probe_state.
/// Act: evaluate requires_operator_escalation across all four dispositions and insert both ordered struct pairs into BTreeSet in reverse order.
/// Assert: only UnresolvableEscalationRequired returns true, and BTreeSet preserves deterministic ascending field order on both structs.
#[test]
fn disposition_escalation_flag_and_ordered_structs_behave_deterministically() {
    // Arrange
    let expected_flags = [
        (FilesystemReconcileDisposition::PreReclamationRefusal, false),
        (FilesystemReconcileDisposition::ActiveLeaseConflict, false),
        (FilesystemReconcileDisposition::RetryableTransient, false),
        (
            FilesystemReconcileDisposition::UnresolvableEscalationRequired,
            true,
        ),
    ];
    let probe_not = build_filesystem_target_probe_summary(FilesystemTargetProbeSummaryOverrides {
        probe_state: Some(FilesystemTargetProbeState::NotProbed),
        ..Default::default()
    });
    let probe_present =
        build_filesystem_target_probe_summary(FilesystemTargetProbeSummaryOverrides {
            probe_state: Some(FilesystemTargetProbeState::ObservedPresent),
            ..Default::default()
        });
    let ns_a =
        build_idempotency_store_plan_params(IdempotencyStorePlanParamsConstructorParamsOverrides {
            namespace: Some(build_idempotency_namespace(IdempotencyNamespaceOverrides {
                namespace: Some("stage.alpha".to_owned()),
            })),
            ..Default::default()
        });
    let ns_z =
        build_idempotency_store_plan_params(IdempotencyStorePlanParamsConstructorParamsOverrides {
            namespace: Some(build_idempotency_namespace(IdempotencyNamespaceOverrides {
                namespace: Some("stage.zeta".to_owned()),
            })),
            ..Default::default()
        });
    let params_a =
        build_reconcile_filesystem_stage_params(ReconcileFilesystemStageParamsOverrides {
            store_plan_params: Some(ns_a),
            ..Default::default()
        });
    let params_z =
        build_reconcile_filesystem_stage_params(ReconcileFilesystemStageParamsOverrides {
            store_plan_params: Some(ns_z),
            ..Default::default()
        });

    // Act
    let actual_flags: Vec<_> = FilesystemReconcileDisposition::ALL
        .iter()
        .copied()
        .map(|d| (d, d.requires_operator_escalation()))
        .collect();
    let ordered_probes: Vec<_> = BTreeSet::from([probe_present, probe_not])
        .into_iter()
        .collect();
    let ordered_params: Vec<_> = BTreeSet::from([params_z.clone(), params_a.clone()])
        .into_iter()
        .collect();

    // Assert
    assert_eq!(actual_flags.as_slice(), expected_flags.as_slice());
    assert_eq!(ordered_probes, vec![probe_not, probe_present]);
    assert_eq!(ordered_params, vec![params_a, params_z]);
} // disposition_escalation_flag_and_ordered_structs_behave_deterministically
