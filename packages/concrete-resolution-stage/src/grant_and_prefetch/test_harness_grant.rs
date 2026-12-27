//! Deterministic grant-batch remote port stubs (`IdempotencyStore`, `ChainForms`, `Submission`) for [`super`] unit tests.

use std::collections::BTreeMap;
use std::future::ready;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, SettlementOutcomeKind, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use chain_forms_port::call::{
    ChainFormsCallDeps, ChainFormsCallDepsOverrides, build_chain_forms_call_deps,
};
use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_forms_port::port::IChainFormsPort;
use concrete_chain_forms_evm::concrete::{
    EvmChainFormsConcrete, EvmChainFormsConcreteConstructorParams,
};
use concrete_chain_forms_evm::settings::{
    EvmChainFormsSettingsDeps, EvmChainFormsSettingsParams, admit_evm_chain_forms_settings,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides,
    IdempotencyStoreRegisteredMemberOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreDeclarationOverrides, IdempotencyStoreIdentifier,
    IdempotencyStoreInputForm, IdempotencyStoreOperationKind, IdempotencyStoreOutputForm,
    SingleUseCustodyValue, build_idempotency_store_declaration,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, LiveLeaseConflictContext,
    LiveLeaseConflictContextConstructorParams, PreCustodyRefusalErrorParams,
    RecoveredSingleUseInputs,
};
use idempotency_store_port::port::{
    CustodyCommitConfirmation, IIdempotencyStorePort, IdempotencyStoreCallFuture,
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    IdempotencyStorePortParams, LapsedRecordsListedResponse, StageLeaseAcquisitionDecision,
    StageLeaseGrant, StageLeaseOrReplayResponse, StageOutcomeSettledResponse,
};
use submission_port::call::{
    SubmissionCallDeps, SubmissionCallDepsOverrides, build_submission_call_deps,
};
use submission_port::declaration::{
    SubmissionIdentifier, SubmissionReceiptConstructorParamsOverrides, build_submission_receipt,
};
use submission_port::error::{
    SampleSubmissionMemberError, SettledPostEffectRecoveryAction, SubmissionError,
    SubmissionMemberErrorOutcome, TypedSubmissionMemberErrorParams,
};
use submission_port::port::{
    ISubmissionPort, SubmissionOutput, SubmissionPortFuture, SubmissionPortParams,
    SubmissionPortPayload,
};

#[derive(Clone, Copy)]
pub(super) enum IdempotencyStubBehavior {
    GrantAndSettle,
    LiveLeaseConflict,
}

struct StubIdempotencyStorePort {
    behavior: IdempotencyStubBehavior,
}

impl IIdempotencyStorePort for StubIdempotencyStorePort {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        let ns = params.plan_params.namespace().clone();
        match payload.input {
            IdempotencyStoreInput::AcquireStageLease(req) => match self.behavior {
                IdempotencyStubBehavior::LiveLeaseConflict => {
                    let ctx = LiveLeaseConflictContext::try_new(
                        LiveLeaseConflictContextConstructorParams {
                            namespace: ns,
                            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                            stage_key: req.stage_key,
                            active_fencing_token: FencingToken::initial(),
                            lease_expires_at_unix_millis: req
                                .stage_key
                                .issued_at_unix_millis()
                                .saturating_add(5_000_u64),
                        },
                    )
                    .expect("valid live lease conflict context");
                    let err = IdempotencyStoreError::from_pre_custody_refusal(
                        PreCustodyRefusalErrorParams {
                            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                            refusal: IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(
                                Box::new(ctx),
                            ),
                            unconsumed_single_use_slots: req.single_use_custody_inputs,
                        },
                    );
                    Box::pin(ready(Err(err)))
                }
                IdempotencyStubBehavior::GrantAndSettle => {
                    let mut confirmations = Vec::new();
                    for slot in req.single_use_custody_inputs {
                        let slot_index = slot.slot_index();
                        let slot_form = slot.slot_form();
                        if let SingleUseCustodyValue::SignedIntent(intent) = slot.into_value()
                            && let Ok(receipt) = intent.commit(SingleUseCommitParams {
                                mode: SingleUseCommitMode::DurableStoreCustody,
                            })
                        {
                            confirmations.push(CustodyCommitConfirmation {
                                slot_index,
                                slot_form,
                                payload_digest: KeyedDigest {
                                    bytes: [0x44_u8; KEYED_DIGEST_BYTE_LENGTH],
                                },
                                commit_receipt: receipt,
                                encrypted_at_rest: true,
                            });
                        }
                    }
                    let output_form = IdempotencyStoreOutputForm::StageLeaseOrReplay {
                        namespace: ns,
                        scope_kind: req.stage_key.scope_kind(),
                        custody_slots: confirmations.iter().map(|c| c.slot_form).collect(),
                        expected_outcome_form: req.expected_outcome_form,
                    };
                    let out = IdempotencyStoreOutput::StageLeaseOrReplay(Box::new(
                        StageLeaseOrReplayResponse {
                            output_form,
                            decision: StageLeaseAcquisitionDecision::LeaseGranted(Box::new(
                                StageLeaseGrant {
                                    stage_key: req.stage_key,
                                    active_fencing_token: FencingToken::initial(),
                                    previous_lapsed_token: None,
                                    granted_at_unix_millis: 1_700_000_000_500_u64,
                                    lease_expires_at_unix_millis: 1_700_000_005_500_u64,
                                    custody_confirmations: confirmations,
                                },
                            )),
                        },
                    ));
                    Box::pin(ready(Ok(out)))
                }
            },
            IdempotencyStoreInput::SettleStageOutcome(req) => {
                let stage_key = req.outcome_record.stage_key();
                let IdempotencyStoreInputForm::SettleStageOutcome { outcome_form, .. } =
                    payload.input_form
                else {
                    let err = IdempotencyStoreError::from_pre_custody_refusal(
                        PreCustodyRefusalErrorParams {
                            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                            operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                            refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                                identifier: IdempotencyStoreIdentifier::Redb,
                            },
                            unconsumed_single_use_slots: Vec::new(),
                        },
                    );
                    return Box::pin(ready(Err(err)));
                };
                let out = IdempotencyStoreOutput::StageOutcomeSettled(Box::new(
                    StageOutcomeSettledResponse {
                        output_form: IdempotencyStoreOutputForm::StageOutcomeSettled {
                            namespace: ns,
                            scope_kind: stage_key.scope_kind(),
                            record_version: SettlementOutcomeRecordVersion::V1,
                            outcome_form,
                        },
                        stage_key,
                        settled_fencing_token: req.fencing_token,
                        outcome_kind: SettlementOutcomeKind::OutputProducts,
                        observed_fact_kind: None,
                        settled_at_unix_millis: 1_700_000_000_600_u64,
                        retention_expires_at_unix_millis: 1_700_000_060_600_u64,
                        output_custody_confirmations: Vec::new(),
                        released_unconsumed_inputs: RecoveredSingleUseInputs::from_custody_slots(
                            Vec::new(),
                        ),
                    },
                ));
                Box::pin(ready(Ok(out)))
            }
            IdempotencyStoreInput::ListLapsedRecords(req) => match self.behavior {
                IdempotencyStubBehavior::GrantAndSettle
                | IdempotencyStubBehavior::LiveLeaseConflict => {
                    let out = IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
                        LapsedRecordsListedResponse {
                            output_form: IdempotencyStoreOutputForm::LapsedRecordsListed {
                                namespace: ns,
                                table_kind: req.table_kind,
                                max_records: req.batch_limit,
                            },
                            table_kind: req.table_kind,
                            observed_at_unix_millis: 1_700_000_000_500_u64,
                            entries: Vec::new(),
                            next_cursor: None,
                        },
                    ));
                    Box::pin(ready(Ok(out)))
                }
            },
            IdempotencyStoreInput::ResumeStageByKey(_)
            | IdempotencyStoreInput::RenewStageLease(_)
            | IdempotencyStoreInput::ClaimSingleUseOutputs(_)
            | IdempotencyStoreInput::CheckpointSagaRun(_)
            | IdempotencyStoreInput::PurgeExpiredRecords(_) => {
                let err =
                    IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                        operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
                        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                        refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                            identifier: IdempotencyStoreIdentifier::Redb,
                        },
                        unconsumed_single_use_slots: Vec::new(),
                    });
                Box::pin(ready(Err(err)))
            }
        }
    }
}

pub(super) fn make_idempotency_store_deps(
    behavior: IdempotencyStubBehavior,
) -> IdempotencyStoreCallDeps {
    let decl = build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides::default());
    let member = build_idempotency_store_registered_member(
        Arc::new(StubIdempotencyStorePort { behavior }),
        IdempotencyStoreRegisteredMemberOverrides {
            declaration: Some(decl),
        },
    );
    build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(IdempotencyStoreIdentifier::Redb, member)])),
    })
}

pub(super) fn make_chain_forms_deps() -> Result<ChainFormsCallDeps, String> {
    let settings = admit_evm_chain_forms_settings(
        &EvmChainFormsSettingsDeps {},
        EvmChainFormsSettingsParams {
            expected_member: ChainFormsIdentifier::Evm,
        },
        serde_json::json!({}),
    )
    .map_err(|err| format!("evm settings: {err}"))?;
    let evm: Arc<dyn IChainFormsPort> = Arc::new(EvmChainFormsConcrete::new(
        EvmChainFormsConcreteConstructorParams { settings },
    ));
    Ok(build_chain_forms_call_deps(
        BTreeMap::from([(ChainFormsIdentifier::Evm, evm)]),
        ChainFormsCallDepsOverrides::default(),
    ))
}

#[derive(Clone, Copy)]
pub(super) enum SubmissionStubBehavior {
    AcceptSponsored,
    SettledPostEffectFailure,
}

pub(super) struct StubSubmissionPort {
    pub(super) behavior: SubmissionStubBehavior,
    pub(super) calls: Arc<AtomicUsize>,
}

impl ISubmissionPort for StubSubmissionPort {
    fn invoke<'a>(
        &'a self,
        _params: SubmissionPortParams,
        _payload: SubmissionPortPayload,
    ) -> SubmissionPortFuture<'a> {
        let _ = self.calls.fetch_add(1, Ordering::SeqCst);
        match self.behavior {
            SubmissionStubBehavior::AcceptSponsored => {
                let receipt = build_submission_receipt(
                    SubmissionReceiptConstructorParamsOverrides::default(),
                );
                Box::pin(ready(Ok(SubmissionOutput::Receipt(receipt))))
            }
            SubmissionStubBehavior::SettledPostEffectFailure => {
                let err =
                    SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
                        identifier: SubmissionIdentifier::Paymaster,
                        member_source: Box::new(SampleSubmissionMemberError {
                            label: "post-effect-failure".to_owned(),
                        }),
                        outcome: SubmissionMemberErrorOutcome::SettledPostEffectFailure {
                            recovery_action:
                                SettledPostEffectRecoveryAction::InspectMemberDiagnostics,
                        },
                    });
                Box::pin(ready(Err(err)))
            }
        }
    }
}

pub(super) fn make_submission_deps<'a>(port: &'a StubSubmissionPort) -> SubmissionCallDeps<'a> {
    let dyn_port: &'a dyn ISubmissionPort = port;
    build_submission_call_deps(
        BTreeMap::from([(SubmissionIdentifier::Paymaster, dyn_port)]),
        SubmissionCallDepsOverrides,
    )
}
