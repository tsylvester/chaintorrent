//! Checkpointed `E[256..N]` `PersistEntitlementEnvelope` overflow backfill (`E-UX-05`) and `CD-04` lazy archive fallback helpers for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, FencingToken, InputFingerprint, OutputSlotCustodyMode,
    SettledOutputSlot, SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use chain_port::declaration::{
    BaseRecipientArchiveEnvelopeForm, BaseUnpricedHashCardForm, ChainInputForms, ChainOperation,
    ChainPqRecipientArchiveEnvelopeForm, ChainStagePlanParams, RecoverArchiveEnvelopeInputForms,
    ValidatedBaseOperationScopeParams, ValidatedBaseStagePricingAndHashCard,
    ValidatedChainPqOperationScopeParams, ValidatedChainPqStagePricingAndHashCard,
    ValidatedChainStagePlanBinding, ValidatedChainStagePlanParams, ValidatedOperationIncludedScope,
    VerifiedBaseOperationScope, VerifiedChainPqOperationScope,
};
use chain_port::ledger_views::{
    ArchiveEnvelopeLookupKey, ArchiveEnvelopeSourceKind, ChainIdentifier,
};
use chain_port::quorum_view::{
    QuorumReadQuery, QuorumVerifiedOutput, ReadQuorumViewDeps, ReadQuorumViewParams,
    ReadQuorumViewPayload, read_quorum_view,
};
use custody_port::call::{CustodyCallDeps, CustodyCallParams, CustodyCallPayload, call_custody};
use custody_port::declaration::{CustodyIdentifier, CustodyStagePlanParams};
use custody_port::port::{
    CustodyFamilyInput, CustodyFamilyOutput, CustodyInvocationEnvelope,
    PersistEntitlementEnvelopeRequest, RecoveredEntitlementEnvelope,
};
use envelope_port::declaration::{EnvelopeChannelRole, EnvelopeIdentifier};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyOutcomeRecordFormConstructorParams,
    IdempotencyStoreInputForm, InputFingerprintRecord, InputFingerprintRecordConstructorParams,
    InputFingerprintSlot, InputFingerprintSlotConstructorParams, InputFingerprintSlotForm,
    OutcomeOutputSlotDeclaration, OutcomeOutputSlotDeclarationConstructorParams,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, SettleStageOutcomeRequest, StageLeaseAcquisitionDecision,
};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainIdNarrowing;

use crate::error::{IdentityLifecycleError, RestoreFsmRefusal};
use crate::settings::OverflowEnvelopeChunkPlan;

use super::fsm_helpers::derive_child_key;
use super::identifiers::RESTORE_OVERFLOW_CHUNK_KEY_LABEL_PREFIX;

const OVERFLOW_FINGERPRINT_KEY: &[u8] = b"ct.restore_fsm.overflow_chunk.v1";
const OVERFLOW_FINGERPRINT_CUSTOMIZATION: &[u8] = b"CT-RESTORE-OVERFLOW-CHUNK-FP-V1";

pub(super) struct OverflowBackfillParams<'a> {
    pub(super) custody_deps: &'a CustodyCallDeps,
    pub(super) idempotency_store_deps: &'a IdempotencyStoreCallDeps,
    pub(super) custody_identifier: CustodyIdentifier,
    pub(super) persist_plan_params: CustodyStagePlanParams,
    pub(super) store_params: &'a IdempotencyStoreCallParams,
    pub(super) parent_stage_key: StageIdempotencyKey,
    pub(super) principal_id_form: PrincipalIdFormDescriptor,
    pub(super) plan: OverflowEnvelopeChunkPlan,
    pub(super) overflow_envelopes: Vec<RecoveredEntitlementEnvelope>,
}

pub(super) async fn persist_overflow_envelope_chunks(
    params: OverflowBackfillParams<'_>,
) -> Result<usize, IdentityLifecycleError> {
    let total_chunks = params.plan.chunk_count;
    let chunk_size = usize::from(params.plan.chunk_size);
    if chunk_size == 0_usize || params.overflow_envelopes.is_empty() {
        return Ok(0_usize);
    }

    let mut persisted_count: usize = 0_usize;
    let mut envelope_iter = params.overflow_envelopes.into_iter();
    let mut chunk_index: u16 = 0_u16;

    loop {
        let mut chunk: Vec<RecoveredEntitlementEnvelope> = Vec::with_capacity(chunk_size);
        for _ in 0_usize..chunk_size {
            if let Some(env) = envelope_iter.next() {
                chunk.push(env);
            } else {
                break;
            }
        }
        if chunk.is_empty() {
            break;
        }

        let interrupted = || {
            IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::OverflowBackfillInterrupted {
                chunk_index,
                total_chunks,
            })
        };

        let label = format!("{RESTORE_OVERFLOW_CHUNK_KEY_LABEL_PREFIX}{chunk_index}");
        let chunk_key = derive_child_key(
            params.parent_stage_key,
            label.as_bytes(),
            RestoreFsmRefusal::OverflowBackfillInterrupted {
                chunk_index,
                total_chunks,
            },
        )?;

        let slot_decl =
            OutcomeOutputSlotDeclaration::try_new(OutcomeOutputSlotDeclarationConstructorParams {
                slot_index: 0_u16,
                custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                single_use_custody_form: None,
            })
            .map_err(|_| interrupted())?;
        let expected_outcome_form =
            IdempotencyOutcomeRecordForm::try_new(IdempotencyOutcomeRecordFormConstructorParams {
                minimum_record_version: SettlementOutcomeRecordVersion::V1,
                arm_form: IdempotencyOutcomeArmForm::OutputProducts {
                    output_slots: vec![slot_decl],
                },
            })
            .map_err(|_| interrupted())?;

        let fp_bytes = chunk_index.to_be_bytes();
        let composite_fp = InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key: OVERFLOW_FINGERPRINT_KEY,
            customization: OVERFLOW_FINGERPRINT_CUSTOMIZATION,
            public_input_bytes: &fp_bytes,
            secret_digests: &[],
        })
        .map_err(|_| interrupted())?;
        let fp_slot_form = InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 16_usize,
        };
        let fp_slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
            slot_index: 0_u16,
            slot_form: fp_slot_form,
            slot_digest: composite_fp.keyed_digest(),
        })
        .map_err(|_| interrupted())?;
        let input_fingerprint =
            InputFingerprintRecord::try_new(InputFingerprintRecordConstructorParams {
                composite_fingerprint: composite_fp,
                slots: vec![fp_slot],
            })
            .map_err(|_| interrupted())?;

        let acquire_out = call_idempotency_store(
            params.idempotency_store_deps,
            params.store_params.clone(),
            IdempotencyStoreCallPayload {
                execution_context: IdempotencyCallExecutionContext {
                    run_key: params.parent_stage_key,
                    call_started_at_unix_millis: chunk_key.issued_at_unix_millis(),
                },
                operation_slots: IdempotencyStoreOperationSlotForms::AcquireStageLease {
                    scope_kind: chunk_key.scope_kind(),
                    fingerprint_slots: vec![fp_slot_form],
                    custody_slots: Vec::new(),
                    deduplication_form: None,
                    expected_outcome_form: expected_outcome_form.clone(),
                    expected_issuance_scope: None,
                    expected_artifact_commitment_scheme: None,
                    expected_replay_keying_mode: None,
                    required_minimum_settlement_tier: None,
                },
                store_payload: IdempotencyStorePayload {
                    input_form: IdempotencyStoreInputForm::AcquireStageLease {
                        scope_kind: chunk_key.scope_kind(),
                        fingerprint_slots: vec![fp_slot_form],
                        custody_slots: Vec::new(),
                        deduplication_form: None,
                        expected_outcome_form: expected_outcome_form.clone(),
                    },
                    input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                        AcquireStageLeaseRequest {
                            stage_key: chunk_key,
                            input_fingerprint,
                            single_use_custody_inputs: Vec::new(),
                            deduplication_identity: None,
                            expected_outcome_form: expected_outcome_form.clone(),
                        },
                    )),
                },
            },
        )
        .await
        .map_err(|_| interrupted())?;

        let fencing_token: Option<FencingToken> = match acquire_out {
            IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match resp.decision {
                StageLeaseAcquisitionDecision::LeaseGranted(grant) => {
                    Some(grant.active_fencing_token)
                }
                StageLeaseAcquisitionDecision::SettledReplay(_) => None,
            },
            IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::StageOutcomeSettled(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
                return Err(interrupted());
            }
        };

        let chunk_len = chunk.len();
        if let Some(active_token) = fencing_token {
            for (env_idx, env) in chunk.into_iter().enumerate() {
                let env_label = format!("{label}_item_{env_idx}");
                let env_key = derive_child_key(
                    chunk_key,
                    env_label.as_bytes(),
                    RestoreFsmRefusal::OverflowBackfillInterrupted {
                        chunk_index,
                        total_chunks,
                    },
                )?;
                let custody_out = call_custody(
                    params.custody_deps,
                    CustodyCallParams {
                        identifier: params.custody_identifier,
                        plan_params: params.persist_plan_params,
                    },
                    CustodyCallPayload {
                        idempotency_key: env_key,
                        envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                            CustodyFamilyInput::PersistEntitlementEnvelope(Box::new(
                                PersistEntitlementEnvelopeRequest {
                                    principal_id_form: params.principal_id_form,
                                    entitlement_id: env.entitlement_id,
                                    interval_index: env.interval_index,
                                    parameter_set_digest: env.parameter_set_digest,
                                    envelope: env.envelope,
                                    presence_confirmation_nonce: None,
                                },
                            )),
                        )),
                    },
                )
                .await
                .map_err(|_| interrupted())?;

                match custody_out {
                    CustodyFamilyOutput::PersistEntitlementEnvelope(_) => {}
                    CustodyFamilyOutput::ProvisionRootAuthority(_)
                    | CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(_)
                    | CustodyFamilyOutput::StoreErasedRzIssuanceSecret(_)
                    | CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(_)
                    | CustodyFamilyOutput::FinalizeVerifiedUpgrade(_)
                    | CustodyFamilyOutput::RecoverRootFromHolderSeed(_)
                    | CustodyFamilyOutput::PurgeRevokedDeviceCustody(_)
                    | CustodyFamilyOutput::ReadCustodiedMaterial(_) => {
                        return Err(interrupted());
                    }
                }
            }

            let settled_slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                slot_index: 0_u16,
                custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                encoded_bytes: chunk_index.to_be_bytes().to_vec(),
            })
            .map_err(|_| interrupted())?;
            let settled_envelope =
                SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
                    record_version: SettlementOutcomeRecordVersion::V1,
                    fencing_token: active_token,
                    settled_at_unix_millis: chunk_key.issued_at_unix_millis(),
                    payload: SettlementOutcomePayload::OutputProducts {
                        slots: vec![settled_slot],
                    },
                })
                .map_err(|_| interrupted())?;
            let outcome_record =
                IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
                    namespace: params.store_params.plan_params.namespace().clone(),
                    stage_key: chunk_key,
                    input_fingerprint: composite_fp,
                    deduplication_identity: None,
                    envelope: settled_envelope,
                    output_slot_declarations: vec![slot_decl],
                })
                .map_err(|_| interrupted())?;

            let settle_out = call_idempotency_store(
                params.idempotency_store_deps,
                params.store_params.clone(),
                IdempotencyStoreCallPayload {
                    execution_context: IdempotencyCallExecutionContext {
                        run_key: params.parent_stage_key,
                        call_started_at_unix_millis: chunk_key.issued_at_unix_millis(),
                    },
                    operation_slots: IdempotencyStoreOperationSlotForms::SettleStageOutcome {
                        scope_kind: chunk_key.scope_kind(),
                        record_version: SettlementOutcomeRecordVersion::V1,
                        outcome_form: expected_outcome_form.clone(),
                        observed_fact_kind: None,
                    },
                    store_payload: IdempotencyStorePayload {
                        input_form: IdempotencyStoreInputForm::SettleStageOutcome {
                            scope_kind: chunk_key.scope_kind(),
                            record_version: SettlementOutcomeRecordVersion::V1,
                            outcome_form: expected_outcome_form,
                            observed_fact_kind: None,
                        },
                        input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                            SettleStageOutcomeRequest {
                                fencing_token: active_token,
                                outcome_record,
                                single_use_output_custody: Vec::new(),
                            },
                        )),
                    },
                },
            )
            .await
            .map_err(|_| interrupted())?;

            match settle_out {
                IdempotencyStoreOutput::StageOutcomeSettled(_) => {}
                IdempotencyStoreOutput::StageLeaseOrReplay(_)
                | IdempotencyStoreOutput::StageResumedOrReplay(_)
                | IdempotencyStoreOutput::StageLeaseRenewed(_)
                | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
                | IdempotencyStoreOutput::SagaRunCheckpointed(_)
                | IdempotencyStoreOutput::LapsedRecordsListed(_)
                | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
                    return Err(interrupted());
                }
            }
        }

        persisted_count = persisted_count.saturating_add(chunk_len);
        chunk_index = chunk_index.saturating_add(1_u16);
    }

    Ok(persisted_count)
}

pub(super) async fn execute_cd04_lazy_archive_fallback(
    quorum_deps: &ReadQuorumViewDeps,
    base_quorum_params: &ReadQuorumViewParams,
    base_quorum_payload: &ReadQuorumViewPayload,
    lookup_keys: Vec<ArchiveEnvelopeLookupKey>,
) -> Result<usize, IdentityLifecycleError> {
    if lookup_keys.is_empty() {
        return Ok(0_usize);
    }

    let chain_id = base_quorum_params.chain_identifier;
    let caip2 = base_quorum_params
        .plan_params
        .required_access_scope()
        .caip2_chain_id()
        .clone();
    let archive_plan = match caip2.into_narrowing() {
        Caip2ChainIdNarrowing::Eip155(eip155) => {
            let operation_scope =
                VerifiedBaseOperationScope::from_validated(ValidatedBaseOperationScopeParams {
                    caip2_chain_id: eip155,
                    allowlisted_contracts: None,
                    operation_and_scope:
                        ValidatedOperationIncludedScope::NoNamespacesArchivePermitted {
                            target_operation: ChainOperation::RecoverArchiveEnvelope,
                            additional_operations: BTreeSet::new(),
                        },
                });
            ChainStagePlanParams::from_validated(ValidatedChainStagePlanParams {
                chain_binding: ValidatedChainStagePlanBinding::Base {
                    operation_scope,
                    pricing_and_hash_card: ValidatedBaseStagePricingAndHashCard::Unpriced {
                        minimum_tier: base_quorum_params.plan_params.minimum_settlement_tier(),
                        expected_hash_card_form: Some(BaseUnpricedHashCardForm::PublicRightsHolder),
                    },
                    expected_verifier_form: None,
                    expected_archive_envelope_form: Some(
                        BaseRecipientArchiveEnvelopeForm::C12MpCat5AssetMlwe,
                    ),
                },
                expected_content_terms_form: None,
                expected_payment_asset_form: None,
                observation_correlation_scope: base_quorum_params
                    .plan_params
                    .observation_correlation_scope(),
            })
        }
        Caip2ChainIdNarrowing::ChainPq(chainpq) => {
            let operation_scope = VerifiedChainPqOperationScope::from_validated(
                ValidatedChainPqOperationScopeParams {
                    caip2_chain_id: chainpq,
                    allowlisted_contracts: None,
                    operation_and_scope:
                        ValidatedOperationIncludedScope::NoNamespacesArchivePermitted {
                            target_operation: ChainOperation::RecoverArchiveEnvelope,
                            additional_operations: BTreeSet::new(),
                        },
                },
            );
            ChainStagePlanParams::from_validated(ValidatedChainStagePlanParams {
                chain_binding: ValidatedChainStagePlanBinding::ChainPq {
                    operation_scope,
                    release_compatibility_form:
                        ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                    pricing_and_hash_card:
                        ValidatedChainPqStagePricingAndHashCard::UnpricedCatalog {
                            minimum_tier: base_quorum_params.plan_params.minimum_settlement_tier(),
                            expected_hash_card_form: None,
                        },
                    expected_verifier_form: None,
                    expected_archive_envelope_form: Some(
                        ChainPqRecipientArchiveEnvelopeForm::Cat5AssetMlwe,
                    ),
                },
                expected_content_terms_form: None,
                expected_payment_asset_form: None,
                observation_correlation_scope: base_quorum_params
                    .plan_params
                    .observation_correlation_scope(),
            })
        }
    };

    let source_kind = match chain_id {
        ChainIdentifier::Base => ArchiveEnvelopeSourceKind::BaseCalldataOrEventLog,
        ChainIdentifier::ChainPq => ArchiveEnvelopeSourceKind::ChainPqSegregatedTxEnvelopeTree,
    };

    let mut recovered_count: usize = 0_usize;
    for lookup_key in lookup_keys {
        let archive_input_forms =
            ChainInputForms::RecoverArchiveEnvelope(RecoverArchiveEnvelopeInputForms {
                chain_identifier: chain_id,
                principal_form: chain_id.principal_form(),
                entitlement_form: chain_id.entitlement_form(),
                interval_form: lookup_key.interval_index().form_descriptor(),
                envelope_member: EnvelopeIdentifier::MlweCat5,
                channel_role: EnvelopeChannelRole::RecipientDelivery,
                source_kind,
                envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            });
        let mut req_params = base_quorum_params.clone();
        req_params.plan_params = archive_plan.clone();
        req_params.input_forms = archive_input_forms;

        let mut req_payload = base_quorum_payload.clone();
        req_payload.query = QuorumReadQuery::ArchiveEnvelopeRecovery { lookup_key };

        let quorum_out = read_quorum_view(quorum_deps, req_params, req_payload)
            .await
            .map_err(|err| IdentityLifecycleError::QuorumView(Box::new(err)))?;

        match quorum_out.verified_output {
            QuorumVerifiedOutput::ArchiveEnvelopeRecovery(_) => {
                recovered_count = recovered_count.saturating_add(1_usize);
            }
            QuorumVerifiedOutput::SettlementHead(_)
            | QuorumVerifiedOutput::ReferenceTierInspection(_)
            | QuorumVerifiedOutput::SingleAuthorization(_)
            | QuorumVerifiedOutput::AuthorizationBatch(_)
            | QuorumVerifiedOutput::DeploymentAndLocators(_)
            | QuorumVerifiedOutput::AssetSupplyAndParameterSets(_)
            | QuorumVerifiedOutput::EntitlementTransitionsAndLocks(_)
            | QuorumVerifiedOutput::GrantRequestsBatch(_)
            | QuorumVerifiedOutput::AccountAndEnvelopeKeys(_)
            | QuorumVerifiedOutput::StateAndEventProofs(_) => {
                return Err(IdentityLifecycleError::RestoreFsm(
                    RestoreFsmRefusal::QuorumPreflightHalted,
                ));
            }
        }
    }

    Ok(recovered_count)
}
