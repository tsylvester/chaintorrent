//! `IChainPort` implementation for [`QuorumTestChainPort`] used by [`super`] unit tests.

use std::future::ready;

use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, build_principal_id,
};

use crate::declaration::ChainOperation;
use crate::error::{
    ChainError, ChainPreEffectDisposition, ChainQuorumRefusal, ChainValidErrorParams,
    ChainValidFailureEnvelope, ServiceDeclarationRefusalOverrides, ValidChainQuorumRefusal,
    ValidChainQuorumRefusalParams, ValidQuorumReorg, build_service_declaration_refusal,
};
use crate::ledger_views::{
    AssetLedgerStateViewOverrides, AuthorizationBatchPageViewOverrides,
    AuthorizationItemEvaluationOverrides, ChainAccountStateViewOverrides, ChainIdentifier,
    DeploymentLedgerRecordViewOverrides, EntitlementIntervalStateViewOverrides,
    EntitlementTransitionRecordViewOverrides, GrantRequestBatchPageViewOverrides,
    GrantRequestRecordViewOverrides, PaymentLockStateViewOverrides,
    RecoveredArchiveEnvelopeOverrides, ReferenceTierInspectionViewOverrides,
    RegisteredEnvelopeKeyRecordViewOverrides, SettlementReferenceChainNarrowing,
    build_asset_ledger_state_view, build_authorization_batch_page_view,
    build_authorization_item_evaluation, build_chain_account_state_view,
    build_deployment_ledger_record_view, build_entitlement_interval_state_view,
    build_entitlement_transition_record_view, build_grant_request_batch_page_view,
    build_grant_request_record_view, build_payment_lock_state_view,
    build_recovered_archive_envelope, build_reference_tier_inspection_view,
    build_registered_envelope_key_record_view,
};
use crate::port::{
    AssetLedgerQueryTarget, ChainProofVerificationOutcome, CurrentSettlementReferenceFuture,
    CurrentSettlementReferenceOutput, CurrentSettlementReferenceParams,
    CurrentSettlementReferencePayload, EstimateFeeAndResourcesFuture,
    EstimateFeeAndResourcesParams, EstimateFeeAndResourcesPayload,
    EvaluateAuthorizationBatchFuture, EvaluateAuthorizationBatchOutput,
    EvaluateAuthorizationBatchParams, EvaluateAuthorizationBatchPayload,
    EvaluateAuthorizationFuture, EvaluateAuthorizationOutput, EvaluateAuthorizationParams,
    EvaluateAuthorizationPayload, IChainPort, InspectReferenceTierFuture,
    InspectReferenceTierOutput, InspectReferenceTierParams, InspectReferenceTierPayload,
    ReadAccountAndEnvelopeKeysFuture, ReadAccountAndEnvelopeKeysOutput,
    ReadAccountAndEnvelopeKeysParams, ReadAccountAndEnvelopeKeysPayload,
    ReadAssetSupplyAndParameterSetsFuture, ReadAssetSupplyAndParameterSetsOutput,
    ReadAssetSupplyAndParameterSetsParams, ReadAssetSupplyAndParameterSetsPayload,
    ReadDeploymentAndLocatorsFuture, ReadDeploymentAndLocatorsOutput,
    ReadDeploymentAndLocatorsParams, ReadDeploymentAndLocatorsPayload,
    ReadEntitlementTransitionsAndLocksFuture, ReadEntitlementTransitionsAndLocksOutput,
    ReadEntitlementTransitionsAndLocksParams, ReadEntitlementTransitionsAndLocksPayload,
    ReadGrantRequestsBatchFuture, ReadGrantRequestsBatchOutput, ReadGrantRequestsBatchParams,
    ReadGrantRequestsBatchPayload, ReadServiceDeclarationFuture, ReadServiceDeclarationParams,
    ReadServiceDeclarationPayload, RecoverArchiveEnvelopeFuture, RecoverArchiveEnvelopeOutput,
    RecoverArchiveEnvelopeParams, RecoverArchiveEnvelopePayload, VerifyStateAndEventProofsFuture,
    VerifyStateAndEventProofsOutput, VerifyStateAndEventProofsParams,
    VerifyStateAndEventProofsPayload,
};

use super::test_fixture::{QuorumPortBehavior, QuorumTestChainPort, build_matching_pq_bundle};

impl IChainPort for QuorumTestChainPort {
    fn read_service_declaration<'a>(
        &'a self,
        _params: ReadServiceDeclarationParams,
        _payload: ReadServiceDeclarationPayload,
    ) -> ReadServiceDeclarationFuture<'a> {
        Box::pin(ready(Err(build_service_declaration_refusal(
            ServiceDeclarationRefusalOverrides {
                chain_identifier: Some(self.chain),
                ..ServiceDeclarationRefusalOverrides::default()
            },
        ))))
    }

    fn current_settlement_reference<'a>(
        &'a self,
        _params: CurrentSettlementReferenceParams,
        _payload: CurrentSettlementReferencePayload,
    ) -> CurrentSettlementReferenceFuture<'a> {
        match &self.behavior {
            QuorumPortBehavior::TransportUnreachable => Box::pin(ready(Err(self.member_error(
                ChainPreEffectDisposition::PreEffectFailure,
                ChainOperation::CurrentSettlementReference,
                503,
            )))),
            QuorumPortBehavior::LaggingTierRefusal => Box::pin(ready(Err(self.member_error(
                ChainPreEffectDisposition::ValueRefusal,
                ChainOperation::CurrentSettlementReference,
                404,
            )))),
            QuorumPortBehavior::Healthy { .. }
            | QuorumPortBehavior::ReorgReplaced { .. }
            | QuorumPortBehavior::ReorgUnreplacedError { .. }
            | QuorumPortBehavior::CorruptChainPqProofValueRefusal { .. }
            | QuorumPortBehavior::OmitChainPqProofQuery { .. }
            | QuorumPortBehavior::ValueRefusalOnPrimaryQuery { .. }
            | QuorumPortBehavior::TransportFailureOnPrimaryQuery { .. } => match self.head_ref() {
                Some(reference) => {
                    self.wrap_ready(Ok(CurrentSettlementReferenceOutput { reference }))
                }
                None => Box::pin(ready(Err(self.member_error(
                    ChainPreEffectDisposition::PreEffectFailure,
                    ChainOperation::CurrentSettlementReference,
                    503,
                )))),
            },
        }
    }

    fn inspect_reference_tier<'a>(
        &'a self,
        params: InspectReferenceTierParams,
        payload: InspectReferenceTierPayload,
    ) -> InspectReferenceTierFuture<'a> {
        match &self.behavior {
            QuorumPortBehavior::TransportUnreachable => {
                return Box::pin(ready(Err(self.member_error(
                    ChainPreEffectDisposition::PreEffectFailure,
                    ChainOperation::InspectReferenceTier,
                    503,
                ))));
            }
            QuorumPortBehavior::LaggingTierRefusal => {
                return Box::pin(ready(Err(self.member_error(
                    ChainPreEffectDisposition::ValueRefusal,
                    ChainOperation::InspectReferenceTier,
                    404,
                ))));
            }
            QuorumPortBehavior::ReorgUnreplacedError { .. } => {
                let quorum = ChainQuorumRefusal::from_valid(ValidChainQuorumRefusalParams {
                    refusal: ValidChainQuorumRefusal::SupersededByReorg {
                        operation: ChainOperation::InspectReferenceTier,
                        reorg: ValidQuorumReorg::Unreplaced {
                            superseded_reference: payload.checkpoint,
                        },
                    },
                });
                return Box::pin(ready(Err(ChainError::from_valid(ChainValidErrorParams {
                    envelope: ChainValidFailureEnvelope::QuorumRefusal {
                        disposition: ChainPreEffectDisposition::ValueRefusal,
                        quorum,
                        recovered_input: None,
                    },
                    observation_context: Some(payload.observation_context),
                }))));
            }
            QuorumPortBehavior::ReorgReplaced { replacement, .. } => {
                let inspection =
                    build_reference_tier_inspection_view(ReferenceTierInspectionViewOverrides {
                        is_priced: Some(params.plan_params.is_priced_deployment()),
                        declared_minimum_tier: Some(params.plan_params.minimum_settlement_tier()),
                        stricter_local_tier_floor: Some(None),
                        read_reference: Some(payload.checkpoint),
                        hard_destruction_reference: Some(None),
                        tau_soft_seconds: self.view_tau_soft(),
                        observed_at_unix_seconds: Some(payload.observed_now_unix_seconds),
                    });
                return self.wrap_ready(Ok(InspectReferenceTierOutput {
                    inspection,
                    replacement_reference: Some(**replacement),
                }));
            }
            QuorumPortBehavior::Healthy { .. }
            | QuorumPortBehavior::CorruptChainPqProofValueRefusal { .. }
            | QuorumPortBehavior::OmitChainPqProofQuery { .. }
            | QuorumPortBehavior::ValueRefusalOnPrimaryQuery { .. }
            | QuorumPortBehavior::TransportFailureOnPrimaryQuery { .. } => {}
        }
        let tau = self
            .view_tau_soft()
            .unwrap_or(30_u32.saturating_add(u32::from(self.divergence_tag())));
        let inspection =
            build_reference_tier_inspection_view(ReferenceTierInspectionViewOverrides {
                is_priced: Some(params.plan_params.is_priced_deployment()),
                declared_minimum_tier: Some(params.plan_params.minimum_settlement_tier()),
                stricter_local_tier_floor: Some(None),
                read_reference: Some(payload.checkpoint),
                hard_destruction_reference: Some(None),
                tau_soft_seconds: Some(tau),
                observed_at_unix_seconds: Some(payload.observed_now_unix_seconds),
            });
        self.wrap_ready(Ok(InspectReferenceTierOutput {
            inspection,
            replacement_reference: None,
        }))
    }

    fn evaluate_authorization<'a>(
        &'a self,
        _params: EvaluateAuthorizationParams,
        payload: EvaluateAuthorizationPayload,
    ) -> EvaluateAuthorizationFuture<'a> {
        if let Some(err) = self.check_primary_fault(ChainOperation::EvaluateAuthorization) {
            return Box::pin(ready(Err(err)));
        }
        let tau = self
            .view_tau_soft()
            .unwrap_or(30_u32.saturating_add(u32::from(self.divergence_tag())));
        let evaluation =
            build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
                attempt_context: Some(payload.attempt_context),
                declared_tau_soft_seconds: Some(tau),
                valid_until_unix_seconds: Some(self.valid_until()),
                ..AuthorizationItemEvaluationOverrides::default()
            });
        self.wrap_ready(Ok(EvaluateAuthorizationOutput { evaluation }))
    }

    fn evaluate_authorization_batch<'a>(
        &'a self,
        _params: EvaluateAuthorizationBatchParams,
        payload: EvaluateAuthorizationBatchPayload,
    ) -> EvaluateAuthorizationBatchFuture<'a> {
        if let Some(err) = self.check_primary_fault(ChainOperation::EvaluateAuthorizationBatch) {
            return Box::pin(ready(Err(err)));
        }
        let tau = self
            .view_tau_soft()
            .unwrap_or(30_u32.saturating_add(u32::from(self.divergence_tag())));
        let evaluations: Vec<_> = payload
            .batch_request
            .contexts()
            .iter()
            .cloned()
            .map(|ctx| {
                build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
                    attempt_context: Some(ctx),
                    declared_tau_soft_seconds: Some(tau),
                    valid_until_unix_seconds: Some(self.valid_until()),
                    ..AuthorizationItemEvaluationOverrides::default()
                })
            })
            .collect();
        let total = u32::try_from(evaluations.len()).unwrap_or(1_u32);
        let page = build_authorization_batch_page_view(AuthorizationBatchPageViewOverrides {
            settlement_reference: Some(*payload.batch_request.settlement_reference()),
            page_offset: Some(payload.batch_request.page_offset()),
            total_requested_items: Some(payload.batch_request.page_offset().saturating_add(total)),
            next_page_offset: Some(None),
            evaluations: Some(evaluations),
            state_proof: Some(None),
        });
        self.wrap_ready(Ok(EvaluateAuthorizationBatchOutput { page }))
    }

    fn read_deployment_and_locators<'a>(
        &'a self,
        params: ReadDeploymentAndLocatorsParams,
        payload: ReadDeploymentAndLocatorsPayload,
    ) -> ReadDeploymentAndLocatorsFuture<'a> {
        if let Some(err) = self.check_primary_fault(ChainOperation::ReadDeploymentAndLocators) {
            return Box::pin(ready(Err(err)));
        }
        let tau = self
            .view_tau_soft()
            .unwrap_or(30_u32.saturating_add(u32::from(self.divergence_tag())));
        let deployment = build_deployment_ledger_record_view(DeploymentLedgerRecordViewOverrides {
            settlement_reference: Some(payload.reference),
            deployment_id: Some(payload.deployment_id),
            tau_soft_seconds: Some(tau),
            authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
            is_priced: Some(params.plan_params.is_priced_deployment()),
            min_settlement_tier: Some(params.plan_params.minimum_settlement_tier()),
            ..DeploymentLedgerRecordViewOverrides::default()
        });
        self.wrap_ready(Ok(ReadDeploymentAndLocatorsOutput { deployment }))
    }

    fn read_asset_supply_and_parameter_sets<'a>(
        &'a self,
        _params: ReadAssetSupplyAndParameterSetsParams,
        payload: ReadAssetSupplyAndParameterSetsPayload,
    ) -> ReadAssetSupplyAndParameterSetsFuture<'a> {
        if let Some(err) = self.check_primary_fault(ChainOperation::ReadAssetSupplyAndParameterSets)
        {
            return Box::pin(ready(Err(err)));
        }
        let asset_root = match payload.query {
            AssetLedgerQueryTarget::AssetRoot { asset_root, .. } => Some(asset_root),
            AssetLedgerQueryTarget::AliasKey { .. } => None,
        };
        let asset_state = build_asset_ledger_state_view(AssetLedgerStateViewOverrides {
            settlement_reference: Some(payload.reference),
            asset_root,
            ..AssetLedgerStateViewOverrides::default()
        });
        let registered_deployments = asset_state.deployment_ids().to_vec();
        self.wrap_ready(Ok(ReadAssetSupplyAndParameterSetsOutput {
            asset_state,
            registered_deployments,
        }))
    }

    fn read_entitlement_transitions_and_locks<'a>(
        &'a self,
        _params: ReadEntitlementTransitionsAndLocksParams,
        payload: ReadEntitlementTransitionsAndLocksPayload,
    ) -> ReadEntitlementTransitionsAndLocksFuture<'a> {
        if let Some(err) =
            self.check_primary_fault(ChainOperation::ReadEntitlementTransitionsAndLocks)
        {
            return Box::pin(ready(Err(err)));
        }
        let digest_byte = 0x55_u8.wrapping_add(self.divergence_tag());
        let interval_state =
            build_entitlement_interval_state_view(EntitlementIntervalStateViewOverrides {
                settlement_reference: Some(payload.reference),
                entitlement_contract: Some(payload.entitlement_contract.clone()),
                entitlement_id: Some(payload.entitlement_id.clone()),
                recorded_envelope_digest: Some([digest_byte; BYTES64_IDENTIFIER_BYTES]),
                ..EntitlementIntervalStateViewOverrides::default()
            });
        let lock = build_payment_lock_state_view(PaymentLockStateViewOverrides {
            settlement_reference: Some(payload.reference),
            entitlement_contract: Some(payload.entitlement_contract.clone()),
            entitlement_id: Some(payload.entitlement_id),
            ..PaymentLockStateViewOverrides::default()
        });
        let transition =
            build_entitlement_transition_record_view(EntitlementTransitionRecordViewOverrides {
                settlement_reference: Some(payload.reference),
                entitlement_contract: Some(payload.entitlement_contract),
                ..EntitlementTransitionRecordViewOverrides::default()
            });
        self.wrap_ready(Ok(ReadEntitlementTransitionsAndLocksOutput {
            interval_state,
            active_or_latest_lock: Some(lock),
            transitions: vec![transition],
        }))
    }

    fn read_grant_requests_batch<'a>(
        &'a self,
        _params: ReadGrantRequestsBatchParams,
        payload: ReadGrantRequestsBatchPayload,
    ) -> ReadGrantRequestsBatchFuture<'a> {
        if let Some(err) = self.check_primary_fault(ChainOperation::ReadGrantRequestsBatch) {
            return Box::pin(ready(Err(err)));
        }
        let requester_principal = payload.requester_filter.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(self.chain.principal_form()),
                ..PrincipalIdConstructorParamsOverrides::default()
            })
        });
        let record = build_grant_request_record_view(GrantRequestRecordViewOverrides {
            asset_root: Some(payload.asset_root),
            requester_principal: Some(requester_principal),
            ..GrantRequestRecordViewOverrides::default()
        });
        let page = build_grant_request_batch_page_view(GrantRequestBatchPageViewOverrides {
            settlement_reference: Some(payload.reference),
            page_offset: Some(payload.page_offset),
            total_matching_requests: Some(payload.page_offset.saturating_add(1_u32)),
            next_page_offset: Some(None),
            requests: Some(vec![record]),
            ..GrantRequestBatchPageViewOverrides::default()
        });
        self.wrap_ready(Ok(ReadGrantRequestsBatchOutput { page }))
    }

    fn read_account_and_envelope_keys<'a>(
        &'a self,
        _params: ReadAccountAndEnvelopeKeysParams,
        payload: ReadAccountAndEnvelopeKeysPayload,
    ) -> ReadAccountAndEnvelopeKeysFuture<'a> {
        if let Some(err) = self.check_primary_fault(ChainOperation::ReadAccountAndEnvelopeKeys) {
            return Box::pin(ready(Err(err)));
        }
        let envelope_key =
            build_registered_envelope_key_record_view(RegisteredEnvelopeKeyRecordViewOverrides {
                account_principal: Some(payload.account_principal.clone()),
                ..RegisteredEnvelopeKeyRecordViewOverrides::default()
            });
        let account_state = build_chain_account_state_view(ChainAccountStateViewOverrides {
            settlement_reference: Some(payload.reference),
            account_principal: Some(payload.account_principal),
            registered_envelope_keys: Some(vec![envelope_key]),
            ..ChainAccountStateViewOverrides::default()
        });
        self.wrap_ready(Ok(ReadAccountAndEnvelopeKeysOutput { account_state }))
    }

    fn verify_state_and_event_proofs<'a>(
        &'a self,
        _params: VerifyStateAndEventProofsParams,
        payload: VerifyStateAndEventProofsPayload,
    ) -> VerifyStateAndEventProofsFuture<'a> {
        if let QuorumPortBehavior::CorruptChainPqProofValueRefusal { .. } = &self.behavior {
            return Box::pin(ready(Err(self.member_error(
                ChainPreEffectDisposition::ValueRefusal,
                ChainOperation::VerifyStateAndEventProofs,
                422,
            ))));
        }
        if let Some(err) = self.check_primary_fault(ChainOperation::VerifyStateAndEventProofs) {
            return Box::pin(ready(Err(err)));
        }
        match self.chain {
            ChainIdentifier::Base => {
                let base_ref = match payload.reference.into_chain_narrowing() {
                    SettlementReferenceChainNarrowing::Base(narrowed) => narrowed,
                    SettlementReferenceChainNarrowing::ChainPq(_) => {
                        return Box::pin(ready(Err(self.member_error(
                            ChainPreEffectDisposition::ValueRefusal,
                            ChainOperation::VerifyStateAndEventProofs,
                            400,
                        ))));
                    }
                };
                self.wrap_ready(Ok(VerifyStateAndEventProofsOutput {
                    verification: ChainProofVerificationOutcome::BaseReceiptEvents {
                        settlement_reference: base_ref,
                        matched_event_count: 1_u32.saturating_add(u32::from(self.divergence_tag())),
                    },
                }))
            }
            ChainIdentifier::ChainPq => {
                let omit_first = matches!(
                    self.behavior,
                    QuorumPortBehavior::OmitChainPqProofQuery { .. }
                );
                let bundle = match payload.supplied_proof_bundle {
                    Some(b) if !omit_first => Some(b),
                    Some(_) | None => build_matching_pq_bundle(
                        payload.reference,
                        &payload.state_slot_queries,
                        omit_first,
                        self.divergence_tag(),
                    ),
                };
                match bundle {
                    Some(b) => self.wrap_ready(Ok(VerifyStateAndEventProofsOutput {
                        verification: ChainProofVerificationOutcome::ChainPqBundle(b),
                    })),
                    None => Box::pin(ready(Err(self.member_error(
                        ChainPreEffectDisposition::ValueRefusal,
                        ChainOperation::VerifyStateAndEventProofs,
                        422,
                    )))),
                }
            }
        }
    }

    fn recover_archive_envelope<'a>(
        &'a self,
        _params: RecoverArchiveEnvelopeParams,
        payload: RecoverArchiveEnvelopePayload,
    ) -> RecoverArchiveEnvelopeFuture<'a> {
        if let Some(err) = self.check_primary_fault(ChainOperation::RecoverArchiveEnvelope) {
            return Box::pin(ready(Err(err)));
        }
        let reference = payload
            .minimum_reference
            .unwrap_or_else(|| *payload.observation_context.settlement_reference());
        let recovered_envelope =
            build_recovered_archive_envelope(RecoveredArchiveEnvelopeOverrides {
                settlement_reference: Some(reference),
                lookup_key: Some(payload.lookup_key),
                ..RecoveredArchiveEnvelopeOverrides::default()
            });
        self.wrap_ready(Ok(RecoverArchiveEnvelopeOutput { recovered_envelope }))
    }

    fn estimate_fee_and_resources<'a>(
        &'a self,
        _params: EstimateFeeAndResourcesParams,
        _payload: EstimateFeeAndResourcesPayload<'a>,
    ) -> EstimateFeeAndResourcesFuture<'a> {
        Box::pin(ready(Err(self.member_error(
            ChainPreEffectDisposition::ValueRefusal,
            ChainOperation::EstimateFeeAndResources,
            405,
        ))))
    }
}
