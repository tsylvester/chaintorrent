//! Shared in-memory `IChainPort` test fixture (`TestChainPort`) and bounded future polling helper for [`super`] unit tests.

use std::future::{Future, ready};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, build_principal_id,
};

use crate::declaration::{
    ChainMemberDeclarationOverrides, ChainOperation, build_chain_member_declaration,
};
use crate::error::{
    ChainError, ChainPreEffectDisposition, ChainValidErrorParams, ChainValidFailureEnvelope,
    SampleChainMemberErrorOverrides, ServiceDeclarationRefusalOverrides,
    build_sample_chain_member_error, build_service_declaration_refusal,
};
use crate::ledger_views::{
    AssetLedgerStateViewOverrides, AuthorizationBatchPageViewOverrides,
    AuthorizationItemEvaluationOverrides, ChainAccountStateViewOverrides, ChainIdentifier,
    ChainResourceEstimateOverrides, DeploymentLedgerRecordViewOverrides,
    EntitlementIntervalStateViewOverrides, EntitlementTransitionRecordViewOverrides,
    GrantRequestBatchPageViewOverrides, GrantRequestRecordViewOverrides,
    PaymentLockStateViewOverrides, RecoveredArchiveEnvelopeOverrides,
    ReferenceTierInspectionViewOverrides, RegisteredEnvelopeKeyRecordViewOverrides,
    SettlementReferenceChainNarrowing, SettlementReferenceOverrides,
    VerifiedChainProofBundleOverrides, build_asset_ledger_state_view,
    build_authorization_batch_page_view, build_authorization_item_evaluation,
    build_chain_account_state_view, build_chain_resource_estimate,
    build_deployment_ledger_record_view, build_entitlement_interval_state_view,
    build_entitlement_transition_record_view, build_grant_request_batch_page_view,
    build_grant_request_record_view, build_payment_lock_state_view,
    build_recovered_archive_envelope, build_reference_tier_inspection_view,
    build_registered_envelope_key_record_view, build_settlement_reference,
    build_verified_chain_proof_bundle,
};
use crate::port::{
    AssetLedgerQueryTarget, ChainProofVerificationOutcome, CurrentSettlementReferenceFuture,
    CurrentSettlementReferenceOutput, CurrentSettlementReferenceParams,
    CurrentSettlementReferencePayload, EstimateFeeAndResourcesFuture,
    EstimateFeeAndResourcesOutput, EstimateFeeAndResourcesParams, EstimateFeeAndResourcesPayload,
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

use super::interface::ChainCallDeps;
use super::mock::{
    ChainCallDepsConstructorParamsOverrides, ChainEndpointOrdinalConstructorParamsOverrides,
    ChainRegisteredEndpointConstructorParamsOverrides, build_chain_call_deps,
    build_chain_endpoint_ordinal, build_chain_registered_endpoint,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum TestPortMode {
    Compliant,
    ReturnMemberError,
    ReturnWrongChainOutput,
    ReturnDiscrepantReferenceOutput,
}

impl TestPortMode {
    pub(super) const ALL: [Self; 4] = [
        Self::Compliant,
        Self::ReturnMemberError,
        Self::ReturnWrongChainOutput,
        Self::ReturnDiscrepantReferenceOutput,
    ];
}

#[derive(Clone, Copy, Debug)]
pub(super) struct TestChainPort {
    pub(super) chain: ChainIdentifier,
    pub(super) mode: TestPortMode,
}

impl TestChainPort {
    pub(super) fn compliant(chain: ChainIdentifier) -> Arc<dyn IChainPort> {
        Arc::new(Self {
            chain,
            mode: TestPortMode::Compliant,
        })
    }

    pub(super) fn with_mode(chain: ChainIdentifier, mode: TestPortMode) -> Arc<dyn IChainPort> {
        Arc::new(Self { chain, mode })
    }

    fn wrong_chain(&self) -> ChainIdentifier {
        match self.chain {
            ChainIdentifier::Base => ChainIdentifier::ChainPq,
            ChainIdentifier::ChainPq => ChainIdentifier::Base,
        }
    }

    fn member_error(&self, operation: ChainOperation) -> ChainError {
        ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::PreEffectMember {
                disposition: ChainPreEffectDisposition::PreEffectFailure,
                member: self.chain,
                operation,
                source: Box::new(build_sample_chain_member_error(
                    SampleChainMemberErrorOverrides {
                        member: Some(self.chain),
                        operation: Some(operation),
                        code: Some(42_u16),
                    },
                )),
                recovered_input: None,
            },
            observation_context: None,
        })
    }

    fn effective_reference(
        &self,
        incoming: crate::ledger_views::SettlementReference,
    ) -> crate::ledger_views::SettlementReference {
        match self.mode {
            TestPortMode::Compliant | TestPortMode::ReturnMemberError => incoming,
            TestPortMode::ReturnWrongChainOutput => {
                build_settlement_reference(SettlementReferenceOverrides {
                    chain_identifier: Some(self.wrong_chain()),
                    ..SettlementReferenceOverrides::default()
                })
            }
            TestPortMode::ReturnDiscrepantReferenceOutput => {
                build_settlement_reference(SettlementReferenceOverrides {
                    chain_identifier: Some(incoming.chain_identifier()),
                    chain_id_number: Some(incoming.chain_id_number()),
                    block_height: Some(incoming.block_height().saturating_add(99)),
                    settlement_tier: Some(incoming.settlement_tier()),
                    block_timestamp_unix_seconds: Some(incoming.block_timestamp_unix_seconds()),
                    header_roots: Some(*incoming.header_roots()),
                })
            }
        }
    }
}

impl IChainPort for TestChainPort {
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
        params: CurrentSettlementReferenceParams,
        payload: CurrentSettlementReferencePayload,
    ) -> CurrentSettlementReferenceFuture<'a> {
        if self.mode == TestPortMode::ReturnMemberError {
            return Box::pin(ready(Err(
                self.member_error(ChainOperation::CurrentSettlementReference)
            )));
        }
        let obs_ref = *payload.observation_context.settlement_reference();
        let target_chain = match self.mode {
            TestPortMode::ReturnWrongChainOutput => self.wrong_chain(),
            TestPortMode::Compliant
            | TestPortMode::ReturnMemberError
            | TestPortMode::ReturnDiscrepantReferenceOutput => self.chain,
        };
        let tier = match self.mode {
            TestPortMode::ReturnDiscrepantReferenceOutput => {
                protocol_products::deployment_identity::SettlementTierIdentifier::Included
            }
            TestPortMode::Compliant
            | TestPortMode::ReturnMemberError
            | TestPortMode::ReturnWrongChainOutput => params.target_tier,
        };
        let reference = build_settlement_reference(SettlementReferenceOverrides {
            chain_identifier: Some(target_chain),
            chain_id_number: if target_chain == obs_ref.chain_identifier() {
                Some(obs_ref.chain_id_number())
            } else {
                None
            },
            block_height: Some(obs_ref.block_height()),
            settlement_tier: Some(tier),
            block_timestamp_unix_seconds: Some(obs_ref.block_timestamp_unix_seconds()),
            ..SettlementReferenceOverrides::default()
        });
        Box::pin(ready(Ok(CurrentSettlementReferenceOutput { reference })))
    }

    fn inspect_reference_tier<'a>(
        &'a self,
        params: InspectReferenceTierParams,
        payload: InspectReferenceTierPayload,
    ) -> InspectReferenceTierFuture<'a> {
        if self.mode == TestPortMode::ReturnMemberError {
            return Box::pin(ready(Err(
                self.member_error(ChainOperation::InspectReferenceTier)
            )));
        }
        let read_ref = self.effective_reference(payload.checkpoint);
        let inspection =
            build_reference_tier_inspection_view(ReferenceTierInspectionViewOverrides {
                is_priced: Some(params.plan_params.is_priced_deployment()),
                declared_minimum_tier: Some(params.plan_params.minimum_settlement_tier()),
                stricter_local_tier_floor: Some(None),
                read_reference: Some(read_ref),
                hard_destruction_reference: Some(None),
                observed_at_unix_seconds: Some(payload.observed_now_unix_seconds),
                ..ReferenceTierInspectionViewOverrides::default()
            });
        Box::pin(ready(Ok(InspectReferenceTierOutput {
            inspection,
            replacement_reference: None,
        })))
    }

    fn evaluate_authorization<'a>(
        &'a self,
        _params: EvaluateAuthorizationParams,
        payload: EvaluateAuthorizationPayload,
    ) -> EvaluateAuthorizationFuture<'a> {
        if self.mode == TestPortMode::ReturnMemberError {
            return Box::pin(ready(Err(
                self.member_error(ChainOperation::EvaluateAuthorization)
            )));
        }
        let attempt_context = match self.mode {
            TestPortMode::Compliant | TestPortMode::ReturnMemberError => payload.attempt_context,
            TestPortMode::ReturnWrongChainOutput
            | TestPortMode::ReturnDiscrepantReferenceOutput => {
                crate::ledger_views::build_attempt_context(
                    crate::ledger_views::AttemptContextOverrides {
                        settlement_reference: Some(self.effective_reference(payload.reference)),
                        ..crate::ledger_views::AttemptContextOverrides::default()
                    },
                )
            }
        };
        let evaluation =
            build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
                attempt_context: Some(attempt_context),
                ..AuthorizationItemEvaluationOverrides::default()
            });
        Box::pin(ready(Ok(EvaluateAuthorizationOutput { evaluation })))
    }

    fn evaluate_authorization_batch<'a>(
        &'a self,
        _params: EvaluateAuthorizationBatchParams,
        payload: EvaluateAuthorizationBatchPayload,
    ) -> EvaluateAuthorizationBatchFuture<'a> {
        if self.mode == TestPortMode::ReturnMemberError {
            return Box::pin(ready(Err(
                self.member_error(ChainOperation::EvaluateAuthorizationBatch)
            )));
        }
        let req_ref = *payload.batch_request.settlement_reference();
        let page_ref = self.effective_reference(req_ref);
        let evaluations: Vec<_> = payload
            .batch_request
            .contexts()
            .iter()
            .map(|ctx| {
                build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
                    attempt_context: Some(ctx.clone()),
                    ..AuthorizationItemEvaluationOverrides::default()
                })
            })
            .collect();
        let total = u32::try_from(evaluations.len()).unwrap_or(1);
        let page = build_authorization_batch_page_view(AuthorizationBatchPageViewOverrides {
            settlement_reference: Some(page_ref),
            page_offset: Some(payload.batch_request.page_offset()),
            total_requested_items: Some(payload.batch_request.page_offset().saturating_add(total)),
            next_page_offset: Some(None),
            evaluations: Some(evaluations),
            state_proof: Some(None),
        });
        Box::pin(ready(Ok(EvaluateAuthorizationBatchOutput { page })))
    }

    fn read_deployment_and_locators<'a>(
        &'a self,
        params: ReadDeploymentAndLocatorsParams,
        payload: ReadDeploymentAndLocatorsPayload,
    ) -> ReadDeploymentAndLocatorsFuture<'a> {
        if self.mode == TestPortMode::ReturnMemberError {
            return Box::pin(ready(Err(
                self.member_error(ChainOperation::ReadDeploymentAndLocators)
            )));
        }
        let target_ref = self.effective_reference(payload.reference);
        let deployment = build_deployment_ledger_record_view(DeploymentLedgerRecordViewOverrides {
            settlement_reference: Some(target_ref),
            deployment_id: Some(payload.deployment_id),
            authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
            is_priced: Some(params.plan_params.is_priced_deployment()),
            min_settlement_tier: Some(params.plan_params.minimum_settlement_tier()),
            ..DeploymentLedgerRecordViewOverrides::default()
        });
        Box::pin(ready(Ok(ReadDeploymentAndLocatorsOutput { deployment })))
    }

    fn read_asset_supply_and_parameter_sets<'a>(
        &'a self,
        _params: ReadAssetSupplyAndParameterSetsParams,
        payload: ReadAssetSupplyAndParameterSetsPayload,
    ) -> ReadAssetSupplyAndParameterSetsFuture<'a> {
        if self.mode == TestPortMode::ReturnMemberError {
            return Box::pin(ready(Err(
                self.member_error(ChainOperation::ReadAssetSupplyAndParameterSets)
            )));
        }
        let target_ref = self.effective_reference(payload.reference);
        let asset_root = match payload.query {
            AssetLedgerQueryTarget::AssetRoot { asset_root, .. } => Some(asset_root),
            AssetLedgerQueryTarget::AliasKey { .. } => None,
        };
        let asset_state = build_asset_ledger_state_view(AssetLedgerStateViewOverrides {
            settlement_reference: Some(target_ref),
            asset_root,
            ..AssetLedgerStateViewOverrides::default()
        });
        let registered_deployments = asset_state.deployment_ids().to_vec();
        Box::pin(ready(Ok(ReadAssetSupplyAndParameterSetsOutput {
            asset_state,
            registered_deployments,
        })))
    }

    fn read_entitlement_transitions_and_locks<'a>(
        &'a self,
        _params: ReadEntitlementTransitionsAndLocksParams,
        payload: ReadEntitlementTransitionsAndLocksPayload,
    ) -> ReadEntitlementTransitionsAndLocksFuture<'a> {
        if self.mode == TestPortMode::ReturnMemberError {
            return Box::pin(ready(Err(
                self.member_error(ChainOperation::ReadEntitlementTransitionsAndLocks)
            )));
        }
        let target_ref = self.effective_reference(payload.reference);
        let interval_state =
            build_entitlement_interval_state_view(EntitlementIntervalStateViewOverrides {
                settlement_reference: Some(target_ref),
                entitlement_contract: Some(payload.entitlement_contract.clone()),
                entitlement_id: Some(payload.entitlement_id.clone()),
                ..EntitlementIntervalStateViewOverrides::default()
            });
        let lock = build_payment_lock_state_view(PaymentLockStateViewOverrides {
            settlement_reference: Some(target_ref),
            entitlement_contract: Some(payload.entitlement_contract.clone()),
            entitlement_id: Some(payload.entitlement_id.clone()),
            bound_asset_root: Some(*interval_state.bound_asset_root()),
            ..PaymentLockStateViewOverrides::default()
        });
        let transition =
            build_entitlement_transition_record_view(EntitlementTransitionRecordViewOverrides {
                settlement_reference: Some(target_ref),
                entitlement_contract: Some(payload.entitlement_contract),
                bound_asset_root: Some(*interval_state.bound_asset_root()),
                source_entitlement_id: Some(payload.entitlement_id.clone()),
                target_entitlement_id: Some(payload.entitlement_id),
                ..EntitlementTransitionRecordViewOverrides::default()
            });
        Box::pin(ready(Ok(ReadEntitlementTransitionsAndLocksOutput {
            interval_state,
            active_or_latest_lock: Some(lock),
            transitions: vec![transition],
        })))
    }

    fn read_grant_requests_batch<'a>(
        &'a self,
        _params: ReadGrantRequestsBatchParams,
        payload: ReadGrantRequestsBatchPayload,
    ) -> ReadGrantRequestsBatchFuture<'a> {
        if self.mode == TestPortMode::ReturnMemberError {
            return Box::pin(ready(Err(
                self.member_error(ChainOperation::ReadGrantRequestsBatch)
            )));
        }
        let target_ref = self.effective_reference(payload.reference);
        let requester_principal = payload.requester_filter.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(target_ref.chain_identifier().principal_form()),
                view: None,
            })
        });
        let record = build_grant_request_record_view(GrantRequestRecordViewOverrides {
            requester_principal: Some(requester_principal),
            asset_root: Some(payload.asset_root),
            ..GrantRequestRecordViewOverrides::default()
        });
        let page = build_grant_request_batch_page_view(GrantRequestBatchPageViewOverrides {
            settlement_reference: Some(target_ref),
            page_offset: Some(payload.page_offset),
            total_matching_requests: Some(payload.page_offset.saturating_add(1)),
            next_page_offset: Some(None),
            requests: Some(vec![record]),
            state_proof: Some(None),
        });
        Box::pin(ready(Ok(ReadGrantRequestsBatchOutput { page })))
    }

    fn read_account_and_envelope_keys<'a>(
        &'a self,
        params: ReadAccountAndEnvelopeKeysParams,
        payload: ReadAccountAndEnvelopeKeysPayload,
    ) -> ReadAccountAndEnvelopeKeysFuture<'a> {
        if self.mode == TestPortMode::ReturnMemberError {
            return Box::pin(ready(Err(
                self.member_error(ChainOperation::ReadAccountAndEnvelopeKeys)
            )));
        }
        let target_ref = self.effective_reference(payload.reference);
        let env_record =
            build_registered_envelope_key_record_view(RegisteredEnvelopeKeyRecordViewOverrides {
                account_principal: Some(payload.account_principal.clone()),
                compatibility_suite_id: params.suite_filter,
                ..RegisteredEnvelopeKeyRecordViewOverrides::default()
            });
        let account_state = build_chain_account_state_view(ChainAccountStateViewOverrides {
            settlement_reference: Some(target_ref),
            account_principal: Some(payload.account_principal),
            registered_envelope_keys: Some(vec![env_record]),
            ..ChainAccountStateViewOverrides::default()
        });
        Box::pin(ready(Ok(ReadAccountAndEnvelopeKeysOutput {
            account_state,
        })))
    }

    fn verify_state_and_event_proofs<'a>(
        &'a self,
        _params: VerifyStateAndEventProofsParams,
        payload: VerifyStateAndEventProofsPayload,
    ) -> VerifyStateAndEventProofsFuture<'a> {
        if self.mode == TestPortMode::ReturnMemberError {
            return Box::pin(ready(Err(
                self.member_error(ChainOperation::VerifyStateAndEventProofs)
            )));
        }
        let target_ref = self.effective_reference(payload.reference);
        let verification = match target_ref.into_chain_narrowing() {
            SettlementReferenceChainNarrowing::Base(base_ref) => {
                ChainProofVerificationOutcome::BaseReceiptEvents {
                    settlement_reference: base_ref,
                    matched_event_count: u32::try_from(payload.event_log_queries.len())
                        .unwrap_or(1),
                }
            }
            SettlementReferenceChainNarrowing::ChainPq(pq_ref) => {
                let pq_settlement = pq_ref.into_settlement_reference();
                let bundle = match payload.supplied_proof_bundle {
                    Some(b) if b.settlement_reference() == &pq_settlement => b,
                    Some(_) | None => {
                        let event_proofs = if payload.event_log_queries.is_empty() {
                            Vec::new()
                        } else {
                            vec![crate::ledger_views::build_chain_receipt_event_proof_packet(
                                crate::ledger_views::ChainReceiptEventProofPacketOverrides {
                                    settlement_reference: Some(pq_settlement),
                                    ..crate::ledger_views::ChainReceiptEventProofPacketOverrides::default()
                                },
                            )]
                        };
                        let state_proofs = if payload.state_slot_queries.is_empty() {
                            Vec::new()
                        } else {
                            vec![crate::ledger_views::build_ct_jmt_state_proof_packet(
                                crate::ledger_views::CtJmtStateProofPacketOverrides {
                                    settlement_reference: Some(pq_settlement),
                                    ..crate::ledger_views::CtJmtStateProofPacketOverrides::default()
                                },
                            )]
                        };
                        build_verified_chain_proof_bundle(VerifiedChainProofBundleOverrides {
                            settlement_reference: Some(pq_settlement),
                            state_proofs: Some(state_proofs),
                            event_proofs: Some(event_proofs),
                        })
                    }
                };
                ChainProofVerificationOutcome::ChainPqBundle(bundle)
            }
        };
        Box::pin(ready(Ok(VerifyStateAndEventProofsOutput { verification })))
    }

    fn recover_archive_envelope<'a>(
        &'a self,
        _params: RecoverArchiveEnvelopeParams,
        payload: RecoverArchiveEnvelopePayload,
    ) -> RecoverArchiveEnvelopeFuture<'a> {
        if self.mode == TestPortMode::ReturnMemberError {
            return Box::pin(ready(Err(
                self.member_error(ChainOperation::RecoverArchiveEnvelope)
            )));
        }
        let target_ref = payload
            .minimum_reference
            .map(|r| self.effective_reference(r))
            .unwrap_or_else(|| {
                self.effective_reference(*payload.observation_context.settlement_reference())
            });
        let lookup_key = if self.mode == TestPortMode::ReturnWrongChainOutput {
            None
        } else {
            Some(payload.lookup_key)
        };
        let recovered_envelope =
            build_recovered_archive_envelope(RecoveredArchiveEnvelopeOverrides {
                lookup_key,
                settlement_reference: Some(target_ref),
                ..RecoveredArchiveEnvelopeOverrides::default()
            });
        Box::pin(ready(Ok(RecoverArchiveEnvelopeOutput {
            recovered_envelope,
        })))
    }

    fn estimate_fee_and_resources<'a>(
        &'a self,
        _params: EstimateFeeAndResourcesParams,
        payload: EstimateFeeAndResourcesPayload<'a>,
    ) -> EstimateFeeAndResourcesFuture<'a> {
        if self.mode == TestPortMode::ReturnMemberError {
            return Box::pin(ready(Err(
                self.member_error(ChainOperation::EstimateFeeAndResources)
            )));
        }
        let target_ref = self.effective_reference(payload.reference);
        let resource_estimate = build_chain_resource_estimate(ChainResourceEstimateOverrides {
            settlement_reference: Some(target_ref),
            sponsorship_evaluation: Some(None),
            ..ChainResourceEstimateOverrides::default()
        });
        Box::pin(ready(Ok(EstimateFeeAndResourcesOutput {
            resource_estimate,
        })))
    }
}

pub(super) fn build_single_endpoint_deps(
    chain: ChainIdentifier,
    mode: TestPortMode,
) -> ChainCallDeps {
    let ordinal =
        build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default());
    let declaration = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(chain),
        ..ChainMemberDeclarationOverrides::default()
    });
    let endpoint = build_chain_registered_endpoint(
        TestChainPort::with_mode(chain, mode),
        ChainRegisteredEndpointConstructorParamsOverrides {
            endpoint_ordinal: Some(ordinal),
            declaration: Some(declaration),
        },
    );
    build_chain_call_deps(vec![endpoint], ChainCallDepsConstructorParamsOverrides)
}

pub(super) fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("fixture future did not resolve on first poll"),
    }
}
