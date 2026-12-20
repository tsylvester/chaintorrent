//! Unit tests proving `IChainPort` `dyn`-compatibility, `Send + Sync` bounds, and thirteen-operation dynamic dispatch for [`super`].

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, build_signed_intent_product,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::declaration::ChainOperation;
use crate::error::{
    ChainError, ChainPreEffectDisposition, ChainValidErrorParams, ChainValidFailureEnvelope,
    ChainVerifiedScopeRejectionOverrides, SampleChainMemberErrorOverrides,
    ServiceDeclarationRefusal, ValidServiceDeclarationFailure,
    ValidServiceDeclarationRefusalParams, build_chain_verified_scope_rejection,
    build_sample_chain_member_error,
};
use crate::ledger_views::ChainIdentifier;

use super::interface::{
    CurrentSettlementReferenceFuture, CurrentSettlementReferenceReturn,
    EstimateFeeAndResourcesFuture, EstimateFeeAndResourcesReturn, EvaluateAuthorizationBatchFuture,
    EvaluateAuthorizationBatchReturn, EvaluateAuthorizationFuture, EvaluateAuthorizationReturn,
    IChainPort, InspectReferenceTierFuture, InspectReferenceTierReturn,
    ReadAccountAndEnvelopeKeysFuture, ReadAccountAndEnvelopeKeysReturn,
    ReadAssetSupplyAndParameterSetsFuture, ReadAssetSupplyAndParameterSetsReturn,
    ReadDeploymentAndLocatorsFuture, ReadDeploymentAndLocatorsReturn,
    ReadEntitlementTransitionsAndLocksFuture, ReadEntitlementTransitionsAndLocksReturn,
    ReadGrantRequestsBatchFuture, ReadGrantRequestsBatchReturn, ReadServiceDeclarationFuture,
    ReadServiceDeclarationReturn, RecoverArchiveEnvelopeFuture, RecoverArchiveEnvelopeReturn,
    VerifyStateAndEventProofsFuture, VerifyStateAndEventProofsReturn,
};
use super::interface_catalog_and_proofs::{
    EstimateFeeAndResourcesParams, EstimateFeeAndResourcesPayload,
    ReadAccountAndEnvelopeKeysParams, ReadAccountAndEnvelopeKeysPayload,
    ReadAssetSupplyAndParameterSetsParams, ReadAssetSupplyAndParameterSetsPayload,
    ReadDeploymentAndLocatorsParams, ReadDeploymentAndLocatorsPayload,
    ReadEntitlementTransitionsAndLocksParams, ReadEntitlementTransitionsAndLocksPayload,
    ReadGrantRequestsBatchParams, ReadGrantRequestsBatchPayload, RecoverArchiveEnvelopeParams,
    RecoverArchiveEnvelopePayload, ResourceEstimationTarget, VerifyStateAndEventProofsParams,
    VerifyStateAndEventProofsPayload,
};
use super::interface_core_ops::{
    CurrentSettlementReferenceParams, CurrentSettlementReferencePayload,
    EvaluateAuthorizationBatchParams, EvaluateAuthorizationBatchPayload,
    EvaluateAuthorizationParams, EvaluateAuthorizationPayload, InspectReferenceTierParams,
    InspectReferenceTierPayload, ReadServiceDeclarationParams, ReadServiceDeclarationPayload,
};
use super::mock::{
    CurrentSettlementReferenceOutputOverrides, CurrentSettlementReferenceParamsOverrides,
    CurrentSettlementReferencePayloadOverrides, EvaluateAuthorizationBatchOutputOverrides,
    EvaluateAuthorizationBatchParamsOverrides, EvaluateAuthorizationBatchPayloadOverrides,
    EvaluateAuthorizationOutputOverrides, EvaluateAuthorizationParamsOverrides,
    EvaluateAuthorizationPayloadOverrides, InspectReferenceTierOutputOverrides,
    InspectReferenceTierParamsOverrides, InspectReferenceTierPayloadOverrides,
    ReadServiceDeclarationOutputOverrides, ReadServiceDeclarationParamsOverrides,
    ReadServiceDeclarationPayloadOverrides, build_current_settlement_reference_output,
    build_current_settlement_reference_params, build_current_settlement_reference_payload,
    build_evaluate_authorization_batch_output, build_evaluate_authorization_batch_params,
    build_evaluate_authorization_batch_payload, build_evaluate_authorization_output,
    build_evaluate_authorization_params, build_evaluate_authorization_payload,
    build_inspect_reference_tier_output, build_inspect_reference_tier_params,
    build_inspect_reference_tier_payload, build_read_service_declaration_output,
    build_read_service_declaration_params, build_read_service_declaration_payload,
};
use super::mock_catalog::{
    ReadAccountAndEnvelopeKeysOutputOverrides, ReadAccountAndEnvelopeKeysParamsOverrides,
    ReadAccountAndEnvelopeKeysPayloadOverrides, ReadAssetSupplyAndParameterSetsOutputOverrides,
    ReadAssetSupplyAndParameterSetsParamsOverrides,
    ReadAssetSupplyAndParameterSetsPayloadOverrides, ReadDeploymentAndLocatorsOutputOverrides,
    ReadDeploymentAndLocatorsParamsOverrides, ReadDeploymentAndLocatorsPayloadOverrides,
    ReadEntitlementTransitionsAndLocksOutputOverrides,
    ReadEntitlementTransitionsAndLocksParamsOverrides,
    ReadEntitlementTransitionsAndLocksPayloadOverrides, ReadGrantRequestsBatchOutputOverrides,
    ReadGrantRequestsBatchParamsOverrides, ReadGrantRequestsBatchPayloadOverrides,
    build_read_account_and_envelope_keys_output, build_read_account_and_envelope_keys_params,
    build_read_account_and_envelope_keys_payload,
    build_read_asset_supply_and_parameter_sets_output,
    build_read_asset_supply_and_parameter_sets_params,
    build_read_asset_supply_and_parameter_sets_payload, build_read_deployment_and_locators_output,
    build_read_deployment_and_locators_params, build_read_deployment_and_locators_payload,
    build_read_entitlement_transitions_and_locks_output,
    build_read_entitlement_transitions_and_locks_params,
    build_read_entitlement_transitions_and_locks_payload, build_read_grant_requests_batch_output,
    build_read_grant_requests_batch_params, build_read_grant_requests_batch_payload,
};
use super::mock_proofs_and_estimate::{
    EstimateFeeAndResourcesOutputOverrides, EstimateFeeAndResourcesParamsOverrides,
    EstimateFeeAndResourcesPayloadOverrides, RecoverArchiveEnvelopeOutputOverrides,
    RecoverArchiveEnvelopeParamsOverrides, RecoverArchiveEnvelopePayloadOverrides,
    VerifyStateAndEventProofsOutputOverrides, VerifyStateAndEventProofsParamsOverrides,
    VerifyStateAndEventProofsPayloadOverrides, build_estimate_fee_and_resources_output,
    build_estimate_fee_and_resources_params, build_estimate_fee_and_resources_payload,
    build_recover_archive_envelope_output, build_recover_archive_envelope_params,
    build_recover_archive_envelope_payload, build_verify_state_and_event_proofs_output,
    build_verify_state_and_event_proofs_params, build_verify_state_and_event_proofs_payload,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
const fn assert_send<T: Send>() {}

pub(super) fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("fixture future must complete immediately on first poll"),
    }
}

#[derive(Clone, Copy)]
pub(super) enum TestPortMode {
    Success,
    PreFoldAndTransportRefusal,
    AccessScopeRefusal,
}

pub(super) struct FixtureChainPort {
    pub(super) mode: TestPortMode,
}

impl IChainPort for FixtureChainPort {
    fn read_service_declaration<'a>(
        &'a self,
        _params: ReadServiceDeclarationParams,
        _payload: ReadServiceDeclarationPayload,
    ) -> ReadServiceDeclarationFuture<'a> {
        let out = match self.mode {
            TestPortMode::Success | TestPortMode::AccessScopeRefusal => {
                Ok(build_read_service_declaration_output(
                    ReadServiceDeclarationOutputOverrides::default(),
                ))
            }
            TestPortMode::PreFoldAndTransportRefusal => Err(ServiceDeclarationRefusal::from_valid(
                ValidServiceDeclarationRefusalParams {
                    failure: ValidServiceDeclarationFailure::TlsProfileRejected {
                        chain_identifier: ChainIdentifier::Base,
                        expected_profile_form:
                            TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                    },
                    member_source: Some(Box::new(build_sample_chain_member_error(
                        SampleChainMemberErrorOverrides {
                            member: Some(ChainIdentifier::Base),
                            operation: Some(ChainOperation::ReadServiceDeclaration),
                            code: Some(401),
                        },
                    ))),
                },
            )),
        };
        Box::pin(std::future::ready(out))
    }

    fn current_settlement_reference<'a>(
        &'a self,
        _params: CurrentSettlementReferenceParams,
        _payload: CurrentSettlementReferencePayload,
    ) -> CurrentSettlementReferenceFuture<'a> {
        let out = match self.mode {
            TestPortMode::Success => Ok(build_current_settlement_reference_output(
                CurrentSettlementReferenceOutputOverrides::default(),
            )),
            TestPortMode::PreFoldAndTransportRefusal => {
                Err(ChainError::from_valid(ChainValidErrorParams {
                    envelope: ChainValidFailureEnvelope::PreEffectMember {
                        disposition: ChainPreEffectDisposition::PreEffectFailure,
                        member: ChainIdentifier::Base,
                        operation: ChainOperation::CurrentSettlementReference,
                        source: Box::new(build_sample_chain_member_error(
                            SampleChainMemberErrorOverrides {
                                member: Some(ChainIdentifier::Base),
                                operation: Some(ChainOperation::CurrentSettlementReference),
                                code: Some(503),
                            },
                        )),
                        recovered_input: None,
                    },
                    observation_context: None,
                }))
            }
            TestPortMode::AccessScopeRefusal => {
                Err(ChainError::from_valid(ChainValidErrorParams {
                    envelope: ChainValidFailureEnvelope::ScopeViolation {
                        operation: ChainOperation::CurrentSettlementReference,
                        rejection: build_chain_verified_scope_rejection(
                            ChainVerifiedScopeRejectionOverrides::default(),
                        ),
                        recovered_input: None,
                    },
                    observation_context: None,
                }))
            }
        };
        Box::pin(std::future::ready(out))
    }

    fn inspect_reference_tier<'a>(
        &'a self,
        _params: InspectReferenceTierParams,
        _payload: InspectReferenceTierPayload,
    ) -> InspectReferenceTierFuture<'a> {
        Box::pin(std::future::ready(Ok(build_inspect_reference_tier_output(
            InspectReferenceTierOutputOverrides::default(),
        ))))
    }

    fn evaluate_authorization<'a>(
        &'a self,
        _params: EvaluateAuthorizationParams,
        _payload: EvaluateAuthorizationPayload,
    ) -> EvaluateAuthorizationFuture<'a> {
        Box::pin(std::future::ready(Ok(build_evaluate_authorization_output(
            EvaluateAuthorizationOutputOverrides::default(),
        ))))
    }

    fn evaluate_authorization_batch<'a>(
        &'a self,
        _params: EvaluateAuthorizationBatchParams,
        _payload: EvaluateAuthorizationBatchPayload,
    ) -> EvaluateAuthorizationBatchFuture<'a> {
        Box::pin(std::future::ready(Ok(
            build_evaluate_authorization_batch_output(
                EvaluateAuthorizationBatchOutputOverrides::default(),
            ),
        )))
    }

    fn read_deployment_and_locators<'a>(
        &'a self,
        _params: ReadDeploymentAndLocatorsParams,
        _payload: ReadDeploymentAndLocatorsPayload,
    ) -> ReadDeploymentAndLocatorsFuture<'a> {
        Box::pin(std::future::ready(Ok(
            build_read_deployment_and_locators_output(
                ReadDeploymentAndLocatorsOutputOverrides::default(),
            ),
        )))
    }

    fn read_asset_supply_and_parameter_sets<'a>(
        &'a self,
        _params: ReadAssetSupplyAndParameterSetsParams,
        _payload: ReadAssetSupplyAndParameterSetsPayload,
    ) -> ReadAssetSupplyAndParameterSetsFuture<'a> {
        Box::pin(std::future::ready(Ok(
            build_read_asset_supply_and_parameter_sets_output(
                ReadAssetSupplyAndParameterSetsOutputOverrides::default(),
            ),
        )))
    }

    fn read_entitlement_transitions_and_locks<'a>(
        &'a self,
        _params: ReadEntitlementTransitionsAndLocksParams,
        _payload: ReadEntitlementTransitionsAndLocksPayload,
    ) -> ReadEntitlementTransitionsAndLocksFuture<'a> {
        Box::pin(std::future::ready(Ok(
            build_read_entitlement_transitions_and_locks_output(
                ReadEntitlementTransitionsAndLocksOutputOverrides::default(),
            ),
        )))
    }

    fn read_grant_requests_batch<'a>(
        &'a self,
        _params: ReadGrantRequestsBatchParams,
        _payload: ReadGrantRequestsBatchPayload,
    ) -> ReadGrantRequestsBatchFuture<'a> {
        Box::pin(std::future::ready(Ok(
            build_read_grant_requests_batch_output(ReadGrantRequestsBatchOutputOverrides::default()),
        )))
    }

    fn read_account_and_envelope_keys<'a>(
        &'a self,
        _params: ReadAccountAndEnvelopeKeysParams,
        _payload: ReadAccountAndEnvelopeKeysPayload,
    ) -> ReadAccountAndEnvelopeKeysFuture<'a> {
        Box::pin(std::future::ready(Ok(
            build_read_account_and_envelope_keys_output(
                ReadAccountAndEnvelopeKeysOutputOverrides::default(),
            ),
        )))
    }

    fn verify_state_and_event_proofs<'a>(
        &'a self,
        _params: VerifyStateAndEventProofsParams,
        _payload: VerifyStateAndEventProofsPayload,
    ) -> VerifyStateAndEventProofsFuture<'a> {
        Box::pin(std::future::ready(Ok(
            build_verify_state_and_event_proofs_output(
                VerifyStateAndEventProofsOutputOverrides::default(),
            ),
        )))
    }

    fn recover_archive_envelope<'a>(
        &'a self,
        _params: RecoverArchiveEnvelopeParams,
        _payload: RecoverArchiveEnvelopePayload,
    ) -> RecoverArchiveEnvelopeFuture<'a> {
        Box::pin(std::future::ready(Ok(
            build_recover_archive_envelope_output(RecoverArchiveEnvelopeOutputOverrides::default()),
        )))
    }

    fn estimate_fee_and_resources<'a>(
        &'a self,
        _params: EstimateFeeAndResourcesParams,
        _payload: EstimateFeeAndResourcesPayload<'a>,
    ) -> EstimateFeeAndResourcesFuture<'a> {
        Box::pin(std::future::ready(Ok(
            build_estimate_fee_and_resources_output(
                EstimateFeeAndResourcesOutputOverrides::default(),
            ),
        )))
    }
}

/// Covers: LC-01, LC-02, LC-03, LC-04, LC-05, LC-06, LC-07, LC-08, LC-09, LC-10, LC-11, LC-12, LC-13, FF-04, CD-04, LI-01, R10, BS20, BS36
/// Contract: IChainPort is dyn-compatible and Send + Sync across &dyn IChainPort, Box<dyn IChainPort>, and Arc<dyn IChainPort>, all thirteen return and future aliases satisfy Send bounds, and all thirteen operations dispatch cleanly through a trait object.
/// Arrange: FixtureChainPort in Success mode wrapped behind &dyn IChainPort, Box<dyn IChainPort>, and Arc<dyn IChainPort>, plus default Params/Payload builders for all thirteen operations and a borrowed SignedIntentProduct.
/// Act: verify compile-time Send + Sync + 'static and Send bounds across trait objects and aliases, then invoke and poll all thirteen IChainPort operations via dynamic dispatch.
/// Assert: every one of the thirteen dynamic invocations returns Ok matching its independent default builder output.
#[test]
fn ichain_port_satisfies_dyn_compatibility_send_sync_and_thirteen_operation_dispatch() {
    // Arrange
    assert_send_sync_static::<Box<dyn IChainPort>>();
    assert_send_sync_static::<Arc<dyn IChainPort>>();
    assert_send::<&dyn IChainPort>();
    assert_send_sync_static::<ReadServiceDeclarationReturn>();
    assert_send_sync_static::<CurrentSettlementReferenceReturn>();
    assert_send_sync_static::<InspectReferenceTierReturn>();
    assert_send_sync_static::<EvaluateAuthorizationReturn>();
    assert_send_sync_static::<EvaluateAuthorizationBatchReturn>();
    assert_send_sync_static::<ReadDeploymentAndLocatorsReturn>();
    assert_send_sync_static::<ReadAssetSupplyAndParameterSetsReturn>();
    assert_send_sync_static::<ReadEntitlementTransitionsAndLocksReturn>();
    assert_send_sync_static::<ReadGrantRequestsBatchReturn>();
    assert_send_sync_static::<ReadAccountAndEnvelopeKeysReturn>();
    assert_send_sync_static::<VerifyStateAndEventProofsReturn>();
    assert_send_sync_static::<RecoverArchiveEnvelopeReturn>();
    assert_send_sync_static::<EstimateFeeAndResourcesReturn>();
    assert_send::<ReadServiceDeclarationFuture<'_>>();
    assert_send::<CurrentSettlementReferenceFuture<'_>>();
    assert_send::<InspectReferenceTierFuture<'_>>();
    assert_send::<EvaluateAuthorizationFuture<'_>>();
    assert_send::<EvaluateAuthorizationBatchFuture<'_>>();
    assert_send::<ReadDeploymentAndLocatorsFuture<'_>>();
    assert_send::<ReadAssetSupplyAndParameterSetsFuture<'_>>();
    assert_send::<ReadEntitlementTransitionsAndLocksFuture<'_>>();
    assert_send::<ReadGrantRequestsBatchFuture<'_>>();
    assert_send::<ReadAccountAndEnvelopeKeysFuture<'_>>();
    assert_send::<VerifyStateAndEventProofsFuture<'_>>();
    assert_send::<RecoverArchiveEnvelopeFuture<'_>>();
    assert_send::<EstimateFeeAndResourcesFuture<'_>>();

    let arc_port: Arc<dyn IChainPort> = Arc::new(FixtureChainPort {
        mode: TestPortMode::Success,
    });
    let boxed_port: Box<dyn IChainPort> = Box::new(FixtureChainPort {
        mode: TestPortMode::Success,
    });
    let ref_port: &dyn IChainPort = arc_port.as_ref();
    let signed_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());

    // Act
    let op1 = poll_ready(ref_port.read_service_declaration(
        build_read_service_declaration_params(ReadServiceDeclarationParamsOverrides::default()),
        build_read_service_declaration_payload(ReadServiceDeclarationPayloadOverrides::default()),
    ));
    let op2 = poll_ready(boxed_port.current_settlement_reference(
        build_current_settlement_reference_params(
            CurrentSettlementReferenceParamsOverrides::default(),
        ),
        build_current_settlement_reference_payload(
            CurrentSettlementReferencePayloadOverrides::default(),
        ),
    ));
    let op3 = poll_ready(arc_port.inspect_reference_tier(
        build_inspect_reference_tier_params(InspectReferenceTierParamsOverrides::default()),
        build_inspect_reference_tier_payload(InspectReferenceTierPayloadOverrides::default()),
    ));
    let op4 = poll_ready(ref_port.evaluate_authorization(
        build_evaluate_authorization_params(EvaluateAuthorizationParamsOverrides::default()),
        build_evaluate_authorization_payload(EvaluateAuthorizationPayloadOverrides::default()),
    ));
    let op5 = poll_ready(ref_port.evaluate_authorization_batch(
        build_evaluate_authorization_batch_params(
            EvaluateAuthorizationBatchParamsOverrides::default(),
        ),
        build_evaluate_authorization_batch_payload(
            EvaluateAuthorizationBatchPayloadOverrides::default(),
        ),
    ));
    let op6 = poll_ready(ref_port.read_deployment_and_locators(
        build_read_deployment_and_locators_params(
            ReadDeploymentAndLocatorsParamsOverrides::default(),
        ),
        build_read_deployment_and_locators_payload(
            ReadDeploymentAndLocatorsPayloadOverrides::default(),
        ),
    ));
    let op7 = poll_ready(ref_port.read_asset_supply_and_parameter_sets(
        build_read_asset_supply_and_parameter_sets_params(
            ReadAssetSupplyAndParameterSetsParamsOverrides::default(),
        ),
        build_read_asset_supply_and_parameter_sets_payload(
            ReadAssetSupplyAndParameterSetsPayloadOverrides::default(),
        ),
    ));
    let op8 = poll_ready(ref_port.read_entitlement_transitions_and_locks(
        build_read_entitlement_transitions_and_locks_params(
            ReadEntitlementTransitionsAndLocksParamsOverrides::default(),
        ),
        build_read_entitlement_transitions_and_locks_payload(
            ReadEntitlementTransitionsAndLocksPayloadOverrides::default(),
        ),
    ));
    let op9 = poll_ready(ref_port.read_grant_requests_batch(
        build_read_grant_requests_batch_params(ReadGrantRequestsBatchParamsOverrides::default()),
        build_read_grant_requests_batch_payload(ReadGrantRequestsBatchPayloadOverrides::default()),
    ));
    let op10 = poll_ready(ref_port.read_account_and_envelope_keys(
        build_read_account_and_envelope_keys_params(
            ReadAccountAndEnvelopeKeysParamsOverrides::default(),
        ),
        build_read_account_and_envelope_keys_payload(
            ReadAccountAndEnvelopeKeysPayloadOverrides::default(),
        ),
    ));
    let op11 = poll_ready(ref_port.verify_state_and_event_proofs(
        build_verify_state_and_event_proofs_params(
            VerifyStateAndEventProofsParamsOverrides::default(),
        ),
        build_verify_state_and_event_proofs_payload(
            VerifyStateAndEventProofsPayloadOverrides::default(),
        ),
    ));
    let op12 = poll_ready(ref_port.recover_archive_envelope(
        build_recover_archive_envelope_params(RecoverArchiveEnvelopeParamsOverrides::default()),
        build_recover_archive_envelope_payload(RecoverArchiveEnvelopePayloadOverrides::default()),
    ));
    let op13 = poll_ready(ref_port.estimate_fee_and_resources(
        build_estimate_fee_and_resources_params(EstimateFeeAndResourcesParamsOverrides::default()),
        build_estimate_fee_and_resources_payload(
            ResourceEstimationTarget::SignedIntentBorrow {
                signed_intent: &signed_intent,
            },
            EstimateFeeAndResourcesPayloadOverrides::default(),
        ),
    ));

    // Assert
    assert_eq!(
        op1,
        Ok(build_read_service_declaration_output(
            ReadServiceDeclarationOutputOverrides::default()
        ))
    );
    assert_eq!(
        op2,
        Ok(build_current_settlement_reference_output(
            CurrentSettlementReferenceOutputOverrides::default()
        ))
    );
    assert_eq!(
        op3,
        Ok(build_inspect_reference_tier_output(
            InspectReferenceTierOutputOverrides::default()
        ))
    );
    assert_eq!(
        op4,
        Ok(build_evaluate_authorization_output(
            EvaluateAuthorizationOutputOverrides::default()
        ))
    );
    assert_eq!(
        op5,
        Ok(build_evaluate_authorization_batch_output(
            EvaluateAuthorizationBatchOutputOverrides::default()
        ))
    );
    assert_eq!(
        op6,
        Ok(build_read_deployment_and_locators_output(
            ReadDeploymentAndLocatorsOutputOverrides::default()
        ))
    );
    assert_eq!(
        op7,
        Ok(build_read_asset_supply_and_parameter_sets_output(
            ReadAssetSupplyAndParameterSetsOutputOverrides::default()
        ))
    );
    assert_eq!(
        op8,
        Ok(build_read_entitlement_transitions_and_locks_output(
            ReadEntitlementTransitionsAndLocksOutputOverrides::default()
        ))
    );
    assert_eq!(
        op9,
        Ok(build_read_grant_requests_batch_output(
            ReadGrantRequestsBatchOutputOverrides::default()
        ))
    );
    assert_eq!(
        op10,
        Ok(build_read_account_and_envelope_keys_output(
            ReadAccountAndEnvelopeKeysOutputOverrides::default()
        ))
    );
    assert_eq!(
        op11,
        Ok(build_verify_state_and_event_proofs_output(
            VerifyStateAndEventProofsOutputOverrides::default()
        ))
    );
    assert_eq!(
        op12,
        Ok(build_recover_archive_envelope_output(
            RecoverArchiveEnvelopeOutputOverrides::default()
        ))
    );
    assert_eq!(
        op13,
        Ok(build_estimate_fee_and_resources_output(
            EstimateFeeAndResourcesOutputOverrides::default()
        ))
    );
} // ichain_port_satisfies_dyn_compatibility_send_sync_and_thirteen_operation_dispatch
