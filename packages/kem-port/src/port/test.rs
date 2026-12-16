//! Unit tests for [`super`] covering `dyn`-compatible `IKemPort` dispatch across threads and unified five-operation sum types.

#![allow(clippy::expect_used)]

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use protocol_products::credential_forms::IdentityScope;

use crate::declaration::{
    KemInputSlot, KemOperation, KemStagePlanParamsOverrides, build_kem_stage_plan_params,
};
use crate::error::{KemError, KemUnconsumedInput, SampleKemMemberError};

use super::{
    IKemPort, KemDecapsulateCallFuture, KemDecapsulateInputOverrides,
    KemDecapsulateOutputOverrides, KemDecapsulateParams, KemDecapsulateParamsOverrides,
    KemDecapsulatePayload, KemDecapsulatePayloadOverrides, KemEncapsulateCallFuture,
    KemEncapsulateCoinSource, KemEncapsulateInputOverrides, KemEncapsulateOutputOverrides,
    KemEncapsulateParams, KemEncapsulateParamsOverrides, KemEncapsulatePayload,
    KemEncapsulatePayloadOverrides, KemIdentityBinding, KemIssueCallFuture, KemIssueInputOverrides,
    KemIssueOutputOverrides, KemIssueParams, KemIssueParamsOverrides, KemIssuePayload,
    KemIssuePayloadOverrides, KemPortCallFuture, KemPortInput, KemPortOutput, KemReissueCallFuture,
    KemReissueInputOverrides, KemReissueOutputOverrides, KemReissueParams,
    KemReissueParamsOverrides, KemReissuePayload, KemReissuePayloadOverrides, KemSetupCallFuture,
    KemSetupInputOverrides, KemSetupOutputOverrides, KemSetupParams, KemSetupParamsOverrides,
    KemSetupPayload, KemSetupPayloadOverrides, KemSetupSeedSource, build_kem_decapsulate_input,
    build_kem_decapsulate_output, build_kem_decapsulate_params, build_kem_decapsulate_payload,
    build_kem_encapsulate_input, build_kem_encapsulate_output, build_kem_encapsulate_params,
    build_kem_encapsulate_payload, build_kem_issue_input, build_kem_issue_output,
    build_kem_issue_params, build_kem_issue_payload, build_kem_reissue_input,
    build_kem_reissue_output, build_kem_reissue_params, build_kem_reissue_payload,
    build_kem_setup_input, build_kem_setup_output, build_kem_setup_params, build_kem_setup_payload,
};

pub(super) fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    let output = match future.as_mut().poll(&mut cx) {
        Poll::Ready(ready) => Some(ready),
        Poll::Pending => None,
    };
    output.expect("synchronous ready test future resolves on first poll")
}

fn binding_scope(binding: &KemIdentityBinding) -> IdentityScope {
    match binding {
        KemIdentityBinding::AssetDeployment(_) => IdentityScope::Asset,
        KemIdentityBinding::EntitlementToken(_) => IdentityScope::Entitlement,
    }
}

pub(super) struct TestScopeValidatingKemPort {
    pub(super) refuse_issue_with_member_error: Option<SampleKemMemberError>,
}

impl IKemPort for TestScopeValidatingKemPort {
    fn setup<'a>(
        &'a self,
        params: KemSetupParams,
        payload: KemSetupPayload,
    ) -> KemSetupCallFuture<'a> {
        let result = if params.plan_params.operation != KemOperation::Setup
            || !params.plan_params.admits_operation_purpose()
        {
            Err(KemError::from_receipt_form_refusal(
                KemOperation::Setup,
                None,
                None,
            ))
        } else if let KemSetupSeedSource::PublisherDerived(seed) = &payload.input.seed_source
            && seed.asset_derivation_seed.form_descriptor().material_kind()
                != SecretMaterialKind::PublisherDerivationSeed
        {
            Err(KemError::from_value_refusal_member(
                SampleKemMemberError::AlgebraicInvariantRefused,
                None,
            ))
        } else {
            Ok(build_kem_setup_output(KemSetupOutputOverrides::default()))
        };
        Box::pin(std::future::ready(result))
    }

    fn issue<'a>(
        &'a self,
        params: KemIssueParams,
        payload: KemIssuePayload,
    ) -> KemIssueCallFuture<'a> {
        let KemIssuePayload { input, .. } = payload;
        let result = if params.plan_params.operation != KemOperation::Issue
            || !params.plan_params.admits_operation_purpose()
        {
            Err(KemError::from_receipt_form_refusal(
                KemOperation::Issue,
                None,
                Some(KemUnconsumedInput::IssuanceSecret(input.issuance_secret)),
            ))
        } else if binding_scope(&input.identity_binding) != params.plan_params.identity_scope {
            Err(KemError::from_receipt_form_refusal(
                KemOperation::Issue,
                Some(KemInputSlot::IdentityBinding),
                Some(KemUnconsumedInput::IssuanceSecret(input.issuance_secret)),
            ))
        } else if let Some(member_error) = self.refuse_issue_with_member_error {
            Err(KemError::from_value_refusal_member(
                member_error,
                Some(KemUnconsumedInput::IssuanceSecret(input.issuance_secret)),
            ))
        } else {
            match input.issuance_secret.commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            }) {
                Ok(receipt) => Ok(build_kem_issue_output(KemIssueOutputOverrides {
                    issuance_secret_commit_receipt: Some(receipt),
                    ..KemIssueOutputOverrides::default()
                })),
                Err(commit_err) => Err(KemError::from_value_refusal_member(
                    SampleKemMemberError::AlgebraicInvariantRefused,
                    Some(KemUnconsumedInput::IssuanceSecret(
                        commit_err.into_unconsumed(),
                    )),
                )),
            }
        };
        Box::pin(std::future::ready(result))
    }

    fn reissue<'a>(
        &'a self,
        params: KemReissueParams,
        payload: KemReissuePayload,
    ) -> KemReissueCallFuture<'a> {
        let KemReissuePayload { input, .. } = payload;
        let result = if params.plan_params.operation != KemOperation::Reissue
            || !params.plan_params.admits_operation_purpose()
            || params
                .plan_params
                .is_holder_assisted_grant_under_entitlement_scope()
        {
            Err(KemError::from_receipt_form_refusal(
                KemOperation::Reissue,
                None,
                Some(KemUnconsumedInput::Credential(input.source_credential)),
            ))
        } else if binding_scope(&input.identity_binding) != params.plan_params.identity_scope {
            Err(KemError::from_receipt_form_refusal(
                KemOperation::Reissue,
                Some(KemInputSlot::IdentityBinding),
                Some(KemUnconsumedInput::Credential(input.source_credential)),
            ))
        } else {
            let mode = params
                .plan_params
                .expected_single_use_commit_mode()
                .unwrap_or(SingleUseCommitMode::OutputEmission);
            match input
                .source_credential
                .commit(SingleUseCommitParams { mode })
            {
                Ok(receipt) => Ok(build_kem_reissue_output(KemReissueOutputOverrides {
                    source_credential_commit_receipt: Some(receipt),
                    ..KemReissueOutputOverrides::default()
                })),
                Err(commit_err) => Err(KemError::from_receipt_form_refusal(
                    KemOperation::Reissue,
                    Some(KemInputSlot::SourceCredential),
                    Some(KemUnconsumedInput::Credential(commit_err.into_unconsumed())),
                )),
            }
        };
        Box::pin(std::future::ready(result))
    }

    fn encapsulate<'a>(
        &'a self,
        params: KemEncapsulateParams,
        payload: KemEncapsulatePayload,
    ) -> KemEncapsulateCallFuture<'a> {
        let result = if params.plan_params.operation != KemOperation::Encapsulate
            || !params.plan_params.admits_operation_purpose()
        {
            Err(KemError::from_receipt_form_refusal(
                KemOperation::Encapsulate,
                None,
                None,
            ))
        } else if let KemEncapsulateCoinSource::PublisherDerived(seed) = &payload.input.coin_source
            && seed.asset_derivation_seed.form_descriptor().material_kind()
                != SecretMaterialKind::PublisherDerivationSeed
        {
            Err(KemError::from_value_refusal_member(
                SampleKemMemberError::AlgebraicInvariantRefused,
                None,
            ))
        } else {
            Ok(build_kem_encapsulate_output(
                KemEncapsulateOutputOverrides::default(),
            ))
        };
        Box::pin(std::future::ready(result))
    }

    fn decapsulate<'a>(
        &'a self,
        params: KemDecapsulateParams,
        payload: KemDecapsulatePayload,
    ) -> KemDecapsulateCallFuture<'a> {
        let result = if params.plan_params.operation != KemOperation::Decapsulate
            || !params.plan_params.admits_operation_purpose()
        {
            Err(KemError::from_receipt_form_refusal(
                KemOperation::Decapsulate,
                None,
                None,
            ))
        } else if binding_scope(&payload.input.identity_binding)
            != params.plan_params.identity_scope
        {
            Err(KemError::from_receipt_form_refusal(
                KemOperation::Decapsulate,
                Some(KemInputSlot::IdentityBinding),
                None,
            ))
        } else {
            Ok(build_kem_decapsulate_output(
                KemDecapsulateOutputOverrides::default(),
            ))
        };
        Box::pin(std::future::ready(result))
    }
}

fn dispatch_port_input(port: &dyn IKemPort, input: KemPortInput) -> KemPortCallFuture<'_> {
    match input {
        KemPortInput::Setup(setup_input) => Box::pin(async move {
            port.setup(
                build_kem_setup_params(KemSetupParamsOverrides::default()),
                build_kem_setup_payload(KemSetupPayloadOverrides {
                    input: Some(setup_input),
                    ..KemSetupPayloadOverrides::default()
                }),
            )
            .await
            .map(KemPortOutput::Setup)
        }),
        KemPortInput::Issue(issue_input) => Box::pin(async move {
            port.issue(
                build_kem_issue_params(KemIssueParamsOverrides::default()),
                build_kem_issue_payload(KemIssuePayloadOverrides {
                    input: Some(issue_input),
                    ..KemIssuePayloadOverrides::default()
                }),
            )
            .await
            .map(KemPortOutput::Issue)
        }),
        KemPortInput::Reissue(reissue_input) => Box::pin(async move {
            port.reissue(
                build_kem_reissue_params(KemReissueParamsOverrides::default()),
                build_kem_reissue_payload(KemReissuePayloadOverrides {
                    input: Some(reissue_input),
                    ..KemReissuePayloadOverrides::default()
                }),
            )
            .await
            .map(KemPortOutput::Reissue)
        }),
        KemPortInput::Encapsulate(encapsulate_input) => Box::pin(async move {
            port.encapsulate(
                build_kem_encapsulate_params(KemEncapsulateParamsOverrides::default()),
                build_kem_encapsulate_payload(KemEncapsulatePayloadOverrides {
                    input: Some(encapsulate_input),
                    ..KemEncapsulatePayloadOverrides::default()
                }),
            )
            .await
            .map(KemPortOutput::Encapsulate)
        }),
        KemPortInput::Decapsulate(decapsulate_input) => Box::pin(async move {
            port.decapsulate(
                build_kem_decapsulate_params(KemDecapsulateParamsOverrides::default()),
                build_kem_decapsulate_payload(KemDecapsulatePayloadOverrides {
                    input: Some(decapsulate_input),
                    ..KemDecapsulatePayloadOverrides::default()
                }),
            )
            .await
            .map(KemPortOutput::Decapsulate)
        }),
    }
}

/// Covers: CR-08
/// Contract: `&dyn IKemPort`, `Box<dyn IKemPort>`, and `Arc<dyn IKemPort>` dispatch all five credential lifecycle operations dynamically across threads through `KemPortInput`, `KemPortCallFuture`, and `KemPortOutput` while refusing mismatched stage operations.
/// Arrange: an `Arc<dyn IKemPort>` and `Box<dyn IKemPort>` wrapping `TestScopeValidatingKemPort`, valid five-operation `KemPortInput` values, and an operation-mismatched `KemSetupParams` carrying `KemOperation::Decapsulate`.
/// Act: dispatch all five `KemPortInput` arms across a worker thread via `Arc<dyn IKemPort>`, and invoke `Box<dyn IKemPort>::setup` with mismatched `KemOperation::Decapsulate`.
/// Assert: each `KemPortInput` arm resolves to its exact expected `KemPortOutput` variant, and mismatched `setup` returns `KemError::from_receipt_form_refusal(KemOperation::Setup, None, None)`.
#[test]
fn dyn_ikem_port_dispatches_all_five_operations_across_threads_and_unified_sum_types() {
    // Arrange
    let shared_port: Arc<dyn IKemPort> = Arc::new(TestScopeValidatingKemPort {
        refuse_issue_with_member_error: None,
    });
    let boxed_port: Box<dyn IKemPort> = Box::new(TestScopeValidatingKemPort {
        refuse_issue_with_member_error: None,
    });
    let mismatched_setup_params = build_kem_setup_params(KemSetupParamsOverrides {
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Decapsulate),
            identity_scope: Some(IdentityScope::Asset),
            delivery_purpose: Some(None),
        })),
    });

    // Act
    let thread_port = Arc::clone(&shared_port);
    let (setup_out, issue_out, reissue_out, encap_out, decap_out) = std::thread::scope(|scope| {
        scope
            .spawn(move || {
                let dyn_ref: &dyn IKemPort = thread_port.as_ref();
                let s = poll_ready(dispatch_port_input(
                    dyn_ref,
                    KemPortInput::Setup(build_kem_setup_input(KemSetupInputOverrides::default())),
                ));
                let i = poll_ready(dispatch_port_input(
                    dyn_ref,
                    KemPortInput::Issue(build_kem_issue_input(KemIssueInputOverrides::default())),
                ));
                let r = poll_ready(dispatch_port_input(
                    dyn_ref,
                    KemPortInput::Reissue(build_kem_reissue_input(
                        KemReissueInputOverrides::default(),
                    )),
                ));
                let e = poll_ready(dispatch_port_input(
                    dyn_ref,
                    KemPortInput::Encapsulate(build_kem_encapsulate_input(
                        KemEncapsulateInputOverrides::default(),
                    )),
                ));
                let d = poll_ready(dispatch_port_input(
                    dyn_ref,
                    KemPortInput::Decapsulate(build_kem_decapsulate_input(
                        KemDecapsulateInputOverrides::default(),
                    )),
                ));
                (s, i, r, e, d)
            })
            .join()
            .expect("worker thread dispatching &dyn IKemPort must not panic")
    });
    let mismatched_setup_result = poll_ready(boxed_port.setup(
        mismatched_setup_params,
        build_kem_setup_payload(KemSetupPayloadOverrides::default()),
    ));

    // Assert
    assert_eq!(
        setup_out,
        Ok(KemPortOutput::Setup(build_kem_setup_output(
            KemSetupOutputOverrides::default()
        )))
    );
    assert_eq!(
        issue_out,
        Ok(KemPortOutput::Issue(build_kem_issue_output(
            KemIssueOutputOverrides::default()
        )))
    );
    assert_eq!(
        reissue_out,
        Ok(KemPortOutput::Reissue(build_kem_reissue_output(
            KemReissueOutputOverrides::default()
        )))
    );
    assert_eq!(
        encap_out,
        Ok(KemPortOutput::Encapsulate(build_kem_encapsulate_output(
            KemEncapsulateOutputOverrides::default()
        )))
    );
    assert_eq!(
        decap_out,
        Ok(KemPortOutput::Decapsulate(build_kem_decapsulate_output(
            KemDecapsulateOutputOverrides::default()
        )))
    );
    assert_eq!(
        mismatched_setup_result,
        Err(KemError::from_receipt_form_refusal(
            KemOperation::Setup,
            None,
            None,
        ))
    );
} // dyn_ikem_port_dispatches_all_five_operations_across_threads_and_unified_sum_types
