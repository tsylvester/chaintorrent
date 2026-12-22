//! Unit tests covering port dispatch success, `mock_call_resolution_stage`, output-form mismatch refusal, and opaque member-error propagation for [`super`].

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::idempotency_primitives::FencingToken;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentConstructorParamsOverrides, build_signed_intent_product,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{
    EnqueueGrantRequestBatchInputOverrides, ResolutionOperatingMode,
    ResolutionStageCallParamsOverrides, ResolutionStageExecutionContextConstructorParamsOverrides,
    ResolutionStageFinalityMode, ResolutionStageFreshInput, ResolutionStageIdentifier,
    ResolutionStageInputSlot, ResolutionStageInvocationEnvelope, ResolutionStageOperationKind,
    ResolutionStageOutputForm, ResolutionStagePayload, ResolutionStagePayloadOverrides,
    ResolutionStagePortParams, ResolutionStagePortParamsOverrides,
    ResolutionStageResumeInputOverrides, ResolutionStageUnconsumedSignedIntentsParams,
    ResolutionStageUnconsumedSingleUseInputs, build_enqueue_grant_request_batch_input,
    build_resolution_stage_call_params, build_resolution_stage_execution_context,
    build_resolution_stage_payload, build_resolution_stage_port_params,
    build_resolution_stage_resume_input,
};
use crate::error::{
    ResolutionFailedCapability, ResolutionRecoveryAction, ResolutionStageDisposition,
    ResolutionStageError, ResolutionStageMemberErrorParams, ResolutionStageRefusalDetail,
    ResolutionStageRefusalErrorParamsOverrides, build_resolution_stage_refusal_error,
};
use crate::port::{IResolutionStagePort, ResolutionStageCallFuture};

use super::call_resolution_stage;
use super::interface::CallResolutionStageFn;
use super::mock::{
    ResolutionStageCallDepsOverrides, build_output_for_form, build_resolution_stage_call_deps,
    mock_call_resolution_stage,
};
use super::test_support_port::{CountingConformantPort, grant_batch_call_params, poll_call_ready};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SampleMemberSourceError {
    code: u16,
}

impl Display for SampleMemberSourceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "sample concrete member error {}", self.code)
    }
}

impl Error for SampleMemberSourceError {}

struct WrongOutputFormPort;

impl IResolutionStagePort for WrongOutputFormPort {
    fn invoke<'a>(
        &'a self,
        _params: ResolutionStagePortParams,
        _payload: ResolutionStagePayload,
    ) -> ResolutionStageCallFuture<'a> {
        let wrong_output =
            build_output_for_form(ResolutionStageOutputForm::SynthesizedOutagePackument {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                dist_tags_best_effort: true,
            });
        Box::pin(async move { Ok(wrong_output) })
    }
}

struct FailingMemberSourcePort {
    source_code: u16,
}

impl IResolutionStagePort for FailingMemberSourcePort {
    fn invoke<'a>(
        &'a self,
        params: ResolutionStagePortParams,
        payload: ResolutionStagePayload,
    ) -> ResolutionStageCallFuture<'a> {
        let unconsumed = match payload.envelope {
            ResolutionStageInvocationEnvelope::Fresh(fresh) => {
                fresh.into_unconsumed_single_use_inputs()
            }
            ResolutionStageInvocationEnvelope::ResumeByKey(_) => {
                ResolutionStageUnconsumedSingleUseInputs::empty()
            }
        };
        let source = Box::new(SampleMemberSourceError {
            code: self.source_code,
        });
        let result =
            ResolutionStageError::try_from_member_source(ResolutionStageMemberErrorParams {
                disposition: ResolutionStageDisposition::PreEffectFailure,
                operating_mode: params.plan_parameters.operating_mode(),
                operation_kind: params.plan_parameters.operation_kind(),
                failed_capability: ResolutionFailedCapability::GrantRequestBatching,
                recovery_action:
                    ResolutionRecoveryAction::WaitForKeyRegistrationOrChainAvailability,
                source,
                unconsumed_single_use_inputs: unconsumed,
            });
        Box::pin(async move {
            match result {
                Ok(err) => Err(err),
                Err(_) => Err(build_resolution_stage_refusal_error(
                    ResolutionStageRefusalErrorParamsOverrides::default(),
                )),
            }
        })
    }
}

/// Covers: PR-03, PR-06, PR-07, PR-08, PR-10, LC-12, SI-20, BRANCH-CALL-DISPATCH-SUCCESS
/// Contract: when all pre-dispatch checks pass and the member emits an output matching `expected_output_form`, `call_resolution_stage` returns `Ok(output)` directly on both `Fresh` and `ResumeByKey` (`recorded_settlement: None`), and both `call_resolution_stage` and `mock_call_resolution_stage` satisfy `CallResolutionStageFn`.
/// Arrange: wired `ResolutionStageCallDeps`, default `Fresh` `ResolvePackage` call, `ResumeByKey` `EnqueueGrantRequestBatch` call with matching `FencingToken`, and `CallResolutionStageFn` function pointers.
/// Act: invoke `call_resolution_stage` on both calls and `mock_call_resolution_stage` across all six `ResolutionStageOutputForm` variants.
/// Assert: both real dispatch calls return `Ok(output)` with exact expected `output_form()`, and `mock_call_resolution_stage` returns conforming `Ok(output)` for every output form variant.
#[test]
fn call_resolution_stage_dispatches_fresh_and_resume_success_and_mock_matches_fn_type() {
    // Arrange
    let prod_fn: CallResolutionStageFn = call_resolution_stage;
    let mock_fn: CallResolutionStageFn = mock_call_resolution_stage;
    let mut members: BTreeMap<ResolutionStageIdentifier, Box<dyn IResolutionStagePort>> =
        BTreeMap::new();
    let _ = members.insert(
        ResolutionStageIdentifier::HedgedResolution,
        Box::new(CountingConformantPort::new()),
    );
    let deps = build_resolution_stage_call_deps(members, ResolutionStageCallDepsOverrides {});
    let fresh_params =
        build_resolution_stage_call_params(ResolutionStageCallParamsOverrides::default());
    let fresh_payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides::default());
    let resume_params = grant_batch_call_params();
    let resume_payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(build_resolution_stage_execution_context(
            ResolutionStageExecutionContextConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                fencing_token: Some(Some(FencingToken::initial())),
                ..Default::default()
            },
        )),
        envelope: Some(ResolutionStageInvocationEnvelope::ResumeByKey(
            build_resolution_stage_resume_input(ResolutionStageResumeInputOverrides {
                expected_fencing_token: Some(FencingToken::initial()),
                recorded_settlement: Some(None),
                ..Default::default()
            }),
        )),
    });
    let output_forms = [
        ResolutionStageOutputForm::ResolvedPackageCacheOnly {
            plaintext_root_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        },
        ResolutionStageOutputForm::ResolvedPackageHedged {
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
            non_blocking_upstream_serve: true,
        },
        ResolutionStageOutputForm::SynthesizedOutagePackument {
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            dist_tags_best_effort: true,
        },
        ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            caip2_namespace: Caip2ChainNamespace::ChainPq,
            finality_mode: ResolutionStageFinalityMode::Compensable,
            open_request_authorizes_nothing: true,
        },
        ResolutionStageOutputForm::PrefetchedSetMatch {
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            credential_form: CredentialForm::C12MpCat5Asset,
            finality_mode: ResolutionStageFinalityMode::Compensable,
        },
        ResolutionStageOutputForm::EvaluatedIndependenceHealth {
            operating_mode: ResolutionOperatingMode::CacheOnly,
            active_probe_verified: true,
        },
    ];

    // Act
    let fresh_outcome = poll_call_ready(prod_fn(&deps, fresh_params.clone(), fresh_payload));
    let resume_outcome = poll_call_ready(prod_fn(&deps, resume_params.clone(), resume_payload));

    // Assert
    assert_eq!(
        fresh_outcome
            .as_ref()
            .and_then(|res| res.as_ref().ok())
            .map(|out| out.output_form()),
        Some(fresh_params.port_params.expected_output_form)
    );
    assert_eq!(
        resume_outcome
            .as_ref()
            .and_then(|res| res.as_ref().ok())
            .map(|out| out.output_form()),
        Some(resume_params.port_params.expected_output_form)
    );
    for form in output_forms {
        let mock_params = build_resolution_stage_call_params(ResolutionStageCallParamsOverrides {
            port_params: Some(build_resolution_stage_port_params(
                ResolutionStagePortParamsOverrides {
                    expected_output_form: Some(form),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
        let mock_outcome = poll_call_ready(mock_fn(
            &deps,
            mock_params,
            build_resolution_stage_payload(ResolutionStagePayloadOverrides::default()),
        ));
        assert_eq!(
            mock_outcome
                .as_ref()
                .and_then(|res| res.as_ref().ok())
                .map(|out| out.output_form()),
            Some(form)
        );
    }
} // call_resolution_stage_dispatches_fresh_and_resume_success_and_mock_matches_fn_type

/// Covers: PR-03, PR-09, BRANCH-CALL-DISPATCH-OUTPUT-FORM-MISMATCH
/// Contract: when the invoked member returns `Ok(output)` whose `output_form()` disagrees with `expected_output_form`, `call_resolution_stage` fails closed with `ReceiptFormRefusal { expected_slot: expected_output_form.inherited_input_slot() }` and empty single-use recovery.
/// Arrange: `ResolutionStageCallDeps` wired with `WrongOutputFormPort` emitting `SynthesizedOutagePackument` for a `ResolvePackage` call.
/// Act: invoke `call_resolution_stage`.
/// Assert: returns whole expected `ReceiptFormRefusal { expected_slot: PackageRequest }` with empty single-use carrier.
#[test]
fn call_resolution_stage_refuses_mismatched_emitted_output_form() {
    // Arrange
    let mut members: BTreeMap<ResolutionStageIdentifier, Box<dyn IResolutionStagePort>> =
        BTreeMap::new();
    let _ = members.insert(
        ResolutionStageIdentifier::HedgedResolution,
        Box::new(WrongOutputFormPort),
    );
    let deps = build_resolution_stage_call_deps(members, ResolutionStageCallDepsOverrides {});
    let params = build_resolution_stage_call_params(ResolutionStageCallParamsOverrides::default());
    let payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides::default());
    let expected_err =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::ValueRefusal),
            operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
            operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
            failed_capability: Some(ResolutionFailedCapability::ReceiptValidation),
            recovery_action: Some(ResolutionRecoveryAction::AlignPlanDeclarationAndRetry),
            detail: Some(ResolutionStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: ResolutionStageInputSlot::PackageRequest,
            }),
            unconsumed_single_use_inputs: Some(ResolutionStageUnconsumedSingleUseInputs::empty()),
        });

    // Act
    let outcome = poll_call_ready(call_resolution_stage(&deps, params, payload));

    // Assert
    assert_eq!(outcome, Some(Err(expected_err)));
} // call_resolution_stage_refuses_mismatched_emitted_output_form

/// Covers: PR-10, LC-12, BRANCH-CALL-DISPATCH-MEMBER-ERROR-PROPAGATED
/// Contract: when `member.invoke` returns `Err(err)`, `call_resolution_stage` propagates `err` verbatim preserving disposition, opaque member source downcasting, and moved single-use inputs.
/// Arrange: `ResolutionStageCallDeps` wired with `FailingMemberSourcePort { source_code: 42 }` and a `Fresh(EnqueueGrantRequestBatch)` payload carrying one `SignedIntentProduct`.
/// Act: invoke `call_resolution_stage`, downcast `member_source` to `SampleMemberSourceError`, and extract unconsumed single-use inputs.
/// Assert: outer error equals expected member-backed `ResolutionStageError`, reference downcast yields `Some(&SampleMemberSourceError { code: 42 })`, and moved `SignedIntentProduct` equals expected.
#[test]
fn call_resolution_stage_propagates_member_error_with_opaque_source_and_single_use_recovery() {
    // Arrange
    let mut members: BTreeMap<ResolutionStageIdentifier, Box<dyn IResolutionStagePort>> =
        BTreeMap::new();
    let _ = members.insert(
        ResolutionStageIdentifier::HedgedResolution,
        Box::new(FailingMemberSourcePort { source_code: 42 }),
    );
    let deps = build_resolution_stage_call_deps(members, ResolutionStageCallDepsOverrides {});
    let params = grant_batch_call_params();
    let expected_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(build_resolution_stage_execution_context(
            ResolutionStageExecutionContextConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                ..Default::default()
            },
        )),
        envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
            ResolutionStageFreshInput::EnqueueGrantRequestBatch(
                build_enqueue_grant_request_batch_input(EnqueueGrantRequestBatchInputOverrides {
                    signed_intents: Some(vec![build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides::default(),
                    )]),
                    ..Default::default()
                }),
            ),
        ))),
    });
    let expected_err_result =
        ResolutionStageError::try_from_member_source(ResolutionStageMemberErrorParams {
            disposition: ResolutionStageDisposition::PreEffectFailure,
            operating_mode: ResolutionOperatingMode::DefaultHedged,
            operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            failed_capability: ResolutionFailedCapability::GrantRequestBatching,
            recovery_action: ResolutionRecoveryAction::WaitForKeyRegistrationOrChainAvailability,
            source: Box::new(SampleMemberSourceError { code: 42 }),
            unconsumed_single_use_inputs:
                ResolutionStageUnconsumedSingleUseInputs::from_signed_intents(
                    ResolutionStageUnconsumedSignedIntentsParams {
                        signed_intents: vec![build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides::default(),
                        )],
                    },
                ),
        });

    // Act
    let outcome = poll_call_ready(call_resolution_stage(&deps, params, payload));

    // Assert
    let Ok(expected_err) = expected_err_result else {
        assert!(expected_err_result.is_ok());
        return;
    };
    let Some(Err(actual_err)) = outcome else {
        assert!(outcome.as_ref().is_some_and(Result::is_err));
        return;
    };
    assert_eq!(actual_err, expected_err);
    assert_eq!(
        actual_err.downcast_member_source::<SampleMemberSourceError>(),
        Some(&SampleMemberSourceError { code: 42 })
    );
    assert_eq!(
        actual_err
            .into_unconsumed_single_use_inputs()
            .into_signed_intents(),
        vec![expected_intent]
    );
} // call_resolution_stage_propagates_member_error_with_opaque_source_and_single_use_recovery
