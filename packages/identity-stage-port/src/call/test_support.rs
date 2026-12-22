//! Shared `#[cfg(test)]` in-memory `IIdentityStagePort` test double with fault injection for [`super`].

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::acceptance::{IdentityStageAcceptanceParams, admit_identity_stage_composition};
use crate::declaration::{
    IdentityStageFreshInput, IdentityStageIdentifier, IdentityStageInputSlot,
    IdentityStageInvocationEnvelope, IdentityStageMemberDeclaration, IdentityStageOperationKind,
    IdentityStageOutput, IdentityStageOutputFormBundleConstructorParamsOverrides,
    IdentityStageOutputFormDescriptor, IdentityStagePayload, IdentityStagePortParams,
    IdentityStageUnconsumedInputs, RecoveredIdentityOutputOverrides,
    build_identity_stage_output_form_bundle, build_recovered_identity_output,
};
use crate::error::{
    IdentityStageError, IdentityStageFailedCapability, IdentityStagePreEffectDisposition,
    IdentityStagePreEffectMemberErrorParams, IdentityStagePreEffectRecoveryAction,
    IdentityStagePreEffectRefusalDetail, IdentityStagePreEffectRefusalParams,
    IdentityStageSettledOrInFlightRefusalDetail, IdentityStageSettledOrInFlightRefusalParams,
};
use crate::port::{IIdentityStagePort, IdentityStageCallFuture};

use super::interface::IdentityStageCallDeps;
use super::mock::{IdentityStageCallDepsOverrides, build_identity_stage_call_deps};
pub(super) use super::test_support_cases::{
    build_all_eleven_fresh_cases, build_case_for_operation, build_fresh_input_for_operation,
    build_plan_for_operation, build_resume_case_for_operation, build_single_op_declaration,
    distinct_idempotency_key, poll_ready,
};
use super::test_support_outputs::{build_output_for_fresh, validate_fresh_receipts};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TestMemberError {
    pub code: u16,
    pub detail: String,
}

impl Display for TestMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "test_member_error({}, {})", self.code, self.detail)
    }
}

impl Error for TestMemberError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TestPortFault {
    None,
    WrongOutputDescriptorOperation,
    WrongOutputBundleOperation,
    WrongOutputPrincipalForm,
    WrongOutputBundleInheritance,
    ReturnMemberPreEffectError,
    ReturnLiveLeaseConflictBeforeCustody,
    ReturnLiveLeaseConflictInFlight,
    CorruptOutputPrincipal,
    CorruptOutputHandshakeCommitment,
    CorruptOutputPqCommitment,
    CorruptOutputDidAnchor,
    CorruptOutputEnvelopePublicKey,
    CorruptOutputPairwiseEnvelope,
    CorruptOutputPreservedBinding,
    GrantControlBranchToReader,
    CustodyUpgradeDidNotMatchTarget,
    LeakSecretBytesIntoOutput,
    AdmitUnacceptedHandshakeForm,
    RefuseAtBoundPurge,
    AdmitShallowRevocationTier,
    AcceptMalformedEncoding,
    WrongDispositionOnMalformedEncoding,
    DropSingleUseOnMalformedEncoding,
    LeakSecretBytesIntoMemberError,
    FailResumeCall,
}

pub(super) struct ConfigurableIdentityStagePort {
    declaration: IdentityStageMemberDeclaration,
    fault: TestPortFault,
    settled: Mutex<BTreeMap<ExecutionStageIdempotencyKey, IdentityStageOutput>>,
}

impl ConfigurableIdentityStagePort {
    pub(super) fn new(declaration: IdentityStageMemberDeclaration, fault: TestPortFault) -> Self {
        Self {
            declaration,
            fault,
            settled: Mutex::new(BTreeMap::new()),
        }
    }

    pub(super) fn into_deps(port: Self) -> IdentityStageCallDeps {
        let port_arc: Arc<dyn IIdentityStagePort> = Arc::new(port);
        build_identity_stage_call_deps(IdentityStageCallDepsOverrides {
            members: Some(BTreeMap::from([(
                IdentityStageIdentifier::AccountLifecycle,
                port_arc,
            )])),
        })
    }
}

impl IIdentityStagePort for ConfigurableIdentityStagePort {
    fn invoke<'a>(
        &'a self,
        params: IdentityStagePortParams,
        payload: IdentityStagePayload,
    ) -> IdentityStageCallFuture<'a> {
        let declaration = self.declaration.clone();
        let fault = self.fault;
        Box::pin(async move {
            match payload.envelope {
                IdentityStageInvocationEnvelope::ResumeByKey => {
                    if fault == TestPortFault::ReturnLiveLeaseConflictInFlight {
                        return Err(IdentityStageError::settled_or_in_flight_refusal(
                            IdentityStageSettledOrInFlightRefusalParams {
                                detail: IdentityStageSettledOrInFlightRefusalDetail::LiveLeaseConflictInFlight,
                                failed_capability: IdentityStageFailedCapability::from_operation_kind(
                                    params.plan_params.operation_kind(),
                                ),
                            },
                        ));
                    }
                    if fault == TestPortFault::FailResumeCall {
                        return Err(IdentityStageError::settled_or_in_flight_refusal(
                            IdentityStageSettledOrInFlightRefusalParams {
                                detail: IdentityStageSettledOrInFlightRefusalDetail::AlreadyClaimedSingleUseOutput,
                                failed_capability: IdentityStageFailedCapability::from_operation_kind(
                                    params.plan_params.operation_kind(),
                                ),
                            },
                        ));
                    }
                    let guard = self.settled.lock().unwrap();
                    if let Some(output) = guard.get(&payload.idempotency_key) {
                        return Ok(output.clone());
                    }
                    drop(guard);
                    let fresh =
                        build_fresh_input_for_operation(params.plan_params.operation_kind());
                    let bundle = admit_identity_stage_composition(IdentityStageAcceptanceParams {
                        declaration: &declaration,
                        plan_params: &params.plan_params,
                        input_forms: fresh.input_form_bundle(),
                    })
                    .unwrap_or_else(|_| {
                        build_identity_stage_output_form_bundle(
                            IdentityStageOutputFormBundleConstructorParamsOverrides {
                                operation_kind: Some(params.plan_params.operation_kind()),
                                ..IdentityStageOutputFormBundleConstructorParamsOverrides::default()
                            },
                        )
                    });
                    Ok(build_output_for_fresh(
                        &params.plan_params,
                        &fresh,
                        bundle,
                        fault,
                    ))
                }
                IdentityStageInvocationEnvelope::Fresh(input) => {
                    let operation = params.plan_params.operation_kind();
                    if fault == TestPortFault::ReturnMemberPreEffectError {
                        return Err(IdentityStageError::from_pre_effect_member_source(
                            IdentityStagePreEffectMemberErrorParams {
                                disposition: IdentityStagePreEffectDisposition::PreEffectFailure,
                                failed_capability:
                                    IdentityStageFailedCapability::from_operation_kind(operation),
                                recovery_action:
                                    IdentityStagePreEffectRecoveryAction::RetryAfterResolvingDependency,
                                member_source: Box::new(TestMemberError {
                                    code: 77,
                                    detail: String::from("simulated_dependency_unavailable"),
                                }),
                                unconsumed_inputs: input.into_unconsumed_single_use_inputs(),
                            },
                        ));
                    }
                    if fault == TestPortFault::ReturnLiveLeaseConflictBeforeCustody {
                        return Err(IdentityStageError::pre_effect_refusal(
                            IdentityStagePreEffectRefusalParams {
                                detail: IdentityStagePreEffectRefusalDetail::LiveLeaseConflictBeforeCustody,
                                unconsumed_inputs: input.into_unconsumed_single_use_inputs(),
                            },
                        ));
                    }
                    if fault == TestPortFault::RefuseAtBoundPurge
                        && let (
                            crate::declaration::IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
                                purge_plan,
                            ),
                            IdentityStageFreshInput::PurgeRevokedDeviceLocalState(purge_input),
                        ) = (params.plan_params.operation_params(), input.as_ref())
                        && purge_input.revocation_view_age_seconds()
                            == purge_plan.max_view_age_seconds
                    {
                        return Err(IdentityStageError::pre_effect_refusal(
                            IdentityStagePreEffectRefusalParams {
                                detail: IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
                                    operation,
                                    expected_slot: IdentityStageInputSlot::RevocationStateView,
                                },
                                unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                            },
                        ));
                    }

                    let acceptance =
                        admit_identity_stage_composition(IdentityStageAcceptanceParams {
                            declaration: &declaration,
                            plan_params: &params.plan_params,
                            input_forms: input.input_form_bundle(),
                        });
                    let output_bundle = match acceptance {
                        Ok(bundle) => bundle,
                        Err(_) => {
                            let bypass = (fault == TestPortFault::AdmitUnacceptedHandshakeForm
                                && operation == IdentityStageOperationKind::BindIdentity)
                                || (fault == TestPortFault::AdmitShallowRevocationTier
                                    && operation
                                        == IdentityStageOperationKind::PurgeRevokedDeviceLocalState);
                            if bypass {
                                build_identity_stage_output_form_bundle(
                                    IdentityStageOutputFormBundleConstructorParamsOverrides {
                                        operation_kind: Some(operation),
                                        ..IdentityStageOutputFormBundleConstructorParamsOverrides::default()
                                    },
                                )
                            } else {
                                return Err(IdentityStageError::pre_effect_refusal(
                                    IdentityStagePreEffectRefusalParams {
                                        detail: IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
                                            operation,
                                            expected_slot: IdentityStageInputSlot::Principal,
                                        },
                                        unconsumed_inputs: input.into_unconsumed_single_use_inputs(),
                                    },
                                ));
                            }
                        }
                    };

                    if let Err(expected_slot) = validate_fresh_receipts(&input)
                        && fault != TestPortFault::AcceptMalformedEncoding
                    {
                        if fault == TestPortFault::WrongDispositionOnMalformedEncoding {
                            return Err(IdentityStageError::from_pre_effect_member_source(
                                IdentityStagePreEffectMemberErrorParams {
                                    disposition: IdentityStagePreEffectDisposition::PreEffectFailure,
                                    failed_capability:
                                        IdentityStageFailedCapability::from_operation_kind(operation),
                                    recovery_action:
                                        IdentityStagePreEffectRecoveryAction::RetryAfterResolvingDependency,
                                    member_source: Box::new(TestMemberError {
                                        code: 99,
                                        detail: String::from("wrong_disposition"),
                                    }),
                                    unconsumed_inputs: input.into_unconsumed_single_use_inputs(),
                                },
                            ));
                        }
                        if fault == TestPortFault::LeakSecretBytesIntoMemberError {
                            let leaked = match input.as_ref() {
                                IdentityStageFreshInput::CoordinateQ17gPairing(p) => {
                                    let bytes = p.presence_confirmation().expose_secret_bytes();
                                    format!("{bytes:?}")
                                }
                                IdentityStageFreshInput::BindIdentity(b) => {
                                    let bytes = b.signed_intent.expose_for_custody().unwrap_or(&[]);
                                    format!("{bytes:?}")
                                }
                                IdentityStageFreshInput::RegisterEnvelopeKeys(r) => {
                                    let bytes = r.signed_intent.expose_for_custody().unwrap_or(&[]);
                                    format!("{bytes:?}")
                                }
                                IdentityStageFreshInput::RotateAuthority(r) => {
                                    let bytes =
                                        r.signed_intent().expose_for_custody().unwrap_or(&[]);
                                    format!("{bytes:?}")
                                }
                                IdentityStageFreshInput::RotatePqKeyCommitment(_)
                                | IdentityStageFreshInput::AdmitDevice(_)
                                | IdentityStageFreshInput::RescopeDevice(_)
                                | IdentityStageFreshInput::RevokeDevice(_)
                                | IdentityStageFreshInput::PurgeRevokedDeviceLocalState(_)
                                | IdentityStageFreshInput::UpgradeCustodyInPlace(_)
                                | IdentityStageFreshInput::RecoverIdentity(_) => {
                                    String::from("no_secret")
                                }
                            };
                            return Err(IdentityStageError::from_pre_effect_member_source(
                                IdentityStagePreEffectMemberErrorParams {
                                    disposition: IdentityStagePreEffectDisposition::ValueRefusal,
                                    failed_capability:
                                        IdentityStageFailedCapability::from_operation_kind(
                                            operation,
                                        ),
                                    recovery_action:
                                        IdentityStagePreEffectRecoveryAction::FixPlanOrReceiptForm,
                                    member_source: Box::new(TestMemberError {
                                        code: 88,
                                        detail: leaked,
                                    }),
                                    unconsumed_inputs: input.into_unconsumed_single_use_inputs(),
                                },
                            ));
                        }
                        let unconsumed_inputs =
                            if fault == TestPortFault::DropSingleUseOnMalformedEncoding {
                                IdentityStageUnconsumedInputs::None
                            } else {
                                input.into_unconsumed_single_use_inputs()
                            };
                        return Err(IdentityStageError::pre_effect_refusal(
                            IdentityStagePreEffectRefusalParams {
                                detail: IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
                                    operation,
                                    expected_slot,
                                },
                                unconsumed_inputs,
                            },
                        ));
                    }

                    let final_bundle = match fault {
                        TestPortFault::WrongOutputBundleOperation => {
                            let other_op = if operation == IdentityStageOperationKind::BindIdentity
                            {
                                IdentityStageOperationKind::RecoverIdentity
                            } else {
                                IdentityStageOperationKind::BindIdentity
                            };
                            build_identity_stage_output_form_bundle(
                                IdentityStageOutputFormBundleConstructorParamsOverrides {
                                    operation_kind: Some(other_op),
                                    output_form: Some(
                                        IdentityStageOutputFormDescriptor::from_operation_kind(
                                            other_op,
                                        ),
                                    ),
                                    principal_form: Some(
                                        params.plan_params.expected_principal_form(),
                                    ),
                                    inherited_fields: None,
                                },
                            )
                        }
                        TestPortFault::WrongOutputPrincipalForm => {
                            let wrong_pf = match params.plan_params.expected_principal_form() {
                                PrincipalIdFormDescriptor::EvmBytes20 => {
                                    PrincipalIdFormDescriptor::ProtocolBytes64
                                }
                                PrincipalIdFormDescriptor::ProtocolBytes64 => {
                                    PrincipalIdFormDescriptor::EvmBytes20
                                }
                            };
                            build_identity_stage_output_form_bundle(
                                IdentityStageOutputFormBundleConstructorParamsOverrides {
                                    operation_kind: Some(operation),
                                    output_form: Some(
                                        IdentityStageOutputFormDescriptor::from_operation_kind(
                                            operation,
                                        ),
                                    ),
                                    principal_form: Some(wrong_pf),
                                    inherited_fields: None,
                                },
                            )
                        }
                        TestPortFault::WrongOutputBundleInheritance => {
                            build_identity_stage_output_form_bundle(
                                IdentityStageOutputFormBundleConstructorParamsOverrides {
                                    operation_kind: Some(operation),
                                    output_form: Some(
                                        IdentityStageOutputFormDescriptor::from_operation_kind(
                                            operation,
                                        ),
                                    ),
                                    principal_form: Some(
                                        params.plan_params.expected_principal_form(),
                                    ),
                                    inherited_fields: None,
                                },
                            )
                        }
                        TestPortFault::None
                        | TestPortFault::WrongOutputDescriptorOperation
                        | TestPortFault::ReturnMemberPreEffectError
                        | TestPortFault::ReturnLiveLeaseConflictBeforeCustody
                        | TestPortFault::ReturnLiveLeaseConflictInFlight
                        | TestPortFault::CorruptOutputPrincipal
                        | TestPortFault::CorruptOutputHandshakeCommitment
                        | TestPortFault::CorruptOutputPqCommitment
                        | TestPortFault::CorruptOutputDidAnchor
                        | TestPortFault::CorruptOutputEnvelopePublicKey
                        | TestPortFault::CorruptOutputPairwiseEnvelope
                        | TestPortFault::CorruptOutputPreservedBinding
                        | TestPortFault::GrantControlBranchToReader
                        | TestPortFault::CustodyUpgradeDidNotMatchTarget
                        | TestPortFault::LeakSecretBytesIntoOutput
                        | TestPortFault::AdmitUnacceptedHandshakeForm
                        | TestPortFault::RefuseAtBoundPurge
                        | TestPortFault::AdmitShallowRevocationTier
                        | TestPortFault::AcceptMalformedEncoding
                        | TestPortFault::WrongDispositionOnMalformedEncoding
                        | TestPortFault::DropSingleUseOnMalformedEncoding
                        | TestPortFault::LeakSecretBytesIntoMemberError
                        | TestPortFault::FailResumeCall => output_bundle,
                    };

                    let output = if fault == TestPortFault::WrongOutputDescriptorOperation {
                        IdentityStageOutput::RecoveredIdentity(build_recovered_identity_output(
                            RecoveredIdentityOutputOverrides {
                                output_form_bundle: Some(final_bundle),
                                ..RecoveredIdentityOutputOverrides::default()
                            },
                        ))
                    } else {
                        build_output_for_fresh(&params.plan_params, &input, final_bundle, fault)
                    };

                    self.settled
                        .lock()
                        .unwrap()
                        .insert(payload.idempotency_key, output.clone());
                    Ok(output)
                }
            }
        })
    }
}
