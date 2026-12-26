//! Unit tests for [`super::run_ipc_consumer_contract`] unaccepted-descriptor, bound, value-refusal, and recovery violation detection.

use std::collections::{BTreeMap, BTreeSet};

use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalConstructorParamsOverrides,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalViewOverrides, IpcDeclarationDomain,
    IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeFormDescriptor, IpcIdentifier,
    IpcMemberDeclarationConstructorParamsOverrides, IpcOperationIdentifier,
    IpcPrincipalAuthMechanism, build_ipc_control_principal_product,
    build_ipc_control_principal_view, build_ipc_member_declaration,
};
use crate::error::{
    IpcDisposition, IpcError, IpcLiveRefusalDetail, IpcPreEffectDisposition, IpcUnconsumedInputs,
    PreEffectRefusalErrorParams,
};

use super::interface::IpcContractViolation;
use super::mock::{
    IpcCallDepsOverrides, IpcContractFixturePayloadOverrides, IpcContractRunnerParamsOverrides,
    build_ipc_call_deps, build_ipc_contract_fixture_payload, build_ipc_contract_runner_params,
};
use super::test_consumer_contract::{ConsumerViolationCase, evaluate_consumer_violation_cases};
use super::test_harness::{ConformingTestPort, HarnessFault};

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-CONSUMER-CONTRACT-UNACCEPTED-DESCRIPTOR-OR-BOUND-VIOLATION
/// Contract: run_ipc_consumer_contract detects rejected accepted inputs, admitted unaccepted inbound descriptors, rejected at-bound frames, and admitted expired presence nonces at the exact expiry boundary.
/// Arrange: bounded UnixSocket declaration paired with ConformingTestPort instances injecting RejectAcceptedInput, AdmitUnacceptedInboundForm, RejectAtBoundFrame, and AdmitExpiredNonce wired directly via build_ipc_call_deps.
/// Act: poll run_ipc_consumer_contract against each faulty port.
/// Assert: each faulty port triggers exact whole-error equality against the expected CallRejectedAcceptedInput, CallAdmittedInvalidInput, or BoundCheck violation.
#[test]
fn consumer_contract_detects_unaccepted_descriptor_and_bound_violations() -> Result<(), String> {
    // Arrange
    let bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 512,
        max_outbound_frame_bytes: 512,
        max_inbound_queue_depth: 16,
    };
    let declaration =
        build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
            accepted_frame_bounds: Some(BTreeSet::from([bound])),
            emitted_outbound_frame_forms: Some(BTreeSet::from([
                IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Outbound,
                    frame_bound: bound,
                    authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
                    requires_idempotency_key: false,
                },
                IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Outbound,
                    frame_bound: bound,
                    authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                    requires_idempotency_key: true,
                },
            ])),
            ..Default::default()
        });
    let fixture = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
    let params = build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides {
        declaration: Some(declaration.clone()),
        sample_count_per_form: Some(1),
        ..Default::default()
    });
    let expected_rejected_error = IpcError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        disposition: IpcPreEffectDisposition::ValueRefusal,
        member_id: Some(IpcIdentifier::UnixSocket),
        refusal_detail: IpcLiveRefusalDetail::LiveLeaseConflict,
        unconsumed_inputs: IpcUnconsumedInputs {
            control_principal: Some(build_ipc_control_principal_product(
                IpcControlPrincipalConstructorParamsOverrides {
                    form_descriptor: Some(IpcControlPrincipalFormDescriptor::PackageCallerOnly),
                    view: Some(build_ipc_control_principal_view(
                        IpcControlPrincipalViewOverrides {
                            authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
                            auth_mechanism: Some(IpcPrincipalAuthMechanism::UnauthenticatedLocal),
                            principal: Some(None),
                            auth_token: Some(None),
                        },
                    )),
                },
            )),
            presence_nonce: None,
        },
    });

    let cases = [
        ConsumerViolationCase {
            name: "reject_accepted_input",
            deps: build_ipc_call_deps(IpcCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IpcIdentifier::UnixSocket,
                    ConformingTestPort::new_shared(
                        declaration.clone(),
                        &fixture,
                        HarnessFault::RejectAcceptedInput,
                    ),
                )])),
            }),
            params: params.clone(),
            fixture: fixture.clone(),
            expected: IpcContractViolation::CallRejectedAcceptedInput {
                member_id: IpcIdentifier::UnixSocket,
                source: Box::new(expected_rejected_error),
            },
        },
        ConsumerViolationCase {
            name: "admit_unaccepted_inbound_form",
            deps: build_ipc_call_deps(IpcCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IpcIdentifier::UnixSocket,
                    ConformingTestPort::new_shared(
                        declaration.clone(),
                        &fixture,
                        HarnessFault::AdmitUnacceptedInboundForm,
                    ),
                )])),
            }),
            params: params.clone(),
            fixture: fixture.clone(),
            expected: IpcContractViolation::CallAdmittedInvalidInput {
                member_id: IpcIdentifier::UnixSocket,
                operation: IpcOperationIdentifier::PackageResolve,
            },
        },
        ConsumerViolationCase {
            name: "reject_at_bound_frame",
            deps: build_ipc_call_deps(IpcCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IpcIdentifier::UnixSocket,
                    ConformingTestPort::new_shared(
                        declaration.clone(),
                        &fixture,
                        HarnessFault::RejectAtBoundFrame,
                    ),
                )])),
            }),
            params: params.clone(),
            fixture: fixture.clone(),
            expected: IpcContractViolation::BoundCheck {
                member_id: IpcIdentifier::UnixSocket,
                domain: IpcDeclarationDomain::FrameEnvelopeForm,
            },
        },
        ConsumerViolationCase {
            name: "admit_expired_nonce",
            deps: build_ipc_call_deps(IpcCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IpcIdentifier::UnixSocket,
                    ConformingTestPort::new_shared(
                        declaration,
                        &fixture,
                        HarnessFault::AdmitExpiredNonce,
                    ),
                )])),
            }),
            params,
            fixture,
            expected: IpcContractViolation::BoundCheck {
                member_id: IpcIdentifier::UnixSocket,
                domain: IpcDeclarationDomain::PresenceNonceForm,
            },
        },
    ];

    // Act
    let evaluated = evaluate_consumer_violation_cases(cases)?;

    // Assert
    for row in evaluated {
        assert_eq!(row.actual, Err(row.expected), "case: {}", row.name);
    }
    Ok(())
} // consumer_contract_detects_unaccepted_descriptor_and_bound_violations

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-CONSUMER-CONTRACT-VALUE-REFUSAL-OR-RECOVERY-VIOLATION
/// Contract: run_ipc_consumer_contract detects admitted malformed encodings, non-ValueRefusal refusal dispositions, missing recovered control principals, and missing recovered presence nonces.
/// Arrange: bounded UnixSocket declaration paired with ConformingTestPort instances injecting AdmitMalformedFrame, WrongRefusalDisposition, DropRecoveredPrincipal, and DropRecoveredNonce wired directly via build_ipc_call_deps.
/// Act: poll run_ipc_consumer_contract against each faulty port.
/// Assert: each faulty port triggers exact whole-error equality against CallAdmittedInvalidInput, RefusalDisposition, MissingRecoveredControlPrincipal, or MissingRecoveredPresenceNonce respectively.
#[test]
fn consumer_contract_detects_value_refusal_disposition_and_recovery_violations()
-> Result<(), String> {
    // Arrange
    let bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 512,
        max_outbound_frame_bytes: 512,
        max_inbound_queue_depth: 16,
    };
    let declaration =
        build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
            accepted_frame_bounds: Some(BTreeSet::from([bound])),
            emitted_outbound_frame_forms: Some(BTreeSet::from([
                IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Outbound,
                    frame_bound: bound,
                    authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
                    requires_idempotency_key: false,
                },
                IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Outbound,
                    frame_bound: bound,
                    authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                    requires_idempotency_key: true,
                },
            ])),
            ..Default::default()
        });
    let fixture = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
    let params = build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides {
        declaration: Some(declaration.clone()),
        sample_count_per_form: Some(1),
        ..Default::default()
    });

    let cases = [
        ConsumerViolationCase {
            name: "admit_malformed_frame",
            deps: build_ipc_call_deps(IpcCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IpcIdentifier::UnixSocket,
                    ConformingTestPort::new_shared(
                        declaration.clone(),
                        &fixture,
                        HarnessFault::AdmitMalformedFrame,
                    ),
                )])),
            }),
            params: params.clone(),
            fixture: fixture.clone(),
            expected: IpcContractViolation::CallAdmittedInvalidInput {
                member_id: IpcIdentifier::UnixSocket,
                operation: IpcOperationIdentifier::SettingsSetPresenceRequired,
            },
        },
        ConsumerViolationCase {
            name: "wrong_refusal_disposition",
            deps: build_ipc_call_deps(IpcCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IpcIdentifier::UnixSocket,
                    ConformingTestPort::new_shared(
                        declaration.clone(),
                        &fixture,
                        HarnessFault::WrongRefusalDisposition,
                    ),
                )])),
            }),
            params: params.clone(),
            fixture: fixture.clone(),
            expected: IpcContractViolation::RefusalDisposition {
                member_id: IpcIdentifier::UnixSocket,
                expected: IpcDisposition::ValueRefusal,
                actual: IpcDisposition::PreEffectFailure,
            },
        },
        ConsumerViolationCase {
            name: "drop_recovered_principal",
            deps: build_ipc_call_deps(IpcCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IpcIdentifier::UnixSocket,
                    ConformingTestPort::new_shared(
                        declaration.clone(),
                        &fixture,
                        HarnessFault::DropRecoveredPrincipal,
                    ),
                )])),
            }),
            params: params.clone(),
            fixture: fixture.clone(),
            expected: IpcContractViolation::MissingRecoveredControlPrincipal {
                member_id: IpcIdentifier::UnixSocket,
            },
        },
        ConsumerViolationCase {
            name: "drop_recovered_nonce",
            deps: build_ipc_call_deps(IpcCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IpcIdentifier::UnixSocket,
                    ConformingTestPort::new_shared(
                        declaration,
                        &fixture,
                        HarnessFault::DropRecoveredNonce,
                    ),
                )])),
            }),
            params,
            fixture,
            expected: IpcContractViolation::MissingRecoveredPresenceNonce {
                member_id: IpcIdentifier::UnixSocket,
            },
        },
    ];

    // Act
    let evaluated = evaluate_consumer_violation_cases(cases)?;

    // Assert
    for row in evaluated {
        assert_eq!(row.actual, Err(row.expected), "case: {}", row.name);
    }
    Ok(())
} // consumer_contract_detects_value_refusal_disposition_and_recovery_violations
