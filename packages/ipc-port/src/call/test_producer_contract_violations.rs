//! Unit tests for [`super::run_ipc_producer_contract`] output-conformance violation detection.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseFormDescriptor,
};

use crate::acceptance::IpcCompositionRefusal;
use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalConstructorParamsOverrides,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalViewOverrides, IpcDeclarationError,
    IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeFormDescriptor, IpcIdentifier,
    IpcMemberDeclarationConstructorParamsOverrides, IpcOperationIdentifier,
    IpcPresenceConfirmationSurface, IpcPrincipalAuthMechanism, build_ipc_control_principal_product,
    build_ipc_control_principal_view, build_ipc_member_declaration,
};
use crate::error::{
    IpcError, IpcLiveRefusalDetail, IpcPreEffectDisposition, IpcUnconsumedInputs,
    PreEffectRefusalErrorParams,
};

use super::interface::IpcContractViolation;
use super::mock::{
    IpcCallDepsOverrides, IpcContractFixturePayloadOverrides, IpcContractRunnerParamsOverrides,
    build_ipc_call_deps, build_ipc_contract_fixture_payload, build_ipc_contract_runner_params,
};
use super::test_harness::{ConformingTestPort, HarnessFault};
use super::test_producer_contract::{ProducerViolationCase, evaluate_producer_violation_cases};

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-PRODUCER-CONTRACT-OUTPUT-CONFORMANCE-VIOLATION
/// Contract: run_ipc_producer_contract halts with the exact output-conformance violation whenever accept_ipc_forms refuses a declared combination, call_ipc rejects an accepted input, or emitted outbound frames, presence receipts, or commit receipts violate conformance.
/// Arrange: an ambiguous-outbound declaration plus ConformingTestPort instances configured with each output-conformance HarnessFault wired directly via build_ipc_call_deps.
/// Act: poll run_ipc_producer_contract against each faulty configuration.
/// Assert: each run fails with exact whole-error equality against the expected IpcContractViolation value.
#[test]
fn producer_contract_detects_every_output_conformance_violation() -> Result<(), String> {
    // Arrange
    let declaration =
        build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides::default());
    let fixture = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
    let params = build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides {
        declaration: Some(declaration.clone()),
        sample_count_per_form: Some(1),
        ..Default::default()
    });
    let default_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 65_536,
        max_outbound_frame_bytes: 65_536,
        max_inbound_queue_depth: 64,
    };
    let bound_small = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 256,
        max_outbound_frame_bytes: 256,
        max_inbound_queue_depth: 8,
    };
    let bound_large = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 512,
        max_outbound_frame_bytes: 512,
        max_inbound_queue_depth: 16,
    };
    let ambiguous_decl =
        build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
            member_id: Some(IpcIdentifier::UnixSocket),
            accepted_frame_bounds: Some(BTreeSet::from([bound_large])),
            accepted_principal_forms: Some(BTreeSet::from([
                IpcControlPrincipalFormDescriptor::PackageCallerOnly,
            ])),
            emitted_outbound_frame_forms: Some(BTreeSet::from([
                IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Outbound,
                    frame_bound: bound_small,
                    authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
                    requires_idempotency_key: false,
                },
                IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Outbound,
                    frame_bound: bound_large,
                    authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
                    requires_idempotency_key: false,
                },
            ])),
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
    let expected_single_use_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 105,
    };

    let cases = [
        ProducerViolationCase {
            name: "acceptance_refused_ambiguous_outbound",
            deps: build_ipc_call_deps(IpcCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IpcIdentifier::UnixSocket,
                    ConformingTestPort::new_shared(
                        ambiguous_decl.clone(),
                        &fixture,
                        HarnessFault::None,
                    ),
                )])),
            }),
            params: build_ipc_contract_runner_params(IpcContractRunnerParamsOverrides {
                declaration: Some(ambiguous_decl),
                sample_count_per_form: Some(1),
                ..Default::default()
            }),
            fixture: fixture.clone(),
            expected: IpcContractViolation::AcceptanceRefusedValidCombination {
                member_id: IpcIdentifier::UnixSocket,
                refusal: IpcCompositionRefusal::AmbiguousOutboundFrameForm { candidate_count: 2 },
            },
        },
        ProducerViolationCase {
            name: "call_rejected_accepted_input",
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
        ProducerViolationCase {
            name: "wrong_outbound_form",
            deps: build_ipc_call_deps(IpcCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IpcIdentifier::UnixSocket,
                    ConformingTestPort::new_shared(
                        declaration.clone(),
                        &fixture,
                        HarnessFault::WrongOutboundForm,
                    ),
                )])),
            }),
            params: params.clone(),
            fixture: fixture.clone(),
            expected: IpcContractViolation::OutboundFrameConformance {
                member_id: IpcIdentifier::UnixSocket,
                expected_form: IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Outbound,
                    frame_bound: default_bound,
                    authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
                    requires_idempotency_key: false,
                },
                actual_form: IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                    direction: IpcFrameDirection::Outbound,
                    frame_bound: IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
                        max_inbound_frame_bytes: 256,
                        max_outbound_frame_bytes: 256,
                        max_inbound_queue_depth: 1,
                    },
                    authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
                    requires_idempotency_key: false,
                },
            },
        },
        ProducerViolationCase {
            name: "corrupt_outbound_frame",
            deps: build_ipc_call_deps(IpcCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IpcIdentifier::UnixSocket,
                    ConformingTestPort::new_shared(
                        declaration.clone(),
                        &fixture,
                        HarnessFault::CorruptOutboundFrame,
                    ),
                )])),
            }),
            params: params.clone(),
            fixture: fixture.clone(),
            expected: IpcContractViolation::OutboundReceiptDecode {
                member_id: IpcIdentifier::UnixSocket,
                source: IpcDeclarationError::TruncatedEncoding {
                    expected_min_bytes: 67,
                    actual_bytes: 66,
                },
            },
        },
        ProducerViolationCase {
            name: "wrong_outbound_operation",
            deps: build_ipc_call_deps(IpcCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IpcIdentifier::UnixSocket,
                    ConformingTestPort::new_shared(
                        declaration.clone(),
                        &fixture,
                        HarnessFault::WrongOutboundOperation,
                    ),
                )])),
            }),
            params: params.clone(),
            fixture: fixture.clone(),
            expected: IpcContractViolation::OutboundEnvelopeSemantics {
                member_id: IpcIdentifier::UnixSocket,
                operation: IpcOperationIdentifier::PackageResolve,
            },
        },
        ProducerViolationCase {
            name: "missing_presence_confirmation",
            deps: build_ipc_call_deps(IpcCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IpcIdentifier::UnixSocket,
                    ConformingTestPort::new_shared(
                        declaration.clone(),
                        &fixture,
                        HarnessFault::MissingPresenceConfirmation,
                    ),
                )])),
            }),
            params: params.clone(),
            fixture: fixture.clone(),
            expected: IpcContractViolation::PresenceOutcome {
                member_id: IpcIdentifier::UnixSocket,
                operation: IpcOperationIdentifier::SettingsSetPresenceRequired,
            },
        },
        ProducerViolationCase {
            name: "unexpected_presence_confirmation",
            deps: build_ipc_call_deps(IpcCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IpcIdentifier::UnixSocket,
                    ConformingTestPort::new_shared(
                        declaration.clone(),
                        &fixture,
                        HarnessFault::UnexpectedPresenceConfirmation,
                    ),
                )])),
            }),
            params: params.clone(),
            fixture: fixture.clone(),
            expected: IpcContractViolation::PresenceOutcome {
                member_id: IpcIdentifier::UnixSocket,
                operation: IpcOperationIdentifier::PackageResolve,
            },
        },
        ProducerViolationCase {
            name: "corrupt_presence_receipt",
            deps: build_ipc_call_deps(IpcCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IpcIdentifier::UnixSocket,
                    ConformingTestPort::new_shared(
                        declaration.clone(),
                        &fixture,
                        HarnessFault::CorruptPresenceReceipt,
                    ),
                )])),
            }),
            params: params.clone(),
            fixture: fixture.clone(),
            expected: IpcContractViolation::PresenceReceiptDecode {
                member_id: IpcIdentifier::UnixSocket,
                source: IpcDeclarationError::PresenceSurfaceMismatch {
                    expected: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
                    actual: IpcPresenceConfirmationSurface::PlatformNativePrompt,
                },
            },
        },
        ProducerViolationCase {
            name: "wrong_presence_receipt_timestamp",
            deps: build_ipc_call_deps(IpcCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IpcIdentifier::UnixSocket,
                    ConformingTestPort::new_shared(
                        declaration.clone(),
                        &fixture,
                        HarnessFault::WrongPresenceReceiptTimestamp,
                    ),
                )])),
            }),
            params: params.clone(),
            fixture: fixture.clone(),
            expected: IpcContractViolation::PresenceOutcome {
                member_id: IpcIdentifier::UnixSocket,
                operation: IpcOperationIdentifier::SettingsSetPresenceRequired,
            },
        },
        ProducerViolationCase {
            name: "wrong_commit_mode",
            deps: build_ipc_call_deps(IpcCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IpcIdentifier::UnixSocket,
                    ConformingTestPort::new_shared(
                        declaration,
                        &fixture,
                        HarnessFault::WrongCommitMode,
                    ),
                )])),
            }),
            params,
            fixture,
            expected: IpcContractViolation::PresenceCommitReceipt {
                member_id: IpcIdentifier::UnixSocket,
                expected_single_use_form,
                actual_single_use_form: expected_single_use_form,
                actual_commit_mode: SingleUseCommitMode::DurableStoreCustody,
            },
        },
    ];

    // Act
    let evaluated = evaluate_producer_violation_cases(cases)?;

    // Assert
    for row in evaluated {
        assert_eq!(row.actual, Err(row.expected), "case: {}", row.name);
    }
    Ok(())
} // producer_contract_detects_every_output_conformance_violation
