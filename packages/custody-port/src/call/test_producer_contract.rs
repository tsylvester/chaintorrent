//! Unit tests covering all branches of [`super::run_custody_producer_contract`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use protocol_products::deployment_identity::{DeploymentIdentityError, PrincipalIdFormDescriptor};

use crate::acceptance::CustodyCompositionRefusal;
use crate::declaration::{
    CustodyDerivationBranch, CustodyIdentifier, CustodyMemberDeclaration,
    CustodyMemberDeclarationInfallibleParamsOverrides, CustodyOperationKind, CustodyOutputSlot,
    CustodyRecordKind, CustodyRoleTopologySpec, DeviceRole, SharedCompensableOperation,
    SharedResumableOperation, build_custody_member_declaration_infallible_params,
};
use crate::error::{
    CustodyCause, CustodyDisposition, CustodyErrorConstructorParamsOverrides,
    CustodyFailedCapability, CustodyRecoveryAction, CustodyRefusalDetail, CustodyRefusedSlot,
    CustodyUnconsumedInputsOverrides, SampleCustodyMemberError, SampleCustodyMemberErrorOverrides,
    build_custody_error, build_custody_unconsumed_inputs, build_sample_custody_member_error,
};
use crate::port::{
    CustodyFamilyInput, CustodyInvocationEnvelope, ProvisionRootAuthorityRequestOverrides,
    build_provision_root_authority_request,
};

use super::interface_contract::{
    CustodyProducerContractCheck, CustodyProducerContractError,
    CustodyProducerContractSuccessReturn, MAX_CUSTODY_CONTRACT_SAMPLE_COUNT,
    MIN_CUSTODY_CONTRACT_SAMPLE_COUNT,
};
use super::mock::{
    CustodyCallDepsOverrides, CustodyCallMemberOverrides, CustodyCallPayloadOverrides,
    CustodyProducerContractDepsOverrides, CustodyProducerContractParamsOverrides,
    CustodyProducerContractPayloadOverrides, CustodyProducerFailureSummaryOverrides,
    CustodyProducerSampleCaseOverrides, build_custody_call_deps, build_custody_call_member,
    build_custody_call_payload, build_custody_producer_contract_deps,
    build_custody_producer_contract_params, build_custody_producer_contract_payload,
    build_custody_producer_failure_summary, build_custody_producer_sample_case,
};
use super::run_custody_producer_contract;
use super::test_support_port::{ConfigurableTestCustodyPort, TestPortMode, poll_ready};

/// Covers: IW-02@v2, IW-04@v2, IW-05@v2, BRANCH-PRODUCER-CONTRACT-REFUSE-INVALID-BOUNDS-OR-MEMBER
/// Contract: run_custody_producer_contract refuses sample_count == 0, sample_count > 64, and unregistered member identifiers ahead of regression replay and generation.
/// Arrange: empty CustodyCallDeps and params with sample_count = 0, sample_count = 65, and valid sample_count = 2 against empty registry.
/// Act: invoke run_custody_producer_contract on each case.
/// Assert: returns exact whole SampleCountOutOfBounds and UnregisteredMember errors.
#[test]
fn producer_contract_refuses_out_of_bounds_sample_count_and_unregistered_member() {
    // Arrange
    let empty_deps =
        build_custody_producer_contract_deps(CustodyProducerContractDepsOverrides::default());

    // Act
    let err_zero = poll_ready(run_custody_producer_contract(
        &empty_deps,
        build_custody_producer_contract_params(CustodyProducerContractParamsOverrides {
            sample_count: Some(0),
            ..Default::default()
        }),
        build_custody_producer_contract_payload(CustodyProducerContractPayloadOverrides::default()),
    ))
    .expect_err("sample_count == 0 must fail");
    let err_over = poll_ready(run_custody_producer_contract(
        &empty_deps,
        build_custody_producer_contract_params(CustodyProducerContractParamsOverrides {
            sample_count: Some(MAX_CUSTODY_CONTRACT_SAMPLE_COUNT + 1),
            ..Default::default()
        }),
        build_custody_producer_contract_payload(CustodyProducerContractPayloadOverrides::default()),
    ))
    .expect_err("sample_count > MAX must fail");
    let err_unreg = poll_ready(run_custody_producer_contract(
        &empty_deps,
        build_custody_producer_contract_params(CustodyProducerContractParamsOverrides {
            sample_count: Some(2),
            ..Default::default()
        }),
        build_custody_producer_contract_payload(CustodyProducerContractPayloadOverrides::default()),
    ))
    .expect_err("unregistered member must fail");

    // Assert
    assert_eq!(
        err_zero,
        CustodyProducerContractError::SampleCountOutOfBounds {
            actual_count: 0,
            min_count: MIN_CUSTODY_CONTRACT_SAMPLE_COUNT,
            max_count: MAX_CUSTODY_CONTRACT_SAMPLE_COUNT,
        }
    );
    assert_eq!(
        err_over,
        CustodyProducerContractError::SampleCountOutOfBounds {
            actual_count: MAX_CUSTODY_CONTRACT_SAMPLE_COUNT + 1,
            min_count: MIN_CUSTODY_CONTRACT_SAMPLE_COUNT,
            max_count: MAX_CUSTODY_CONTRACT_SAMPLE_COUNT,
        }
    );
    assert_eq!(
        err_unreg,
        CustodyProducerContractError::UnregisteredMember {
            identifier: CustodyIdentifier::Keyring,
        }
    );
} // producer_contract_refuses_out_of_bounds_sample_count_and_unregistered_member

/// Covers: IW-02@v2, IW-04@v2, IW-05@v2, BRANCH-PRODUCER-CONTRACT-CALL-OR-ACCEPTANCE-FAILURE@v2
/// Contract: run_custody_producer_contract replays regression_cases first and halts with intact Acceptance(..) or Call { summary, source } when a case fails acceptance or call_custody.
/// Arrange: (1) a regression case requesting unsupported ProtocolBytes64 principal form against an EvmBytes20-only declaration; (2) a port returning OpaquePreEffectMemberError { generation: 77 } on case_index 9.
/// Act: invoke run_custody_producer_contract on both setups.
/// Assert: setup (1) equals whole Acceptance(UnsupportedPrincipalIdForm) with zero port calls; setup (2) equals whole Call { summary, source } with downcast SampleCustodyMemberError and moved HolderSeed wrapper intact.
#[test]
fn producer_contract_halts_on_acceptance_or_call_failure_with_summary() {
    // Arrange
    let port_ok = Arc::new(ConfigurableTestCustodyPort::new(TestPortMode::Conforming));
    let limited_decl =
        CustodyMemberDeclaration::new(build_custody_member_declaration_infallible_params(
            CustodyMemberDeclarationInfallibleParamsOverrides {
                primary_principal_id_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                additional_principal_id_forms: Some(BTreeSet::new()),
                ..Default::default()
            },
        ));
    let deps_accept = build_custody_producer_contract_deps(CustodyProducerContractDepsOverrides {
        call_deps: Some(build_custody_call_deps(CustodyCallDepsOverrides {
            members: Some(BTreeMap::from([(
                CustodyIdentifier::Keyring,
                build_custody_call_member(
                    port_ok.clone(),
                    CustodyCallMemberOverrides {
                        declaration: Some(limited_decl),
                    },
                ),
            )])),
        })),
    });
    let bad_reg_case = build_custody_producer_sample_case(CustodyProducerSampleCaseOverrides {
        case_index: Some(7),
        payload: Some(build_custody_call_payload(CustodyCallPayloadOverrides {
            envelope: Some(CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                    build_provision_root_authority_request(
                        ProvisionRootAuthorityRequestOverrides {
                            principal_id_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                            ..Default::default()
                        },
                    ),
                )),
            ))),
            ..Default::default()
        })),
        ..Default::default()
    });
    let expected_accept_err = CustodyProducerContractError::Acceptance(Box::new(
        CustodyCompositionRefusal::UnsupportedPrincipalIdForm {
            identifier: CustodyIdentifier::Keyring,
            principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
    ));

    let port_err = Arc::new(ConfigurableTestCustodyPort::new(
        TestPortMode::OpaquePreEffectMemberError { generation: 77 },
    ));
    let deps_call = build_custody_producer_contract_deps(CustodyProducerContractDepsOverrides {
        call_deps: Some(build_custody_call_deps(CustodyCallDepsOverrides {
            members: Some(BTreeMap::from([(
                CustodyIdentifier::Keyring,
                build_custody_call_member(port_err, CustodyCallMemberOverrides::default()),
            )])),
        })),
    });
    let reg_case = build_custody_producer_sample_case(CustodyProducerSampleCaseOverrides {
        case_index: Some(9),
        ..Default::default()
    });
    let expected_member_err =
        build_sample_custody_member_error(SampleCustodyMemberErrorOverrides {
            capability: Some(CustodyFailedCapability::WrappingKeyAndUserPresence),
            generation: Some(77),
        });
    let expected_unconsumed = build_custody_unconsumed_inputs(CustodyUnconsumedInputsOverrides {
        secrets: Some(vec![
            build_provision_root_authority_request(
                ProvisionRootAuthorityRequestOverrides::default(),
            )
            .holder_seed,
        ]),
        ..Default::default()
    });
    let expected_call_err = CustodyProducerContractError::Call {
        summary: build_custody_producer_failure_summary(CustodyProducerFailureSummaryOverrides {
            check: Some(CustodyProducerContractCheck::EmittedFormMatchesAcceptance),
            identifier: Some(CustodyIdentifier::Keyring),
            operation_kind: Some(CustodyOperationKind::ProvisionRootAuthority),
            device_role: Some(DeviceRole::Root),
            case_index: Some(9),
        }),
        source: build_custody_error(CustodyErrorConstructorParamsOverrides {
            disposition: Some(CustodyDisposition::PreEffectFailure),
            member_identifier: Some(Some(CustodyIdentifier::Keyring)),
            operation_kind: Some(Some(CustodyOperationKind::ProvisionRootAuthority)),
            cause: Some(CustodyCause::MemberSource {
                failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
                recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
                source: Box::new(expected_member_err),
            }),
            unconsumed_inputs: Some(build_custody_unconsumed_inputs(
                CustodyUnconsumedInputsOverrides {
                    secrets: Some(vec![
                        build_provision_root_authority_request(
                            ProvisionRootAuthorityRequestOverrides::default(),
                        )
                        .holder_seed,
                    ]),
                    ..Default::default()
                },
            )),
        }),
    };

    // Act
    let err_accept = poll_ready(run_custody_producer_contract(
        &deps_accept,
        build_custody_producer_contract_params(CustodyProducerContractParamsOverrides {
            sample_count: Some(1),
            ..Default::default()
        }),
        build_custody_producer_contract_payload(CustodyProducerContractPayloadOverrides {
            regression_cases: Some(vec![bad_reg_case]),
            ..Default::default()
        }),
    ))
    .expect_err("regression case violating declaration must fail acceptance");
    let err_call = poll_ready(run_custody_producer_contract(
        &deps_call,
        build_custody_producer_contract_params(CustodyProducerContractParamsOverrides {
            sample_count: Some(1),
            ..Default::default()
        }),
        build_custody_producer_contract_payload(CustodyProducerContractPayloadOverrides {
            regression_cases: Some(vec![reg_case]),
            ..Default::default()
        }),
    ))
    .expect_err("failing port must halt producer contract");

    // Assert
    assert_eq!(err_accept, expected_accept_err);
    assert_eq!(port_ok.invoke_count(), 0);
    assert_eq!(&err_call, &expected_call_err);
    let source = match err_call {
        CustodyProducerContractError::Call { source, .. } => Some(source),
        CustodyProducerContractError::SampleCountOutOfBounds { .. }
        | CustodyProducerContractError::UnregisteredMember { .. }
        | CustodyProducerContractError::Acceptance(_)
        | CustodyProducerContractError::OutputFormMismatch { .. }
        | CustodyProducerContractError::BlobHeaderCodec { .. }
        | CustodyProducerContractError::DeploymentIdentityDecode { .. }
        | CustodyProducerContractError::KeyCommitmentDecode { .. }
        | CustodyProducerContractError::CredentialFormsDecode { .. }
        | CustodyProducerContractError::EnvelopeFormsDecode { .. }
        | CustodyProducerContractError::SecretCustodyViolation { .. } => None,
    }
    .expect("expected Call error");
    assert_eq!(
        source.downcast_member_source::<SampleCustodyMemberError>(),
        Some(&expected_member_err)
    );
    assert_eq!(source.into_unconsumed_inputs(), expected_unconsumed);
} // producer_contract_halts_on_acceptance_or_call_failure_with_summary

/// Covers: IW-02@v2, IW-04@v2, IW-05@v2, CR-07@v2, BRANCH-PRODUCER-CONTRACT-OUTPUT-CONFORMANCE-FAILURE
/// Contract: run_custody_producer_contract rejects non-conforming member outputs (malformed emitted PrincipalId receipt decoding, form drift, and bad header role) fail-closed.
/// Arrange: ports configured with EmitMalformedPrincipalId, MismatchedOutputPrincipalForm, and EmitMismatchedHeaderRole.
/// Act: run run_custody_producer_contract against each non-conforming port.
/// Assert: EmitMalformedPrincipalId matches whole DeploymentIdentityDecode on ProductWrapperReceiptDecode, and form-drift/header-role faults match their exact whole Call errors.
#[test]
fn producer_contract_detects_output_conformance_failures() {
    // Arrange
    let malformed_port = Arc::new(ConfigurableTestCustodyPort::new(
        TestPortMode::EmitMalformedPrincipalId,
    ));
    let malformed_deps =
        build_custody_producer_contract_deps(CustodyProducerContractDepsOverrides {
            call_deps: Some(build_custody_call_deps(CustodyCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    CustodyIdentifier::Keyring,
                    build_custody_call_member(
                        malformed_port,
                        CustodyCallMemberOverrides::default(),
                    ),
                )])),
            })),
        });
    let drift_port = Arc::new(ConfigurableTestCustodyPort::new(
        TestPortMode::MismatchedOutputPrincipalForm,
    ));
    let drift_deps = build_custody_producer_contract_deps(CustodyProducerContractDepsOverrides {
        call_deps: Some(build_custody_call_deps(CustodyCallDepsOverrides {
            members: Some(BTreeMap::from([(
                CustodyIdentifier::Keyring,
                build_custody_call_member(drift_port, CustodyCallMemberOverrides::default()),
            )])),
        })),
    });
    let role_port = Arc::new(ConfigurableTestCustodyPort::new(
        TestPortMode::EmitMismatchedHeaderRole,
    ));
    let role_deps = build_custody_producer_contract_deps(CustodyProducerContractDepsOverrides {
        call_deps: Some(build_custody_call_deps(CustodyCallDepsOverrides {
            members: Some(BTreeMap::from([(
                CustodyIdentifier::Keyring,
                build_custody_call_member(role_port, CustodyCallMemberOverrides::default()),
            )])),
        })),
    });
    let expected_malformed_err = CustodyProducerContractError::DeploymentIdentityDecode {
        summary: build_custody_producer_failure_summary(CustodyProducerFailureSummaryOverrides {
            check: Some(CustodyProducerContractCheck::ProductWrapperReceiptDecode),
            identifier: Some(CustodyIdentifier::Keyring),
            operation_kind: Some(CustodyOperationKind::ProvisionRootAuthority),
            device_role: Some(DeviceRole::Root),
            case_index: Some(0),
        }),
        source: Box::new(DeploymentIdentityError::EmptyProductEncoding),
    };
    let expected_drift_err = CustodyProducerContractError::Call {
        summary: build_custody_producer_failure_summary(
            CustodyProducerFailureSummaryOverrides::default(),
        ),
        source: build_custody_error(CustodyErrorConstructorParamsOverrides {
            disposition: Some(CustodyDisposition::SettledPostEffectFailure),
            member_identifier: Some(Some(CustodyIdentifier::Keyring)),
            operation_kind: Some(Some(CustodyOperationKind::ProvisionRootAuthority)),
            cause: Some(CustodyCause::RefusalDetail(
                CustodyRefusalDetail::ReceiptFormRefusal {
                    refused_slot: CustodyRefusedSlot::Output(CustodyOutputSlot::BlobHeader),
                    operation_kind: CustodyOperationKind::ProvisionRootAuthority,
                },
            )),
            unconsumed_inputs: Some(build_custody_unconsumed_inputs(
                CustodyUnconsumedInputsOverrides::default(),
            )),
        }),
    };
    let expected_role_err = CustodyProducerContractError::Call {
        summary: build_custody_producer_failure_summary(
            CustodyProducerFailureSummaryOverrides::default(),
        ),
        source: build_custody_error(CustodyErrorConstructorParamsOverrides {
            disposition: Some(CustodyDisposition::SettledPostEffectFailure),
            member_identifier: Some(Some(CustodyIdentifier::Keyring)),
            operation_kind: Some(Some(CustodyOperationKind::ProvisionRootAuthority)),
            cause: Some(CustodyCause::RefusalDetail(
                CustodyRefusalDetail::RoleConfinementViolation {
                    actual_role: DeviceRole::Root,
                    operation_kind: CustodyOperationKind::ProvisionRootAuthority,
                    record_kind: Some(CustodyRecordKind::DeviceMlDsa87SignerKey),
                    derivation_branch: Some(CustodyDerivationBranch::EnvelopeSecrets),
                },
            )),
            unconsumed_inputs: Some(build_custody_unconsumed_inputs(
                CustodyUnconsumedInputsOverrides::default(),
            )),
        }),
    };

    // Act
    let malformed_err = poll_ready(run_custody_producer_contract(
        &malformed_deps,
        build_custody_producer_contract_params(CustodyProducerContractParamsOverrides {
            sample_count: Some(1),
            ..Default::default()
        }),
        build_custody_producer_contract_payload(CustodyProducerContractPayloadOverrides {
            regression_cases: Some(vec![build_custody_producer_sample_case(
                CustodyProducerSampleCaseOverrides::default(),
            )]),
            ..Default::default()
        }),
    ))
    .expect_err("malformed emitted PrincipalId must fail receipt decode");
    let drift_err = poll_ready(run_custody_producer_contract(
        &drift_deps,
        build_custody_producer_contract_params(CustodyProducerContractParamsOverrides {
            sample_count: Some(1),
            ..Default::default()
        }),
        build_custody_producer_contract_payload(CustodyProducerContractPayloadOverrides {
            regression_cases: Some(vec![build_custody_producer_sample_case(
                CustodyProducerSampleCaseOverrides::default(),
            )]),
            ..Default::default()
        }),
    ))
    .expect_err("mismatched principal form must fail producer contract");
    let role_err = poll_ready(run_custody_producer_contract(
        &role_deps,
        build_custody_producer_contract_params(CustodyProducerContractParamsOverrides {
            sample_count: Some(1),
            ..Default::default()
        }),
        build_custody_producer_contract_payload(CustodyProducerContractPayloadOverrides {
            regression_cases: Some(vec![build_custody_producer_sample_case(
                CustodyProducerSampleCaseOverrides::default(),
            )]),
            ..Default::default()
        }),
    ))
    .expect_err("mismatched header role must fail producer contract");

    // Assert
    assert_eq!(malformed_err, expected_malformed_err);
    assert_eq!(drift_err, expected_drift_err);
    assert_eq!(role_err, expected_role_err);
} // producer_contract_detects_output_conformance_failures

/// Covers: IW-02@v2, IW-04@v2, IW-05@v2, CR-07@v2, BRANCH-PRODUCER-CONTRACT-ALL-CHECKS-PASS@v2
/// Contract: run_custody_producer_contract replays regression and supplemental cases and verifies stateful seeded lifecycle passes across all supported operations and roles, accumulating checked counts.
/// Arrange: (1) full RootAndPairedReaders Conforming port with 1 regression case, 1 supplemental case, and sample_count = 2; (2) ReaderOnly Conforming port with sample_count = 1.
/// Act: execute run_custody_producer_contract on both declarations.
/// Assert: both match their exact whole CustodyProducerContractSuccessReturn counts (32 generated / 34 verified on RootAndPairedReaders including pre-recovery purge; 6 generated / 6 verified on ReaderOnly).
#[test]
fn producer_contract_passes_all_checks_across_root_and_reader_declarations() {
    // Arrange
    let root_port = Arc::new(ConfigurableTestCustodyPort::new(TestPortMode::Conforming));
    let root_deps = build_custody_producer_contract_deps(CustodyProducerContractDepsOverrides {
        call_deps: Some(build_custody_call_deps(CustodyCallDepsOverrides {
            members: Some(BTreeMap::from([(
                CustodyIdentifier::Keyring,
                build_custody_call_member(root_port, CustodyCallMemberOverrides::default()),
            )])),
        })),
    });
    let reader_port = Arc::new(ConfigurableTestCustodyPort::new(TestPortMode::Conforming));
    let reader_decl =
        CustodyMemberDeclaration::new(build_custody_member_declaration_infallible_params(
            CustodyMemberDeclarationInfallibleParamsOverrides {
                role_topology: Some(CustodyRoleTopologySpec::ReaderOnly {
                    primary_shared_compensable:
                        SharedCompensableOperation::ProvisionDeviceAndEnvelopeSecrets,
                    additional_shared_compensable: BTreeSet::from([
                        SharedCompensableOperation::PersistEntitlementEnvelope,
                        SharedCompensableOperation::VerifyAndStageInPlaceUpgrade,
                    ]),
                    shared_resumable_operations: BTreeSet::from([
                        SharedResumableOperation::FinalizeVerifiedUpgrade,
                        SharedResumableOperation::PurgeRevokedDeviceCustody,
                    ]),
                    supports_read_operation: true,
                }),
                ..Default::default()
            },
        ));
    let reader_deps = build_custody_producer_contract_deps(CustodyProducerContractDepsOverrides {
        call_deps: Some(build_custody_call_deps(CustodyCallDepsOverrides {
            members: Some(BTreeMap::from([(
                CustodyIdentifier::Keyring,
                build_custody_call_member(
                    reader_port,
                    CustodyCallMemberOverrides {
                        declaration: Some(reader_decl),
                    },
                ),
            )])),
        })),
    });

    // Act
    let root_ret = poll_ready(run_custody_producer_contract(
        &root_deps,
        build_custody_producer_contract_params(CustodyProducerContractParamsOverrides {
            seed: Some(17),
            sample_count: Some(2),
            ..Default::default()
        }),
        build_custody_producer_contract_payload(CustodyProducerContractPayloadOverrides {
            regression_cases: Some(vec![build_custody_producer_sample_case(
                CustodyProducerSampleCaseOverrides {
                    case_index: Some(1),
                    ..Default::default()
                },
            )]),
            supplemental_valid_cases: Some(vec![build_custody_producer_sample_case(
                CustodyProducerSampleCaseOverrides {
                    case_index: Some(2),
                    ..Default::default()
                },
            )]),
        }),
    ))
    .expect("conforming RootAndPairedReaders port must pass producer contract");
    let reader_ret = poll_ready(run_custody_producer_contract(
        &reader_deps,
        build_custody_producer_contract_params(CustodyProducerContractParamsOverrides {
            seed: Some(23),
            sample_count: Some(1),
            ..Default::default()
        }),
        build_custody_producer_contract_payload(CustodyProducerContractPayloadOverrides::default()),
    ))
    .expect("conforming ReaderOnly port must pass producer contract");

    // Assert
    assert_eq!(
        root_ret,
        CustodyProducerContractSuccessReturn {
            replayed_regression_count: 1,
            supplemental_case_count: 1,
            generated_sample_count: 32,
            verified_output_count: 34,
        }
    );
    assert_eq!(
        reader_ret,
        CustodyProducerContractSuccessReturn {
            replayed_regression_count: 0,
            supplemental_case_count: 0,
            generated_sample_count: 6,
            verified_output_count: 6,
        }
    );
} // producer_contract_passes_all_checks_across_root_and_reader_declarations
