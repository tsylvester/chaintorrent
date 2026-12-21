//! Unit tests covering all branches of [`super::run_custody_consumer_contract`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use crate::declaration::{
    CustodyIdentifier, CustodyInputSlot, CustodyMemberDeclaration,
    CustodyMemberDeclarationInfallibleParamsOverrides, CustodyOperationKind,
    CustodyRoleTopologySpec, DeviceRole, SharedCompensableOperation, SharedResumableOperation,
    build_custody_member_declaration_infallible_params,
};
use crate::error::{
    CustodyCause, CustodyDisposition, CustodyErrorConstructorParamsOverrides,
    CustodyFailedCapability, CustodyRecoveryAction, CustodyRefusalDetail, CustodyRefusedSlot,
    CustodyUnconsumedInputsOverrides, SampleCustodyMemberError, SampleCustodyMemberErrorOverrides,
    build_custody_error, build_custody_unconsumed_inputs, build_sample_custody_member_error,
};
use crate::port::{ProvisionRootAuthorityRequestOverrides, build_provision_root_authority_request};

use super::interface_contract::{
    CustodyConsumerCaseExpectation, CustodyConsumerContractCheck, CustodyConsumerContractError,
    MAX_CUSTODY_CONTRACT_SAMPLE_COUNT, MIN_CUSTODY_CONTRACT_SAMPLE_COUNT,
};
use super::mock::{
    CustodyCallDepsOverrides, CustodyCallMemberOverrides, CustodyConsumerContractDepsOverrides,
    CustodyConsumerContractParamsOverrides, CustodyConsumerContractPayloadOverrides,
    CustodyConsumerFailureSummaryOverrides, CustodyConsumerSampleCaseOverrides,
    build_custody_call_deps, build_custody_call_member, build_custody_consumer_contract_deps,
    build_custody_consumer_contract_params, build_custody_consumer_contract_payload,
    build_custody_consumer_failure_summary, build_custody_consumer_sample_case,
};
use super::run_custody_consumer_contract;
use super::test_support_port::{ConfigurableTestCustodyPort, TestPortMode, poll_ready};

/// Covers: IW-02@v2, IW-04@v2, IW-05@v2, BRANCH-CONSUMER-CONTRACT-REFUSE-INVALID-BOUNDS-OR-MEMBER
/// Contract: run_custody_consumer_contract refuses sample_count == 0, sample_count > 64, and unregistered member identifiers ahead of replay and generation.
/// Arrange: empty CustodyCallDeps and params with sample_count = 0, sample_count = 65, and valid sample_count = 1.
/// Act: invoke run_custody_consumer_contract on each case.
/// Assert: returns exact whole SampleCountOutOfBounds and UnregisteredMember errors.
#[test]
fn consumer_contract_refuses_out_of_bounds_sample_count_and_unregistered_member() {
    // Arrange
    let empty_deps =
        build_custody_consumer_contract_deps(CustodyConsumerContractDepsOverrides::default());

    // Act
    let err_zero = poll_ready(run_custody_consumer_contract(
        &empty_deps,
        build_custody_consumer_contract_params(CustodyConsumerContractParamsOverrides {
            sample_count: Some(0),
            ..Default::default()
        }),
        build_custody_consumer_contract_payload(CustodyConsumerContractPayloadOverrides::default()),
    ))
    .expect_err("sample_count == 0 must fail");
    let err_over = poll_ready(run_custody_consumer_contract(
        &empty_deps,
        build_custody_consumer_contract_params(CustodyConsumerContractParamsOverrides {
            sample_count: Some(MAX_CUSTODY_CONTRACT_SAMPLE_COUNT + 1),
            ..Default::default()
        }),
        build_custody_consumer_contract_payload(CustodyConsumerContractPayloadOverrides::default()),
    ))
    .expect_err("sample_count > MAX must fail");
    let err_unreg = poll_ready(run_custody_consumer_contract(
        &empty_deps,
        build_custody_consumer_contract_params(CustodyConsumerContractParamsOverrides {
            sample_count: Some(1),
            ..Default::default()
        }),
        build_custody_consumer_contract_payload(CustodyConsumerContractPayloadOverrides::default()),
    ))
    .expect_err("unregistered member must fail");

    // Assert
    assert_eq!(
        err_zero,
        CustodyConsumerContractError::SampleCountOutOfBounds {
            actual_count: 0,
            min_count: MIN_CUSTODY_CONTRACT_SAMPLE_COUNT,
            max_count: MAX_CUSTODY_CONTRACT_SAMPLE_COUNT,
        }
    );
    assert_eq!(
        err_over,
        CustodyConsumerContractError::SampleCountOutOfBounds {
            actual_count: MAX_CUSTODY_CONTRACT_SAMPLE_COUNT + 1,
            min_count: MIN_CUSTODY_CONTRACT_SAMPLE_COUNT,
            max_count: MAX_CUSTODY_CONTRACT_SAMPLE_COUNT,
        }
    );
    assert_eq!(
        err_unreg,
        CustodyConsumerContractError::UnregisteredMember {
            identifier: CustodyIdentifier::Keyring,
        }
    );
} // consumer_contract_refuses_out_of_bounds_sample_count_and_unregistered_member

/// Covers: IW-02@v2, IW-04@v2, IW-05@v2, BRANCH-CONSUMER-CONTRACT-ACCEPTED-CASE-FAILURE@v2
/// Contract: run_custody_consumer_contract halts immediately with AcceptedCaseFailed when an AcceptValid case returns Err from call_custody.
/// Arrange: a port configured with OpaquePreEffectMemberError { generation: 88 } and an AcceptValid regression case at case_index 11.
/// Act: run run_custody_consumer_contract.
/// Assert: matches the whole expected AcceptedCaseFailed error, downcasts SampleCustodyMemberError, and recovers the moved HolderSeed wrapper intact.
#[test]
fn consumer_contract_halts_on_accepted_case_failure() {
    // Arrange
    let port = Arc::new(ConfigurableTestCustodyPort::new(
        TestPortMode::OpaquePreEffectMemberError { generation: 88 },
    ));
    let deps = build_custody_consumer_contract_deps(CustodyConsumerContractDepsOverrides {
        call_deps: Some(build_custody_call_deps(CustodyCallDepsOverrides {
            members: Some(BTreeMap::from([(
                CustodyIdentifier::Keyring,
                build_custody_call_member(port, CustodyCallMemberOverrides::default()),
            )])),
        })),
    });
    let reg_case = build_custody_consumer_sample_case(CustodyConsumerSampleCaseOverrides {
        case_index: Some(11),
        check: Some(CustodyConsumerContractCheck::AcceptedInputSucceeds),
        expectation: Some(CustodyConsumerCaseExpectation::AcceptValid),
        ..Default::default()
    });
    let expected_member_err =
        build_sample_custody_member_error(SampleCustodyMemberErrorOverrides {
            capability: Some(CustodyFailedCapability::WrappingKeyAndUserPresence),
            generation: Some(88),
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
    let expected_err = CustodyConsumerContractError::AcceptedCaseFailed {
        summary: build_custody_consumer_failure_summary(CustodyConsumerFailureSummaryOverrides {
            check: Some(CustodyConsumerContractCheck::AcceptedInputSucceeds),
            identifier: Some(CustodyIdentifier::Keyring),
            operation_kind: Some(CustodyOperationKind::ProvisionRootAuthority),
            device_role: Some(DeviceRole::Root),
            case_index: Some(11),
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
    let err = poll_ready(run_custody_consumer_contract(
        &deps,
        build_custody_consumer_contract_params(CustodyConsumerContractParamsOverrides {
            sample_count: Some(1),
            ..Default::default()
        }),
        build_custody_consumer_contract_payload(CustodyConsumerContractPayloadOverrides {
            regression_cases: Some(vec![reg_case]),
            ..Default::default()
        }),
    ))
    .expect_err("failing accepted case must halt consumer contract");

    // Assert
    assert_eq!(&err, &expected_err);
    let source = match err {
        CustodyConsumerContractError::AcceptedCaseFailed { source, .. } => Some(source),
        CustodyConsumerContractError::SampleCountOutOfBounds { .. }
        | CustodyConsumerContractError::UnregisteredMember { .. }
        | CustodyConsumerContractError::RefusalCaseSucceeded { .. }
        | CustodyConsumerContractError::UnexpectedFailureDisposition { .. }
        | CustodyConsumerContractError::UnconsumedInputsMismatch { .. } => None,
    }
    .expect("expected AcceptedCaseFailed");
    assert_eq!(
        source.downcast_member_source::<SampleCustodyMemberError>(),
        Some(&expected_member_err)
    );
    assert_eq!(source.into_unconsumed_inputs(), expected_unconsumed);
} // consumer_contract_halts_on_accepted_case_failure

/// Covers: IW-02@v2, IW-04@v2, IW-05@v2, CR-07@v2, BRANCH-CONSUMER-CONTRACT-REFUSAL-CASE-UNEXPECTED-SUCCESS-OR-DISPOSITION
/// Contract: run_custody_consumer_contract returns RefusalCaseSucceeded when a refusal case returns Ok, and UnexpectedFailureDisposition when a refusal case fails outside CustodyDisposition::ValueRefusal.
/// Arrange: (1) a port with AcceptMalformedEnvelope; (2) a port with WrongDispositionOnMalformed.
/// Act: run run_custody_consumer_contract on both ports with sample_count = 1.
/// Assert: port (1) matches the exact whole RefusalCaseSucceeded error; port (2) matches the exact whole UnexpectedFailureDisposition error with intact moved single-use nonce wrapper.
#[test]
fn consumer_contract_detects_unexpected_success_or_wrong_disposition_on_refusal_cases() {
    // Arrange
    let port_accept_bad = Arc::new(ConfigurableTestCustodyPort::new(
        TestPortMode::AcceptMalformedEnvelope,
    ));
    let deps_accept_bad =
        build_custody_consumer_contract_deps(CustodyConsumerContractDepsOverrides {
            call_deps: Some(build_custody_call_deps(CustodyCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    CustodyIdentifier::Keyring,
                    build_custody_call_member(
                        port_accept_bad,
                        CustodyCallMemberOverrides::default(),
                    ),
                )])),
            })),
        });
    let port_wrong_disp = Arc::new(ConfigurableTestCustodyPort::new(
        TestPortMode::WrongDispositionOnMalformed,
    ));
    let deps_wrong_disp =
        build_custody_consumer_contract_deps(CustodyConsumerContractDepsOverrides {
            call_deps: Some(build_custody_call_deps(CustodyCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    CustodyIdentifier::Keyring,
                    build_custody_call_member(
                        port_wrong_disp,
                        CustodyCallMemberOverrides::default(),
                    ),
                )])),
            })),
        });
    let expected_summary =
        build_custody_consumer_failure_summary(CustodyConsumerFailureSummaryOverrides {
            check: Some(CustodyConsumerContractCheck::MalformedEncodingValueRefusal),
            identifier: Some(CustodyIdentifier::Keyring),
            operation_kind: Some(CustodyOperationKind::PersistEntitlementEnvelope),
            device_role: Some(DeviceRole::Root),
            case_index: Some(0),
        });
    let expected_ok_err = CustodyConsumerContractError::RefusalCaseSucceeded {
        summary: expected_summary,
        unexpected_operation: CustodyOperationKind::PersistEntitlementEnvelope,
    };
    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let expected_nonce_unconsumed =
        build_custody_unconsumed_inputs(CustodyUnconsumedInputsOverrides {
            single_use_wrappers: Some(vec![build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(nonce_form),
                    material: Some(SingleUseMaterial::Public(vec![10_u8; 32])),
                },
            )]),
            ..Default::default()
        });
    let expected_disp_err = CustodyConsumerContractError::UnexpectedFailureDisposition {
        summary: expected_summary,
        actual_disposition: CustodyDisposition::PreEffectFailure,
        source: build_custody_error(CustodyErrorConstructorParamsOverrides {
            disposition: Some(CustodyDisposition::PreEffectFailure),
            member_identifier: Some(Some(CustodyIdentifier::Keyring)),
            operation_kind: Some(Some(CustodyOperationKind::PersistEntitlementEnvelope)),
            cause: Some(CustodyCause::RefusalDetail(
                CustodyRefusalDetail::ReceiptFormRefusal {
                    refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::EntitlementEnvelope),
                    operation_kind: CustodyOperationKind::PersistEntitlementEnvelope,
                },
            )),
            unconsumed_inputs: Some(build_custody_unconsumed_inputs(
                CustodyUnconsumedInputsOverrides {
                    single_use_wrappers: Some(vec![build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(nonce_form),
                            material: Some(SingleUseMaterial::Public(vec![10_u8; 32])),
                        },
                    )]),
                    ..Default::default()
                },
            )),
        }),
    };

    // Act
    let err_ok = poll_ready(run_custody_consumer_contract(
        &deps_accept_bad,
        build_custody_consumer_contract_params(CustodyConsumerContractParamsOverrides {
            seed: Some(3),
            sample_count: Some(1),
            ..Default::default()
        }),
        build_custody_consumer_contract_payload(CustodyConsumerContractPayloadOverrides::default()),
    ))
    .expect_err("port accepting malformed envelope must trigger RefusalCaseSucceeded");
    let err_disp = poll_ready(run_custody_consumer_contract(
        &deps_wrong_disp,
        build_custody_consumer_contract_params(CustodyConsumerContractParamsOverrides {
            seed: Some(3),
            sample_count: Some(1),
            ..Default::default()
        }),
        build_custody_consumer_contract_payload(CustodyConsumerContractPayloadOverrides::default()),
    ))
    .expect_err("port returning PreEffectFailure on malformed input must fail");

    // Assert
    assert_eq!(err_ok, expected_ok_err);
    assert_eq!(&err_disp, &expected_disp_err);
    let source = match err_disp {
        CustodyConsumerContractError::UnexpectedFailureDisposition { source, .. } => Some(source),
        CustodyConsumerContractError::SampleCountOutOfBounds { .. }
        | CustodyConsumerContractError::UnregisteredMember { .. }
        | CustodyConsumerContractError::AcceptedCaseFailed { .. }
        | CustodyConsumerContractError::RefusalCaseSucceeded { .. }
        | CustodyConsumerContractError::UnconsumedInputsMismatch { .. } => None,
    }
    .expect("expected UnexpectedFailureDisposition");
    assert_eq!(source.into_unconsumed_inputs(), expected_nonce_unconsumed);
} // consumer_contract_detects_unexpected_success_or_wrong_disposition_on_refusal_cases

/// Covers: IW-02@v2, IW-04@v2, IW-05@v2, CR-07@v2, BRANCH-CONSUMER-CONTRACT-UNCONSUMED-RECOVERY-MISMATCH
/// Contract: run_custody_consumer_contract returns UnconsumedInputsMismatch when a ValueRefusal drops or alters unconsumed secret or single-use wrappers.
/// Arrange: a port configured with DropUnconsumedOnValueRefusal.
/// Act: run run_custody_consumer_contract with sample_count = 1.
/// Assert: matches the exact whole UnconsumedInputsMismatch error pairing the expected single-use presence nonce against the empty actual unconsumed inputs.
#[test]
fn consumer_contract_detects_dropped_or_altered_unconsumed_wrappers_on_value_refusal() {
    // Arrange
    let port_drop = Arc::new(ConfigurableTestCustodyPort::new(
        TestPortMode::DropUnconsumedOnValueRefusal,
    ));
    let deps_drop = build_custody_consumer_contract_deps(CustodyConsumerContractDepsOverrides {
        call_deps: Some(build_custody_call_deps(CustodyCallDepsOverrides {
            members: Some(BTreeMap::from([(
                CustodyIdentifier::Keyring,
                build_custody_call_member(port_drop, CustodyCallMemberOverrides::default()),
            )])),
        })),
    });
    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let expected_err = CustodyConsumerContractError::UnconsumedInputsMismatch {
        summary: build_custody_consumer_failure_summary(CustodyConsumerFailureSummaryOverrides {
            check: Some(CustodyConsumerContractCheck::MalformedEncodingValueRefusal),
            identifier: Some(CustodyIdentifier::Keyring),
            operation_kind: Some(CustodyOperationKind::PersistEntitlementEnvelope),
            device_role: Some(DeviceRole::Root),
            case_index: Some(0),
        }),
        expected_inputs: Box::new(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides {
                single_use_wrappers: Some(vec![build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(nonce_form),
                        material: Some(SingleUseMaterial::Public(vec![10_u8; 32])),
                    },
                )]),
                ..Default::default()
            },
        )),
        actual_inputs: Box::new(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides::default(),
        )),
    };

    // Act
    let err_drop = poll_ready(run_custody_consumer_contract(
        &deps_drop,
        build_custody_consumer_contract_params(CustodyConsumerContractParamsOverrides {
            seed: Some(5),
            sample_count: Some(1),
            ..Default::default()
        }),
        build_custody_consumer_contract_payload(CustodyConsumerContractPayloadOverrides::default()),
    ))
    .expect_err("dropping unconsumed wrappers on ValueRefusal must fail");

    // Assert
    assert_eq!(err_drop, expected_err);
} // consumer_contract_detects_dropped_or_altered_unconsumed_wrappers_on_value_refusal

/// Covers: IW-02@v2, IW-04@v2, IW-05@v2, CR-07@v2, BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-PASS@v2
/// Contract: run_custody_consumer_contract verifies regression cases, supplemental cases, stateful lifecycle accepted forms, unaccepted descriptors, stateful boundary thresholds, malformed encodings, cross-slot mismatches, and unconsumed wrapper recovery.
/// Arrange: (1) Conforming port under full RootAndPairedReaders declaration with 1 regression + 1 supplemental case and sample_count = 2; (2) Conforming port under ReaderOnly declaration with sample_count = 1.
/// Act: execute run_custody_consumer_contract on both setups.
/// Assert: both succeed with exact regression, supplemental, accepted (32 on RootAndPairedReaders; 6 on ReaderOnly), boundary (14 on RootAndPairedReaders; 10 on ReaderOnly), and strictly positive refused_descriptor and malformed_refusal counts.
#[test]
fn consumer_contract_passes_all_five_checks_across_root_and_reader_declarations() {
    // Arrange
    let root_port = Arc::new(ConfigurableTestCustodyPort::new(TestPortMode::Conforming));
    let root_deps = build_custody_consumer_contract_deps(CustodyConsumerContractDepsOverrides {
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
    let reader_deps = build_custody_consumer_contract_deps(CustodyConsumerContractDepsOverrides {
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
    let root_ret = poll_ready(run_custody_consumer_contract(
        &root_deps,
        build_custody_consumer_contract_params(CustodyConsumerContractParamsOverrides {
            seed: Some(19),
            sample_count: Some(2),
            ..Default::default()
        }),
        build_custody_consumer_contract_payload(CustodyConsumerContractPayloadOverrides {
            regression_cases: Some(vec![build_custody_consumer_sample_case(
                CustodyConsumerSampleCaseOverrides {
                    case_index: Some(1),
                    ..Default::default()
                },
            )]),
            supplemental_cases: Some(vec![build_custody_consumer_sample_case(
                CustodyConsumerSampleCaseOverrides {
                    case_index: Some(2),
                    ..Default::default()
                },
            )]),
        }),
    ))
    .expect("conforming RootAndPairedReaders port must pass consumer contract");
    let reader_ret = poll_ready(run_custody_consumer_contract(
        &reader_deps,
        build_custody_consumer_contract_params(CustodyConsumerContractParamsOverrides {
            seed: Some(29),
            sample_count: Some(1),
            ..Default::default()
        }),
        build_custody_consumer_contract_payload(CustodyConsumerContractPayloadOverrides::default()),
    ))
    .expect("conforming ReaderOnly port must pass consumer contract");

    // Assert
    assert_eq!(root_ret.replayed_regression_count, 1);
    assert_eq!(root_ret.supplemental_case_count, 1);
    assert_eq!(root_ret.accepted_case_count, 32);
    assert!(root_ret.refused_descriptor_count >= 17);
    assert_eq!(root_ret.boundary_check_count, 14);
    assert!(root_ret.malformed_refusal_count > 0);
    assert_eq!(reader_ret.replayed_regression_count, 0);
    assert_eq!(reader_ret.supplemental_case_count, 0);
    assert_eq!(reader_ret.accepted_case_count, 6);
    assert!(reader_ret.refused_descriptor_count >= 7);
    assert_eq!(reader_ret.boundary_check_count, 10);
    assert!(reader_ret.malformed_refusal_count > 0);
} // consumer_contract_passes_all_five_checks_across_root_and_reader_declarations
