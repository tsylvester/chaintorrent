//! Unit tests proving stateful lifecycle threading, pre-recovery and end-of-pass purge ordering, stateful boundary checks, and distinct `StageIdempotencyKey` assignment across [`super::run_custody_producer_contract`] and [`super::run_custody_consumer_contract`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::declaration::{
    CustodyIdentifier, CustodyMemberDeclaration, CustodyMemberDeclarationInfallibleParamsOverrides,
    CustodyOperationKind, CustodyRoleTopologySpec, DeviceRole, SharedCompensableOperation,
    SharedResumableOperation, build_custody_member_declaration_infallible_params,
};
use crate::error::{
    CustodyCause, CustodyDisposition, CustodyErrorConstructorParamsOverrides,
    CustodyFailedCapability, CustodyRecoveryAction, CustodyUnconsumedInputsOverrides,
    SampleCustodyMemberError, SampleCustodyMemberErrorOverrides, build_custody_error,
    build_custody_unconsumed_inputs, build_sample_custody_member_error,
};

use super::interface_contract::{
    CustodyConsumerContractCheck, CustodyConsumerContractError, CustodyProducerContractCheck,
    CustodyProducerContractError, CustodyProducerContractSuccessReturn,
};
use super::mock::{
    CustodyCallDepsOverrides, CustodyCallMemberOverrides, CustodyConsumerContractDepsOverrides,
    CustodyConsumerContractParamsOverrides, CustodyConsumerContractPayloadOverrides,
    CustodyConsumerFailureSummaryOverrides, CustodyProducerContractDepsOverrides,
    CustodyProducerContractParamsOverrides, CustodyProducerContractPayloadOverrides,
    CustodyProducerFailureSummaryOverrides, build_custody_call_deps, build_custody_call_member,
    build_custody_consumer_contract_deps, build_custody_consumer_contract_params,
    build_custody_consumer_contract_payload, build_custody_consumer_failure_summary,
    build_custody_producer_contract_deps, build_custody_producer_contract_params,
    build_custody_producer_contract_payload, build_custody_producer_failure_summary,
};
use super::test_stateful_port::StrictStatefulTestCustodyPort;
use super::test_support_port::{ConfigurableTestCustodyPort, TestPortMode, poll_ready};
use super::{run_custody_consumer_contract, run_custody_producer_contract};

/// Covers: IW-02@v2, IW-04@v2, IW-05@v2, CR-07@v2, BRANCH-PRODUCER-CONTRACT-ALL-CHECKS-PASS@v2
/// Contract: run_custody_producer_contract threads active custody state across per-role lifecycle steps, executes full PurgeRevokedDeviceCustody ahead of RecoverRootFromHolderSeed and at end of each pass, and assigns a distinct StageIdempotencyKey to every generated invocation against a strict stateful ICustodyPort.
/// Arrange: StrictStatefulTestCustodyPort wired under (1) RootAndPairedReaders with sample_count = 2 and (2) ReaderOnly with sample_count = 2.
/// Act: execute run_custody_producer_contract on both stateful setups and inspect recorded invocation histories.
/// Assert: both succeed with exact generated/verified totals (32 on RootAndPairedReaders; 12 on ReaderOnly), every Root pass executes the exact 10-step lifecycle including pre-recovery and end-of-pass purges, every Reader pass executes the exact 6-step lifecycle, and every invocation carries a distinct StageIdempotencyKey.
#[test]
fn producer_contract_satisfies_strict_stateful_port_lifecycle_and_distinct_keys() {
    // Arrange
    let root_port = Arc::new(StrictStatefulTestCustodyPort::new());
    let root_deps = build_custody_producer_contract_deps(CustodyProducerContractDepsOverrides {
        call_deps: Some(build_custody_call_deps(CustodyCallDepsOverrides {
            members: Some(BTreeMap::from([(
                CustodyIdentifier::Keyring,
                build_custody_call_member(root_port.clone(), CustodyCallMemberOverrides::default()),
            )])),
        })),
    });
    let reader_port = Arc::new(StrictStatefulTestCustodyPort::new());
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
                    reader_port.clone(),
                    CustodyCallMemberOverrides {
                        declaration: Some(reader_decl),
                    },
                ),
            )])),
        })),
    });
    let expected_root_pass_ops = [
        (
            CustodyOperationKind::ProvisionRootAuthority,
            DeviceRole::Root,
        ),
        (
            CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets,
            DeviceRole::Root,
        ),
        (
            CustodyOperationKind::StoreErasedRzIssuanceSecret,
            DeviceRole::Root,
        ),
        (
            CustodyOperationKind::PersistEntitlementEnvelope,
            DeviceRole::Root,
        ),
        (
            CustodyOperationKind::ReadCustodiedMaterial,
            DeviceRole::Root,
        ),
        (
            CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
            DeviceRole::Root,
        ),
        (
            CustodyOperationKind::FinalizeVerifiedUpgrade,
            DeviceRole::Root,
        ),
        (
            CustodyOperationKind::PurgeRevokedDeviceCustody,
            DeviceRole::Root,
        ),
        (
            CustodyOperationKind::RecoverRootFromHolderSeed,
            DeviceRole::Root,
        ),
        (
            CustodyOperationKind::PurgeRevokedDeviceCustody,
            DeviceRole::Root,
        ),
        (
            CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets,
            DeviceRole::Reader,
        ),
        (
            CustodyOperationKind::PersistEntitlementEnvelope,
            DeviceRole::Reader,
        ),
        (
            CustodyOperationKind::ReadCustodiedMaterial,
            DeviceRole::Reader,
        ),
        (
            CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
            DeviceRole::Reader,
        ),
        (
            CustodyOperationKind::FinalizeVerifiedUpgrade,
            DeviceRole::Reader,
        ),
        (
            CustodyOperationKind::PurgeRevokedDeviceCustody,
            DeviceRole::Reader,
        ),
    ];

    // Act
    let root_ret = poll_ready(run_custody_producer_contract(
        &root_deps,
        build_custody_producer_contract_params(CustodyProducerContractParamsOverrides {
            seed: Some(41),
            sample_count: Some(2),
            ..Default::default()
        }),
        build_custody_producer_contract_payload(CustodyProducerContractPayloadOverrides::default()),
    ))
    .expect("strict stateful RootAndPairedReaders port must pass producer contract");
    let reader_ret = poll_ready(run_custody_producer_contract(
        &reader_deps,
        build_custody_producer_contract_params(CustodyProducerContractParamsOverrides {
            seed: Some(43),
            sample_count: Some(2),
            ..Default::default()
        }),
        build_custody_producer_contract_payload(CustodyProducerContractPayloadOverrides::default()),
    ))
    .expect("strict stateful ReaderOnly port must pass producer contract");

    // Assert
    assert_eq!(
        root_ret,
        CustodyProducerContractSuccessReturn {
            replayed_regression_count: 0,
            supplemental_case_count: 0,
            generated_sample_count: 32,
            verified_output_count: 32,
        }
    );
    assert_eq!(
        reader_ret,
        CustodyProducerContractSuccessReturn {
            replayed_regression_count: 0,
            supplemental_case_count: 0,
            generated_sample_count: 12,
            verified_output_count: 12,
        }
    );
    let root_history = root_port.invocation_history();
    let root_ops: Vec<(CustodyOperationKind, DeviceRole)> = root_history
        .iter()
        .map(|&(op, role, _)| (op, role))
        .collect();
    let mut expected_two_passes = Vec::from(expected_root_pass_ops);
    expected_two_passes.extend_from_slice(&expected_root_pass_ops);
    assert_eq!(root_ops, expected_two_passes);
    let distinct_root_keys: BTreeSet<StageIdempotencyKey> =
        root_history.iter().map(|&(_, _, key)| key).collect();
    assert_eq!(distinct_root_keys.len(), root_history.len());
    let reader_history = reader_port.invocation_history();
    let distinct_reader_keys: BTreeSet<StageIdempotencyKey> =
        reader_history.iter().map(|&(_, _, key)| key).collect();
    assert_eq!(distinct_reader_keys.len(), 12);
} // producer_contract_satisfies_strict_stateful_port_lifecycle_and_distinct_keys

/// Covers: IW-02@v2, IW-04@v2, IW-05@v2, CR-07@v2, BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-PASS@v2
/// Contract: run_custody_consumer_contract satisfies a strict stateful ICustodyPort across multi-pass stateful lifecycle checks, stateful at-bound boundary checks (256-envelope upgrade, staged finalize, active purge, pre-purged 256-envelope recovery), and strictly distinct StageIdempotencyKeys.
/// Arrange: StrictStatefulTestCustodyPort wired under (1) RootAndPairedReaders with sample_count = 2 and (2) ReaderOnly with sample_count = 2.
/// Act: execute run_custody_consumer_contract on both stateful setups and inspect invocation histories.
/// Assert: both succeed with exact accepted (32 on RootAndPairedReaders; 12 on ReaderOnly), boundary (14 on RootAndPairedReaders; 10 on ReaderOnly), and port invocation history (40 on RootAndPairedReaders; 17 on ReaderOnly) counts, strictly positive refusal counts, and strictly distinct StageIdempotencyKeys across every port invocation.
#[test]
fn consumer_contract_satisfies_strict_stateful_port_lifecycle_boundaries_and_distinct_keys() {
    // Arrange
    let root_port = Arc::new(StrictStatefulTestCustodyPort::new());
    let root_deps = build_custody_consumer_contract_deps(CustodyConsumerContractDepsOverrides {
        call_deps: Some(build_custody_call_deps(CustodyCallDepsOverrides {
            members: Some(BTreeMap::from([(
                CustodyIdentifier::Keyring,
                build_custody_call_member(root_port.clone(), CustodyCallMemberOverrides::default()),
            )])),
        })),
    });
    let reader_port = Arc::new(StrictStatefulTestCustodyPort::new());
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
                    reader_port.clone(),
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
            seed: Some(53),
            sample_count: Some(2),
            ..Default::default()
        }),
        build_custody_consumer_contract_payload(CustodyConsumerContractPayloadOverrides::default()),
    ))
    .expect("strict stateful RootAndPairedReaders port must pass consumer contract");
    let reader_ret = poll_ready(run_custody_consumer_contract(
        &reader_deps,
        build_custody_consumer_contract_params(CustodyConsumerContractParamsOverrides {
            seed: Some(59),
            sample_count: Some(2),
            ..Default::default()
        }),
        build_custody_consumer_contract_payload(CustodyConsumerContractPayloadOverrides::default()),
    ))
    .expect("strict stateful ReaderOnly port must pass consumer contract");

    // Assert
    assert_eq!(root_ret.accepted_case_count, 32);
    assert_eq!(root_ret.boundary_check_count, 14);
    assert!(root_ret.refused_descriptor_count >= 17);
    assert!(root_ret.malformed_refusal_count > 0);
    assert_eq!(reader_ret.accepted_case_count, 12);
    assert_eq!(reader_ret.boundary_check_count, 10);
    assert!(reader_ret.refused_descriptor_count >= 7);
    assert!(reader_ret.malformed_refusal_count > 0);
    let root_history = root_port.invocation_history();
    let root_keys: BTreeSet<StageIdempotencyKey> =
        root_history.iter().map(|&(_, _, key)| key).collect();
    assert_eq!(root_keys.len(), root_history.len());
    assert_eq!(root_history.len(), 32 + 8);
    let reader_history = reader_port.invocation_history();
    let reader_keys: BTreeSet<StageIdempotencyKey> =
        reader_history.iter().map(|&(_, _, key)| key).collect();
    assert_eq!(reader_keys.len(), reader_history.len());
    assert_eq!(reader_history.len(), 12 + 5);
} // consumer_contract_satisfies_strict_stateful_port_lifecycle_boundaries_and_distinct_keys

/// Covers: IW-02@v2, IW-04@v2, IW-05@v2, BRANCH-PRODUCER-CONTRACT-CALL-OR-ACCEPTANCE-FAILURE@v2, BRANCH-CONSUMER-CONTRACT-ACCEPTED-CASE-FAILURE@v2
/// Contract: both run_custody_producer_contract and run_custody_consumer_contract halt immediately with intact CustodyError and opaque member source when a generated seeded stateful lifecycle step fails.
/// Arrange: ConfigurableTestCustodyPort in OpaquePreEffectMemberError { generation: 313 } mode with empty regression/supplemental payloads and sample_count = 1.
/// Act: execute run_custody_producer_contract and run_custody_consumer_contract.
/// Assert: producer equals the whole expected Call error and consumer equals the whole expected AcceptedCaseFailed error, both downcast SampleCustodyMemberError { generation: 313 }, and both recover the exact expected HolderSeed SecretWrapper by move.
#[test]
fn seeded_stateful_lifecycle_failure_halts_producer_and_consumer_with_intact_error() {
    // Arrange
    let port = Arc::new(ConfigurableTestCustodyPort::new(
        TestPortMode::OpaquePreEffectMemberError { generation: 313 },
    ));
    let call_deps = build_custody_call_deps(CustodyCallDepsOverrides {
        members: Some(BTreeMap::from([(
            CustodyIdentifier::Keyring,
            build_custody_call_member(port, CustodyCallMemberOverrides::default()),
        )])),
    });
    let prod_deps = build_custody_producer_contract_deps(CustodyProducerContractDepsOverrides {
        call_deps: Some(call_deps.clone()),
    });
    let cons_deps = build_custody_consumer_contract_deps(CustodyConsumerContractDepsOverrides {
        call_deps: Some(call_deps),
    });
    let expected_member_err =
        build_sample_custody_member_error(SampleCustodyMemberErrorOverrides {
            capability: Some(CustodyFailedCapability::WrappingKeyAndUserPresence),
            generation: Some(313),
        });
    let expected_prod_unconsumed =
        build_custody_unconsumed_inputs(CustodyUnconsumedInputsOverrides {
            secrets: Some(vec![build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                        declared_byte_length: 32,
                    }),
                    secret_bytes: Some(vec![1_u8; 32]),
                },
            )]),
            ..Default::default()
        });
    let expected_cons_unconsumed =
        build_custody_unconsumed_inputs(CustodyUnconsumedInputsOverrides {
            secrets: Some(vec![build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                        declared_byte_length: 32,
                    }),
                    secret_bytes: Some(vec![1_u8; 32]),
                },
            )]),
            ..Default::default()
        });
    let expected_prod_err = CustodyProducerContractError::Call {
        summary: build_custody_producer_failure_summary(CustodyProducerFailureSummaryOverrides {
            check: Some(CustodyProducerContractCheck::EmittedFormMatchesAcceptance),
            identifier: Some(CustodyIdentifier::Keyring),
            operation_kind: Some(CustodyOperationKind::ProvisionRootAuthority),
            device_role: Some(DeviceRole::Root),
            case_index: Some(0),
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
                    secrets: Some(vec![build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                                declared_byte_length: 32,
                            }),
                            secret_bytes: Some(vec![1_u8; 32]),
                        },
                    )]),
                    ..Default::default()
                },
            )),
        }),
    };
    let expected_cons_err = CustodyConsumerContractError::AcceptedCaseFailed {
        summary: build_custody_consumer_failure_summary(CustodyConsumerFailureSummaryOverrides {
            check: Some(CustodyConsumerContractCheck::AcceptedInputSucceeds),
            identifier: Some(CustodyIdentifier::Keyring),
            operation_kind: Some(CustodyOperationKind::ProvisionRootAuthority),
            device_role: Some(DeviceRole::Root),
            case_index: Some(0),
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
                    secrets: Some(vec![build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                                declared_byte_length: 32,
                            }),
                            secret_bytes: Some(vec![1_u8; 32]),
                        },
                    )]),
                    ..Default::default()
                },
            )),
        }),
    };

    // Act
    let prod_err = poll_ready(run_custody_producer_contract(
        &prod_deps,
        build_custody_producer_contract_params(CustodyProducerContractParamsOverrides {
            sample_count: Some(1),
            ..Default::default()
        }),
        build_custody_producer_contract_payload(CustodyProducerContractPayloadOverrides::default()),
    ))
    .expect_err("failing seeded lifecycle call must halt producer contract");
    let cons_err = poll_ready(run_custody_consumer_contract(
        &cons_deps,
        build_custody_consumer_contract_params(CustodyConsumerContractParamsOverrides {
            sample_count: Some(1),
            ..Default::default()
        }),
        build_custody_consumer_contract_payload(CustodyConsumerContractPayloadOverrides::default()),
    ))
    .expect_err("failing seeded lifecycle call must halt consumer contract");

    // Assert
    assert_eq!(&prod_err, &expected_prod_err);
    let prod_source = match prod_err {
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
        prod_source.downcast_member_source::<SampleCustodyMemberError>(),
        Some(&expected_member_err)
    );
    assert_eq!(
        prod_source.into_unconsumed_inputs(),
        expected_prod_unconsumed
    );

    assert_eq!(&cons_err, &expected_cons_err);
    let cons_source = match cons_err {
        CustodyConsumerContractError::AcceptedCaseFailed { source, .. } => Some(source),
        CustodyConsumerContractError::SampleCountOutOfBounds { .. }
        | CustodyConsumerContractError::UnregisteredMember { .. }
        | CustodyConsumerContractError::RefusalCaseSucceeded { .. }
        | CustodyConsumerContractError::UnexpectedFailureDisposition { .. }
        | CustodyConsumerContractError::UnconsumedInputsMismatch { .. } => None,
    }
    .expect("expected AcceptedCaseFailed error");
    assert_eq!(
        cons_source.downcast_member_source::<SampleCustodyMemberError>(),
        Some(&expected_member_err)
    );
    assert_eq!(
        cons_source.into_unconsumed_inputs(),
        expected_cons_unconsumed
    );
} // seeded_stateful_lifecycle_failure_halts_producer_and_consumer_with_intact_error
