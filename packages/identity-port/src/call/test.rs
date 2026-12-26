//! Unit tests for production [`super::call_identity`], [`super::IdentityCallDeps`] `Debug`, and `test-support` builders/mocks.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier,
};

use crate::declaration::{
    DidAnchorRecordFormDescriptor, DidAnchorRecordReceiptParams,
    EscrowIdentityCommitmentFormDescriptor, EscrowIdentityCommitmentReceiptParams,
    IdentityCallParams, IdentityCallParamsOverrides, IdentityCallPayloadOverrides,
    IdentityCapabilityLayer, IdentityIdentifier,
    IdentityMemberDeclarationConstructorParamsOverrides, IdentityOperationKind,
    IdentityPlanParamsOverrides, IdentityPortInput, IdentityPortOutput, IdentitySlotIdentifier,
    PublisherAuthorityBindingFormDescriptor, PublisherAuthorityBindingReceiptParams,
    ZeroMaintainerEscrowRequestOverrides, build_did_anchor_construction_request,
    build_did_anchor_verification_request, build_identity_call_params, build_identity_call_payload,
    build_identity_member_declaration, build_identity_plan_params,
    build_zero_maintainer_escrow_request,
};
use crate::error::{
    IdentityDisposition, IdentityError, IdentityRecoverableDisposition,
    IdentityRecoverableMemberSourceErrorParams, IdentityRecoverableRefusalDetail,
    IdentityRecoverableRefusalErrorParams, IdentityRecoveryAction, StubIdentityMemberError,
    StubIdentityMemberErrorOverrides, build_stub_identity_member_error,
};
use crate::port::IIdentityPort;

use super::test_fixtures::{
    ConfigurableIdentityPort, FaultMode, TEST_SECRET_SENTINEL, build_secret_single_use_input,
    deps_for_port, poll_immediate,
};
use super::{
    IdentityCallDepsOverrides, IdentityCallFn, IdentityConsumerContractDepsOverrides,
    IdentityConsumerContractParamsOverrides, IdentityConsumerContractPayloadOverrides,
    IdentityContractCaseOverrides, IdentityContractCheck, IdentityProducerContractDepsOverrides,
    IdentityProducerContractParamsOverrides, IdentityProducerContractPayloadOverrides,
    build_identity_call_deps, build_identity_consumer_contract_deps,
    build_identity_consumer_contract_params, build_identity_consumer_contract_payload,
    build_identity_contract_case, build_identity_producer_contract_deps,
    build_identity_producer_contract_params, build_identity_producer_contract_payload,
    call_identity, mock_call_identity, mock_run_identity_consumer_contract,
    mock_run_identity_producer_contract,
};

/// Covers: IW-01@v3, IW-03@v3, PC-01@v3, PC-02@v3, S42@v3, BRANCH-CALL-UNSELECTED-IDENTIFIER@v3
/// Contract: When deps.members does not contain params.identifier, call_identity returns Err(IdentityError) with ValueRefusal, PrincipalAccount, SelectAdmittedIdentityMember, UnselectedIdentifier, and zero unconsumed single-use inputs.
/// Arrange: empty IdentityCallDeps and call params targeting PublisherAuthority and Escrow.
/// Act: invoke call_identity for each absent identifier and poll the returned future.
/// Assert: each result equals the exact expected IdentityError whole and into_unconsumed_single_use_inputs() is empty.
#[test]
fn call_identity_unselected_identifier_returns_value_refusal() {
    // Arrange
    let deps = build_identity_call_deps(IdentityCallDepsOverrides::default());
    let pub_params = build_identity_call_params(IdentityCallParamsOverrides {
        identifier: Some(IdentityIdentifier::PublisherAuthority),
        plan_params: Some(build_identity_plan_params(IdentityPlanParamsOverrides {
            operation: Some(IdentityOperationKind::BindPublisherAuthority),
            ..IdentityPlanParamsOverrides::default()
        })),
    });
    let escrow_params = build_identity_call_params(IdentityCallParamsOverrides {
        identifier: Some(IdentityIdentifier::Escrow),
        plan_params: Some(build_identity_plan_params(IdentityPlanParamsOverrides {
            operation: Some(IdentityOperationKind::CommitZeroMaintainerEscrow),
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            ..IdentityPlanParamsOverrides::default()
        })),
    });
    let expected_pub =
        IdentityError::from_recoverable_refusal(IdentityRecoverableRefusalErrorParams {
            disposition: IdentityRecoverableDisposition::ValueRefusal,
            operation: IdentityOperationKind::BindPublisherAuthority,
            capability_layer: IdentityCapabilityLayer::PrincipalAccount,
            recovery_action: IdentityRecoveryAction::SelectAdmittedIdentityMember,
            detail: IdentityRecoverableRefusalDetail::UnselectedIdentifier {
                identifier: IdentityIdentifier::PublisherAuthority,
            },
            unconsumed_single_use_inputs: Vec::new(),
        });
    let expected_escrow =
        IdentityError::from_recoverable_refusal(IdentityRecoverableRefusalErrorParams {
            disposition: IdentityRecoverableDisposition::ValueRefusal,
            operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
            capability_layer: IdentityCapabilityLayer::PrincipalAccount,
            recovery_action: IdentityRecoveryAction::SelectAdmittedIdentityMember,
            detail: IdentityRecoverableRefusalDetail::UnselectedIdentifier {
                identifier: IdentityIdentifier::Escrow,
            },
            unconsumed_single_use_inputs: Vec::new(),
        });

    // Act
    let pub_err = poll_immediate(call_identity(
        &deps,
        pub_params,
        build_identity_call_payload(IdentityCallPayloadOverrides::default()),
    ))
    .unwrap_err();
    let escrow_err = poll_immediate(call_identity(
        &deps,
        escrow_params,
        build_identity_call_payload(IdentityCallPayloadOverrides {
            idempotency_key: None,
            input: Some(IdentityPortInput::CommitEscrow(
                build_zero_maintainer_escrow_request(
                    ZeroMaintainerEscrowRequestOverrides::default(),
                ),
            )),
        }),
    ))
    .unwrap_err();

    // Assert
    assert_eq!(pub_err, expected_pub);
    assert_eq!(escrow_err, expected_escrow);
    assert!(pub_err.into_unconsumed_single_use_inputs().is_empty());
    assert!(escrow_err.into_unconsumed_single_use_inputs().is_empty());
} // call_identity_unselected_identifier_returns_value_refusal

/// Covers: IW-01@v3, IW-03@v3, PC-01@v3, PC-02@v3, S42@v3, BRANCH-CALL-MEMBER-SUCCESS@v3
/// Contract: When deps.members contains params.identifier and IIdentityPort::invoke succeeds, call_identity returns Ok(output) directly unchanged across all four operations without branching on IdentityIdentifier.
/// Arrange: IdentityCallDeps registering both PublisherAuthority and Escrow ports and valid payloads for BindPublisher, CommitEscrow, ConstructDid, and VerifyDid.
/// Act: invoke call_identity (assigned through IdentityCallFn) for each operation and decode each emitted boundary product.
/// Assert: all four calls return Ok with the expected IdentityPortOutput variant and pass decode_receipt against the expected form descriptor.
#[test]
fn call_identity_dispatches_to_registered_member_and_returns_output_unchanged() {
    // Arrange
    let pub_decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let escrow_decl =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            ..IdentityMemberDeclarationConstructorParamsOverrides::default()
        });
    let pub_count = Arc::new(AtomicUsize::new(0));
    let escrow_count = Arc::new(AtomicUsize::new(0));
    let pub_port: Arc<dyn IIdentityPort> = Arc::new(ConfigurableIdentityPort::new(
        pub_decl,
        FaultMode::Normal,
        Arc::clone(&pub_count),
    ));
    let escrow_port: Arc<dyn IIdentityPort> = Arc::new(ConfigurableIdentityPort::new(
        escrow_decl,
        FaultMode::Normal,
        Arc::clone(&escrow_count),
    ));
    let deps = build_identity_call_deps(IdentityCallDepsOverrides {
        members: Some(BTreeMap::from([
            (IdentityIdentifier::PublisherAuthority, pub_port),
            (IdentityIdentifier::Escrow, escrow_port),
        ])),
    });
    let call_fn: IdentityCallFn = call_identity;

    // Act
    let pub_out = poll_immediate(call_fn(
        &deps,
        IdentityCallParams {
            identifier: IdentityIdentifier::PublisherAuthority,
            plan_params: build_identity_plan_params(IdentityPlanParamsOverrides::default()),
        },
        build_identity_call_payload(IdentityCallPayloadOverrides::default()),
    ))
    .expect("BindPublisher call succeeds");
    let escrow_out = poll_immediate(call_fn(
        &deps,
        IdentityCallParams {
            identifier: IdentityIdentifier::Escrow,
            plan_params: build_identity_plan_params(IdentityPlanParamsOverrides {
                operation: Some(IdentityOperationKind::CommitZeroMaintainerEscrow),
                authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
                ..IdentityPlanParamsOverrides::default()
            }),
        },
        build_identity_call_payload(IdentityCallPayloadOverrides {
            idempotency_key: None,
            input: Some(IdentityPortInput::CommitEscrow(
                build_zero_maintainer_escrow_request(
                    ZeroMaintainerEscrowRequestOverrides::default(),
                ),
            )),
        }),
    ))
    .expect("CommitEscrow call succeeds");
    let did_construct_out = poll_immediate(call_fn(
        &deps,
        IdentityCallParams {
            identifier: IdentityIdentifier::PublisherAuthority,
            plan_params: build_identity_plan_params(IdentityPlanParamsOverrides {
                operation: Some(IdentityOperationKind::ConstructDidAnchor),
                ..IdentityPlanParamsOverrides::default()
            }),
        },
        build_identity_call_payload(IdentityCallPayloadOverrides {
            idempotency_key: None,
            input: Some(IdentityPortInput::ConstructDid(
                build_did_anchor_construction_request(Default::default()),
            )),
        }),
    ))
    .expect("ConstructDid call succeeds");
    let did_verify_out = poll_immediate(call_fn(
        &deps,
        IdentityCallParams {
            identifier: IdentityIdentifier::PublisherAuthority,
            plan_params: build_identity_plan_params(IdentityPlanParamsOverrides {
                operation: Some(IdentityOperationKind::VerifyDidAnchor),
                ..IdentityPlanParamsOverrides::default()
            }),
        },
        build_identity_call_payload(IdentityCallPayloadOverrides {
            idempotency_key: None,
            input: Some(IdentityPortInput::VerifyDid(
                build_did_anchor_verification_request(Default::default()),
            )),
        }),
    ))
    .expect("VerifyDid call succeeds");

    // Assert
    assert_eq!(pub_count.load(Ordering::SeqCst), 3);
    assert_eq!(escrow_count.load(Ordering::SeqCst), 1);
    match pub_out {
        IdentityPortOutput::PublisherBound(product) => {
            let view = product
                .decode_receipt(PublisherAuthorityBindingReceiptParams {
                    accepted_form:
                        PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
                })
                .expect("publisher binding receipt decodes");
            assert_eq!(
                view.authority_posture,
                DeploymentAuthorityPosture::ExplicitPublisher
            );
        }
        IdentityPortOutput::EscrowCommitted(_)
        | IdentityPortOutput::DidConstructed(_)
        | IdentityPortOutput::DidVerified(_) => panic!("expected PublisherBound"),
    }
    match escrow_out {
        IdentityPortOutput::EscrowCommitted(product) => {
            let view = product
                .decode_receipt(EscrowIdentityCommitmentReceiptParams {
                    accepted_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
                })
                .expect("escrow receipt decodes");
            assert_eq!(
                view.authority_posture,
                DeploymentAuthorityPosture::FirstFinderEscrow
            );
        }
        IdentityPortOutput::PublisherBound(_)
        | IdentityPortOutput::DidConstructed(_)
        | IdentityPortOutput::DidVerified(_) => panic!("expected EscrowCommitted"),
    }
    match did_construct_out {
        IdentityPortOutput::DidConstructed(product) => {
            let view = product
                .decode_receipt(DidAnchorRecordReceiptParams {
                    accepted_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
                })
                .expect("constructed DID receipt decodes");
            assert_eq!(view.chain_forms, SuiteChainFormsIdentifier::ChainPq);
        }
        IdentityPortOutput::PublisherBound(_)
        | IdentityPortOutput::EscrowCommitted(_)
        | IdentityPortOutput::DidVerified(_) => panic!("expected DidConstructed"),
    }
    match did_verify_out {
        IdentityPortOutput::DidVerified(product) => {
            let view = product
                .decode_receipt(DidAnchorRecordReceiptParams {
                    accepted_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
                })
                .expect("verified DID receipt decodes");
            assert_eq!(view.chain_forms, SuiteChainFormsIdentifier::ChainPq);
        }
        IdentityPortOutput::PublisherBound(_)
        | IdentityPortOutput::EscrowCommitted(_)
        | IdentityPortOutput::DidConstructed(_) => panic!("expected DidVerified"),
    }
} // call_identity_dispatches_to_registered_member_and_returns_output_unchanged

/// Covers: IW-01@v3, IW-03@v3, PC-01@v3, PC-02@v3, S42@v3, BRANCH-CALL-MEMBER-ERROR@v3
/// Contract: When IIdentityPort::invoke returns Err(error), call_identity returns Err(error) unchanged preserving disposition, opaque member source for downcasting, closed refusal detail, and moved unconsumed SingleUseWrapper inputs without formatting raw secret bytes.
/// Arrange: one port returning an opaque StubIdentityMemberError with a secret-backed SingleUseWrapper and one port returning a closed ValueRefusal ReceiptFormRefusal.
/// Act: invoke call_identity against each port, inspect whole-error equality, downcast member source, inspect Display/Debug, and extract unconsumed single-use inputs.
/// Assert: opaque member error and refusal detail match identically, downcast_member_source_ref and Error::source recover StubIdentityMemberError, moved SingleUseWrapper is returned intact, and Display/Debug omit the raw secret sentinel.
#[test]
fn call_identity_propagates_member_error_opaque_source_and_single_use_inputs_unchanged() {
    // Arrange
    let decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let (member_deps, _) = deps_for_port(decl.clone(), FaultMode::AlwaysMemberSourcePreEffect);
    let (refusal_deps, _) = deps_for_port(decl, FaultMode::Normal);
    let (expected_single_use_form, expected_wrapper) = build_secret_single_use_input();
    let (_, expected_recovered_wrapper) = build_secret_single_use_input();
    let expected_member_err =
        IdentityError::from_recoverable_member_source(IdentityRecoverableMemberSourceErrorParams {
            disposition: IdentityRecoverableDisposition::PreEffectFailure,
            operation: IdentityOperationKind::BindPublisherAuthority,
            capability_layer: IdentityCapabilityLayer::PostQuantumAnchor,
            recovery_action: IdentityRecoveryAction::InspectMemberDiagnostic,
            member_source: Box::new(build_stub_identity_member_error(
                StubIdentityMemberErrorOverrides {
                    reason: Some("injected-member-fault".to_owned()),
                },
            )),
            unconsumed_single_use_inputs: vec![expected_wrapper],
        });
    let expected_refusal_err =
        IdentityError::from_recoverable_refusal(IdentityRecoverableRefusalErrorParams {
            disposition: IdentityRecoverableDisposition::ValueRefusal,
            operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
            capability_layer: IdentityCapabilityLayer::PrincipalAccount,
            recovery_action: IdentityRecoveryAction::ProvideAcceptedSlotForm,
            detail: IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
                expected_slot: IdentitySlotIdentifier::Principal,
            },
            unconsumed_single_use_inputs: Vec::new(),
        });

    // Act
    let member_err = poll_immediate(call_identity(
        &member_deps,
        build_identity_call_params(IdentityCallParamsOverrides::default()),
        build_identity_call_payload(IdentityCallPayloadOverrides::default()),
    ))
    .unwrap_err();
    let refusal_err = poll_immediate(call_identity(
        &refusal_deps,
        build_identity_call_params(IdentityCallParamsOverrides {
            identifier: Some(IdentityIdentifier::PublisherAuthority),
            plan_params: Some(build_identity_plan_params(IdentityPlanParamsOverrides {
                operation: Some(IdentityOperationKind::CommitZeroMaintainerEscrow),
                ..IdentityPlanParamsOverrides::default()
            })),
        }),
        build_identity_call_payload(IdentityCallPayloadOverrides::default()),
    ))
    .unwrap_err();

    let display_text = member_err.to_string();
    let debug_text = format!("{member_err:?}");
    let downcast_member = member_err
        .downcast_member_source_ref::<StubIdentityMemberError>()
        .cloned();
    let source_member = member_err
        .source()
        .and_then(|s| s.downcast_ref::<StubIdentityMemberError>())
        .cloned();

    // Assert
    assert_eq!(member_err, expected_member_err);
    assert_eq!(
        member_err.disposition(),
        IdentityDisposition::PreEffectFailure
    );
    assert!(member_err.has_member_source());
    assert_eq!(
        downcast_member,
        Some(StubIdentityMemberError {
            reason: "injected-member-fault".to_owned(),
        })
    );
    assert_eq!(source_member, downcast_member);
    assert!(!display_text.contains(TEST_SECRET_SENTINEL));
    assert!(!debug_text.contains(TEST_SECRET_SENTINEL));
    let recovered = member_err.into_unconsumed_single_use_inputs();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].form_descriptor(), expected_single_use_form);
    assert_eq!(recovered, vec![expected_recovered_wrapper]);
    assert_eq!(refusal_err, expected_refusal_err);
    assert!(refusal_err.into_unconsumed_single_use_inputs().is_empty());
} // call_identity_propagates_member_error_opaque_source_and_single_use_inputs_unchanged

/// Covers: IW-01@v3, PC-01@v3, PC-02@v3, BRANCH-CALL-DEPS-DEBUG
/// Contract: IdentityCallDeps::fmt writes struct diagnostic output containing strictly the sorted registered IdentityIdentifier keys without inspecting concrete port internals or secret state.
/// Arrange: IdentityCallDeps registering Escrow and PublisherAuthority ports whose private state holds a secret sentinel string.
/// Act: format IdentityCallDeps with Debug.
/// Assert: output contains IdentityCallDeps, lists PublisherAuthority ahead of Escrow in canonical BTreeMap key order, and does not contain the secret sentinel.
#[test]
fn identity_call_deps_debug_renders_sorted_member_keys_without_secrets() {
    // Arrange
    let pub_decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let escrow_decl =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            ..IdentityMemberDeclarationConstructorParamsOverrides::default()
        });
    let escrow_port: Arc<dyn IIdentityPort> = Arc::new(ConfigurableIdentityPort::new(
        escrow_decl,
        FaultMode::Normal,
        Arc::new(AtomicUsize::new(0)),
    ));
    let pub_port: Arc<dyn IIdentityPort> = Arc::new(ConfigurableIdentityPort::new(
        pub_decl,
        FaultMode::Normal,
        Arc::new(AtomicUsize::new(0)),
    ));
    let deps = build_identity_call_deps(IdentityCallDepsOverrides {
        members: Some(BTreeMap::from([
            (IdentityIdentifier::Escrow, escrow_port),
            (IdentityIdentifier::PublisherAuthority, pub_port),
        ])),
    });

    // Act
    let rendered = format!("{deps:?}");
    let pub_pos = rendered.find("PublisherAuthority");
    let escrow_pos = rendered.find("Escrow");

    // Assert
    assert!(rendered.contains("IdentityCallDeps"));
    assert!(pub_pos.is_some());
    assert!(escrow_pos.is_some());
    assert!(pub_pos < escrow_pos);
    assert!(!rendered.contains(TEST_SECRET_SENTINEL));
} // identity_call_deps_debug_renders_sorted_member_keys_without_secrets

/// Covers: IW-01@v3, IW-03@v3, PC-01@v3, PC-02@v3, S42@v3, BRANCH-CALL-MEMBER-SUCCESS@v3
/// Contract: test-support builders and exact-signature function mocks produce valid defaults matching IdentityCallFn, IdentityProducerContractFn, and IdentityConsumerContractFn.
/// Arrange: default IdentityCallDeps, producer/consumer contract deps, params, and payloads built via call::mock builders.
/// Act: invoke mock_call_identity, mock_run_identity_producer_contract, and mock_run_identity_consumer_contract.
/// Assert: mock_call_identity emits a receipt-decodable PublisherBound product and both contract mocks return Ok reports carrying the declaration identifier and expected checks.
#[test]
fn call_builders_and_mocks_produce_valid_defaults() {
    // Arrange
    let call_deps = build_identity_call_deps(IdentityCallDepsOverrides::default());
    let decl =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            ..IdentityMemberDeclarationConstructorParamsOverrides::default()
        });
    let prod_deps =
        build_identity_producer_contract_deps(IdentityProducerContractDepsOverrides::default());
    let prod_params = build_identity_producer_contract_params(
        &decl,
        IdentityProducerContractParamsOverrides::default(),
    );
    let prod_payload = build_identity_producer_contract_payload(
        IdentityProducerContractPayloadOverrides::default(),
    );
    let cons_deps =
        build_identity_consumer_contract_deps(IdentityConsumerContractDepsOverrides::default());
    let cons_params = build_identity_consumer_contract_params(
        &decl,
        IdentityConsumerContractParamsOverrides::default(),
    );
    let cons_payload = build_identity_consumer_contract_payload(
        IdentityConsumerContractPayloadOverrides::default(),
    );
    let case = build_identity_contract_case(IdentityContractCaseOverrides::default());

    // Act
    let call_out = poll_immediate(mock_call_identity(
        &call_deps,
        IdentityCallParams {
            identifier: IdentityIdentifier::PublisherAuthority,
            plan_params: case.plan_params,
        },
        case.call_payload,
    ))
    .expect("mock_call_identity succeeds");
    let prod_report = poll_immediate(mock_run_identity_producer_contract(
        &prod_deps,
        prod_params,
        prod_payload,
    ))
    .expect("mock_run_identity_producer_contract succeeds");
    let cons_report = poll_immediate(mock_run_identity_consumer_contract(
        &cons_deps,
        cons_params,
        cons_payload,
    ))
    .expect("mock_run_identity_consumer_contract succeeds");

    // Assert
    match call_out {
        IdentityPortOutput::PublisherBound(product) => {
            assert!(
                product
                    .decode_receipt(PublisherAuthorityBindingReceiptParams {
                        accepted_form: product.form_descriptor(),
                    })
                    .is_ok()
            );
        }
        IdentityPortOutput::EscrowCommitted(_)
        | IdentityPortOutput::DidConstructed(_)
        | IdentityPortOutput::DidVerified(_) => panic!("mock_call_identity returned wrong arm"),
    }
    assert_eq!(prod_report.identifier, IdentityIdentifier::Escrow);
    assert_eq!(cons_report.identifier, IdentityIdentifier::Escrow);
    assert_eq!(
        cons_report.checks_passed,
        BTreeSet::from(IdentityContractCheck::ALL)
    );
} // call_builders_and_mocks_produce_valid_defaults
