//! Unit tests covering pre-decode slot/stage acceptance refusals and pre-lookup malformed receipt refusals on `PlatformPathsPortSubstitute::discover` for [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::num::NonZeroU8;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdentityConformanceCheck, DeploymentIdentityError,
    DeploymentIdentityProductSample, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalViewOverrides, build_deployment_identity_conformance_payload,
    build_evm_bytes20_principal_view, build_principal_id, build_protocol_bytes64_principal_view,
};

use crate::acceptance::PlatformPathsCompositionRefusal;
use crate::declaration::{
    HostArchitectureIdentifier, HostTargetFormDescriptor, PlatformPathsIdentifier,
    PlatformPathsInputSlot, PlatformPathsMemberDeclarationConstructorParamsOverrides,
    PlatformPathsPlanParametersConstructorParamsOverrides, PlatformPathsSlot,
    PlatformPathsTransientFailureClass, StoreRootPathByteLimitConstructorParamsOverrides,
    build_host_target_spec, build_platform_paths_member_declaration,
    build_platform_paths_plan_parameters, build_store_root_path_byte_limit,
};
use crate::error::{
    PlatformPathsDisposition, PlatformPathsErrorCause,
    PlatformPathsErrorConstructorParamsOverrides, PlatformPathsFailedCapability,
    PlatformPathsFailureContextOverrides, PlatformPathsRecoveryAction, PlatformPathsRefusalDetail,
    build_platform_paths_error, build_platform_paths_failure_context,
};
use crate::port::{
    HostTargetProductConstructorParamsOverrides, IPlatformPathsPort,
    PlatformPathsDiscoveryInputOverrides, PlatformPathsInvocationEnvelope,
    PlatformPathsPortParamsOverrides, PlatformPathsPortPayloadOverrides,
    PlatformPathsPortProductError, PlatformPathsProductRegressionSample, build_host_target_product,
    build_platform_paths_discovery_input, build_platform_paths_port_params,
    build_platform_paths_port_payload, persisted_platform_paths_product_regressions,
};

use super::interface::PlatformPathsSubstituteServiceState;
use super::mock::{
    PlatformPathsPortSubstituteConstructorParamsOverrides, build_platform_paths_port_substitute,
};
use super::test_harness::poll_ready;

fn assert_discover_member_refusal<E: Error + PartialEq + std::fmt::Debug + 'static>(
    substitute: &super::interface::PlatformPathsPortSubstitute,
    params: crate::port::PlatformPathsPortParams,
    payload: crate::port::PlatformPathsPortPayload,
    expected_outer: crate::error::PlatformPathsError,
    expected_member: &E,
    case_name: &str,
) {
    let err = poll_ready(substitute.discover(params, payload))
        .unwrap()
        .unwrap_err();
    assert_eq!(err, expected_outer, "case {case_name}");
    assert!(err.source().is_some(), "case {case_name}");
    assert_eq!(
        err.downcast_member_source::<E>(),
        Some(expected_member),
        "case {case_name}"
    );
    assert!(
        err.into_unconsumed_single_use_inputs().is_empty(),
        "case {case_name}"
    );
}

/// Covers: SI-03, SI-05, BRANCH-DISCOVER-PRE-DECODE-INPUT-SLOT-FORM-REFUSAL
/// Contract: when accept_platform_paths fails with failed_slot == Some(slot), discover records 0 host_lookup_attempts without mutating service_state, classifies failure context exhaustively, and returns ValueRefusal ReceiptFormRefusal with zero single-use recovery.
/// Arrange: a Linux POSIX substitute supporting only EvmBytes20 and X86_64 in TransientFailures state, invoked with (a) a ProtocolBytes64 principal and (b) a WindowsAbsolute HostTarget.
/// Act: poll IPlatformPathsPort::discover on both mismatched inputs and inspect errors and snapshot.
/// Assert: both equal the expected ValueRefusal ReceiptFormRefusal outer PlatformPathsError (HolderPrincipal vs HostTarget) with exact context and zero single-use recovery, unchanged TransientFailures state, total_discover_invocations == 2, total_host_lookup_attempts == 0, and 2 recorded calls with 0 lookup attempts and None emitted paths.
#[test]
fn discover_refuses_pre_decode_input_slot_form_mismatch_without_host_lookup_or_state_mutation() {
    // Arrange
    let initial_state = PlatformPathsSubstituteServiceState::TransientFailures {
        failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
        remaining_failures: NonZeroU8::MIN,
    };
    let substitute = build_platform_paths_port_substitute(
        PlatformPathsPortSubstituteConstructorParamsOverrides {
            declaration: Some(build_platform_paths_member_declaration(
                PlatformPathsMemberDeclarationConstructorParamsOverrides {
                    accepted_principal_forms: Some(BTreeSet::from([
                        PrincipalIdFormDescriptor::EvmBytes20,
                    ])),
                    supported_architectures: Some(BTreeSet::from([
                        HostArchitectureIdentifier::X86_64,
                    ])),
                    ..Default::default()
                },
            )),
            initial_service_state: Some(initial_state),
            ..Default::default()
        },
    );
    let params = build_platform_paths_port_params(Default::default());
    let key = build_execution_stage_idempotency_key(Default::default());
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                bytes: Some([0x41_u8; BYTES64_IDENTIFIER_BYTES]),
            }),
        )),
    });
    let evm_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x42_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    });
    let bad_principal_payload =
        build_platform_paths_port_payload(PlatformPathsPortPayloadOverrides {
            execution_key: Some(key),
            envelope: Some(PlatformPathsInvocationEnvelope::Fresh(
                build_platform_paths_discovery_input(PlatformPathsDiscoveryInputOverrides {
                    holder_principal: Some(pq_principal),
                    host_target: None,
                }),
            )),
        });
    let bad_host_payload = build_platform_paths_port_payload(PlatformPathsPortPayloadOverrides {
        execution_key: Some(key),
        envelope: Some(PlatformPathsInvocationEnvelope::Fresh(
            build_platform_paths_discovery_input(PlatformPathsDiscoveryInputOverrides {
                holder_principal: Some(evm_principal),
                host_target: Some(build_host_target_product(
                    HostTargetProductConstructorParamsOverrides {
                        form_descriptor: Some(HostTargetFormDescriptor::WindowsAbsolute(
                            build_host_target_spec(Default::default()),
                        )),
                        view: None,
                    },
                )),
            }),
        )),
    });
    let expected_principal_ctx =
        build_platform_paths_failure_context(PlatformPathsFailureContextOverrides {
            execution_key: Some(Some(key)),
            member: Some(Some(PlatformPathsIdentifier::Linux)),
            principal_form: Some(Some(PrincipalIdFormDescriptor::ProtocolBytes64)),
            store_root: Some(None),
            failed_capability: Some(PlatformPathsFailedCapability::HolderPrincipalScope),
            recovery_action: Some(PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions),
        });
    let expected_host_ctx =
        build_platform_paths_failure_context(PlatformPathsFailureContextOverrides {
            execution_key: Some(Some(key)),
            member: Some(Some(PlatformPathsIdentifier::Linux)),
            principal_form: Some(Some(PrincipalIdFormDescriptor::EvmBytes20)),
            store_root: Some(None),
            failed_capability: Some(
                PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
            ),
            recovery_action: Some(PlatformPathsRecoveryAction::SelectSupportedPlatformMember),
        });
    let cases = [
        (
            "BRANCH-DISCOVER-PRE-DECODE-INPUT-SLOT-FORM-REFUSAL::holder_principal",
            bad_principal_payload,
            build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
                disposition: Some(PlatformPathsDisposition::ValueRefusal),
                context: Some(expected_principal_ctx),
                cause: Some(PlatformPathsErrorCause::RefusalDetail(
                    PlatformPathsRefusalDetail::ReceiptFormRefusal {
                        expected_slot: PlatformPathsSlot::Input(
                            PlatformPathsInputSlot::HolderPrincipal,
                        ),
                    },
                )),
                unconsumed_single_use_inputs: Some(Vec::new()),
            }),
        ),
        (
            "BRANCH-DISCOVER-PRE-DECODE-INPUT-SLOT-FORM-REFUSAL::host_target",
            bad_host_payload,
            build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
                disposition: Some(PlatformPathsDisposition::ValueRefusal),
                context: Some(expected_host_ctx),
                cause: Some(PlatformPathsErrorCause::RefusalDetail(
                    PlatformPathsRefusalDetail::ReceiptFormRefusal {
                        expected_slot: PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget),
                    },
                )),
                unconsumed_single_use_inputs: Some(Vec::new()),
            }),
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(case_name, case_payload, expected_err)| {
            let err = poll_ready(substitute.discover(params, case_payload))
                .unwrap()
                .unwrap_err();
            (case_name, err, expected_err)
        })
        .collect();
    let snapshot = substitute.snapshot();

    // Assert
    for (case_name, err, expected_err) in outcomes {
        assert_eq!(err, expected_err, "case {case_name}");
        assert!(
            err.into_unconsumed_single_use_inputs().is_empty(),
            "case {case_name}"
        );
    }
    assert_eq!(snapshot.service_state, initial_state);
    assert_eq!(snapshot.total_discover_invocations, 2_u64);
    assert_eq!(snapshot.total_host_lookup_attempts, 0_u64);
    assert_eq!(snapshot.recorded_calls.len(), 2_usize);
    assert!(
        snapshot
            .recorded_calls
            .iter()
            .all(|rec| rec.host_lookup_attempts == 0_u8 && rec.emitted_paths.is_none())
    );
} // discover_refuses_pre_decode_input_slot_form_mismatch_without_host_lookup_or_state_mutation

/// Covers: SI-03, ST-02, BRANCH-DISCOVER-PRE-DECODE-STAGE-ACCEPTANCE-REFUSAL
/// Contract: when accept_platform_paths fails with failed_slot == None (e.g. UnadmittedExecutionScope or PathByteLimitExceedsMemberMaximum), discover records 0 host_lookup_attempts and boxes PlatformPathsCompositionRefusal intact as opaque member source under ValueRefusal.
/// Arrange: a Linux substitute admitting only StageExecution and max_supported_path_bytes 256, invoked with (a) SagaFinalizer scope and (b) plan max_path_bytes 512.
/// Act: poll IPlatformPathsPort::discover on both cases and downcast opaque member sources.
/// Assert: both equal the expected ValueRefusal outer PlatformPathsError with Some Error::source() downcasting to the exact whole PlatformPathsCompositionRefusal, zero single-use recovery, and 0 host_lookup_attempts.
#[test]
fn discover_boxes_stage_acceptance_refusal_as_opaque_member_source_without_host_lookup() {
    // Arrange
    let substitute = build_platform_paths_port_substitute(
        PlatformPathsPortSubstituteConstructorParamsOverrides {
            declaration: Some(build_platform_paths_member_declaration(
                PlatformPathsMemberDeclarationConstructorParamsOverrides {
                    admitted_execution_scopes: Some(BTreeSet::from([
                        ExecutionIdempotencyScopeKind::StageExecution,
                    ])),
                    max_supported_path_bytes: Some(256_u16),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let valid_params = build_platform_paths_port_params(PlatformPathsPortParamsOverrides {
        plan_parameters: Some(build_platform_paths_plan_parameters(
            PlatformPathsPlanParametersConstructorParamsOverrides {
                max_path_bytes: Some(256_u16),
                ..Default::default()
            },
        )),
    });
    let over_limit_params = build_platform_paths_port_params(PlatformPathsPortParamsOverrides {
        plan_parameters: Some(build_platform_paths_plan_parameters(
            PlatformPathsPlanParametersConstructorParamsOverrides {
                max_path_bytes: Some(512_u16),
                ..Default::default()
            },
        )),
    });
    let bad_scope_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            ..Default::default()
        },
    );
    let bad_scope_payload = build_platform_paths_port_payload(PlatformPathsPortPayloadOverrides {
        execution_key: Some(bad_scope_key),
        envelope: None,
    });
    let ok_scope_payload = build_platform_paths_port_payload(Default::default());
    let ok_scope_key = ok_scope_payload.execution_key;
    let expected_scope_member = PlatformPathsCompositionRefusal::UnadmittedExecutionScope {
        member: PlatformPathsIdentifier::Linux,
        execution_scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
    };
    let expected_limit_member =
        PlatformPathsCompositionRefusal::PathByteLimitExceedsMemberMaximum {
            member: PlatformPathsIdentifier::Linux,
            requested_limit: build_store_root_path_byte_limit(
                StoreRootPathByteLimitConstructorParamsOverrides {
                    max_path_bytes: Some(512_u16),
                },
            ),
            member_max_limit: build_store_root_path_byte_limit(
                StoreRootPathByteLimitConstructorParamsOverrides {
                    max_path_bytes: Some(256_u16),
                },
            ),
        };
    let expected_scope_outer =
        build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
            disposition: Some(PlatformPathsDisposition::ValueRefusal),
            context: Some(build_platform_paths_failure_context(
                PlatformPathsFailureContextOverrides {
                    execution_key: Some(Some(bad_scope_key)),
                    member: Some(Some(PlatformPathsIdentifier::Linux)),
                    principal_form: Some(Some(PrincipalIdFormDescriptor::EvmBytes20)),
                    store_root: Some(None),
                    failed_capability: Some(
                        PlatformPathsFailedCapability::ExecutionIdempotencyGuard,
                    ),
                    recovery_action: Some(
                        PlatformPathsRecoveryAction::InspectExecutionStateWithFreshKey,
                    ),
                },
            )),
            cause: Some(PlatformPathsErrorCause::MemberSource(Box::new(
                expected_scope_member,
            ))),
            unconsumed_single_use_inputs: Some(Vec::new()),
        });
    let expected_limit_outer =
        build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
            disposition: Some(PlatformPathsDisposition::ValueRefusal),
            context: Some(build_platform_paths_failure_context(
                PlatformPathsFailureContextOverrides {
                    execution_key: Some(Some(ok_scope_key)),
                    member: Some(Some(PlatformPathsIdentifier::Linux)),
                    principal_form: Some(Some(PrincipalIdFormDescriptor::EvmBytes20)),
                    store_root: Some(None),
                    failed_capability: Some(
                        PlatformPathsFailedCapability::StoreRootDirectoryLayout,
                    ),
                    recovery_action: Some(
                        PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
                    ),
                },
            )),
            cause: Some(PlatformPathsErrorCause::MemberSource(Box::new(
                expected_limit_member,
            ))),
            unconsumed_single_use_inputs: Some(Vec::new()),
        });

    // Act
    for (case_name, case_params, case_payload, expected_member, expected_outer) in [
        (
            "BRANCH-DISCOVER-PRE-DECODE-STAGE-ACCEPTANCE-REFUSAL::unadmitted_execution_scope",
            valid_params,
            bad_scope_payload,
            expected_scope_member,
            expected_scope_outer,
        ),
        (
            "BRANCH-DISCOVER-PRE-DECODE-STAGE-ACCEPTANCE-REFUSAL::path_byte_limit_exceeds_member_maximum",
            over_limit_params,
            ok_scope_payload,
            expected_limit_member,
            expected_limit_outer,
        ),
    ] {
        assert_discover_member_refusal(
            &substitute,
            case_params,
            case_payload,
            expected_outer,
            &expected_member,
            case_name,
        );
    }
    let snapshot = substitute.snapshot();

    // Assert
    assert_eq!(snapshot.total_host_lookup_attempts, 0_u64);
} // discover_boxes_stage_acceptance_refusal_as_opaque_member_source_without_host_lookup

/// Covers: SI-05, BRANCH-DISCOVER-INPUT-RECEIPT-DECODE-REFUSAL
/// Contract: when acceptance succeeds but PlatformPathsDiscoveryInput::decode_receipt fails on malformed PrincipalId or HostTargetProduct bytes, discover records 0 host_lookup_attempts and returns ValueRefusal with opaque PlatformPathsPortProductError source.
/// Arrange: a Healthy Linux substitute, the persisted malformed EvmBytes20 PrincipalId regression fixture from deployment_identity, and the persisted empty-encoding MalformedHostTarget regression fixture.
/// Act: poll IPlatformPathsPort::discover on both malformed payloads and inspect the returned errors and snapshot.
/// Assert: both equal their expected ValueRefusal outer PlatformPathsError, expose Some Error::source() downcasting to exact whole PlatformPathsPortProductError values (DeploymentIdentity(ZeroPrincipalId { form_descriptor: EvmBytes20 }) and EmptyProductEncoding), carry zero single-use recovery, and record total_discover_invocations == 2 with total_host_lookup_attempts == 0.
#[test]
fn discover_refuses_malformed_input_receipt_before_host_lookup() {
    // Arrange
    let substitute = build_platform_paths_port_substitute(Default::default());
    let malformed_principal = build_deployment_identity_conformance_payload(Default::default())
        .regression_cases
        .into_iter()
        .find_map(|case| {
            if case.check != DeploymentIdentityConformanceCheck::MalformedRejected {
                return None;
            }
            match case.sample {
                DeploymentIdentityProductSample::PrincipalId(principal)
                    if principal.form_descriptor() == PrincipalIdFormDescriptor::EvmBytes20 =>
                {
                    Some(principal)
                }
                DeploymentIdentityProductSample::DeploymentId(_)
                | DeploymentIdentityProductSample::SingleUseDeploymentId { .. }
                | DeploymentIdentityProductSample::CompatibilitySuiteId(_)
                | DeploymentIdentityProductSample::ParameterSetDigest(_)
                | DeploymentIdentityProductSample::PrincipalId(_)
                | DeploymentIdentityProductSample::EntitlementId(_)
                | DeploymentIdentityProductSample::IntervalIndex(_)
                | DeploymentIdentityProductSample::PaymentAssetId(_)
                | DeploymentIdentityProductSample::ContentTerms(_) => None,
            }
        })
        .unwrap();
    let malformed_host = persisted_platform_paths_product_regressions()
        .into_iter()
        .find_map(|case| match case.sample {
            PlatformPathsProductRegressionSample::MalformedHostTarget(host) => Some(host),
            PlatformPathsProductRegressionSample::ValidHostTarget(_)
            | PlatformPathsProductRegressionSample::ValidStoreRoot { .. }
            | PlatformPathsProductRegressionSample::MalformedStoreRoot { .. }
            | PlatformPathsProductRegressionSample::ValidDiscoveredPaths(_)
            | PlatformPathsProductRegressionSample::ValidDiscoveryInput(_) => None,
        })
        .unwrap();
    let params = build_platform_paths_port_params(Default::default());
    let principal_payload = build_platform_paths_port_payload(PlatformPathsPortPayloadOverrides {
        execution_key: None,
        envelope: Some(PlatformPathsInvocationEnvelope::Fresh(
            build_platform_paths_discovery_input(PlatformPathsDiscoveryInputOverrides {
                holder_principal: Some(malformed_principal),
                host_target: None,
            }),
        )),
    });
    let host_payload = build_platform_paths_port_payload(PlatformPathsPortPayloadOverrides {
        execution_key: None,
        envelope: Some(PlatformPathsInvocationEnvelope::Fresh(
            build_platform_paths_discovery_input(PlatformPathsDiscoveryInputOverrides {
                holder_principal: None,
                host_target: Some(malformed_host),
            }),
        )),
    });
    let expected_principal_member = PlatformPathsPortProductError::DeploymentIdentity(
        DeploymentIdentityError::ZeroPrincipalId {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        },
    );
    let expected_host_member = PlatformPathsPortProductError::EmptyProductEncoding;
    let expected_principal_outer =
        build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
            disposition: Some(PlatformPathsDisposition::ValueRefusal),
            context: Some(build_platform_paths_failure_context(
                PlatformPathsFailureContextOverrides {
                    execution_key: Some(Some(principal_payload.execution_key)),
                    member: Some(Some(PlatformPathsIdentifier::Linux)),
                    principal_form: Some(Some(PrincipalIdFormDescriptor::EvmBytes20)),
                    store_root: Some(None),
                    failed_capability: Some(PlatformPathsFailedCapability::HolderPrincipalScope),
                    recovery_action: Some(
                        PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
                    ),
                },
            )),
            cause: Some(PlatformPathsErrorCause::MemberSource(Box::new(
                expected_principal_member.clone(),
            ))),
            unconsumed_single_use_inputs: Some(Vec::new()),
        });
    let expected_host_outer =
        build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
            disposition: Some(PlatformPathsDisposition::ValueRefusal),
            context: Some(build_platform_paths_failure_context(
                PlatformPathsFailureContextOverrides {
                    execution_key: Some(Some(host_payload.execution_key)),
                    member: Some(Some(PlatformPathsIdentifier::Linux)),
                    principal_form: Some(Some(PrincipalIdFormDescriptor::EvmBytes20)),
                    store_root: Some(None),
                    failed_capability: Some(
                        PlatformPathsFailedCapability::StoreRootDirectoryLayout,
                    ),
                    recovery_action: Some(
                        PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
                    ),
                },
            )),
            cause: Some(PlatformPathsErrorCause::MemberSource(Box::new(
                expected_host_member.clone(),
            ))),
            unconsumed_single_use_inputs: Some(Vec::new()),
        });

    // Act
    for (case_name, case_payload, expected_member, expected_outer) in [
        (
            "BRANCH-DISCOVER-INPUT-RECEIPT-DECODE-REFUSAL::malformed_holder_principal",
            principal_payload,
            expected_principal_member,
            expected_principal_outer,
        ),
        (
            "BRANCH-DISCOVER-INPUT-RECEIPT-DECODE-REFUSAL::malformed_host_target",
            host_payload,
            expected_host_member,
            expected_host_outer,
        ),
    ] {
        assert_discover_member_refusal(
            &substitute,
            params,
            case_payload,
            expected_outer,
            &expected_member,
            case_name,
        );
    }
    let snapshot = substitute.snapshot();

    // Assert
    assert_eq!(snapshot.total_discover_invocations, 2_u64);
    assert_eq!(snapshot.total_host_lookup_attempts, 0_u64);
} // discover_refuses_malformed_input_receipt_before_host_lookup
