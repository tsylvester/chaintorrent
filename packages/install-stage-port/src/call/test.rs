//! Unit tests covering canonical struct `Ord`, secret-free `Debug`, `InstallStageContractViolation` `Display` and `Error::source`, `Send + Sync + 'static` traits, owned-object builders, and exact-signature function mocks for [`super`].

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::acceptance::{
    InstallStageAcceptancePlanParamsOverrides, InstallStageCompositionRefusal,
    build_install_stage_acceptance_plan_params,
};
use crate::declaration::{
    InstallControlSurface, InstallOperationKind, InstallStageIdentifier, InstallStageInputSlot,
    InstallStageOutputSlot, InstallStagePlanParamsOverrides, OnboardingEntrySurface,
    build_install_stage_member_declaration, build_install_stage_plan_params,
};
use crate::error::{InstallStageDisposition, InstallStageRefusalDetail};
use crate::port::{
    InstallStageInputOverrides, InstallStageInvocationEnvelope, InstallStagePortPayloadOverrides,
    OnboardingSecretInputOverrides, build_install_stage_input, build_install_stage_output,
    build_install_stage_port_payload, build_onboarding_secret_input,
};

use super::interface::{
    CallInstallStageFn, InstallStageCallParams, InstallStageConsumerAcceptedCase,
    InstallStageConsumerContractParams, InstallStageConsumerContractPayload,
    InstallStageConsumerRefusalCase, InstallStageContractReport, InstallStageContractViolation,
    InstallStageProducerContractCase, InstallStageProducerContractParams,
    InstallStageProducerContractPayload, RunInstallStageConsumerContractFn,
    RunInstallStageProducerContractFn,
};
use super::mock::{
    InstallStageCallDepsOverrides, InstallStageCallParamsOverrides,
    InstallStageConsumerAcceptedCaseOverrides, InstallStageConsumerContractParamsOverrides,
    InstallStageConsumerContractPayloadOverrides, InstallStageConsumerRefusalCaseOverrides,
    InstallStageContractReportOverrides, InstallStageProducerContractCaseOverrides,
    InstallStageProducerContractParamsOverrides, InstallStageProducerContractPayloadOverrides,
    build_install_stage_call_deps, build_install_stage_call_params,
    build_install_stage_consumer_accepted_case, build_install_stage_consumer_contract_params,
    build_install_stage_consumer_contract_payload, build_install_stage_consumer_refusal_case,
    build_install_stage_contract_report, build_install_stage_producer_contract_case,
    build_install_stage_producer_contract_params, build_install_stage_producer_contract_payload,
    build_install_stage_registered_member, mock_call_install_stage,
    mock_run_install_stage_consumer_contract, mock_run_install_stage_producer_contract,
};
use super::test_support::{
    ReferenceInstallStagePort, block_on_future, custom_single_use_wrapper, unconsumed_with_fill,
};
use super::{
    call_install_stage, run_install_stage_consumer_contract, run_install_stage_producer_contract,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SI-01@v3, SI-02@v3, IC-01@v3, IC-05@v3, BRANCH-CALL-STRUCT-ORDER
/// Contract: InstallStageCallParams, InstallStageContractReport, InstallStageProducerContractParams, and InstallStageConsumerContractParams order deterministically by declared field order via Ord::cmp.
/// Arrange: pairs differing in single fields for each ordered call and contract struct.
/// Act: compare each pair via Ord::cmp.
/// Assert: each single-field difference yields strictly Less, Equal, or Greater matching declared field order.
#[test]
fn ordered_call_and_contract_structs_rank_by_declared_field_order() {
    // Arrange
    let earlier_params = build_install_stage_call_params(InstallStageCallParamsOverrides {
        identifier: Some(InstallStageIdentifier::Coordinator),
        acceptance_plan_params: Some(build_install_stage_acceptance_plan_params(
            InstallStageAcceptancePlanParamsOverrides {
                stage_params: Some(build_install_stage_plan_params(
                    InstallStagePlanParamsOverrides {
                        entry_surface: Some(OnboardingEntrySurface::VsCodeExtension),
                        control_surface: Some(InstallControlSurface::Cli),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        )),
    });
    let later_params = build_install_stage_call_params(InstallStageCallParamsOverrides {
        identifier: Some(InstallStageIdentifier::Coordinator),
        acceptance_plan_params: Some(build_install_stage_acceptance_plan_params(
            InstallStageAcceptancePlanParamsOverrides {
                stage_params: Some(build_install_stage_plan_params(
                    InstallStagePlanParamsOverrides {
                        entry_surface: Some(OnboardingEntrySurface::NpmBootstrap),
                        control_surface: Some(InstallControlSurface::Cli),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        )),
    });
    let report_a = build_install_stage_contract_report(InstallStageContractReportOverrides {
        accepted_cases_verified: Some(1_usize),
        refusal_cases_verified: Some(2_usize),
    });
    let report_b = build_install_stage_contract_report(InstallStageContractReportOverrides {
        accepted_cases_verified: Some(1_usize),
        refusal_cases_verified: Some(3_usize),
    });
    let report_c = build_install_stage_contract_report(InstallStageContractReportOverrides {
        accepted_cases_verified: Some(2_usize),
        refusal_cases_verified: Some(0_usize),
    });
    let producer_params =
        build_install_stage_producer_contract_params(InstallStageProducerContractParamsOverrides {
            identifier: Some(InstallStageIdentifier::Coordinator),
        });
    let consumer_params =
        build_install_stage_consumer_contract_params(InstallStageConsumerContractParamsOverrides {
            identifier: Some(InstallStageIdentifier::Coordinator),
        });

    // Act
    let params_ord = earlier_params.cmp(&later_params);
    let report_ab_ord = report_a.cmp(&report_b);
    let report_bc_ord = report_b.cmp(&report_c);
    let producer_ord = producer_params.cmp(&InstallStageProducerContractParams {
        identifier: InstallStageIdentifier::Coordinator,
    });
    let consumer_ord = consumer_params.cmp(&InstallStageConsumerContractParams {
        identifier: InstallStageIdentifier::Coordinator,
    });

    // Assert
    assert_eq!(params_ord, Ordering::Less);
    assert_eq!(report_ab_ord, Ordering::Less);
    assert_eq!(report_bc_ord, Ordering::Less);
    assert_eq!(producer_ord, Ordering::Equal);
    assert_eq!(consumer_ord, Ordering::Equal);
} // ordered_call_and_contract_structs_rank_by_declared_field_order

/// Covers: SI-11@v3, IC-04@v3, BRANCH-CALL-DEBUG-SECRET-FREE
/// Contract: Debug formatting on InstallStageRegisteredMember, InstallStageCallDeps, and every contract case/payload struct renders identifiers, declaration metadata, opaque port placeholder, and form descriptors alone with zero raw secret bytes.
/// Arrange: call deps holding Coordinator and contract case/payload structs carrying distinct 0xD9 secret bytes.
/// Act: format each value via std::fmt::Debug.
/// Assert: rendered text carries identifier/placeholder/form metadata and omits both hex and decimal encodings of the 0xD9 secret sentinel bytes.
#[test]
fn debug_formatting_on_deps_and_contract_payloads_is_secret_free() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let port = ReferenceInstallStagePort::new();
    let member = build_install_stage_registered_member(&declaration, &port);
    let deps = build_install_stage_call_deps(
        &declaration,
        &port,
        InstallStageCallDepsOverrides::default(),
    );
    let sentinel_byte: u8 = 0xD9_u8;
    let payload_with_sentinel =
        build_install_stage_port_payload(InstallStagePortPayloadOverrides {
            envelope: Some(InstallStageInvocationEnvelope::Fresh(Box::new(
                build_install_stage_input(InstallStageInputOverrides {
                    onboarding_secret: Some(Some(build_onboarding_secret_input(
                        OnboardingSecretInputOverrides {
                            secret_material: Some(custom_single_use_wrapper(
                                64_usize,
                                sentinel_byte,
                            )),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            ))),
            ..Default::default()
        });
    let producer_case =
        build_install_stage_producer_contract_case(InstallStageProducerContractCaseOverrides {
            payload: Some(payload_with_sentinel),
            ..Default::default()
        });
    let producer_payload = build_install_stage_producer_contract_payload(
        InstallStageProducerContractPayloadOverrides {
            cases: Some(vec![producer_case]),
        },
    );
    let accepted_case =
        build_install_stage_consumer_accepted_case(InstallStageConsumerAcceptedCaseOverrides {
            payload: Some(build_install_stage_port_payload(
                InstallStagePortPayloadOverrides {
                    envelope: Some(InstallStageInvocationEnvelope::Fresh(Box::new(
                        build_install_stage_input(InstallStageInputOverrides {
                            onboarding_secret: Some(Some(build_onboarding_secret_input(
                                OnboardingSecretInputOverrides {
                                    secret_material: Some(custom_single_use_wrapper(
                                        64_usize,
                                        sentinel_byte,
                                    )),
                                    ..Default::default()
                                },
                            ))),
                            ..Default::default()
                        }),
                    ))),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let refusal_case =
        build_install_stage_consumer_refusal_case(InstallStageConsumerRefusalCaseOverrides {
            expected_unconsumed_inputs: Some(unconsumed_with_fill(64_usize, sentinel_byte)),
            ..Default::default()
        });
    let consumer_payload = build_install_stage_consumer_contract_payload(
        InstallStageConsumerContractPayloadOverrides {
            accepted_cases: Some(vec![accepted_case]),
            refusal_cases: Some(vec![refusal_case]),
        },
    );

    // Act
    let member_debug = format!("{member:?}");
    let deps_debug = format!("{deps:?}");
    let producer_debug = format!("{producer_payload:?}");
    let consumer_debug = format!("{consumer_payload:?}");

    // Assert
    assert!(member_debug.contains("InstallStageRegisteredMember"));
    assert!(member_debug.contains("Coordinator"));
    assert!(member_debug.contains("<dyn IInstallStagePort>"));
    assert!(!member_debug.contains("ReferenceInstallStagePort"));
    assert!(deps_debug.contains("InstallStageCallDeps"));
    assert!(deps_debug.contains("Coordinator"));
    assert!(deps_debug.contains("<dyn IInstallStagePort>"));
    assert!(!deps_debug.contains("ReferenceInstallStagePort"));
    assert!(producer_debug.contains("IdentitySigningKey"));
    assert!(consumer_debug.contains("IdentitySigningKey"));
    for rendered in [&member_debug, &deps_debug, &producer_debug, &consumer_debug] {
        assert!(!rendered.contains("217, 217"));
        assert!(!rendered.contains("d9d9"));
        assert!(!rendered.contains("D9D9"));
    }
} // debug_formatting_on_deps_and_contract_payloads_is_secret_free

/// Covers: SI-11@v3, IC-04@v3, IC-05@v3, BRANCH-CONTRACT-VIOLATION-DISPLAY-AND-SOURCE
/// Contract: InstallStageContractViolation formats every closed variant with secret-free .name() projections, indices, and SingleUseFormDescriptor summaries, and Error::source returns Some(refusal) solely on UnadmittedProducerCase.
/// Arrange: all twelve InstallStageContractViolation variants.
/// Act: format each variant via Display and inspect Error::source.
/// Assert: each variant renders its expected secret-free diagnostic keywords and only UnadmittedProducerCase exposes a non-None source matching its inner refusal.
#[test]
fn contract_violation_display_and_source_cover_all_variants() {
    // Arrange
    let form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 64_usize,
        },
    };
    let form_map = BTreeMap::from([(InstallStageInputSlot::OnboardingSecret, form)]);
    let inner_refusal = InstallStageCompositionRefusal::CacheOnlyForbidsOnboardingSecret;
    let variants: Vec<(InstallStageContractViolation, &str, bool)> = vec![
        (
            InstallStageContractViolation::EmptyAcceptedCases,
            "accepted",
            false,
        ),
        (
            InstallStageContractViolation::EmptyRefusalCases,
            "refusal",
            false,
        ),
        (
            InstallStageContractViolation::UnregisteredMember {
                identifier: InstallStageIdentifier::Coordinator,
            },
            "coordinator",
            false,
        ),
        (
            InstallStageContractViolation::NonFreshEnvelope {
                case_index: 2_usize,
            },
            "case 2",
            false,
        ),
        (
            InstallStageContractViolation::UnadmittedProducerCase {
                case_index: 3_usize,
                refusal: inner_refusal.clone(),
            },
            "case 3",
            true,
        ),
        (
            InstallStageContractViolation::AcceptedInvocationFailed {
                case_index: 4_usize,
                operation: InstallOperationKind::CleanInstall,
                disposition: InstallStageDisposition::PreEffectFailure,
                refusal_detail: Some(InstallStageRefusalDetail::LiveLeaseConflict),
            },
            "clean_install",
            false,
        ),
        (
            InstallStageContractViolation::OutputSlotSetMismatch {
                case_index: 5_usize,
                expected_slots: BTreeSet::from([InstallStageOutputSlot::InstallReceipt]),
                actual_slots: BTreeSet::from([InstallStageOutputSlot::HealthReport]),
            },
            "install_receipt",
            false,
        ),
        (
            InstallStageContractViolation::OutputSlotConformanceBreach {
                case_index: 6_usize,
                slot: InstallStageOutputSlot::CheckpointLedgerReceipt,
            },
            "checkpoint_ledger_receipt",
            false,
        ),
        (
            InstallStageContractViolation::RefusalCaseSucceeded {
                case_index: 7_usize,
                operation: InstallOperationKind::Repair,
            },
            "repair",
            false,
        ),
        (
            InstallStageContractViolation::UnexpectedRefusalDisposition {
                case_index: 8_usize,
                actual_disposition: InstallStageDisposition::SettledPostEffectFailure,
            },
            "settled_post_effect_failure",
            false,
        ),
        (
            InstallStageContractViolation::RefusalDetailDivergence {
                case_index: 9_usize,
                expected_detail: Some(InstallStageRefusalDetail::ReceiptFormRefusal {
                    expected_slot: InstallStageInputSlot::ArtifactBundle,
                }),
                actual_detail: None,
            },
            "artifact_bundle",
            false,
        ),
        (
            InstallStageContractViolation::UnconsumedInputsRecoveryDivergence {
                case_index: 10_usize,
                expected_forms: form_map,
                actual_forms: BTreeMap::new(),
            },
            "onboarding_secret",
            false,
        ),
    ];

    // Act
    let evaluated: Vec<(
        String,
        &str,
        bool,
        bool,
        Option<InstallStageCompositionRefusal>,
    )> = variants
        .into_iter()
        .map(|(violation, expected_fragment, expect_source)| {
            let rendered = violation.to_string();
            let source = violation.source();
            let has_source = source.is_some();
            let downcasted = source
                .and_then(|err| err.downcast_ref::<InstallStageCompositionRefusal>())
                .cloned();
            (
                rendered,
                expected_fragment,
                expect_source,
                has_source,
                downcasted,
            )
        })
        .collect();

    // Assert
    assert_send_sync_static::<InstallStageContractViolation>();
    assert_send_sync_static::<InstallStageProducerContractCase>();
    assert_send_sync_static::<InstallStageProducerContractPayload>();
    assert_send_sync_static::<InstallStageConsumerAcceptedCase>();
    assert_send_sync_static::<InstallStageConsumerRefusalCase>();
    assert_send_sync_static::<InstallStageConsumerContractPayload>();
    assert_send_sync_static::<InstallStageCallParams>();
    assert_send_sync_static::<InstallStageContractReport>();

    for (rendered, expected_fragment, expect_source, has_source, downcasted) in evaluated {
        assert!(
            rendered.contains(expected_fragment),
            "expected '{rendered}' to contain '{expected_fragment}'"
        );
        assert_eq!(has_source, expect_source);
        if expect_source {
            assert_eq!(downcasted, Some(inner_refusal.clone()));
        }
    }
} // contract_violation_display_and_source_cover_all_variants

/// Covers: SI-01@v3, SI-02@v3, IC-01@v3, IC-05@v3
/// Contract: function-pointer aliases bind both real entrypoints and exact-signature function mocks returning built defaults.
/// Arrange: CallInstallStageFn, RunInstallStageProducerContractFn, and RunInstallStageConsumerContractFn pointers bound to real functions and mocks.
/// Act: invoke each mock function pointer through block_on_future.
/// Assert: mock_call_install_stage returns built default InstallStageOutput and both contract mocks return built default InstallStageContractReport.
#[test]
fn function_pointer_aliases_bind_real_entrypoints_and_exact_mocks() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let port = ReferenceInstallStagePort::new();
    let deps = build_install_stage_call_deps(
        &declaration,
        &port,
        InstallStageCallDepsOverrides::default(),
    );
    let _real_call: CallInstallStageFn = call_install_stage;
    let _real_producer: RunInstallStageProducerContractFn = run_install_stage_producer_contract;
    let _real_consumer: RunInstallStageConsumerContractFn = run_install_stage_consumer_contract;
    let mock_call: CallInstallStageFn = mock_call_install_stage;
    let mock_producer: RunInstallStageProducerContractFn = mock_run_install_stage_producer_contract;
    let mock_consumer: RunInstallStageConsumerContractFn = mock_run_install_stage_consumer_contract;

    // Act
    let call_outcome = block_on_future(mock_call(
        &deps,
        build_install_stage_call_params(Default::default()),
        build_install_stage_port_payload(Default::default()),
    ));
    let producer_outcome = block_on_future(mock_producer(
        &deps,
        build_install_stage_producer_contract_params(Default::default()),
        build_install_stage_producer_contract_payload(Default::default()),
    ));
    let consumer_outcome = block_on_future(mock_consumer(
        &deps,
        build_install_stage_consumer_contract_params(Default::default()),
        build_install_stage_consumer_contract_payload(Default::default()),
    ));

    // Assert
    assert_eq!(
        call_outcome,
        Ok(build_install_stage_output(Default::default()))
    );
    assert_eq!(
        producer_outcome,
        Ok(build_install_stage_contract_report(Default::default()))
    );
    assert_eq!(
        consumer_outcome,
        Ok(build_install_stage_contract_report(Default::default()))
    );
} // function_pointer_aliases_bind_real_entrypoints_and_exact_mocks
