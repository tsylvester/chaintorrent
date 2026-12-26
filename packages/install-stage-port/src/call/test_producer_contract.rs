//! Unit tests covering every branch of [`super::run_install_stage_producer_contract`] across empty cases, unregistered member, non-Fresh envelope, unadmitted case, invocation failure, output slot set mismatch, all six output-slot conformance breaches (plus canonical ascending slot precedence), and full canonical matrix pass.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::FencingToken;

use crate::acceptance::InstallStageCompositionRefusal;
use crate::declaration::{
    ConfigurableEndpointRole, InstallCheckpointKind, InstallHealthState, InstallOperatingMode,
    InstallOperationKind, InstallStageIdentifier, InstallStageOutputSlot, RedirectConsentDecision,
    ServiceLifecycleAction, build_install_stage_member_declaration,
};
use crate::error::InstallStageDisposition;
use crate::port::{
    InstallStageInvocationEnvelope, InstallStageOutput, InstallStagePortParams,
    InstallStagePortPayload, InstallStagePortPayloadOverrides, MAX_SERVICE_ACTIONS_PER_RUN,
    build_install_stage_port_payload,
};

use super::interface::{InstallStageContractReport, InstallStageContractViolation};
use super::mock::{
    InstallStageCallDepsOverrides, InstallStageProducerContractCaseOverrides,
    InstallStageProducerContractPayloadOverrides, build_install_stage_call_deps,
    build_install_stage_producer_contract_case, build_install_stage_producer_contract_params,
    build_install_stage_producer_contract_payload,
};
use super::run_install_stage_producer_contract;
use super::test_support::{
    ReferenceInstallStagePort, ScriptedPort, block_on_future, build_conforming_output_for_fresh,
    pre_effect_member_error,
};

/// Covers: IC-05@v3, BRANCH-PRODUCER-CONTRACT-EMPTY-CASES
/// Contract: run_install_stage_producer_contract refuses vacuous empty case lists fail-closed with EmptyAcceptedCases.
/// Arrange: valid call deps and a producer payload with an empty cases vector.
/// Act: invoke run_install_stage_producer_contract.
/// Assert: returns Err(InstallStageContractViolation::EmptyAcceptedCases) without invoking the port.
#[test]
fn producer_contract_refuses_empty_cases() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let port = ReferenceInstallStagePort::new();
    let deps = build_install_stage_call_deps(
        &declaration,
        &port,
        InstallStageCallDepsOverrides::default(),
    );
    let params = build_install_stage_producer_contract_params(Default::default());
    let payload = build_install_stage_producer_contract_payload(
        InstallStageProducerContractPayloadOverrides {
            cases: Some(Vec::new()),
        },
    );

    // Act
    let result = block_on_future(run_install_stage_producer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(InstallStageContractViolation::EmptyAcceptedCases)
    );
    assert_eq!(port.invocation_count(), 0_usize);
} // producer_contract_refuses_empty_cases

/// Covers: IC-01@v3, IC-05@v3, BRANCH-PRODUCER-CONTRACT-UNREGISTERED-MEMBER
/// Contract: run_install_stage_producer_contract refuses non-empty suites when params.identifier is absent from deps.members.
/// Arrange: call deps with an empty member map and a non-empty producer payload.
/// Act: invoke run_install_stage_producer_contract.
/// Assert: returns Err(UnregisteredMember { identifier: Coordinator }).
#[test]
fn producer_contract_refuses_unregistered_member() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let port = ReferenceInstallStagePort::new();
    let deps = build_install_stage_call_deps(
        &declaration,
        &port,
        InstallStageCallDepsOverrides {
            members: Some(BTreeMap::new()),
            admit_composition: None,
        },
    );
    let params = build_install_stage_producer_contract_params(Default::default());
    let payload = build_install_stage_producer_contract_payload(
        InstallStageProducerContractPayloadOverrides {
            cases: Some(vec![build_install_stage_producer_contract_case(
                Default::default(),
            )]),
        },
    );

    // Act
    let result = block_on_future(run_install_stage_producer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(InstallStageContractViolation::UnregisteredMember {
            identifier: InstallStageIdentifier::Coordinator,
        })
    );
} // producer_contract_refuses_unregistered_member

/// Covers: IC-05@v3, BRANCH-PRODUCER-CONTRACT-NON-FRESH-ENVELOPE
/// Contract: run_install_stage_producer_contract rejects any producer case carrying ResumeByKey with NonFreshEnvelope naming its case_index.
/// Arrange: one valid Fresh case at index 0 followed by a ResumeByKey case at index 1.
/// Act: invoke run_install_stage_producer_contract.
/// Assert: returns Err(NonFreshEnvelope { case_index: 1 }).
#[test]
fn producer_contract_refuses_non_fresh_envelope() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let port = ReferenceInstallStagePort::new();
    let deps = build_install_stage_call_deps(
        &declaration,
        &port,
        InstallStageCallDepsOverrides::default(),
    );
    let params = build_install_stage_producer_contract_params(Default::default());
    let resume_case =
        build_install_stage_producer_contract_case(InstallStageProducerContractCaseOverrides {
            payload: Some(build_install_stage_port_payload(
                InstallStagePortPayloadOverrides {
                    envelope: Some(InstallStageInvocationEnvelope::ResumeByKey),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let payload = build_install_stage_producer_contract_payload(
        InstallStageProducerContractPayloadOverrides {
            cases: Some(vec![
                build_install_stage_producer_contract_case(Default::default()),
                resume_case,
            ]),
        },
    );

    // Act
    let result = block_on_future(run_install_stage_producer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(InstallStageContractViolation::NonFreshEnvelope {
            case_index: 1_usize
        })
    );
} // producer_contract_refuses_non_fresh_envelope

/// Covers: IC-05@v3, BRANCH-PRODUCER-CONTRACT-UNADMITTED-CASE
/// Contract: run_install_stage_producer_contract rejects unadmitted Fresh fixtures ahead of invocation returning UnadmittedProducerCase with the exact InstallStageCompositionRefusal.
/// Arrange: producer case carrying default port payload whose consent omits PackageManagerRedirect under AcceptedWithBackup.
/// Act: invoke run_install_stage_producer_contract.
/// Assert: returns Err(UnadmittedProducerCase { case_index: 0, refusal: RedirectConsentConflict { .. } }) with zero port invocations.
#[test]
fn producer_contract_refuses_unadmitted_fixture_case() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let port = ReferenceInstallStagePort::new();
    let deps = build_install_stage_call_deps(
        &declaration,
        &port,
        InstallStageCallDepsOverrides::default(),
    );
    let params = build_install_stage_producer_contract_params(Default::default());
    let unadmitted_case =
        build_install_stage_producer_contract_case(InstallStageProducerContractCaseOverrides {
            payload: Some(build_install_stage_port_payload(Default::default())),
            ..Default::default()
        });
    let payload = build_install_stage_producer_contract_payload(
        InstallStageProducerContractPayloadOverrides {
            cases: Some(vec![unadmitted_case]),
        },
    );

    // Act
    let result = block_on_future(run_install_stage_producer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(InstallStageContractViolation::UnadmittedProducerCase {
            case_index: 0_usize,
            refusal: InstallStageCompositionRefusal::RedirectConsentConflict {
                redirect_decision: RedirectConsentDecision::Accepted,
                consent_decision: None,
            },
        })
    );
    assert_eq!(port.invocation_count(), 0_usize);
} // producer_contract_refuses_unadmitted_fixture_case

/// Covers: IC-05@v3, BRANCH-PRODUCER-CONTRACT-INVOCATION-FAILED
/// Contract: run_install_stage_producer_contract reports AcceptedInvocationFailed with disposition and refusal_detail when an admitted producer case fails in call_install_stage.
/// Arrange: ScriptedPort returning PreEffectFailure on an admitted CleanInstall case.
/// Act: invoke run_install_stage_producer_contract.
/// Assert: returns Err(AcceptedInvocationFailed { case_index: 0, operation: CleanInstall, disposition: PreEffectFailure, refusal_detail: None }).
#[test]
fn producer_contract_reports_failed_invocation_on_admitted_case() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let port = ScriptedPort {
        handler: |params, payload| {
            Err(pre_effect_member_error(
                501_u32,
                params.plan_params.operation(),
                payload,
            ))
        },
    };
    let deps = build_install_stage_call_deps(
        &declaration,
        &port,
        InstallStageCallDepsOverrides::default(),
    );
    let params = build_install_stage_producer_contract_params(Default::default());
    let payload = build_install_stage_producer_contract_payload(
        InstallStageProducerContractPayloadOverrides {
            cases: Some(vec![build_install_stage_producer_contract_case(
                Default::default(),
            )]),
        },
    );

    // Act
    let result = block_on_future(run_install_stage_producer_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(InstallStageContractViolation::AcceptedInvocationFailed {
            case_index: 0_usize,
            operation: InstallOperationKind::CleanInstall,
            disposition: InstallStageDisposition::PreEffectFailure,
            refusal_detail: None,
        })
    );
} // producer_contract_reports_failed_invocation_on_admitted_case

/// Covers: IC-05@v3, BRANCH-PRODUCER-CONTRACT-OUTPUT-SLOT-SET-MISMATCH
/// Contract: run_install_stage_producer_contract reports OutputSlotSetMismatch when emitted output slots differ from expected_output_forms.output_slots.
/// Arrange: ScriptedPort that clears health_report on an admitted CleanInstall case.
/// Act: invoke run_install_stage_producer_contract.
/// Assert: returns Err(OutputSlotSetMismatch) naming all six expected slots and the five actual slots omitting HealthReport.
#[test]
fn producer_contract_detects_output_slot_set_mismatch() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let port = ScriptedPort {
        handler: |params, payload| match &payload.envelope {
            InstallStageInvocationEnvelope::Fresh(input) => {
                let mut output =
                    build_conforming_output_for_fresh(params, input, FencingToken::initial());
                output.health_report = None;
                Ok(output)
            }
            InstallStageInvocationEnvelope::ResumeByKey => {
                panic!("expected Fresh payload")
            }
        },
    };
    let deps = build_install_stage_call_deps(
        &declaration,
        &port,
        InstallStageCallDepsOverrides::default(),
    );
    let params = build_install_stage_producer_contract_params(Default::default());
    let payload = build_install_stage_producer_contract_payload(
        InstallStageProducerContractPayloadOverrides {
            cases: Some(vec![build_install_stage_producer_contract_case(
                Default::default(),
            )]),
        },
    );

    // Act
    let result = block_on_future(run_install_stage_producer_contract(&deps, params, payload));

    // Assert
    let expected_slots: BTreeSet<InstallStageOutputSlot> =
        InstallStageOutputSlot::ALL.into_iter().collect();
    let mut actual_slots = expected_slots.clone();
    let _ = actual_slots.remove(&InstallStageOutputSlot::HealthReport);
    assert_eq!(
        result,
        Err(InstallStageContractViolation::OutputSlotSetMismatch {
            case_index: 0_usize,
            expected_slots,
            actual_slots,
        })
    );
} // producer_contract_detects_output_slot_set_mismatch

fn run_single_breach<F>(
    mutate: F,
) -> Result<InstallStageContractReport, InstallStageContractViolation>
where
    F: Fn(&mut InstallStageOutput, InstallStagePortParams) + Send + Sync,
{
    let declaration = build_install_stage_member_declaration(Default::default());
    let port = ScriptedPort {
        handler: move |params, payload: InstallStagePortPayload| match &payload.envelope {
            InstallStageInvocationEnvelope::Fresh(input) => {
                let mut output =
                    build_conforming_output_for_fresh(params, input, FencingToken::initial());
                mutate(&mut output, params);
                Ok(output)
            }
            InstallStageInvocationEnvelope::ResumeByKey => {
                panic!("expected Fresh payload")
            }
        },
    };
    let deps = build_install_stage_call_deps(
        &declaration,
        &port,
        InstallStageCallDepsOverrides::default(),
    );
    let params = build_install_stage_producer_contract_params(Default::default());
    let payload = build_install_stage_producer_contract_payload(
        InstallStageProducerContractPayloadOverrides {
            cases: Some(vec![build_install_stage_producer_contract_case(
                Default::default(),
            )]),
        },
    );
    block_on_future(run_install_stage_producer_contract(&deps, params, payload))
}

/// Covers: SI-01@v3, SI-05@v3, SI-06@v3, SI-07@v3, SI-08@v3, SI-09@v3, SI-10@v3, SI-12@v3, SI-13@v3, SI-15@v3, SI-17@v3, SI-18@v3, SI-20@v3, IC-02@v3, IC-03@v3, IC-05@v3, IC-06@v3, IC-07@v3, IC-08@v3, BRANCH-PRODUCER-CONTRACT-OUTPUT-CONFORMANCE-BREACH
/// Contract: run_install_stage_producer_contract detects conformance breaches on every one of the six output slots and reports the lowest offending InstallStageOutputSlot in canonical ascending order when multiple slots breach simultaneously.
/// Arrange: breach mutators for InstallReceipt (too many service actions and CacheOnly identity anchor leak), StoreMigrationReceipt (IPC not isolated), RedirectBackupReceipt (backup_snapshot_required false), CompositionStatementReceipt (missing required endpoint), HealthReport (non-Ready state and probe timeout exceeded), CheckpointLedgerReceipt (duplicate checkpoint and fencing-token mismatch), plus a dual-slot breach touching both StoreMigrationReceipt and HealthReport.
/// Act: execute run_install_stage_producer_contract for each breach mutator.
/// Assert: each returns Err(OutputSlotConformanceBreach) naming the exact expected lowest offending InstallStageOutputSlot.
#[test]
fn producer_contract_detects_conformance_breaches_across_all_six_output_slots() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let cache_only_leak_port = ScriptedPort {
        handler: |params, payload| match &payload.envelope {
            InstallStageInvocationEnvelope::Fresh(input) => {
                let mut output =
                    build_conforming_output_for_fresh(params, input, FencingToken::initial());
                if params.plan_params.operating_mode() == InstallOperatingMode::CacheOnly {
                    output.install_receipt.identity_anchor_commitment =
                        Some(protocol_products::key_commitment::build_pq_key_commitment(
                            Default::default(),
                        ));
                }
                Ok(output)
            }
            InstallStageInvocationEnvelope::ResumeByKey => panic!("expected Fresh payload"),
        },
    };
    let leak_deps = build_install_stage_call_deps(
        &declaration,
        &cache_only_leak_port,
        InstallStageCallDepsOverrides::default(),
    );

    // Act
    let install_receipt_breach = run_single_breach(|output, _| {
        output.install_receipt.service_actions_applied =
            vec![ServiceLifecycleAction::Start; MAX_SERVICE_ACTIONS_PER_RUN.saturating_add(1)];
    });
    let store_migration_breach = run_single_breach(|output, _| {
        if let Some(receipt) = output.store_migration_receipt.as_mut() {
            receipt.ipc_isolated_from_store_roots = false;
        }
    });
    let redirect_backup_breach = run_single_breach(|output, _| {
        if let Some(receipt) = output.redirect_backup_receipt.as_mut() {
            receipt.backup_snapshot_required = false;
        }
    });
    let composition_breach = run_single_breach(|output, _| {
        if let Some(receipt) = output.composition_statement_receipt.as_mut() {
            let _ = receipt
                .configured_endpoints
                .remove(&ConfigurableEndpointRole::Relay);
        }
    });
    let health_non_ready_breach = run_single_breach(|output, _| {
        if let Some(report) = output.health_report.as_mut() {
            report.form.health_state = InstallHealthState::Degraded;
        }
    });
    let health_timeout_breach = run_single_breach(|output, params| {
        if let Some(report) = output.health_report.as_mut() {
            report.probe_elapsed_millis = params
                .plan_params
                .active_probe_timeout_millis()
                .saturating_add(1_u64);
        }
    });
    let checkpoint_duplicate_breach = run_single_breach(|output, _| {
        output
            .checkpoint_ledger_receipt
            .completed_checkpoints
            .push(InstallCheckpointKind::PlatformDetected);
    });
    let checkpoint_token_breach = run_single_breach(|output, _| {
        output.checkpoint_ledger_receipt.authoritative_fencing_token = FencingToken::initial()
            .advance()
            .expect("initial token advances");
    });
    let multi_slot_breach = run_single_breach(|output, _| {
        if let Some(receipt) = output.store_migration_receipt.as_mut() {
            receipt.ipc_isolated_from_store_roots = false;
        }
        if let Some(report) = output.health_report.as_mut() {
            report.form.health_state = InstallHealthState::Degraded;
        }
    });
    let cache_only_leak_result = block_on_future(run_install_stage_producer_contract(
        &leak_deps,
        build_install_stage_producer_contract_params(Default::default()),
        build_install_stage_producer_contract_payload(Default::default()),
    ));

    // Assert
    assert_eq!(
        install_receipt_breach,
        Err(InstallStageContractViolation::OutputSlotConformanceBreach {
            case_index: 0_usize,
            slot: InstallStageOutputSlot::InstallReceipt,
        })
    );
    assert_eq!(
        store_migration_breach,
        Err(InstallStageContractViolation::OutputSlotConformanceBreach {
            case_index: 0_usize,
            slot: InstallStageOutputSlot::StoreMigrationReceipt,
        })
    );
    assert_eq!(
        redirect_backup_breach,
        Err(InstallStageContractViolation::OutputSlotConformanceBreach {
            case_index: 0_usize,
            slot: InstallStageOutputSlot::RedirectBackupReceipt,
        })
    );
    assert_eq!(
        composition_breach,
        Err(InstallStageContractViolation::OutputSlotConformanceBreach {
            case_index: 0_usize,
            slot: InstallStageOutputSlot::CompositionStatementReceipt,
        })
    );
    assert_eq!(
        health_non_ready_breach,
        Err(InstallStageContractViolation::OutputSlotConformanceBreach {
            case_index: 0_usize,
            slot: InstallStageOutputSlot::HealthReport,
        })
    );
    assert_eq!(
        health_timeout_breach,
        Err(InstallStageContractViolation::OutputSlotConformanceBreach {
            case_index: 0_usize,
            slot: InstallStageOutputSlot::HealthReport,
        })
    );
    assert_eq!(
        checkpoint_duplicate_breach,
        Err(InstallStageContractViolation::OutputSlotConformanceBreach {
            case_index: 0_usize,
            slot: InstallStageOutputSlot::CheckpointLedgerReceipt,
        })
    );
    assert_eq!(
        checkpoint_token_breach,
        Err(InstallStageContractViolation::OutputSlotConformanceBreach {
            case_index: 0_usize,
            slot: InstallStageOutputSlot::CheckpointLedgerReceipt,
        })
    );
    assert_eq!(
        multi_slot_breach,
        Err(InstallStageContractViolation::OutputSlotConformanceBreach {
            case_index: 0_usize,
            slot: InstallStageOutputSlot::StoreMigrationReceipt,
        })
    );
    assert_eq!(
        cache_only_leak_result,
        Err(InstallStageContractViolation::OutputSlotConformanceBreach {
            case_index: 1_usize,
            slot: InstallStageOutputSlot::InstallReceipt,
        })
    );
} // producer_contract_detects_conformance_breaches_across_all_six_output_slots

/// Covers: SI-01@v3, SI-02@v3, SI-03@v3, SI-04@v3, SI-05@v3, SI-06@v3, SI-07@v3, SI-08@v3, SI-09@v3, SI-10@v3, SI-11@v3, SI-12@v3, SI-13@v3, SI-14@v3, SI-15@v3, SI-16@v3, SI-17@v3, SI-18@v3, SI-19@v3, SI-20@v3, IC-01@v3, IC-02@v3, IC-03@v3, IC-04@v3, IC-05@v3, IC-06@v3, IC-07@v3, IC-08@v3, BRANCH-PRODUCER-CONTRACT-PASSED
/// Contract: run_install_stage_producer_contract succeeds across the entire canonical producer matrix covering all seven operations, both entry surfaces, all four control surfaces, and FullNetworked plus CacheOnly.
/// Arrange: ReferenceInstallStagePort and default build_install_stage_producer_contract_payload (8 canonical cases).
/// Act: invoke run_install_stage_producer_contract.
/// Assert: returns Ok(InstallStageContractReport { accepted_cases_verified: 8, refusal_cases_verified: 0 }) and invokes the port once per case.
#[test]
fn producer_contract_passes_full_canonical_matrix() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let port = ReferenceInstallStagePort::new();
    let deps = build_install_stage_call_deps(
        &declaration,
        &port,
        InstallStageCallDepsOverrides::default(),
    );
    let params = build_install_stage_producer_contract_params(Default::default());
    let payload = build_install_stage_producer_contract_payload(Default::default());
    let expected_cases = payload.cases.len();

    // Act
    let result = block_on_future(run_install_stage_producer_contract(&deps, params, payload));

    // Assert
    assert_eq!(expected_cases, 8_usize);
    assert_eq!(
        result,
        Ok(InstallStageContractReport {
            accepted_cases_verified: expected_cases,
            refusal_cases_verified: 0_usize,
        })
    );
    assert_eq!(port.invocation_count(), expected_cases);
} // producer_contract_passes_full_canonical_matrix
