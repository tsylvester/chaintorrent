//! Unit tests for [`super::run_filesystem_consumer_contract`] lower-bound `call_deadline_millis == MIN_FILESYSTEM_CALL_DEADLINE_MILLIS` (`1` ms) admission and fail-closed rejection semantics (`BRANCH-CONSUMER-CONTRACT-ACCEPTED-OR-AT-BOUND-REJECTED@v2`, `BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-CONFORMANT@v2`).

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};

use crate::declaration::{
    AtomicWriteFormDescriptorOverrides, FilesystemDeclaration, FilesystemDeclarationOverrides,
    FilesystemEffectDeclaration, FilesystemHolderScope, FilesystemIdentifier,
    FilesystemInputSlotFormsOverrides, FilesystemOperationKind, FilesystemPathFormDescriptor,
    FilesystemStagePlanParams, FilesystemStagePlanParamsConstructorParams,
    FilesystemStagePlanParamsOverrides, MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
    PrincipalPermissionFormDescriptor, build_atomic_write_form_descriptor,
    build_filesystem_declaration, build_filesystem_input_slot_forms,
    build_filesystem_stage_plan_params,
};
use crate::error::{
    FilesystemCauseKind, FilesystemDisposition, FilesystemError, FilesystemErrorCause,
    FilesystemErrorNewParams, FilesystemErrorOverrides, FilesystemPostCustodyDisposition,
    FilesystemPreCustodyDisposition, FilesystemPreCustodyRefusalDetail, FilesystemRecoveredInputs,
    FilesystemRefusalDetail, FilesystemStageErrorContext, FilesystemTypedFailure,
    SyntheticFilesystemMemberError, SyntheticFilesystemMemberErrorOverrides,
    build_filesystem_error, build_synthetic_filesystem_member_error,
};
use crate::port::{
    FilesystemPortCallFuture, FilesystemPortCallParams, FilesystemPortCallPayload, IFilesystemPort,
    SharedFilesystemPortRef,
};

use super::contract_shared::snapshot_expected_recovery_from_fresh;
use super::interface::StageContextInputs;
use super::pre_dispatch_and_audit::build_stage_error_context;
use super::test::poll_ready;
use super::{
    FilesystemConsumerContractError, FilesystemConsumerContractParamsOverrides,
    FilesystemConsumerContractPayloadOverrides, FilesystemContractCheckKind, MockFilesystemPort,
    MockFilesystemPortOverrides, build_call_filesystem_deps,
    build_filesystem_consumer_contract_params, build_filesystem_consumer_contract_payload,
    build_mock_filesystem_port, run_filesystem_consumer_contract,
};

#[derive(Clone, Copy, Debug)]
enum DeadlineProbeFault {
    PreEffectMemberWithRecovery,
    AmbiguousInFlightMember,
    ValueRefusalMember,
    RefusalDetailLiveLeaseConflict,
    SettledPostEffectMember,
    DropPreEffectRecovery,
}

type FaultProbeCapture = (
    FilesystemStageErrorContext,
    Option<FilesystemRecoveredInputs>,
    Option<FilesystemRecoveredInputs>,
);

struct DeadlineProbePort {
    inner: MockFilesystemPort,
    trigger_deadline_millis: u64,
    skip_hits: usize,
    hits: AtomicUsize,
    fault: DeadlineProbeFault,
    last_fault_probe: Mutex<Option<FaultProbeCapture>>,
}

fn run_deadline_probe(
    decl: &FilesystemDeclaration,
    params: super::FilesystemConsumerContractParams,
    payload: &super::FilesystemConsumerContractPayload,
    trigger_deadline_millis: u64,
    skip_hits: usize,
    fault: DeadlineProbeFault,
) -> (
    super::FilesystemConsumerContractReturn,
    Option<FaultProbeCapture>,
) {
    let port = DeadlineProbePort {
        inner: build_mock_filesystem_port(MockFilesystemPortOverrides {
            declaration: Some(decl.clone()),
            ..Default::default()
        }),
        trigger_deadline_millis,
        skip_hits,
        hits: AtomicUsize::new(0),
        fault,
        last_fault_probe: Mutex::new(None),
    };
    let port_ref: SharedFilesystemPortRef<'_> = &port;
    let deps = build_call_filesystem_deps(decl, port_ref, Default::default());
    let outcome = poll_ready(run_filesystem_consumer_contract(
        &deps,
        params,
        payload.clone(),
    ));
    let captured = port
        .last_fault_probe
        .lock()
        .expect("fault probe capture lock is not poisoned")
        .take();
    (outcome, captured)
}

fn synthetic_deadline_error() -> SyntheticFilesystemMemberError {
    build_synthetic_filesystem_member_error(SyntheticFilesystemMemberErrorOverrides {
        label: Some("synthetic-deadline-expiry".to_owned()),
        code: Some(91),
    })
}

impl IFilesystemPort for DeadlineProbePort {
    fn invoke<'a>(
        &'a self,
        params: FilesystemPortCallParams,
        payload: FilesystemPortCallPayload,
    ) -> FilesystemPortCallFuture<'a> {
        let plan_params = params.plan_params;
        if plan_params.call_deadline_millis() != self.trigger_deadline_millis {
            return self.inner.invoke(params, payload);
        }

        let stage_context = build_stage_error_context(StageContextInputs {
            holder_scope: plan_params.holder_scope(),
            operation_kind: plan_params.operation_kind(),
            target_path: payload.envelope.target_path(),
            idempotency_key: payload.idempotency_key,
            optional_fencing_token: payload.optional_fencing_token,
            optional_member_identifier: Some(self.inner.declaration().identifier()),
        });
        let (recovered_snapshot, rec_for_outer, rec_for_extract) = match &payload.envelope {
            crate::port::FilesystemInvocationEnvelope::Fresh(fresh) => (
                snapshot_expected_recovery_from_fresh(fresh),
                snapshot_expected_recovery_from_fresh(fresh),
                snapshot_expected_recovery_from_fresh(fresh),
            ),
            crate::port::FilesystemInvocationEnvelope::ResumeByKey(_) => (None, None, None),
        };
        let inner_fut = self.inner.invoke(params, payload);
        let fault = self.fault;
        let skip_hits = self.skip_hits;
        Box::pin(async move {
            let inner_out = inner_fut.await?;
            let hit = self.hits.fetch_add(1, Ordering::Relaxed);
            if hit < skip_hits {
                return Ok(inner_out);
            }
            *self
                .last_fault_probe
                .lock()
                .expect("fault probe capture lock is not poisoned") =
                Some((stage_context.clone(), rec_for_outer, rec_for_extract));
            let src = || Box::new(synthetic_deadline_error());
            let failure = match fault {
                DeadlineProbeFault::PreEffectMemberWithRecovery => {
                    FilesystemTypedFailure::PreCustodyMember {
                        disposition: FilesystemPreCustodyDisposition::PreEffectFailure,
                        source: src(),
                        optional_recovered_inputs: recovered_snapshot,
                    }
                }
                DeadlineProbeFault::AmbiguousInFlightMember => {
                    FilesystemTypedFailure::PostCustodyMember {
                        disposition: FilesystemPostCustodyDisposition::AmbiguousInFlight,
                        source: src(),
                    }
                }
                DeadlineProbeFault::ValueRefusalMember => {
                    FilesystemTypedFailure::PreCustodyMember {
                        disposition: FilesystemPreCustodyDisposition::ValueRefusal,
                        source: src(),
                        optional_recovered_inputs: recovered_snapshot,
                    }
                }
                DeadlineProbeFault::RefusalDetailLiveLeaseConflict => {
                    FilesystemTypedFailure::PreCustodyRefusal {
                        disposition: FilesystemPreCustodyDisposition::PreEffectFailure,
                        detail: FilesystemPreCustodyRefusalDetail::LiveLeaseConflict,
                        optional_recovered_inputs: recovered_snapshot,
                    }
                }
                DeadlineProbeFault::SettledPostEffectMember => {
                    FilesystemTypedFailure::PostCustodyMember {
                        disposition: FilesystemPostCustodyDisposition::SettledPostEffect,
                        source: src(),
                    }
                }
                DeadlineProbeFault::DropPreEffectRecovery => {
                    FilesystemTypedFailure::PreCustodyMember {
                        disposition: FilesystemPreCustodyDisposition::PreEffectFailure,
                        source: src(),
                        optional_recovered_inputs: None,
                    }
                }
            };
            Err(FilesystemError::new(FilesystemErrorNewParams {
                stage_context,
                failure,
            }))
        })
    }
}

fn plan_with_deadline(
    plan: FilesystemStagePlanParams,
    call_deadline_millis: u64,
) -> FilesystemStagePlanParams {
    FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
        holder_scope: plan.holder_scope(),
        operation_kind: plan.operation_kind(),
        expected_input_forms: plan.expected_input_forms(),
        effect_declaration: plan.effect_declaration(),
        admits_crash_repetition: plan.admits_crash_repetition(),
        max_io_bytes: plan.max_io_bytes(),
        call_deadline_millis,
    })
    .expect("in-bounds deadline plan constructs cleanly")
}

fn build_su_write_fixture() -> (FilesystemDeclaration, FilesystemStagePlanParams) {
    let su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 16,
    };
    let su_write = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        optional_single_use_input: Some(Some(su_form)),
        max_payload_bytes: Some(256),
        ..Default::default()
    });
    let plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                atomic_write_form: Some(Some(su_write)),
                single_use_input_form: Some(Some(su_form)),
                ..Default::default()
            },
        )),
        max_io_bytes: Some(256),
        call_deadline_millis: Some(5_000),
        ..Default::default()
    });
    let decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        admitted_atomic_write_forms: Some(BTreeSet::from([su_write])),
        admitted_single_use_forms: Some(BTreeSet::from([su_form])),
        max_supported_io_bytes: Some(1_024),
        max_supported_deadline_millis: Some(10_000),
        ..Default::default()
    });
    (decl, plan)
}

fn build_non_write_fixture(read_only: bool) -> (FilesystemDeclaration, FilesystemStagePlanParams) {
    let (op, path_form, perm, effect, admits_crash, dl, max_dl, finality) = if read_only {
        (
            FilesystemOperationKind::ReadCommittedEntry,
            FilesystemPathFormDescriptor::NamedRelativeEntry {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                max_relative_depth: 4,
            },
            PrincipalPermissionFormDescriptor::FileReadWrite,
            Some(FilesystemEffectDeclaration::ReadOnly {
                can_refuse_after_admission: true,
            }),
            Some(false),
            5_000,
            10_000,
            Some(BTreeSet::new()),
        )
    } else {
        (
            FilesystemOperationKind::EnsureScopedDirectory,
            FilesystemPathFormDescriptor::RootDirectory {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                includes_same_volume_staging_dir: true,
            },
            PrincipalPermissionFormDescriptor::DirectoryExclusive,
            None,
            None,
            MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
            MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
            None,
        )
    };
    let plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        operation_kind: Some(op),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(path_form),
                principal_permission_form: Some(perm),
                atomic_write_form: Some(None),
                single_use_input_form: Some(None),
                merkle_root_form: Some(None),
            },
        )),
        effect_declaration: effect,
        admits_crash_repetition: admits_crash,
        max_io_bytes: Some(256),
        call_deadline_millis: Some(dl),
        ..Default::default()
    });
    let decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        admitted_operations: Some(BTreeSet::from([op])),
        admitted_path_forms: Some(BTreeSet::from([path_form])),
        admitted_atomic_write_forms: Some(BTreeSet::new()),
        admitted_finality_declarations: finality,
        max_supported_io_bytes: Some(1_024),
        max_supported_deadline_millis: Some(max_dl),
        ..Default::default()
    });
    (decl, plan)
}

/// Covers: SI-05@v3, PR-04@v3, BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-CONFORMANT@v2
/// Contract: at call_deadline_millis == MIN_FILESYSTEM_CALL_DEADLINE_MILLIS (1 ms), run_filesystem_consumer_contract admits post-admission operational MemberSource deadline expiries returning PreEffectFailure with exact pre-custody FilesystemRecoveredInputs move recovery (on both SingleUseWrapper mutating plans and zero-wrapper read-only plans, including when max_supported_deadline_millis == 1 ms) or AmbiguousInFlightFailure on irreversible mutating operations.
/// Arrange: DeadlineProbePort instances emitting PreEffectMemberWithRecovery (on a SingleUseWrapper write plan, a zero-wrapper ReadCommittedEntry plan, and a 1 ms max_supported_deadline_millis declaration) and AmbiguousInFlightMember (on an irreversible AtomicTempThenRenameWrite plan) at call_deadline_millis == 1 ms.
/// Act: execute run_filesystem_consumer_contract across all four conformant 1 ms operational deadline-expiry configurations.
/// Assert: each deadline fault probe fires, and every invocation resolves to Ok(FilesystemConsumerContractSuccessReturn) with positive verified_accepted_cases and verified_boundary_cases.
#[test]
fn consumer_contract_admits_operational_member_deadline_expiry_at_min_deadline() {
    // Arrange
    let (su_decl, su_plan) = build_su_write_fixture();
    let (read_decl, read_plan) = build_non_write_fixture(true);
    let (min_cap_decl, min_cap_plan) = build_non_write_fixture(false);
    let params =
        build_filesystem_consumer_contract_params(FilesystemConsumerContractParamsOverrides {
            sample_case_count: Some(1),
            ..Default::default()
        });
    let su_payload =
        build_filesystem_consumer_contract_payload(FilesystemConsumerContractPayloadOverrides {
            admitted_stage_plans: Some(vec![su_plan]),
        });
    let read_payload =
        build_filesystem_consumer_contract_payload(FilesystemConsumerContractPayloadOverrides {
            admitted_stage_plans: Some(vec![read_plan]),
        });
    let min_cap_payload =
        build_filesystem_consumer_contract_payload(FilesystemConsumerContractPayloadOverrides {
            admitted_stage_plans: Some(vec![min_cap_plan]),
        });
    let admitted_cases = [
        (
            "pre_effect_with_su_recovery",
            su_decl.clone(),
            su_payload.clone(),
            0_usize,
            DeadlineProbeFault::PreEffectMemberWithRecovery,
        ),
        (
            "ambiguous_on_mutating",
            su_decl,
            su_payload,
            0_usize,
            DeadlineProbeFault::AmbiguousInFlightMember,
        ),
        (
            "pre_effect_read_only",
            read_decl,
            read_payload,
            0_usize,
            DeadlineProbeFault::PreEffectMemberWithRecovery,
        ),
        (
            "min_cap_declaration",
            min_cap_decl,
            min_cap_payload,
            6_usize,
            DeadlineProbeFault::PreEffectMemberWithRecovery,
        ),
    ];

    // Act
    let summaries: Vec<_> = admitted_cases
        .into_iter()
        .map(|(case_name, decl, payload, skip_hits, fault)| {
            let (outcome, captured) = run_deadline_probe(
                &decl,
                params,
                &payload,
                MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
                skip_hits,
                fault,
            );
            (case_name, outcome, captured)
        })
        .collect();

    // Assert
    for (case_name, outcome, captured) in summaries {
        assert!(
            captured.is_some(),
            "case {case_name}: deadline fault probe must have fired"
        );
        let summary =
            outcome.expect("conformant 1 ms operational deadline expiry must be admitted");
        assert!(summary.verified_accepted_cases > 0, "case {case_name}");
        assert!(summary.verified_boundary_cases > 0, "case {case_name}");
    }
} // consumer_contract_admits_operational_member_deadline_expiry_at_min_deadline

/// Covers: SI-05@v3, PR-04@v3, BRANCH-CONSUMER-CONTRACT-ACCEPTED-OR-AT-BOUND-REJECTED@v2
/// Contract: at call_deadline_millis == MIN_FILESYSTEM_CALL_DEADLINE_MILLIS (1 ms), run_filesystem_consumer_contract fails closed on ValueRefusal, RefusalDetail, SettledPostEffectFailure, read-only AmbiguousInFlightFailure, dropped pre-custody recovery (on both call_filesystem and direct IFilesystemPort::invoke), and operational PreEffectFailure on upper deadlines strictly greater than 1 ms.
/// Arrange: DeadlineProbePort instances triggering ValueRefusalMember, RefusalDetailLiveLeaseConflict, SettledPostEffectMember, read-only AmbiguousInFlightMember, DropPreEffectRecovery (on call_filesystem and on direct IFilesystemPort::invoke via skip_hits == 1), and PreEffectMemberWithRecovery at upper deadline 10_000 ms.
/// Act: execute run_filesystem_consumer_contract across all seven fail-closed deadline probe cases.
/// Assert: dropped-recovery cases return MissingSingleUseRecovery on the 1 ms probe plan, and every other case returns AcceptedInputRejected on the exact deadline probe plan with matching whole expected FilesystemError, verified stage_context fields, expected cause_kind and disposition, reference-downcast SyntheticFilesystemMemberError or LiveLeaseConflict refusal_detail, and extracted pre-custody FilesystemRecoveredInputs (or None on post-custody cases).
#[test]
fn consumer_contract_fails_closed_on_invalid_min_deadline_failures_and_upper_deadline_expiry() {
    // Arrange
    let (su_decl, su_plan) = build_su_write_fixture();
    let (read_decl, read_plan) = build_non_write_fixture(true);
    let min_su_plan = plan_with_deadline(su_plan, MIN_FILESYSTEM_CALL_DEADLINE_MILLIS);
    let max_su_plan = plan_with_deadline(su_plan, 10_000);
    let min_read_plan = plan_with_deadline(read_plan, MIN_FILESYSTEM_CALL_DEADLINE_MILLIS);
    let params =
        build_filesystem_consumer_contract_params(FilesystemConsumerContractParamsOverrides {
            sample_case_count: Some(1),
            ..Default::default()
        });
    let su_payload =
        build_filesystem_consumer_contract_payload(FilesystemConsumerContractPayloadOverrides {
            admitted_stage_plans: Some(vec![su_plan]),
        });
    let read_payload =
        build_filesystem_consumer_contract_payload(FilesystemConsumerContractPayloadOverrides {
            admitted_stage_plans: Some(vec![read_plan]),
        });
    let expected_synthetic = synthetic_deadline_error();

    let rejected_cases = [
        (
            "value_refusal_at_1ms",
            &su_decl,
            &su_payload,
            MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
            DeadlineProbeFault::ValueRefusalMember,
            min_su_plan,
            FilesystemDisposition::ValueRefusal,
            FilesystemCauseKind::MemberSource,
        ),
        (
            "refusal_detail_at_1ms",
            &su_decl,
            &su_payload,
            MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
            DeadlineProbeFault::RefusalDetailLiveLeaseConflict,
            min_su_plan,
            FilesystemDisposition::PreEffectFailure,
            FilesystemCauseKind::RefusalDetail,
        ),
        (
            "settled_post_effect_at_1ms",
            &su_decl,
            &su_payload,
            MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
            DeadlineProbeFault::SettledPostEffectMember,
            min_su_plan,
            FilesystemDisposition::SettledPostEffectFailure,
            FilesystemCauseKind::MemberSource,
        ),
        (
            "read_only_ambiguous_at_1ms",
            &read_decl,
            &read_payload,
            MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
            DeadlineProbeFault::AmbiguousInFlightMember,
            min_read_plan,
            FilesystemDisposition::AmbiguousInFlightFailure,
            FilesystemCauseKind::MemberSource,
        ),
        (
            "upper_deadline_pre_effect_rejected",
            &su_decl,
            &su_payload,
            10_000_u64,
            DeadlineProbeFault::PreEffectMemberWithRecovery,
            max_su_plan,
            FilesystemDisposition::PreEffectFailure,
            FilesystemCauseKind::MemberSource,
        ),
    ];

    let drop_skip_hits = [0_usize, 1_usize];

    // Act
    let mut drop_outcomes = Vec::with_capacity(drop_skip_hits.len());
    for skip_hits in drop_skip_hits {
        drop_outcomes.push(
            run_deadline_probe(
                &su_decl,
                params,
                &su_payload,
                MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
                skip_hits,
                DeadlineProbeFault::DropPreEffectRecovery,
            )
            .0,
        );
    }
    let rejected_outcomes: Vec<_> = rejected_cases
        .into_iter()
        .map(
            |(name, decl, payload, trigger_dl, fault, expected_plan, disp, cause_kind)| {
                let (outcome, captured) =
                    run_deadline_probe(decl, params, payload, trigger_dl, 0, fault);
                (name, outcome, captured, expected_plan, disp, cause_kind)
            },
        )
        .collect();

    // Assert
    for drop_res in drop_outcomes {
        assert_eq!(
            drop_res,
            Err(FilesystemConsumerContractError::MissingSingleUseRecovery {
                check_kind: FilesystemContractCheckKind::SingleUseInputMoveRecovery,
                plan_params: min_su_plan,
            })
        );
    }

    for (case_name, outcome, captured, expected_plan, expected_disp, expected_cause_kind) in
        rejected_outcomes
    {
        let (expected_ctx, rec_outer, rec_extract) =
            captured.expect("deadline fault probe must have fired");
        assert_eq!(expected_ctx.holder_scope(), expected_plan.holder_scope());
        assert_eq!(
            expected_ctx.operation_kind(),
            expected_plan.operation_kind()
        );
        assert_eq!(
            expected_ctx.optional_member_identifier(),
            Some(FilesystemIdentifier::Os)
        );
        assert!(expected_ctx.optional_idempotency_key().is_some());
        assert_eq!(
            expected_ctx.optional_fencing_token().is_some(),
            expected_plan.operation_kind().is_irreversible_mutation()
        );
        let err = outcome.expect_err("invalid deadline failure must fail closed");
        assert!(
            matches!(
                err,
                FilesystemConsumerContractError::AcceptedInputRejected { .. }
            ),
            "case {case_name}: expected AcceptedInputRejected, got {err:?}",
        );
        if let FilesystemConsumerContractError::AcceptedInputRejected {
            check_kind,
            plan_params,
            error,
        } = err
        {
            let expect_synthetic = expected_cause_kind == FilesystemCauseKind::MemberSource;
            let expected_cause = if expect_synthetic {
                FilesystemErrorCause::MemberSource(Box::new(expected_synthetic.clone()))
            } else {
                FilesystemErrorCause::RefusalDetail(FilesystemRefusalDetail::LiveLeaseConflict)
            };
            let expected_rec_for_outer = expected_disp
                .admits_pre_custody_recovery()
                .then_some(rec_outer)
                .flatten();
            let expected_outer = build_filesystem_error(FilesystemErrorOverrides {
                disposition: Some(expected_disp),
                stage_context: Some(expected_ctx),
                cause: Some(expected_cause),
                optional_recovered_inputs: Some(expected_rec_for_outer),
            });
            assert_eq!(
                check_kind,
                FilesystemContractCheckKind::AtDeclaredBoundAcceptance,
                "case {case_name}"
            );
            assert_eq!(plan_params, expected_plan, "case {case_name}");
            assert_eq!(error.disposition(), expected_disp, "case {case_name}");
            assert_eq!(error.cause_kind(), expected_cause_kind, "case {case_name}");
            assert_eq!(*error, expected_outer, "case {case_name}");
            if expect_synthetic {
                assert_eq!(
                    error.downcast_member_source_ref::<SyntheticFilesystemMemberError>(),
                    Some(&expected_synthetic),
                    "case {case_name}",
                );
            } else {
                assert_eq!(
                    error.refusal_detail(),
                    Some(&FilesystemRefusalDetail::LiveLeaseConflict),
                    "case {case_name}",
                );
            }
            let actual_recovered = error.into_recovered_inputs();
            if expected_disp.admits_pre_custody_recovery() {
                assert!(actual_recovered.is_some(), "case {case_name}");
                assert_eq!(actual_recovered, rec_extract, "case {case_name}");
            } else {
                assert!(actual_recovered.is_none(), "case {case_name}");
            }
        }
    }
} // consumer_contract_fails_closed_on_invalid_min_deadline_failures_and_upper_deadline_expiry
