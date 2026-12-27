//! Unit tests for `RqbitTransportDeclaration::narrow_for_holder_settings`,
//! `admits_stage_plan_params`, and `arb_rqbit_transport_declaration` in [`super`].

use std::cell::Cell;
use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use proptest::test_runner::{Config, TestRunner};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};
use transport_port::declaration::{
    AdmittedTransportHolderScopeParams, AdmittedTransportStagePlanParams,
    TransportDialingOperationKind, TransportHolderOperationScope, TransportHolderScope,
    TransportObjectKind, TransportObjectTargetForm, TransportOperationKind,
    TransportPeerDialPolicy, TransportStageOperationPlan, TransportStagePlanParams,
};

use crate::settings::{RqbitTransportSettingsOverrides, build_rqbit_transport_settings};

use super::{
    DeclareRqbitTransportDeps, DeclareRqbitTransportParams, DeclareRqbitTransportPayload,
    RqbitDeclarationBoundField, RqbitTransportDeclaration,
    RqbitTransportDeclarationConstructorParamsOverrides, RqbitTransportDeclarationError,
    RqbitTransportDeclarationScopeKind, arb_rqbit_transport_declaration,
    build_rqbit_transport_declaration_constructor_params, declare_rqbit_transport,
};

fn translation_only_scope(object_kind: TransportObjectKind) -> TransportHolderScope {
    TransportHolderScope::from_admitted(AdmittedTransportHolderScopeParams {
        operation_scope: TransportHolderOperationScope::TranslationOnly,
        first_object_kind: object_kind,
        additional_object_kinds: BTreeSet::new(),
        first_locator_kind: SwarmLocatorKind::BitTorrentV1,
        additional_locator_kinds: BTreeSet::new(),
    })
}

fn sample_target_form(object_kind: TransportObjectKind) -> TransportObjectTargetForm {
    TransportObjectTargetForm {
        object_kind,
        commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        merkle_codec_kind: MerkleCodecKind::FieldFrame,
        geometry_form: PieceGeometryForm::FieldFrame {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::SixtyFour,
        },
    }
}

/// Covers: SW-01@v3, SW-06@v2, BRANCH-DECL-NARROW-VALID, BRANCH-DECL-NARROW-WIDENING-REFUSED
/// Contract: narrow_for_holder_settings permits monotonic narrowing into HolderScoped and refuses any holder_scope or operational-limit widening.
/// Arrange: StaticFullCapability parent narrowed to an intermediate HolderScoped declaration, a narrower child settings, and six widening settings fixtures.
/// Act: invoke narrow_for_holder_settings for valid narrowing and each widening fixture.
/// Assert: valid narrowing returns Ok(HolderScoped) preserving member_declaration/inner_hashing_selection, and each widening returns HolderScopeWidening or OperationalLimitWidening.
#[test]
fn narrow_for_holder_settings_enforces_monotonic_narrowing() {
    // Arrange
    let static_decl = declare_rqbit_transport(
        &DeclareRqbitTransportDeps {},
        DeclareRqbitTransportParams {},
        DeclareRqbitTransportPayload::StaticFullCapability,
    );
    let mid_settings = build_rqbit_transport_settings(RqbitTransportSettingsOverrides {
        holder_scope: Some(translation_only_scope(
            TransportObjectKind::DeploymentCiphertext,
        )),
        max_peer_connections_per_object: Some(16),
        max_total_peer_connections: Some(64),
        call_deadline_millis: Some(20_000),
        retry_backoff_ceiling_millis: Some(5_000),
        max_retry_attempts: Some(4),
        ..RqbitTransportSettingsOverrides::default()
    });
    let mid_decl = static_decl
        .narrow_for_holder_settings(&mid_settings)
        .expect("narrowing from static ceiling must succeed");

    let narrow_settings = build_rqbit_transport_settings(RqbitTransportSettingsOverrides {
        holder_scope: Some(translation_only_scope(
            TransportObjectKind::DeploymentCiphertext,
        )),
        max_peer_connections_per_object: Some(8),
        max_total_peer_connections: Some(32),
        call_deadline_millis: Some(10_000),
        retry_backoff_ceiling_millis: Some(2_000),
        max_retry_attempts: Some(2),
        ..RqbitTransportSettingsOverrides::default()
    });
    let wide_scope = build_rqbit_transport_settings(RqbitTransportSettingsOverrides {
        holder_scope: Some(translation_only_scope(TransportObjectKind::HeaderSidecar)),
        max_peer_connections_per_object: Some(8),
        max_total_peer_connections: Some(32),
        call_deadline_millis: Some(10_000),
        retry_backoff_ceiling_millis: Some(2_000),
        max_retry_attempts: Some(2),
        ..RqbitTransportSettingsOverrides::default()
    });
    let wide_per_obj = build_rqbit_transport_settings(RqbitTransportSettingsOverrides {
        holder_scope: Some(translation_only_scope(
            TransportObjectKind::DeploymentCiphertext,
        )),
        max_peer_connections_per_object: Some(32),
        max_total_peer_connections: Some(64),
        call_deadline_millis: Some(20_000),
        retry_backoff_ceiling_millis: Some(5_000),
        max_retry_attempts: Some(4),
        ..RqbitTransportSettingsOverrides::default()
    });
    let wide_total = build_rqbit_transport_settings(RqbitTransportSettingsOverrides {
        holder_scope: Some(translation_only_scope(
            TransportObjectKind::DeploymentCiphertext,
        )),
        max_peer_connections_per_object: Some(16),
        max_total_peer_connections: Some(128),
        call_deadline_millis: Some(20_000),
        retry_backoff_ceiling_millis: Some(5_000),
        max_retry_attempts: Some(4),
        ..RqbitTransportSettingsOverrides::default()
    });
    let wide_deadline = build_rqbit_transport_settings(RqbitTransportSettingsOverrides {
        holder_scope: Some(translation_only_scope(
            TransportObjectKind::DeploymentCiphertext,
        )),
        max_peer_connections_per_object: Some(16),
        max_total_peer_connections: Some(64),
        call_deadline_millis: Some(30_000),
        retry_backoff_ceiling_millis: Some(5_000),
        max_retry_attempts: Some(4),
        ..RqbitTransportSettingsOverrides::default()
    });
    let wide_backoff = build_rqbit_transport_settings(RqbitTransportSettingsOverrides {
        holder_scope: Some(translation_only_scope(
            TransportObjectKind::DeploymentCiphertext,
        )),
        max_peer_connections_per_object: Some(16),
        max_total_peer_connections: Some(64),
        call_deadline_millis: Some(20_000),
        retry_backoff_ceiling_millis: Some(10_000),
        max_retry_attempts: Some(4),
        ..RqbitTransportSettingsOverrides::default()
    });
    let wide_retries = build_rqbit_transport_settings(RqbitTransportSettingsOverrides {
        holder_scope: Some(translation_only_scope(
            TransportObjectKind::DeploymentCiphertext,
        )),
        max_peer_connections_per_object: Some(16),
        max_total_peer_connections: Some(64),
        call_deadline_millis: Some(20_000),
        retry_backoff_ceiling_millis: Some(5_000),
        max_retry_attempts: Some(8),
        ..RqbitTransportSettingsOverrides::default()
    });

    // Act
    let ok_narrow = mid_decl.narrow_for_holder_settings(&narrow_settings);
    let err_scope = mid_decl.narrow_for_holder_settings(&wide_scope);
    let err_per_obj = mid_decl.narrow_for_holder_settings(&wide_per_obj);
    let err_total = mid_decl.narrow_for_holder_settings(&wide_total);
    let err_deadline = mid_decl.narrow_for_holder_settings(&wide_deadline);
    let err_backoff = mid_decl.narrow_for_holder_settings(&wide_backoff);
    let err_retries = mid_decl.narrow_for_holder_settings(&wide_retries);

    // Assert
    let narrowed = ok_narrow.expect("valid narrowing must succeed");
    assert_eq!(
        narrowed.scope_kind(),
        RqbitTransportDeclarationScopeKind::HolderScoped
    );
    assert_eq!(
        narrowed.member_declaration(),
        static_decl.member_declaration()
    );
    assert_eq!(
        narrowed.inner_hashing_selection(),
        static_decl.inner_hashing_selection()
    );
    assert_eq!(narrowed.max_peer_connections_per_object(), 8);
    assert_eq!(narrowed.max_total_peer_connections(), 32);
    assert_eq!(narrowed.call_deadline_millis(), 10_000);
    assert_eq!(narrowed.retry_backoff_ceiling_millis(), 2_000);
    assert_eq!(narrowed.max_retry_attempts(), 2);

    assert_eq!(
        err_scope,
        Err(RqbitTransportDeclarationError::HolderScopeWidening)
    );
    assert_eq!(
        err_per_obj,
        Err(RqbitTransportDeclarationError::OperationalLimitWidening {
            field: RqbitDeclarationBoundField::PerObjectPeerLimit,
            parent_limit: 16,
            requested_limit: 32,
        })
    );
    assert_eq!(
        err_total,
        Err(RqbitTransportDeclarationError::OperationalLimitWidening {
            field: RqbitDeclarationBoundField::TotalPeerLimit,
            parent_limit: 64,
            requested_limit: 128,
        })
    );
    assert_eq!(
        err_deadline,
        Err(RqbitTransportDeclarationError::OperationalLimitWidening {
            field: RqbitDeclarationBoundField::CallDeadline,
            parent_limit: 20_000,
            requested_limit: 30_000,
        })
    );
    assert_eq!(
        err_backoff,
        Err(RqbitTransportDeclarationError::OperationalLimitWidening {
            field: RqbitDeclarationBoundField::RetryBackoffCeiling,
            parent_limit: 5_000,
            requested_limit: 10_000,
        })
    );
    assert_eq!(
        err_retries,
        Err(RqbitTransportDeclarationError::OperationalLimitWidening {
            field: RqbitDeclarationBoundField::RetryAttempts,
            parent_limit: 4,
            requested_limit: 8,
        })
    );
}

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-DECL-PLAN-SCOPE-OR-LOCATOR-REFUSED, BRANCH-DECL-PLAN-HOLDER-SCOPE-REFUSED, BRANCH-DECL-PLAN-ADMITTED
/// Contract: admits_stage_plan_params refuses saga scopes, refuses MerkleStreamNative plans, refuses plans outside holder_scope, and admits StageExecution and InnerFamilyCall plans inside holder_scope.
/// Arrange: TranslationOnly HolderScoped declaration for DeploymentCiphertext, BitTorrentV1 translate plan, MerkleStreamNative plan, and dialing AcquireVerifiedPieces plan.
/// Act: invoke admits_stage_plan_params across all five IdempotencyScopeKind variants and plan fixtures.
/// Assert: SagaRun/SagaCompensation/SagaFinalizer return ExecutionScopeDisallowed, MerkleStreamNative returns PlanLocatorUnsupported, dialing plan returns PlanScopeRefused, and valid StageExecution/InnerFamilyCall plans return Ok(()).
#[test]
fn admits_stage_plan_params_enforces_execution_scope_locator_and_holder_scope() {
    // Arrange
    let settings = build_rqbit_transport_settings(RqbitTransportSettingsOverrides {
        holder_scope: Some(translation_only_scope(
            TransportObjectKind::DeploymentCiphertext,
        )),
        ..RqbitTransportSettingsOverrides::default()
    });
    let decl = declare_rqbit_transport(
        &DeclareRqbitTransportDeps {},
        DeclareRqbitTransportParams {},
        DeclareRqbitTransportPayload::HolderScoped(settings),
    );
    let valid_translate_plan =
        TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
            operation_plan: TransportStageOperationPlan::TranslateRootToLocator,
            target_form: sample_target_form(TransportObjectKind::DeploymentCiphertext),
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
        });
    let native_plan =
        TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
            operation_plan: TransportStageOperationPlan::TranslateRootToLocator,
            target_form: sample_target_form(TransportObjectKind::DeploymentCiphertext),
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
        });
    let dialing_plan =
        TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
            operation_plan: TransportStageOperationPlan::Dialing {
                operation_kind: TransportDialingOperationKind::AcquireVerifiedPieces,
                peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
            },
            target_form: sample_target_form(TransportObjectKind::HeaderSidecar),
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::EvmAbi,
        });

    // Act
    let ok_stage =
        decl.admits_stage_plan_params(&valid_translate_plan, IdempotencyScopeKind::StageExecution);
    let ok_inner =
        decl.admits_stage_plan_params(&valid_translate_plan, IdempotencyScopeKind::InnerFamilyCall);
    let err_saga_run =
        decl.admits_stage_plan_params(&valid_translate_plan, IdempotencyScopeKind::SagaRun);
    let err_saga_comp = decl.admits_stage_plan_params(
        &valid_translate_plan,
        IdempotencyScopeKind::SagaCompensation,
    );
    let err_saga_fin =
        decl.admits_stage_plan_params(&valid_translate_plan, IdempotencyScopeKind::SagaFinalizer);
    let err_native =
        decl.admits_stage_plan_params(&native_plan, IdempotencyScopeKind::StageExecution);
    let err_scope =
        decl.admits_stage_plan_params(&dialing_plan, IdempotencyScopeKind::InnerFamilyCall);

    // Assert
    assert_eq!(ok_stage, Ok(()));
    assert_eq!(ok_inner, Ok(()));
    assert_eq!(
        err_saga_run,
        Err(RqbitTransportDeclarationError::ExecutionScopeDisallowed {
            execution_scope: IdempotencyScopeKind::SagaRun,
        })
    );
    assert_eq!(
        err_saga_comp,
        Err(RqbitTransportDeclarationError::ExecutionScopeDisallowed {
            execution_scope: IdempotencyScopeKind::SagaCompensation,
        })
    );
    assert_eq!(
        err_saga_fin,
        Err(RqbitTransportDeclarationError::ExecutionScopeDisallowed {
            execution_scope: IdempotencyScopeKind::SagaFinalizer,
        })
    );
    assert_eq!(
        err_native,
        Err(RqbitTransportDeclarationError::PlanLocatorUnsupported {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
        })
    );
    assert_eq!(
        err_scope,
        Err(RqbitTransportDeclarationError::PlanScopeRefused {
            operation_kind: TransportOperationKind::AcquireVerifiedPieces,
            object_kind: TransportObjectKind::HeaderSidecar,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            peer_dial_policy: Some(CandidatePeerPolicy::GlobalUnicastAdmitted),
        })
    );
}

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-DECL-TRY-NEW-VALID, BRANCH-DECLARE-STATIC-FULL-CAPABILITY, BRANCH-DECLARE-HOLDER-SCOPED
/// Contract: arb_rqbit_transport_declaration deterministically generates both StaticFullCapability and HolderScoped declarations that strictly satisfy BitTorrentV1-only and try_new invariants.
/// Arrange: deterministic TestRunner over arb_rqbit_transport_declaration with 64 cases.
/// Act: sample declarations and re-validate each through RqbitTransportDeclaration::try_new.
/// Assert: every generated declaration round-trips try_new identically and covers both scope kinds.
#[test]
fn arb_rqbit_transport_declaration_generates_valid_static_and_holder_declarations() {
    // Arrange
    let mut runner = TestRunner::deterministic();
    let config = Config {
        cases: 64,
        ..Config::default()
    };
    runner = TestRunner::new_with_rng(config, runner.rng().clone());
    let strategy = arb_rqbit_transport_declaration();
    let saw_static = Cell::new(false);
    let saw_holder = Cell::new(false);

    // Act
    let run_result = runner.run(&strategy, |decl| {
        match decl.scope_kind() {
            RqbitTransportDeclarationScopeKind::StaticFullCapability => saw_static.set(true),
            RqbitTransportDeclarationScopeKind::HolderScoped => saw_holder.set(true),
        }
        let revalidated = RqbitTransportDeclaration::try_new(
            build_rqbit_transport_declaration_constructor_params(
                RqbitTransportDeclarationConstructorParamsOverrides {
                    scope_kind: Some(decl.scope_kind()),
                    member_declaration: Some(decl.member_declaration().clone()),
                    holder_scope: Some(decl.holder_scope().clone()),
                    max_peer_connections_per_object: Some(decl.max_peer_connections_per_object()),
                    max_total_peer_connections: Some(decl.max_total_peer_connections()),
                    call_deadline_millis: Some(decl.call_deadline_millis()),
                    retry_backoff_ceiling_millis: Some(decl.retry_backoff_ceiling_millis()),
                    max_retry_attempts: Some(decl.max_retry_attempts()),
                },
            ),
        );
        assert_eq!(revalidated, Ok(decl));
        Ok(())
    });

    // Assert
    assert_eq!(run_result, Ok(()));
    assert!(saw_static.get());
    assert!(saw_holder.get());
}
