//! Unit tests proving [`RedbIdempotencyStoreDeclaration`] construction, [`super::declare_redb_idempotency_store`], and `proptest` invariants for [`super`].

#![allow(clippy::expect_used)]

use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreDeclarationOverrides,
    IdempotencyStoreIdentifier, IdempotencyStorePlanParamsOverrides, LeaseDurationBoundsOverrides,
    RetentionAndLeasePolicyOverrides, build_idempotency_store_declaration,
    build_idempotency_store_plan_params, build_lease_duration_bounds,
    build_retention_and_lease_policy,
};
use proptest::test_runner::{Config, FileFailurePersistence, TestRunner};

use crate::settings::{
    MAX_CALL_DEADLINE_MILLIS, MIN_CALL_DEADLINE_MILLIS, RedbIdempotencyStoreSettingsOverrides,
    build_redb_idempotency_store_settings,
};

use super::declare_redb_idempotency_store;
use super::interface::{
    DeclareRedbIdempotencyStoreFn, DeclareRedbIdempotencyStorePayload, REDB_MAX_FINGERPRINT_SLOTS,
    RedbCrashRepetitionBehavior, RedbDeclarationError, RedbDeclarationScopeKind, RedbFinalityMode,
    RedbIdempotencyStoreDeclaration, RedbInnerFamilySelections,
};
use super::mock::{
    RedbIdempotencyStoreDeclarationConstructorParamsOverrides,
    build_declare_redb_idempotency_store_deps, build_declare_redb_idempotency_store_params,
    build_redb_idempotency_store_declaration_constructor_params,
    build_redb_scoped_inner_selections_params, mock_declare_redb_idempotency_store,
};
use super::mock_proptest::arb_redb_idempotency_store_declaration;

/// Covers: XA-03@v2, CR-07@v3, BRANCH-DECLARATION-TRY-NEW-VALID-AND-ACCESSORS, BRANCH-DECLARE-STATIC-FULL-CAPABILITY, BRANCH-DECLARE-HOLDER-SCOPED
/// Contract: RedbIdempotencyStoreDeclaration::try_new and declare_redb_idempotency_store construct validated StaticFullCapability and HolderScoped declarations exposing every stored field and invariant accessor.
/// Arrange: fieldless deps/params, StaticFullCapability payload, HolderScoped settings payload, and matching try_new params.
/// Act: call declare_redb_idempotency_store on both payloads, call RedbIdempotencyStoreDeclaration::try_new, verify DeclareRedbIdempotencyStoreFn coercion and mock_declare_redb_idempotency_store, and inspect every accessor.
/// Assert: static and holder declarations match try_new and expose Redb identity, mandatory at-rest encryption, irreversible Resumable fencing-token finality, zero post-effect refusals, and aligned deadlines.
#[test]
fn declaration_try_new_and_declare_function_produce_validated_static_and_holder_declarations() {
    // Arrange
    let deps = build_declare_redb_idempotency_store_deps(Default::default());
    let params = build_declare_redb_idempotency_store_params(Default::default());
    let settings = build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
        call_deadline_millis: Some(7_500),
        max_scan_batch_records: Some(64),
        ..Default::default()
    });
    let prod_fn: DeclareRedbIdempotencyStoreFn = declare_redb_idempotency_store;
    let mock_fn: DeclareRedbIdempotencyStoreFn = mock_declare_redb_idempotency_store;

    // Act
    let static_decl = prod_fn(
        &deps,
        params,
        DeclareRedbIdempotencyStorePayload::StaticFullCapability,
    )
    .expect("StaticFullCapability declaration succeeds");
    let holder_decl = prod_fn(
        &deps,
        params,
        DeclareRedbIdempotencyStorePayload::HolderScoped(settings.clone()),
    )
    .expect("HolderScoped declaration succeeds");
    let via_try_new = RedbIdempotencyStoreDeclaration::try_new(
        build_redb_idempotency_store_declaration_constructor_params(Default::default()),
    )
    .expect("static try_new succeeds");
    let via_mock = mock_fn(
        &deps,
        params,
        DeclareRedbIdempotencyStorePayload::HolderScoped(settings.clone()),
    )
    .expect("mock_declare_redb_idempotency_store succeeds");

    // Assert
    assert_eq!(static_decl, via_try_new);
    assert_eq!(via_mock, static_decl);
    assert_eq!(
        static_decl.scope_kind(),
        RedbDeclarationScopeKind::StaticFullCapability
    );
    assert_eq!(
        static_decl.member_identifier(),
        IdempotencyStoreIdentifier::Redb
    );
    assert!(static_decl.holder_plan_params().is_none());
    assert_eq!(static_decl.call_deadline_millis(), MAX_CALL_DEADLINE_MILLIS);
    assert_eq!(
        static_decl
            .inner_selections()
            .filesystem()
            .call_deadline_ceiling_millis(),
        MAX_CALL_DEADLINE_MILLIS
    );
    assert!(static_decl.performs_irreversible_side_effect());
    assert_eq!(static_decl.finality_mode(), RedbFinalityMode::Resumable);
    assert_eq!(
        static_decl.crash_repetition_behavior(),
        RedbCrashRepetitionBehavior::FencingTokenLeaseAndKeyReplay
    );
    assert!(static_decl.can_raise_post_admission_failure());
    assert!(!static_decl.can_refuse_after_irreversible_effect());
    assert!(static_decl.enforces_at_rest_secret_encryption());

    assert_eq!(
        holder_decl.scope_kind(),
        RedbDeclarationScopeKind::HolderScoped
    );
    assert_eq!(
        holder_decl.holder_plan_params(),
        Some(settings.plan_params())
    );
    assert_eq!(holder_decl.call_deadline_millis(), 7_500);
    assert_eq!(
        holder_decl
            .inner_selections()
            .filesystem()
            .call_deadline_ceiling_millis(),
        7_500
    );
    assert_eq!(
        holder_decl.member_declaration().max_scan_batch_records(),
        64
    );
    assert!(holder_decl.enforces_at_rest_secret_encryption());
} // declaration_try_new_and_declare_function_produce_validated_static_and_holder_declarations

/// Covers: XA-03@v2, CR-07@v3, BRANCH-DECLARATION-TRY-NEW-MEMBER-OR-FLAGS-INVALID, BRANCH-DECLARATION-TRY-NEW-DEADLINE-OR-SCOPE-INVALID
/// Contract: RedbIdempotencyStoreDeclaration::try_new refuses mismatched slot/stage ceilings, missing post-admission failure flag, false irreversible flag, true post-effect refusal flag, out-of-bounds or mismatched inner deadlines, static-vs-holder scope mismatches, narrowed static ceilings, holder capability mismatches, and out-of-bounds holder timing policies.
/// Arrange: table of invalid RedbIdempotencyStoreDeclarationConstructorParams covering every member-flag, deadline, and scope refusal arm.
/// Act: invoke RedbIdempotencyStoreDeclaration::try_new on each invalid parameter set.
/// Assert: each call returns the exact expected RedbDeclarationError variant.
#[test]
fn declaration_try_new_refuses_invalid_member_flags_deadlines_and_scopes() {
    // Arrange
    let settings = build_redb_idempotency_store_settings(Default::default());
    let narrowed_deadline_settings =
        build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
            call_deadline_millis: Some(5_000),
            ..Default::default()
        });

    let cases = vec![
        (
            "BRANCH-DECLARATION-TRY-NEW-MEMBER-OR-FLAGS-INVALID:fingerprint_slot_ceiling_mismatch",
            build_redb_idempotency_store_declaration_constructor_params(
                RedbIdempotencyStoreDeclarationConstructorParamsOverrides {
                    member_declaration: Some(build_idempotency_store_declaration(
                        IdempotencyStoreDeclarationOverrides {
                            max_fingerprint_slots: Some(
                                REDB_MAX_FINGERPRINT_SLOTS.saturating_sub(1),
                            ),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::MemberSlotOrStageCeilingMismatch,
        ),
        (
            "BRANCH-DECLARATION-TRY-NEW-MEMBER-OR-FLAGS-INVALID:post_admission_failure_flag_required",
            build_redb_idempotency_store_declaration_constructor_params(
                RedbIdempotencyStoreDeclarationConstructorParamsOverrides {
                    member_declaration: Some(build_idempotency_store_declaration(
                        IdempotencyStoreDeclarationOverrides {
                            can_raise_post_admission_failure: Some(false),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::PostAdmissionFailureFlagRequired,
        ),
        (
            "BRANCH-DECLARATION-TRY-NEW-MEMBER-OR-FLAGS-INVALID:irreversible_effect_flag_required",
            build_redb_idempotency_store_declaration_constructor_params(
                RedbIdempotencyStoreDeclarationConstructorParamsOverrides {
                    performs_irreversible_side_effect: Some(false),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::IrreversibleEffectFlagRequired,
        ),
        (
            "BRANCH-DECLARATION-TRY-NEW-MEMBER-OR-FLAGS-INVALID:post_effect_refusal_forbidden",
            build_redb_idempotency_store_declaration_constructor_params(
                RedbIdempotencyStoreDeclarationConstructorParamsOverrides {
                    can_refuse_after_irreversible_effect: Some(true),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::PostEffectRefusalForbidden,
        ),
        (
            "BRANCH-DECLARATION-TRY-NEW-DEADLINE-OR-SCOPE-INVALID:call_deadline_out_of_bounds",
            build_redb_idempotency_store_declaration_constructor_params(
                RedbIdempotencyStoreDeclarationConstructorParamsOverrides {
                    call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS.saturating_add(1)),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::CallDeadlineOutOfBounds {
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
                actual_millis: MAX_CALL_DEADLINE_MILLIS.saturating_add(1),
            },
        ),
        (
            "BRANCH-DECLARATION-TRY-NEW-DEADLINE-OR-SCOPE-INVALID:inner_deadline_mismatch",
            build_redb_idempotency_store_declaration_constructor_params(
                RedbIdempotencyStoreDeclarationConstructorParamsOverrides {
                    call_deadline_millis: Some(5_000),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::InnerDeadlineMismatch {
                declaration_deadline_millis: 5_000,
                filesystem_deadline_millis: MAX_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            "BRANCH-DECLARATION-TRY-NEW-DEADLINE-OR-SCOPE-INVALID:static_scope_with_holder_plan_params",
            build_redb_idempotency_store_declaration_constructor_params(
                RedbIdempotencyStoreDeclarationConstructorParamsOverrides {
                    scope_kind: Some(RedbDeclarationScopeKind::StaticFullCapability),
                    holder_plan_params: Some(Some(settings.plan_params().clone())),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::ScopePlanParamsMismatch {
                scope_kind: RedbDeclarationScopeKind::StaticFullCapability,
            },
        ),
        (
            "BRANCH-DECLARATION-TRY-NEW-DEADLINE-OR-SCOPE-INVALID:static_capability_set_narrowed",
            build_redb_idempotency_store_declaration_constructor_params(
                RedbIdempotencyStoreDeclarationConstructorParamsOverrides {
                    scope_kind: Some(RedbDeclarationScopeKind::StaticFullCapability),
                    call_deadline_millis: Some(5_000),
                    inner_selections: Some(RedbInnerFamilySelections::from_settings(
                        build_redb_scoped_inner_selections_params(
                            &narrowed_deadline_settings,
                            Default::default(),
                        ),
                    )),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::StaticCapabilitySetNarrowed,
        ),
        (
            "BRANCH-DECLARATION-TRY-NEW-DEADLINE-OR-SCOPE-INVALID:holder_scope_missing_plan_params",
            build_redb_idempotency_store_declaration_constructor_params(
                RedbIdempotencyStoreDeclarationConstructorParamsOverrides {
                    scope_kind: Some(RedbDeclarationScopeKind::HolderScoped),
                    holder_plan_params: Some(None),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::ScopePlanParamsMismatch {
                scope_kind: RedbDeclarationScopeKind::HolderScoped,
            },
        ),
        (
            "BRANCH-DECLARATION-TRY-NEW-DEADLINE-OR-SCOPE-INVALID:holder_capability_set_mismatch",
            build_redb_idempotency_store_declaration_constructor_params(
                RedbIdempotencyStoreDeclarationConstructorParamsOverrides {
                    scope_kind: Some(RedbDeclarationScopeKind::HolderScoped),
                    holder_plan_params: Some(Some(settings.plan_params().clone())),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::HolderCapabilitySetMismatch,
        ),
        (
            "BRANCH-DECLARATION-TRY-NEW-DEADLINE-OR-SCOPE-INVALID:holder_timing_policy_out_of_bounds",
            build_redb_idempotency_store_declaration_constructor_params(
                RedbIdempotencyStoreDeclarationConstructorParamsOverrides {
                    scope_kind: Some(RedbDeclarationScopeKind::HolderScoped),
                    member_declaration: Some(build_idempotency_store_declaration(
                        IdempotencyStoreDeclarationOverrides {
                            lease_duration_bounds: Some(build_lease_duration_bounds(
                                LeaseDurationBoundsOverrides {
                                    min_millis: Some(1_000),
                                    max_millis: Some(5_000),
                                },
                            )),
                            ..Default::default()
                        },
                    )),
                    holder_plan_params: Some(Some(build_idempotency_store_plan_params(
                        IdempotencyStorePlanParamsOverrides {
                            timing_policy: Some(build_retention_and_lease_policy(
                                RetentionAndLeasePolicyOverrides {
                                    lease_duration_millis: Some(6_000),
                                    ..Default::default()
                                },
                            )),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::IdempotencyStore(
                IdempotencyStoreDeclarationError::LeaseDurationOutOfBounds {
                    min_millis: 1_000,
                    max_millis: 5_000,
                    actual_millis: 6_000,
                },
            ),
        ),
    ];

    for (case_name, params, expected_error) in cases {
        // Act
        let result = RedbIdempotencyStoreDeclaration::try_new(params);

        // Assert
        assert_eq!(result, Err(expected_error), "{case_name}");
    }
} // declaration_try_new_refuses_invalid_member_flags_deadlines_and_scopes

/// Covers: XA-03@v2, CR-07@v3, BRANCH-DECLARE-STATIC-FULL-CAPABILITY, BRANCH-DECLARE-HOLDER-SCOPED, BRANCH-DECLARATION-TRY-NEW-VALID-AND-ACCESSORS
/// Contract: multi-sample seeded arb_redb_idempotency_store_declaration produces valid StaticFullCapability and HolderScoped declarations whose invariants, inner filesystem deadlines, and at-rest encryption enforcement always hold.
/// Arrange: proptest TestRunner configured over arb_redb_idempotency_store_declaration with persisted regression directory.
/// Act: run 64 seeded samples verifying scope/plan_params consistency, Redb identity, mandatory at-rest encryption, and inner deadline alignment.
/// Assert: all 64 samples pass every declaration invariant and both StaticFullCapability and HolderScoped scopes are exercised.
#[test]
fn proptest_arb_declaration_preserves_all_invariants() {
    // Arrange
    let config = Config {
        cases: 64,
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        source_file: Some(file!()),
        ..Config::default()
    };
    let mut runner = TestRunner::new(config);
    let saw_static = std::cell::Cell::new(false);
    let saw_holder = std::cell::Cell::new(false);

    // Act
    let result = runner.run(&arb_redb_idempotency_store_declaration(), |decl| {
        assert_eq!(decl.member_identifier(), IdempotencyStoreIdentifier::Redb);
        assert!(decl.enforces_at_rest_secret_encryption());
        assert!(decl.performs_irreversible_side_effect());
        assert!(!decl.can_refuse_after_irreversible_effect());
        assert_eq!(
            decl.call_deadline_millis(),
            decl.inner_selections()
                .filesystem()
                .call_deadline_ceiling_millis()
        );
        match decl.scope_kind() {
            RedbDeclarationScopeKind::StaticFullCapability => {
                saw_static.set(true);
                assert!(decl.holder_plan_params().is_none());
            }
            RedbDeclarationScopeKind::HolderScoped => {
                saw_holder.set(true);
                assert!(decl.holder_plan_params().is_some());
            }
        }
        Ok(())
    });

    // Assert
    assert!(result.is_ok(), "proptest failed: {result:?}");
    assert!(saw_static.get());
    assert!(saw_holder.get());
} // proptest_arb_declaration_preserves_all_invariants
