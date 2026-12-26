//! Unit tests proving fixed inner `clock-port` and `filesystem-port` selection construction, admission, and verification for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
    build_clock_declaration, build_freshness_window_bounds, build_retry_backoff_bounds,
};
use filesystem_port::declaration::{
    FilesystemDeclarationOverrides, FilesystemFinalityDeclarationOverrides, FilesystemFinalityMode,
    FilesystemHolderScope, FilesystemIdentifier, FilesystemOperationKind,
    FilesystemPathFormDescriptor, PrincipalPermissionFormDescriptor, build_filesystem_declaration,
    build_filesystem_finality_declaration,
};

use crate::settings::{
    MAX_CALL_DEADLINE_MILLIS, MIN_CALL_DEADLINE_MILLIS, RedbIdempotencyStoreSettingsOverrides,
    build_redb_idempotency_store_settings,
};

use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use telemetry_capture::capture::{ArmCaptureParams, arm};

use super::interface::{
    REDB_INNER_CLOCK_REQUEST_FORMS_COUNT, REDB_INNER_FILESYSTEM_MAX_IO_BYTES,
    REDB_INNER_FILESYSTEM_OPERATIONS_COUNT, REDB_INNER_FILESYSTEM_PATH_FORMS_COUNT,
    REDB_INNER_FILESYSTEM_PERMISSION_FORMS_COUNT, REDB_STORE_MAX_RELATIVE_PATH_DEPTH,
    RedbDeclarationError, RedbInnerClockSelection, RedbInnerFamilyKind,
    RedbInnerFilesystemSelection,
};
use super::mock::{
    RedbInnerClockSelectionConstructorParamsOverrides,
    RedbInnerFilesystemSelectionConstructorParamsOverrides,
    build_redb_canonical_inner_clock_params, build_redb_inner_clock_selection,
    build_redb_inner_clock_selection_constructor_params, build_redb_inner_filesystem_selection,
    build_redb_inner_filesystem_selection_constructor_params,
    build_redb_scoped_inner_filesystem_params, build_redb_static_inner_filesystem_params,
};

/// Covers: XA-03@v2, BRANCH-INNER-CLOCK-CANONICAL-AND-VALID, BRANCH-INNER-CLOCK-EXPECTED-AND-VERIFY-VALID
/// Contract: RedbInnerClockSelection::from_canonical and try_new produce identical OsClock read-only selections, expected_clock_declaration builds a valid ClockDeclaration, and verify_clock_declaration admits equal or strictly broader read/wait declarations covering both forms.
/// Arrange: canonical params, valid constructor params, expected ClockDeclaration, and a broader WallAndMonotonicReadAndWait ClockDeclaration covering WallClockSample, MonotonicSample, and RetryBackoffWait.
/// Act: construct selections via from_canonical and try_new, derive expected_clock_declaration, and verify both candidates.
/// Assert: both selections match across every accessor, expected_clock_declaration succeeds with can_raise_post_admission_refusal_or_failure() == true, and both verify calls return Ok(()).
#[test]
fn inner_clock_selection_constructs_derives_expected_and_verifies_compatible_declarations() {
    // Arrange
    let retry_bounds = build_retry_backoff_bounds(Default::default());
    let broader_clock = build_clock_declaration(ClockDeclarationOverrides {
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        accepted_request_forms: Some(BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
            ClockRequestForm::RetryBackoffWait(retry_bounds),
        ])),
        ..Default::default()
    });

    // Act
    let canonical = RedbInnerClockSelection::from_canonical(
        build_redb_canonical_inner_clock_params(Default::default()),
    );
    let admitted = RedbInnerClockSelection::try_new(
        build_redb_inner_clock_selection_constructor_params(Default::default()),
    );
    let expected = canonical.expected_clock_declaration();
    let expected_decl = expected.expect("expected_clock_declaration succeeds");
    let verify_expected = canonical.verify_clock_declaration(&expected_decl);
    let verify_broader = canonical.verify_clock_declaration(&broader_clock);

    // Assert
    assert_eq!(admitted, Ok(canonical.clone()));
    assert_eq!(canonical.identifier(), ClockIdentifier::OsClock);
    assert_eq!(
        canonical.required_authority_scope(),
        ClockAuthorityScope::WallAndMonotonicReadOnly
    );
    assert_eq!(
        canonical.required_request_forms().len(),
        REDB_INNER_CLOCK_REQUEST_FORMS_COUNT
    );
    assert!(expected_decl.can_raise_post_admission_refusal_or_failure());
    assert_eq!(verify_expected, Ok(()));
    assert_eq!(verify_broader, Ok(()));
} // inner_clock_selection_constructs_derives_expected_and_verifies_compatible_declarations

/// Covers: XA-03@v2, BRANCH-INNER-CLOCK-TRY-NEW-INVALID, BRANCH-INNER-CLOCK-VERIFY-REFUSED@v2
/// Contract: RedbInnerClockSelection::try_new refuses wrong authority scope, missing forms, and extra forms; verify_clock_declaration refuses insufficient authority scope and omitted required forms and emits secret-free warn events naming RedbInnerFamilyKind::Clock.name() with zero duration fields.
/// Arrange: invalid try_new parameter variants (widened sleep scope, missing MonotonicSample, extra FreshnessWindowCheck), deficient candidate ClockDeclarations (WallClockReadOnly scope, MonotonicSample omitted), and an armed telemetry_capture::capture guard targeting "adapter_idempotency_store_redb::declaration".
/// Act: invoke try_new on each invalid parameter set and verify_clock_declaration on each deficient candidate under capture.
/// Assert: each call returns the exact expected RedbDeclarationError variant and payload, and each verify refusal emits a WARN event naming member_id="redb" and inner_family="clock_port" without duration_millis.
#[test]
fn inner_clock_selection_refuses_invalid_construction_and_deficient_candidates() {
    // Arrange
    let freshness = build_freshness_window_bounds(Default::default());
    let extra_form = ClockRequestForm::FreshnessWindowCheck(freshness);
    let selection = build_redb_inner_clock_selection(Default::default());

    let bad_scope_params = build_redb_inner_clock_selection_constructor_params(
        RedbInnerClockSelectionConstructorParamsOverrides {
            required_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
            ..Default::default()
        },
    );
    let missing_form_params = build_redb_inner_clock_selection_constructor_params(
        RedbInnerClockSelectionConstructorParamsOverrides {
            required_request_forms: Some(BTreeSet::from([ClockRequestForm::WallClockSample])),
            ..Default::default()
        },
    );
    let extra_form_params = build_redb_inner_clock_selection_constructor_params(
        RedbInnerClockSelectionConstructorParamsOverrides {
            required_request_forms: Some(BTreeSet::from([
                ClockRequestForm::WallClockSample,
                ClockRequestForm::MonotonicSample,
                extra_form,
            ])),
            ..Default::default()
        },
    );
    let narrow_scope_candidate = build_clock_declaration(ClockDeclarationOverrides {
        granted_authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
        accepted_request_forms: Some(BTreeSet::from([ClockRequestForm::WallClockSample])),
        ..Default::default()
    });
    let missing_monotonic_candidate = build_clock_declaration(ClockDeclarationOverrides {
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
        accepted_request_forms: Some(BTreeSet::from([ClockRequestForm::WallClockSample])),
        ..Default::default()
    });

    // Act
    let bad_scope = RedbInnerClockSelection::try_new(bad_scope_params);
    let missing_form = RedbInnerClockSelection::try_new(missing_form_params);
    let extra_form_res = RedbInnerClockSelection::try_new(extra_form_params);
    let guard = arm(ArmCaptureParams {
        targets: vec!["adapter_idempotency_store_redb::declaration".to_owned()],
        max_records: 8,
    });
    let verify_narrow_scope = selection.verify_clock_declaration(&narrow_scope_candidate);
    let verify_missing_form = selection.verify_clock_declaration(&missing_monotonic_candidate);
    let captured = guard.finish();

    // Assert
    assert_eq!(
        bad_scope,
        Err(RedbDeclarationError::InvalidInnerClockAuthorityScope {
            expected_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
            actual_scope: ClockAuthorityScope::WallAndMonotonicReadAndWait,
        })
    );
    assert_eq!(
        missing_form,
        Err(RedbDeclarationError::MissingInnerClockRequestForm {
            missing_form: ClockRequestForm::MonotonicSample,
        })
    );
    assert_eq!(
        extra_form_res,
        Err(RedbDeclarationError::UnexpectedInnerClockRequestForm {
            unexpected_form: extra_form,
        })
    );
    assert_eq!(
        verify_narrow_scope,
        Err(RedbDeclarationError::InvalidInnerClockAuthorityScope {
            expected_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
            actual_scope: ClockAuthorityScope::WallClockReadOnly,
        })
    );
    assert_eq!(
        verify_missing_form,
        Err(RedbDeclarationError::MissingInnerClockRequestForm {
            missing_form: ClockRequestForm::MonotonicSample,
        })
    );
    assert_eq!(captured.events.len(), 2);
    for event in &captured.events {
        assert_eq!(event.level, tracing::Level::WARN);
        assert_eq!(
            event.field("member_id"),
            Some(IdempotencyStoreIdentifier::Redb.name())
        );
        assert_eq!(
            event.field("inner_family"),
            Some(RedbInnerFamilyKind::Clock.name())
        );
        assert!(event.field("duration_millis").is_none());
    }
} // inner_clock_selection_refuses_invalid_construction_and_deficient_candidates

/// Covers: XA-03@v2, BRANCH-INNER-FILESYSTEM-CANONICAL-AND-VALID, BRANCH-INNER-FILESYSTEM-VERIFY-VALID
/// Contract: RedbInnerFilesystemSelection constructs from static ceiling, from admitted settings, or via try_new with exact JobAndIdempotencyStore sets and verifies compatible FilesystemDeclarations.
/// Arrange: static ceiling params, holder settings with narrowed 12_000 ms call deadline, matching try_new params, and a compatible FilesystemDeclaration.
/// Act: construct via from_static_ceiling, from_settings, and try_new, inspect all accessors, and call verify_filesystem_declaration.
/// Assert: cardinalities and bounds match specification, settings deadline propagates cleanly, and verification returns Ok(()).
#[test]
fn inner_filesystem_selection_constructs_and_verifies_compatible_declaration() {
    // Arrange
    let settings = build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
        call_deadline_millis: Some(12_000),
        ..Default::default()
    });
    let candidate = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::JobAndIdempotencyStore),
        admitted_path_forms: Some(
            build_redb_inner_filesystem_selection(Default::default())
                .required_path_forms()
                .clone(),
        ),
        max_supported_io_bytes: Some(REDB_INNER_FILESYSTEM_MAX_IO_BYTES),
        max_supported_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
        ..Default::default()
    });

    // Act
    let static_sel = RedbInnerFilesystemSelection::from_static_ceiling(
        build_redb_static_inner_filesystem_params(Default::default()),
    );
    let scoped_sel = RedbInnerFilesystemSelection::from_settings(
        build_redb_scoped_inner_filesystem_params(&settings, Default::default()),
    );
    let admitted = RedbInnerFilesystemSelection::try_new(
        build_redb_inner_filesystem_selection_constructor_params(
            RedbInnerFilesystemSelectionConstructorParamsOverrides {
                call_deadline_ceiling_millis: Some(12_000),
                ..Default::default()
            },
        ),
    );
    let verified_static = static_sel.verify_filesystem_declaration(&candidate);
    let verified_scoped = scoped_sel.verify_filesystem_declaration(&candidate);

    // Assert
    assert_eq!(admitted, Ok(scoped_sel.clone()));
    assert_eq!(static_sel.identifier(), FilesystemIdentifier::Os);
    assert_eq!(
        static_sel.required_holder_scope(),
        FilesystemHolderScope::JobAndIdempotencyStore
    );
    assert_eq!(
        static_sel.required_operations().len(),
        REDB_INNER_FILESYSTEM_OPERATIONS_COUNT
    );
    assert_eq!(
        static_sel.required_path_forms().len(),
        REDB_INNER_FILESYSTEM_PATH_FORMS_COUNT
    );
    assert_eq!(
        static_sel.required_permission_forms().len(),
        REDB_INNER_FILESYSTEM_PERMISSION_FORMS_COUNT
    );
    assert_eq!(
        static_sel.required_finality_modes(),
        &BTreeSet::from([FilesystemFinalityMode::Resumable])
    );
    assert_eq!(
        static_sel.max_required_io_bytes(),
        REDB_INNER_FILESYSTEM_MAX_IO_BYTES
    );
    assert_eq!(
        static_sel.call_deadline_ceiling_millis(),
        MAX_CALL_DEADLINE_MILLIS
    );
    assert_eq!(scoped_sel.call_deadline_ceiling_millis(), 12_000);
    assert_eq!(verified_static, Ok(()));
    assert_eq!(verified_scoped, Ok(()));
} // inner_filesystem_selection_constructs_and_verifies_compatible_declaration

/// Covers: XA-03@v2, BRANCH-INNER-FILESYSTEM-TRY-NEW-INVALID, BRANCH-INNER-FILESYSTEM-VERIFY-REFUSED@v2
/// Contract: RedbInnerFilesystemSelection::try_new refuses non-JobAndIdempotencyStore scopes, missing/extra operations, path forms, permission forms, finality sets, wrong I/O ceilings, and out-of-bounds deadlines; verify_filesystem_declaration refuses every incompatible FilesystemDeclaration and emits secret-free warn events naming RedbInnerFamilyKind::Filesystem.name() with zero duration fields.
/// Arrange: table of invalid try_new constructor inputs, deficient candidate FilesystemDeclarations covering every refusal arm, and an armed telemetry_capture::capture guard targeting "adapter_idempotency_store_redb::declaration".
/// Act: call try_new on each invalid input and verify_filesystem_declaration on each deficient candidate under capture.
/// Assert: every call returns its exact expected RedbDeclarationError variant and payload, and every verify refusal emits a WARN event naming member_id="redb" and inner_family="filesystem_port" without duration_millis.
#[test]
fn inner_filesystem_selection_refuses_invalid_construction_and_deficient_candidates() {
    // Arrange
    let selection = build_redb_inner_filesystem_selection(Default::default());
    let extra_path = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
        max_relative_depth: REDB_STORE_MAX_RELATIVE_PATH_DEPTH.saturating_add(1),
    };
    let mut ops_missing = selection.required_operations().clone();
    ops_missing.remove(&FilesystemOperationKind::RemoveScopedEntry);
    let mut ops_extra = selection.required_operations().clone();
    ops_extra.insert(FilesystemOperationKind::FinalizeProvisionalWrite);
    let mut paths_missing = selection.required_path_forms().clone();
    let dropped_path = FilesystemPathFormDescriptor::SameVolumeStagingTemp {
        holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
        scope_kind: IdempotencyScopeKind::SagaFinalizer,
    };
    paths_missing.remove(&dropped_path);
    let mut paths_extra = selection.required_path_forms().clone();
    paths_extra.insert(extra_path);
    let mut perms_extra = selection.required_permission_forms().clone();
    perms_extra.insert(PrincipalPermissionFormDescriptor::ProjectConfigReadWrite);

    let try_new_cases = vec![
        (
            "BRANCH-INNER-FILESYSTEM-TRY-NEW-INVALID:wrong_holder_scope",
            build_redb_inner_filesystem_selection_constructor_params(
                RedbInnerFilesystemSelectionConstructorParamsOverrides {
                    required_holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::InvalidInnerFilesystemHolderScope {
                expected_scope: FilesystemHolderScope::JobAndIdempotencyStore,
                actual_scope: FilesystemHolderScope::ConfigurationStore,
            },
        ),
        (
            "BRANCH-INNER-FILESYSTEM-TRY-NEW-INVALID:missing_operation",
            build_redb_inner_filesystem_selection_constructor_params(
                RedbInnerFilesystemSelectionConstructorParamsOverrides {
                    required_operations: Some(ops_missing.clone()),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::MissingInnerFilesystemOperation {
                missing_operation: FilesystemOperationKind::RemoveScopedEntry,
            },
        ),
        (
            "BRANCH-INNER-FILESYSTEM-TRY-NEW-INVALID:unexpected_operation",
            build_redb_inner_filesystem_selection_constructor_params(
                RedbInnerFilesystemSelectionConstructorParamsOverrides {
                    required_operations: Some(ops_extra),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::UnexpectedInnerFilesystemOperation {
                unexpected_operation: FilesystemOperationKind::FinalizeProvisionalWrite,
            },
        ),
        (
            "BRANCH-INNER-FILESYSTEM-TRY-NEW-INVALID:missing_path_form",
            build_redb_inner_filesystem_selection_constructor_params(
                RedbInnerFilesystemSelectionConstructorParamsOverrides {
                    required_path_forms: Some(paths_missing.clone()),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::MissingInnerFilesystemPathForm {
                missing_path_form: dropped_path,
            },
        ),
        (
            "BRANCH-INNER-FILESYSTEM-TRY-NEW-INVALID:unexpected_path_form",
            build_redb_inner_filesystem_selection_constructor_params(
                RedbInnerFilesystemSelectionConstructorParamsOverrides {
                    required_path_forms: Some(paths_extra),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::UnexpectedInnerFilesystemPathForm {
                unexpected_path_form: extra_path,
            },
        ),
        (
            "BRANCH-INNER-FILESYSTEM-TRY-NEW-INVALID:missing_permission_form",
            build_redb_inner_filesystem_selection_constructor_params(
                RedbInnerFilesystemSelectionConstructorParamsOverrides {
                    required_permission_forms: Some(BTreeSet::from([
                        PrincipalPermissionFormDescriptor::DirectoryExclusive,
                    ])),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::MissingInnerFilesystemPermissionForm {
                missing_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
            },
        ),
        (
            "BRANCH-INNER-FILESYSTEM-TRY-NEW-INVALID:unexpected_permission_form",
            build_redb_inner_filesystem_selection_constructor_params(
                RedbInnerFilesystemSelectionConstructorParamsOverrides {
                    required_permission_forms: Some(perms_extra),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::UnexpectedInnerFilesystemPermissionForm {
                unexpected_permission: PrincipalPermissionFormDescriptor::ProjectConfigReadWrite,
            },
        ),
        (
            "BRANCH-INNER-FILESYSTEM-TRY-NEW-INVALID:invalid_finality_set",
            build_redb_inner_filesystem_selection_constructor_params(
                RedbInnerFilesystemSelectionConstructorParamsOverrides {
                    required_finality_modes: Some(BTreeSet::from([
                        FilesystemFinalityMode::Resumable,
                        FilesystemFinalityMode::Compensable,
                    ])),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::InvalidInnerFilesystemFinalitySet,
        ),
        (
            "BRANCH-INNER-FILESYSTEM-TRY-NEW-INVALID:io_ceiling_mismatch",
            build_redb_inner_filesystem_selection_constructor_params(
                RedbInnerFilesystemSelectionConstructorParamsOverrides {
                    max_required_io_bytes: Some(1_048_576),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::InnerFilesystemIoCeilingMismatch {
                expected_bytes: REDB_INNER_FILESYSTEM_MAX_IO_BYTES,
                actual_bytes: 1_048_576,
            },
        ),
        (
            "BRANCH-INNER-FILESYSTEM-TRY-NEW-INVALID:call_deadline_below_minimum",
            build_redb_inner_filesystem_selection_constructor_params(
                RedbInnerFilesystemSelectionConstructorParamsOverrides {
                    call_deadline_ceiling_millis: Some(MIN_CALL_DEADLINE_MILLIS.saturating_sub(1)),
                    ..Default::default()
                },
            ),
            RedbDeclarationError::CallDeadlineOutOfBounds {
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
                actual_millis: MIN_CALL_DEADLINE_MILLIS.saturating_sub(1),
            },
        ),
    ];

    let compensable_only =
        build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
            finality_mode: Some(FilesystemFinalityMode::Compensable),
            ..Default::default()
        });

    let verify_cases = vec![
        (
            "BRANCH-INNER-FILESYSTEM-VERIFY-REFUSED:wrong_holder_scope",
            build_filesystem_declaration(FilesystemDeclarationOverrides {
                holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
                ..Default::default()
            }),
            RedbDeclarationError::InvalidInnerFilesystemHolderScope {
                expected_scope: FilesystemHolderScope::JobAndIdempotencyStore,
                actual_scope: FilesystemHolderScope::ConfigurationStore,
            },
        ),
        (
            "BRANCH-INNER-FILESYSTEM-VERIFY-REFUSED:missing_operation",
            build_filesystem_declaration(FilesystemDeclarationOverrides {
                holder_scope: Some(FilesystemHolderScope::JobAndIdempotencyStore),
                admitted_operations: Some(ops_missing),
                admitted_path_forms: Some(selection.required_path_forms().clone()),
                ..Default::default()
            }),
            RedbDeclarationError::MissingInnerFilesystemOperation {
                missing_operation: FilesystemOperationKind::RemoveScopedEntry,
            },
        ),
        (
            "BRANCH-INNER-FILESYSTEM-VERIFY-REFUSED:missing_path_form",
            build_filesystem_declaration(FilesystemDeclarationOverrides {
                holder_scope: Some(FilesystemHolderScope::JobAndIdempotencyStore),
                admitted_path_forms: Some(paths_missing),
                ..Default::default()
            }),
            RedbDeclarationError::MissingInnerFilesystemPathForm {
                missing_path_form: dropped_path,
            },
        ),
        (
            "BRANCH-INNER-FILESYSTEM-VERIFY-REFUSED:missing_permission_form",
            build_filesystem_declaration(FilesystemDeclarationOverrides {
                holder_scope: Some(FilesystemHolderScope::JobAndIdempotencyStore),
                admitted_path_forms: Some(selection.required_path_forms().clone()),
                admitted_permission_forms: Some(BTreeSet::from([
                    PrincipalPermissionFormDescriptor::DirectoryExclusive,
                ])),
                ..Default::default()
            }),
            RedbDeclarationError::MissingInnerFilesystemPermissionForm {
                missing_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
            },
        ),
        (
            "BRANCH-INNER-FILESYSTEM-VERIFY-REFUSED:missing_resumable_finality",
            build_filesystem_declaration(FilesystemDeclarationOverrides {
                holder_scope: Some(FilesystemHolderScope::JobAndIdempotencyStore),
                admitted_path_forms: Some(selection.required_path_forms().clone()),
                admitted_finality_declarations: Some(BTreeSet::from([compensable_only])),
                ..Default::default()
            }),
            RedbDeclarationError::InvalidInnerFilesystemFinalitySet,
        ),
        (
            "BRANCH-INNER-FILESYSTEM-VERIFY-REFUSED:insufficient_io_capacity",
            build_filesystem_declaration(FilesystemDeclarationOverrides {
                holder_scope: Some(FilesystemHolderScope::JobAndIdempotencyStore),
                admitted_path_forms: Some(selection.required_path_forms().clone()),
                max_supported_io_bytes: Some(REDB_INNER_FILESYSTEM_MAX_IO_BYTES.saturating_sub(1)),
                ..Default::default()
            }),
            RedbDeclarationError::InnerFilesystemCapacityInsufficient {
                required_bytes: REDB_INNER_FILESYSTEM_MAX_IO_BYTES,
                supported_bytes: REDB_INNER_FILESYSTEM_MAX_IO_BYTES.saturating_sub(1),
            },
        ),
        (
            "BRANCH-INNER-FILESYSTEM-VERIFY-REFUSED:insufficient_deadline_ceiling",
            build_filesystem_declaration(FilesystemDeclarationOverrides {
                holder_scope: Some(FilesystemHolderScope::JobAndIdempotencyStore),
                admitted_path_forms: Some(selection.required_path_forms().clone()),
                max_supported_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS.saturating_sub(1)),
                ..Default::default()
            }),
            RedbDeclarationError::InnerFilesystemDeadlineInsufficient {
                required_millis: MAX_CALL_DEADLINE_MILLIS,
                supported_millis: MAX_CALL_DEADLINE_MILLIS.saturating_sub(1),
            },
        ),
    ];

    for (case_name, params, expected_error) in try_new_cases {
        // Act
        let result = RedbInnerFilesystemSelection::try_new(params);

        // Assert
        assert_eq!(result, Err(expected_error), "{case_name}");
    }
    for (case_name, candidate, expected_error) in verify_cases {
        let guard = arm(ArmCaptureParams {
            targets: vec!["adapter_idempotency_store_redb::declaration".to_owned()],
            max_records: 8,
        });

        // Act
        let result = selection.verify_filesystem_declaration(&candidate);
        let captured = guard.finish();

        // Assert
        assert_eq!(result, Err(expected_error), "{case_name}");
        assert_eq!(captured.events.len(), 1, "{case_name}");
        let event = &captured.events[0];
        assert_eq!(event.level, tracing::Level::WARN, "{case_name}");
        assert_eq!(
            event.field("member_id"),
            Some(IdempotencyStoreIdentifier::Redb.name()),
            "{case_name}"
        );
        assert_eq!(
            event.field("inner_family"),
            Some(RedbInnerFamilyKind::Filesystem.name()),
            "{case_name}"
        );
        assert!(event.field("duration_millis").is_none(), "{case_name}");
    }
} // inner_filesystem_selection_refuses_invalid_construction_and_deficient_candidates
