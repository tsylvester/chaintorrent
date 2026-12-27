//! Unit tests covering closed classifiers, domain bound value objects, `NpmRedirectSettings::try_new`, and `NpmRedirectSettingsError` contracts for [`super`].

use std::collections::BTreeSet;
use std::time::Duration;

use redirect_port::declaration::{
    RedirectBackupPolicy, RedirectLoopbackPortConstructorParamsOverrides,
    RedirectPassthroughCountConstructorParamsOverrides, RedirectScope, RedirectTargetBindingKind,
    build_redirect_loopback_port, build_redirect_passthrough_count,
};

use super::{
    DEFAULT_APPLY_DEADLINE_MILLIS, DEFAULT_BACKUP_POLICY, DEFAULT_FINALIZE_DEADLINE_MILLIS,
    DEFAULT_MAX_LOOPBACK_PORT, DEFAULT_MAX_NPMRC_FILE_BYTES, DEFAULT_MAX_PASSTHROUGH_SCOPES,
    DEFAULT_MIN_LOOPBACK_PORT, DEFAULT_OBSERVE_DEADLINE_MILLIS, DEFAULT_RESTORE_DEADLINE_MILLIS,
    MAX_CALL_DEADLINE_MILLIS, MAX_NPMRC_FILE_BYTES, MAX_NPMRC_PATH_BYTES, MIN_CALL_DEADLINE_MILLIS,
    MIN_NPMRC_FILE_BYTES, NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1, NpmBackupAndPassthroughBounds,
    NpmBackupAndPassthroughBoundsParamsOverrides, NpmLoopbackPortBounds,
    NpmLoopbackPortBoundsParamsOverrides, NpmRedirectCallDeadlines,
    NpmRedirectCallDeadlinesParamsOverrides, NpmRedirectJsonValueKind, NpmRedirectSettings,
    NpmRedirectSettingsError, NpmRedirectSettingsField, NpmRedirectSettingsParamsOverrides,
    NpmrcPathRefusalReason, NpmrcTargetBounds, NpmrcTargetBoundsParamsOverrides,
    build_npm_backup_and_passthrough_bounds_params, build_npm_loopback_port_bounds_params,
    build_npm_redirect_call_deadlines_params, build_npm_redirect_settings_params,
    build_npmrc_target_bounds_params,
};

/// Covers: XA-01, BRANCH-SETTINGS-CLASSIFIER-ORDER-AND-NAME
/// Contract: ALL is strictly ascending under Ord and name(self) maps each variant to its distinct canonical spelling.
/// Arrange: ALL arrays of NpmrcPathRefusalReason, NpmRedirectSettingsField, and NpmRedirectJsonValueKind.
/// Act: check pairwise ordering and collect canonical names across each classifier.
/// Assert: all three ALL arrays are strictly ascending, all names are distinct, and representative variants match exact canonical spellings.
#[test]
fn classifiers_are_strictly_ordered_with_distinct_canonical_names() {
    // Arrange
    let path_reasons = NpmrcPathRefusalReason::ALL;
    let fields = NpmRedirectSettingsField::ALL;
    let kinds = NpmRedirectJsonValueKind::ALL;

    // Act
    let path_ordered = path_reasons.windows(2).all(|pair| pair[0] < pair[1]);
    let field_ordered = fields.windows(2).all(|pair| pair[0] < pair[1]);
    let kind_ordered = kinds.windows(2).all(|pair| pair[0] < pair[1]);
    let path_names: BTreeSet<&str> = path_reasons.iter().map(|v| v.name()).collect();
    let field_names: BTreeSet<&str> = fields.iter().map(|v| v.name()).collect();
    let kind_names: BTreeSet<&str> = kinds.iter().map(|v| v.name()).collect();

    // Assert
    assert!(path_ordered);
    assert!(field_ordered);
    assert!(kind_ordered);
    assert_eq!(path_names.len(), path_reasons.len());
    assert_eq!(field_names.len(), fields.len());
    assert_eq!(kind_names.len(), kinds.len());
    assert_eq!(NpmrcPathRefusalReason::Empty.name(), "empty");
    assert_eq!(
        NpmrcPathRefusalReason::ContainsParentTraversal.name(),
        "contains_parent_traversal"
    );
    assert_eq!(
        NpmRedirectSettingsField::SchemaVersion.name(),
        "schema_version"
    );
    assert_eq!(
        NpmRedirectSettingsField::ObserveDeadlineMillis.name(),
        "observe_deadline_millis"
    );
    assert_eq!(NpmRedirectJsonValueKind::String.name(), "string");
    assert_eq!(NpmRedirectJsonValueKind::StringArray.name(), "string_array");
    assert_eq!(
        NpmRedirectJsonValueKind::UnsignedInteger.name(),
        "unsigned_integer"
    );
}

/// Covers: SI-07, IC-06, BRANCH-TARGET-BOUNDS-EMPTY-ALLOWED-SET
/// Contract: NpmrcTargetBounds::try_new refuses empty allowed_scopes or empty allowed_target_bindings.
/// Arrange: target-bounds params with empty allowed_scopes and separately with empty allowed_target_bindings.
/// Act: call NpmrcTargetBounds::try_new on each invalid parameter set.
/// Assert: each returns Err(EmptyAllowedSet) naming AllowedScopes or AllowedTargetBindings respectively.
#[test]
fn target_bounds_refuses_empty_allowed_sets() {
    // Arrange
    let empty_scopes = build_npmrc_target_bounds_params(NpmrcTargetBoundsParamsOverrides {
        allowed_scopes: Some(BTreeSet::new()),
        ..Default::default()
    });
    let empty_bindings = build_npmrc_target_bounds_params(NpmrcTargetBoundsParamsOverrides {
        allowed_target_bindings: Some(BTreeSet::new()),
        ..Default::default()
    });

    // Act
    let scopes_result = NpmrcTargetBounds::try_new(empty_scopes);
    let bindings_result = NpmrcTargetBounds::try_new(empty_bindings);

    // Assert
    assert_eq!(
        scopes_result,
        Err(NpmRedirectSettingsError::EmptyAllowedSet {
            field: NpmRedirectSettingsField::AllowedScopes,
        })
    );
    assert_eq!(
        bindings_result,
        Err(NpmRedirectSettingsError::EmptyAllowedSet {
            field: NpmRedirectSettingsField::AllowedTargetBindings,
        })
    );
}

/// Covers: SI-07, IC-06, BRANCH-TARGET-BOUNDS-INCOMPATIBLE-SCOPE-BINDING
/// Contract: NpmrcTargetBounds::try_new refuses any admitted RedirectScope incompatible with all admitted target bindings.
/// Arrange: target-bounds params with Project scope and only UserConfig target binding.
/// Act: call NpmrcTargetBounds::try_new.
/// Assert: returns Err(IncompatibleScopeAndTargetBindings { scope: RedirectScope::Project }).
#[test]
fn target_bounds_refuses_incompatible_scope_and_binding_pairings() {
    // Arrange
    let params = build_npmrc_target_bounds_params(NpmrcTargetBoundsParamsOverrides {
        allowed_scopes: Some(BTreeSet::from([RedirectScope::Project])),
        allowed_target_bindings: Some(BTreeSet::from([RedirectTargetBindingKind::UserConfig])),
        ..Default::default()
    });

    // Act
    let result = NpmrcTargetBounds::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            NpmRedirectSettingsError::IncompatibleScopeAndTargetBindings {
                scope: RedirectScope::Project,
            }
        )
    );
}

/// Covers: SI-07, IC-06, BRANCH-TARGET-BOUNDS-MISSING-REQUIRED-ROOT-PREFIX
/// Contract: NpmrcTargetBounds::try_new refuses missing user_npmrc_root_prefix for UserConfig or workspace_root_prefix for DirectoryRootCommitted.
/// Arrange: target-bounds params omitting user_npmrc_root_prefix and separately omitting workspace_root_prefix.
/// Act: call NpmrcTargetBounds::try_new on each parameter set.
/// Assert: each returns Err(MissingRequiredRootPrefix) naming UserConfig or DirectoryRootCommitted respectively.
#[test]
fn target_bounds_refuses_missing_required_root_prefixes() {
    // Arrange
    let missing_user = build_npmrc_target_bounds_params(NpmrcTargetBoundsParamsOverrides {
        user_npmrc_root_prefix: Some(None),
        ..Default::default()
    });
    let missing_workspace = build_npmrc_target_bounds_params(NpmrcTargetBoundsParamsOverrides {
        workspace_root_prefix: Some(None),
        ..Default::default()
    });

    // Act
    let user_result = NpmrcTargetBounds::try_new(missing_user);
    let workspace_result = NpmrcTargetBounds::try_new(missing_workspace);

    // Assert
    assert_eq!(
        user_result,
        Err(NpmRedirectSettingsError::MissingRequiredRootPrefix {
            binding_kind: RedirectTargetBindingKind::UserConfig,
        })
    );
    assert_eq!(
        workspace_result,
        Err(NpmRedirectSettingsError::MissingRequiredRootPrefix {
            binding_kind: RedirectTargetBindingKind::DirectoryRootCommitted,
        })
    );
}

/// Covers: XA-01, SI-07, IC-06, BRANCH-TARGET-BOUNDS-INVALID-ROOT-PREFIX
/// Contract: NpmrcTargetBounds::try_new refuses empty, oversized, NUL-containing, relative, or parent-traversal root prefixes.
/// Arrange: five target-bounds param sets exercising each NpmrcPathRefusalReason across user and workspace root prefixes.
/// Act: call NpmrcTargetBounds::try_new on each parameter set.
/// Assert: each returns Err(InvalidRootPrefix) with the exact offending field and NpmrcPathRefusalReason.
#[test]
fn target_bounds_refuses_every_invalid_root_prefix_reason() {
    // Arrange
    let cases = [
        (
            NpmRedirectSettingsField::UserNpmrcRootPrefix,
            NpmrcPathRefusalReason::Empty,
            build_npmrc_target_bounds_params(NpmrcTargetBoundsParamsOverrides {
                user_npmrc_root_prefix: Some(Some(String::new())),
                ..Default::default()
            }),
        ),
        (
            NpmRedirectSettingsField::UserNpmrcRootPrefix,
            NpmrcPathRefusalReason::ExceedsMaxBytes,
            build_npmrc_target_bounds_params(NpmrcTargetBoundsParamsOverrides {
                user_npmrc_root_prefix: Some(Some(format!(
                    "/{}",
                    "a".repeat(MAX_NPMRC_PATH_BYTES)
                ))),
                ..Default::default()
            }),
        ),
        (
            NpmRedirectSettingsField::WorkspaceRootPrefix,
            NpmrcPathRefusalReason::ContainsNulByte,
            build_npmrc_target_bounds_params(NpmrcTargetBoundsParamsOverrides {
                workspace_root_prefix: Some(Some(String::from("/workspaces/a\0b"))),
                ..Default::default()
            }),
        ),
        (
            NpmRedirectSettingsField::WorkspaceRootPrefix,
            NpmrcPathRefusalReason::NotAbsolute,
            build_npmrc_target_bounds_params(NpmrcTargetBoundsParamsOverrides {
                workspace_root_prefix: Some(Some(String::from("relative/workspace"))),
                ..Default::default()
            }),
        ),
        (
            NpmRedirectSettingsField::UserNpmrcRootPrefix,
            NpmrcPathRefusalReason::ContainsParentTraversal,
            build_npmrc_target_bounds_params(NpmrcTargetBoundsParamsOverrides {
                user_npmrc_root_prefix: Some(Some(String::from(r"C:\Users\alice\..\admin"))),
                ..Default::default()
            }),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(field, reason, params)| (field, reason, NpmrcTargetBounds::try_new(params)))
        .collect();

    // Assert
    for (field, reason, result) in results {
        assert_eq!(
            result,
            Err(NpmRedirectSettingsError::InvalidRootPrefix { field, reason })
        );
    }
}

/// Covers: XA-01, SI-07, BRANCH-TARGET-BOUNDS-FILE-BYTES-OUT-OF-BOUNDS
/// Contract: NpmrcTargetBounds::try_new refuses max_npmrc_file_bytes below MIN_NPMRC_FILE_BYTES or above MAX_NPMRC_FILE_BYTES.
/// Arrange: target-bounds params with max_npmrc_file_bytes at MIN - 1 and MAX + 1.
/// Act: call NpmrcTargetBounds::try_new on each parameter set.
/// Assert: each returns Err(NpmrcFileBytesOutOfBounds) carrying actual_bytes, MIN_NPMRC_FILE_BYTES, and MAX_NPMRC_FILE_BYTES.
#[test]
fn target_bounds_refuses_file_bytes_out_of_bounds() {
    // Arrange
    let cases = [
        MIN_NPMRC_FILE_BYTES.saturating_sub(1),
        MAX_NPMRC_FILE_BYTES.saturating_add(1),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|actual_bytes| {
            let params = build_npmrc_target_bounds_params(NpmrcTargetBoundsParamsOverrides {
                max_npmrc_file_bytes: Some(actual_bytes),
                ..Default::default()
            });
            (actual_bytes, NpmrcTargetBounds::try_new(params))
        })
        .collect();

    // Assert
    for (actual_bytes, result) in results {
        assert_eq!(
            result,
            Err(NpmRedirectSettingsError::NpmrcFileBytesOutOfBounds {
                actual_bytes,
                min_bytes: MIN_NPMRC_FILE_BYTES,
                max_bytes: MAX_NPMRC_FILE_BYTES,
            })
        );
    }
}

/// Covers: XA-01, SI-07, IC-06, BRANCH-TARGET-BOUNDS-VALID-AND-ADMITS
/// Contract: NpmrcTargetBounds::try_new admits valid Windows/POSIX prefixes and admits_scope_and_binding requires both membership and compatibility.
/// Arrange: target-bounds params with User/Project scopes, UserConfig/DirectoryRootCommitted bindings, Windows user prefix, POSIX workspace prefix, and default file bytes.
/// Act: construct NpmrcTargetBounds::try_new and evaluate getters and admits_scope_and_binding.
/// Assert: getters match inputs and admits_scope_and_binding returns true only for admitted compatible pairs.
#[test]
fn target_bounds_admits_valid_windows_and_posix_prefixes_and_evaluates_scope_binding()
-> Result<(), NpmRedirectSettingsError> {
    // Arrange
    let params = build_npmrc_target_bounds_params(NpmrcTargetBoundsParamsOverrides {
        allowed_scopes: Some(BTreeSet::from([
            RedirectScope::User,
            RedirectScope::Project,
        ])),
        allowed_target_bindings: Some(BTreeSet::from([
            RedirectTargetBindingKind::UserConfig,
            RedirectTargetBindingKind::DirectoryRootCommitted,
        ])),
        user_npmrc_root_prefix: Some(Some(String::from(r"C:\Users\alice"))),
        workspace_root_prefix: Some(Some(String::from("/workspaces/project"))),
        max_npmrc_file_bytes: Some(DEFAULT_MAX_NPMRC_FILE_BYTES),
    });

    // Act
    let bounds = NpmrcTargetBounds::try_new(params)?;

    // Assert
    assert_eq!(bounds.user_npmrc_root_prefix(), Some(r"C:\Users\alice"));
    assert_eq!(bounds.workspace_root_prefix(), Some("/workspaces/project"));
    assert_eq!(bounds.max_npmrc_file_bytes(), DEFAULT_MAX_NPMRC_FILE_BYTES);
    assert_eq!(bounds.allowed_scopes().len(), 2);
    assert_eq!(bounds.allowed_target_bindings().len(), 2);
    assert!(
        bounds.admits_scope_and_binding(RedirectScope::User, RedirectTargetBindingKind::UserConfig)
    );
    assert!(!bounds.admits_scope_and_binding(
        RedirectScope::User,
        RedirectTargetBindingKind::DirectoryRootCommitted
    ));
    assert!(bounds.admits_scope_and_binding(
        RedirectScope::Project,
        RedirectTargetBindingKind::DirectoryRootCommitted
    ));
    assert!(!bounds.admits_scope_and_binding(
        RedirectScope::Workspace,
        RedirectTargetBindingKind::DirectoryRootCommitted
    ));
    Ok(())
}

/// Covers: SI-07, BRANCH-LOOPBACK-BOUNDS-INVERTED-RANGE, BRANCH-LOOPBACK-BOUNDS-VALID-AND-CONTAINS
/// Contract: NpmLoopbackPortBounds::try_new refuses min_port > max_port and otherwise stores inclusive bounds evaluated by contains.
/// Arrange: loopback ports 4000, 5000, and 6000 forming an inverted range (5000..=4000) and a valid range (4000..=5000).
/// Act: call NpmLoopbackPortBounds::try_new on both and evaluate min_port, max_port, and contains.
/// Assert: inverted range returns Err(InvertedLoopbackPortRange); valid bounds match endpoints and contain 4000 and 5000 but not 6000.
#[test]
fn loopback_port_bounds_refuses_inverted_range_and_admits_valid_range()
-> Result<(), NpmRedirectSettingsError> {
    // Arrange
    let p_4000 = build_redirect_loopback_port(RedirectLoopbackPortConstructorParamsOverrides {
        port: Some(4_000),
    });
    let p_5000 = build_redirect_loopback_port(RedirectLoopbackPortConstructorParamsOverrides {
        port: Some(5_000),
    });
    let p_6000 = build_redirect_loopback_port(RedirectLoopbackPortConstructorParamsOverrides {
        port: Some(6_000),
    });
    let inverted = build_npm_loopback_port_bounds_params(NpmLoopbackPortBoundsParamsOverrides {
        min_port: Some(p_5000),
        max_port: Some(p_4000),
    });
    let valid = build_npm_loopback_port_bounds_params(NpmLoopbackPortBoundsParamsOverrides {
        min_port: Some(p_4000),
        max_port: Some(p_5000),
    });

    // Act
    let inverted_res = NpmLoopbackPortBounds::try_new(inverted);
    let bounds = NpmLoopbackPortBounds::try_new(valid)?;

    // Assert
    assert_eq!(
        inverted_res,
        Err(NpmRedirectSettingsError::InvertedLoopbackPortRange {
            min_port: 5_000,
            max_port: 4_000,
        })
    );
    assert_eq!(bounds.min_port(), p_4000);
    assert_eq!(bounds.max_port(), p_5000);
    assert!(bounds.contains(p_4000));
    assert!(bounds.contains(p_5000));
    assert!(!bounds.contains(p_6000));
    Ok(())
}

/// Covers: SI-07, BRANCH-BACKUP-PASSTHROUGH-EMPTY-POLICIES, BRANCH-BACKUP-PASSTHROUGH-DEFAULT-POLICY-DISALLOWED, BRANCH-BACKUP-PASSTHROUGH-VALID-AND-ADMITS
/// Contract: NpmBackupAndPassthroughBounds::try_new refuses empty policies or disallowed default policy and admits valid policy and passthrough bounds.
/// Arrange: empty allowed_backup_policies, disallowed default_backup_policy, and valid FailClosedOnConfigDrift with max_passthrough_scopes = 10.
/// Act: call NpmBackupAndPassthroughBounds::try_new on each and evaluate admits_backup_policy and admits_passthrough_count.
/// Assert: invalid cases return EmptyAllowedSet and DefaultBackupPolicyNotAllowed; valid bounds match getters and admit only allowed policy and count <= 10.
#[test]
fn backup_and_passthrough_bounds_enforces_policies_and_passthrough_ceiling()
-> Result<(), NpmRedirectSettingsError> {
    // Arrange
    let empty_policies = build_npm_backup_and_passthrough_bounds_params(
        NpmBackupAndPassthroughBoundsParamsOverrides {
            allowed_backup_policies: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let disallowed_default = build_npm_backup_and_passthrough_bounds_params(
        NpmBackupAndPassthroughBoundsParamsOverrides {
            default_backup_policy: Some(RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift),
            allowed_backup_policies: Some(BTreeSet::from([
                RedirectBackupPolicy::FailClosedOnConfigDrift,
            ])),
            ..Default::default()
        },
    );
    let max_count =
        build_redirect_passthrough_count(RedirectPassthroughCountConstructorParamsOverrides {
            count: Some(10),
        });
    let over_count =
        build_redirect_passthrough_count(RedirectPassthroughCountConstructorParamsOverrides {
            count: Some(11),
        });
    let valid = build_npm_backup_and_passthrough_bounds_params(
        NpmBackupAndPassthroughBoundsParamsOverrides {
            default_backup_policy: Some(DEFAULT_BACKUP_POLICY),
            allowed_backup_policies: Some(BTreeSet::from([DEFAULT_BACKUP_POLICY])),
            max_passthrough_scopes: Some(max_count),
        },
    );

    // Act
    let empty_res = NpmBackupAndPassthroughBounds::try_new(empty_policies);
    let disallowed_res = NpmBackupAndPassthroughBounds::try_new(disallowed_default);
    let bounds = NpmBackupAndPassthroughBounds::try_new(valid)?;

    // Assert
    assert_eq!(
        empty_res,
        Err(NpmRedirectSettingsError::EmptyAllowedSet {
            field: NpmRedirectSettingsField::AllowedBackupPolicies,
        })
    );
    assert_eq!(
        disallowed_res,
        Err(NpmRedirectSettingsError::DefaultBackupPolicyNotAllowed {
            policy: RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift,
        })
    );
    assert_eq!(bounds.default_backup_policy(), DEFAULT_BACKUP_POLICY);
    assert_eq!(bounds.allowed_backup_policies().len(), 1);
    assert_eq!(bounds.max_passthrough_scopes(), max_count);
    assert!(bounds.admits_backup_policy(RedirectBackupPolicy::FailClosedOnConfigDrift));
    assert!(!bounds.admits_backup_policy(RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift));
    assert!(bounds.admits_passthrough_count(max_count));
    assert!(!bounds.admits_passthrough_count(over_count));
    Ok(())
}

/// Covers: XA-01, IC-06, BRANCH-CALL-DEADLINES-OUT-OF-BOUNDS, BRANCH-CALL-DEADLINES-VALID
/// Contract: NpmRedirectCallDeadlines::try_new refuses any deadline outside MIN..=MAX and projects valid deadlines to Duration.
/// Arrange: four out-of-bounds parameter sets (one per deadline field) and one default valid parameter set.
/// Act: call NpmRedirectCallDeadlines::try_new on each case and read millisecond and Duration getters on the valid instance.
/// Assert: each invalid case returns Err(CallDeadlineOutOfBounds) naming its field and bounds; valid instance matches all four millisecond and Duration defaults.
#[test]
fn call_deadlines_refuses_out_of_bounds_and_projects_durations()
-> Result<(), NpmRedirectSettingsError> {
    // Arrange
    let out_of_bounds_cases = [
        (
            NpmRedirectSettingsField::ApplyDeadlineMillis,
            MIN_CALL_DEADLINE_MILLIS.saturating_sub(1),
            build_npm_redirect_call_deadlines_params(NpmRedirectCallDeadlinesParamsOverrides {
                apply_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS.saturating_sub(1)),
                ..Default::default()
            }),
        ),
        (
            NpmRedirectSettingsField::RestoreDeadlineMillis,
            MAX_CALL_DEADLINE_MILLIS.saturating_add(1),
            build_npm_redirect_call_deadlines_params(NpmRedirectCallDeadlinesParamsOverrides {
                restore_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS.saturating_add(1)),
                ..Default::default()
            }),
        ),
        (
            NpmRedirectSettingsField::FinalizeDeadlineMillis,
            0,
            build_npm_redirect_call_deadlines_params(NpmRedirectCallDeadlinesParamsOverrides {
                finalize_deadline_millis: Some(0),
                ..Default::default()
            }),
        ),
        (
            NpmRedirectSettingsField::ObserveDeadlineMillis,
            MAX_CALL_DEADLINE_MILLIS.saturating_add(5),
            build_npm_redirect_call_deadlines_params(NpmRedirectCallDeadlinesParamsOverrides {
                observe_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS.saturating_add(5)),
                ..Default::default()
            }),
        ),
    ];
    let valid = build_npm_redirect_call_deadlines_params(Default::default());

    // Act
    let results: Vec<_> = out_of_bounds_cases
        .into_iter()
        .map(|(field, actual_millis, params)| {
            (
                field,
                actual_millis,
                NpmRedirectCallDeadlines::try_new(params),
            )
        })
        .collect();
    let deadlines = NpmRedirectCallDeadlines::try_new(valid)?;

    // Assert
    for (field, actual_millis, result) in results {
        assert_eq!(
            result,
            Err(NpmRedirectSettingsError::CallDeadlineOutOfBounds {
                field,
                actual_millis,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            })
        );
    }
    for (actual_ms, actual_dur, expected_ms) in [
        (
            deadlines.apply_deadline_millis(),
            deadlines.apply_deadline(),
            DEFAULT_APPLY_DEADLINE_MILLIS,
        ),
        (
            deadlines.restore_deadline_millis(),
            deadlines.restore_deadline(),
            DEFAULT_RESTORE_DEADLINE_MILLIS,
        ),
        (
            deadlines.finalize_deadline_millis(),
            deadlines.finalize_deadline(),
            DEFAULT_FINALIZE_DEADLINE_MILLIS,
        ),
        (
            deadlines.observe_deadline_millis(),
            deadlines.observe_deadline(),
            DEFAULT_OBSERVE_DEADLINE_MILLIS,
        ),
    ] {
        assert_eq!(actual_ms, expected_ms);
        assert_eq!(actual_dur, Duration::from_millis(expected_ms));
    }
    Ok(())
}

/// Covers: XA-01, SI-07, IC-06, BRANCH-SETTINGS-TRY-NEW-UNSUPPORTED-SCHEMA-VERSION, BRANCH-SETTINGS-TRY-NEW-DELEGATES-AND-VALID
/// Contract: NpmRedirectSettings::try_new refuses unsupported schema_version and otherwise delegates to sub-structure constructors.
/// Arrange: settings params with schema_version = 2 and default valid v1 settings params.
/// Act: call NpmRedirectSettings::try_new on both parameter sets.
/// Assert: version 2 returns Err(UnsupportedSchemaVersion); valid params construct NpmRedirectSettings with expected defaults.
#[test]
fn settings_try_new_checks_schema_version_and_delegates_substructures()
-> Result<(), NpmRedirectSettingsError> {
    // Arrange
    let bad_version = build_npm_redirect_settings_params(NpmRedirectSettingsParamsOverrides {
        schema_version: Some(2),
        ..Default::default()
    });
    let valid = build_npm_redirect_settings_params(Default::default());

    // Act
    let bad_res = NpmRedirectSettings::try_new(bad_version);
    let settings = NpmRedirectSettings::try_new(valid)?;

    // Assert
    assert_eq!(
        bad_res,
        Err(NpmRedirectSettingsError::UnsupportedSchemaVersion {
            actual_version: 2,
            supported_version: NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1,
        })
    );
    assert_eq!(
        settings.schema_version(),
        NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1
    );
    assert_eq!(
        settings.loopback_port_bounds().min_port().get(),
        DEFAULT_MIN_LOOPBACK_PORT
    );
    assert_eq!(
        settings.loopback_port_bounds().max_port().get(),
        DEFAULT_MAX_LOOPBACK_PORT
    );
    assert_eq!(
        settings
            .backup_and_passthrough()
            .max_passthrough_scopes()
            .get(),
        DEFAULT_MAX_PASSTHROUGH_SCOPES
    );
    assert_eq!(
        settings.call_deadlines().apply_deadline_millis(),
        DEFAULT_APPLY_DEADLINE_MILLIS
    );
    Ok(())
}
