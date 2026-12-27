//! Unit tests for closed-set classifiers, inner disposition mappings, detail category/widening, and `test-support` builders in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use filesystem_port::error::{
    FilesystemDisposition, FilesystemErrorOverrides, build_filesystem_error,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use redirect_port::declaration::{
    RedirectBackupPolicy, RedirectDeclarationError, RedirectOperationKind, RedirectScope,
    RedirectTargetBindingKind,
};
use redirect_port::error::RedirectDisposition;

use super::{
    NpmRedirectErrorDetail, NpmRedirectErrorOverrides, NpmRedirectFailureCategory,
    NpmRedirectLocalDetail, NpmRedirectRecoveryAction, NpmrcSyntaxIssueKind,
    build_npm_redirect_error, build_npm_redirect_error_constructor_params,
    build_npm_redirect_error_parts, build_npm_redirect_error_single_use_split,
    build_npm_redirect_filesystem_error_params, build_npm_redirect_idempotency_store_error_params,
    build_npm_redirect_local_post_custody_params, build_npm_redirect_local_pre_effect_params,
    build_npm_redirect_single_use_commit_error_params, map_filesystem_disposition,
    map_idempotency_store_disposition,
};

/// Covers: SI-07, IC-06, XA-04, BRANCH-NPM-ERROR-CLASSIFIER-ORDER-AND-NAME
/// Contract: NpmRedirectFailureCategory, NpmRedirectRecoveryAction, and NpmrcSyntaxIssueKind declare strictly ascending ALL arrays matching BTreeSet order and distinct canonical snake-case name() spellings.
/// Arrange: ALL arrays across NpmRedirectFailureCategory (8), NpmRedirectRecoveryAction (6), and NpmrcSyntaxIssueKind (6).
/// Act: collect each ALL into a BTreeSet, verify pairwise strict ordering, and collect name() spellings.
/// Assert: every BTreeSet order matches ALL, every spelling set has full cardinality, and expected canonical spellings hold.
#[test]
fn closed_classifiers_order_and_canonical_names_match_spec() {
    // Arrange
    let categories = NpmRedirectFailureCategory::ALL;
    let actions = NpmRedirectRecoveryAction::ALL;
    let issues = NpmrcSyntaxIssueKind::ALL;

    // Act
    let cat_ordered: Vec<_> = categories
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let act_ordered: Vec<_> = actions
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let issue_ordered: Vec<_> = issues
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let cat_names: Vec<_> = categories
        .into_iter()
        .map(NpmRedirectFailureCategory::name)
        .collect();
    let act_names: Vec<_> = actions
        .into_iter()
        .map(NpmRedirectRecoveryAction::name)
        .collect();
    let issue_names: Vec<_> = issues.into_iter().map(NpmrcSyntaxIssueKind::name).collect();

    // Assert
    assert_eq!(cat_ordered.as_slice(), &categories);
    assert_eq!(act_ordered.as_slice(), &actions);
    assert_eq!(issue_ordered.as_slice(), &issues);
    assert_eq!(
        cat_names,
        vec![
            "npmrc_parse",
            "npmrc_write",
            "target_confinement",
            "config_drift",
            "backup_restore",
            "consent_and_declaration",
            "inner_filesystem",
            "inner_idempotency_store",
        ]
    );
    assert_eq!(
        act_names,
        vec![
            "inspect_and_repair_npmrc",
            "reconcile_config_drift",
            "verify_target_bounds_and_permissions",
            "reconfirm_local_presence",
            "retry_or_reconcile_idempotent_stage",
            "escalate_post_effect_inconsistency",
        ]
    );
    assert_eq!(
        issue_names,
        vec![
            "invalid_utf8",
            "file_exceeds_max_bytes",
            "malformed_directive_line",
            "duplicate_conflicting_registry_key",
            "passthrough_scope_count_exceeded",
            "secret_redaction_guard_triggered",
        ]
    );
} // closed_classifiers_order_and_canonical_names_match_spec

/// Covers: SI-07, IC-06, XA-04, BRANCH-NPM-ERROR-MAP-FILESYSTEM-DISPOSITION
/// Contract: map_filesystem_disposition maps all four FilesystemDisposition variants one-to-one onto RedirectDisposition without downgrading post-custody states.
/// Arrange: all four FilesystemDisposition variants.
/// Act: evaluate map_filesystem_disposition on each variant.
/// Assert: every variant maps to its identical RedirectDisposition counterpart.
#[test]
fn map_filesystem_disposition_is_one_to_one() {
    // Arrange
    let pairs = [
        (
            FilesystemDisposition::ValueRefusal,
            RedirectDisposition::ValueRefusal,
        ),
        (
            FilesystemDisposition::PreEffectFailure,
            RedirectDisposition::PreEffectFailure,
        ),
        (
            FilesystemDisposition::SettledPostEffectFailure,
            RedirectDisposition::SettledPostEffectFailure,
        ),
        (
            FilesystemDisposition::AmbiguousInFlightFailure,
            RedirectDisposition::AmbiguousInFlightFailure,
        ),
    ];

    // Act
    let mapped: Vec<_> = pairs
        .into_iter()
        .map(|(fs_disp, _)| map_filesystem_disposition(fs_disp))
        .collect();

    // Assert
    for ((_, expected), actual) in pairs.into_iter().zip(mapped) {
        assert_eq!(actual, expected);
    }
} // map_filesystem_disposition_is_one_to_one

/// Covers: SI-07, IC-06, XA-04, BRANCH-NPM-ERROR-MAP-IDEMPOTENCY-DISPOSITION
/// Contract: map_idempotency_store_disposition maps all four IdempotencyStoreDisposition variants one-to-one onto RedirectDisposition without downgrading post-custody states.
/// Arrange: all four IdempotencyStoreDisposition variants.
/// Act: evaluate map_idempotency_store_disposition on each variant.
/// Assert: every variant maps to its identical RedirectDisposition counterpart.
#[test]
fn map_idempotency_store_disposition_is_one_to_one() {
    // Arrange
    let pairs = [
        (
            IdempotencyStoreDisposition::ValueRefusal,
            RedirectDisposition::ValueRefusal,
        ),
        (
            IdempotencyStoreDisposition::PreEffectFailure,
            RedirectDisposition::PreEffectFailure,
        ),
        (
            IdempotencyStoreDisposition::SettledPostEffectFailure,
            RedirectDisposition::SettledPostEffectFailure,
        ),
        (
            IdempotencyStoreDisposition::AmbiguousInFlightFailure,
            RedirectDisposition::AmbiguousInFlightFailure,
        ),
    ];

    // Act
    let mapped: Vec<_> = pairs
        .into_iter()
        .map(|(store_disp, _)| map_idempotency_store_disposition(store_disp))
        .collect();

    // Assert
    for ((_, expected), actual) in pairs.into_iter().zip(mapped) {
        assert_eq!(actual, expected);
    }
} // map_idempotency_store_disposition_is_one_to_one

/// Covers: SI-07, IC-06, XA-04, BRANCH-NPM-ERROR-DETAIL-CATEGORY-AND-WIDEN
/// Contract: NpmRedirectLocalDetail::category and into_error_detail map every local variant to its exact category and matching NpmRedirectErrorDetail arm, and NpmRedirectErrorDetail::category maps SingleUseNonceCommit, Filesystem, and IdempotencyStore accurately.
/// Arrange: all 7 NpmRedirectLocalDetail variants plus SingleUseNonceCommit, Filesystem, and IdempotencyStore NpmRedirectErrorDetail variants.
/// Act: project category(), widen every local variant via into_error_detail(), and project category() on every NpmRedirectErrorDetail variant.
/// Assert: every local and full detail variant reports its exact expected NpmRedirectFailureCategory.
#[test]
fn detail_category_and_local_widening_cover_every_variant() {
    // Arrange
    let local_cases = [
        (
            NpmRedirectLocalDetail::NpmrcParseFailed {
                issue: NpmrcSyntaxIssueKind::InvalidUtf8,
                line_number: Some(2),
                byte_count: Some(42),
            },
            NpmRedirectFailureCategory::NpmrcParse,
        ),
        (
            NpmRedirectLocalDetail::NpmrcWriteFailed {
                issue: NpmrcSyntaxIssueKind::SecretRedactionGuardTriggered,
            },
            NpmRedirectFailureCategory::NpmrcWrite,
        ),
        (
            NpmRedirectLocalDetail::TargetOutsideConfinedRoot {
                target_binding: RedirectTargetBindingKind::DirectoryRootCommitted,
            },
            NpmRedirectFailureCategory::TargetConfinement,
        ),
        (
            NpmRedirectLocalDetail::SettingsBoundRefused {
                scope: RedirectScope::Workspace,
                target_binding: RedirectTargetBindingKind::DirectoryRootCommitted,
                backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
            },
            NpmRedirectFailureCategory::TargetConfinement,
        ),
        (
            NpmRedirectLocalDetail::ConfigDriftDetected {
                backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
                operation: RedirectOperationKind::CompensateRestore,
            },
            NpmRedirectFailureCategory::ConfigDrift,
        ),
        (
            NpmRedirectLocalDetail::BackupSnapshotUnavailable {
                operation: RedirectOperationKind::FinalizeRedirect,
            },
            NpmRedirectFailureCategory::BackupRestore,
        ),
        (
            NpmRedirectLocalDetail::RedirectDeclaration(
                RedirectDeclarationError::PrivilegedOrZeroLoopbackPort { port: 80 },
            ),
            NpmRedirectFailureCategory::ConsentAndDeclaration,
        ),
    ];
    let commit_detail = NpmRedirectErrorDetail::SingleUseNonceCommit {
        reason: SingleUseWrapperError::ZeroDeclaredByteLength,
    };
    let fs_detail = NpmRedirectErrorDetail::Filesystem(Box::new(build_filesystem_error(
        FilesystemErrorOverrides::default(),
    )));
    let store_detail = NpmRedirectErrorDetail::IdempotencyStore(Box::new(
        build_idempotency_store_error(IdempotencyStoreErrorOverrides::default()),
    ));

    // Act
    let widened_categories: Vec<_> = local_cases
        .into_iter()
        .map(|(local, expected)| {
            let local_cat = local.category();
            let widened_cat = local.into_error_detail().category();
            (local_cat, widened_cat, expected)
        })
        .collect();
    let commit_cat = commit_detail.category();
    let fs_cat = fs_detail.category();
    let store_cat = store_detail.category();

    // Assert
    for (local_cat, widened_cat, expected) in widened_categories {
        assert_eq!(local_cat, expected);
        assert_eq!(widened_cat, expected);
    }
    assert_eq!(
        commit_cat,
        NpmRedirectFailureCategory::ConsentAndDeclaration
    );
    assert_eq!(fs_cat, NpmRedirectFailureCategory::InnerFilesystem);
    assert_eq!(store_cat, NpmRedirectFailureCategory::InnerIdempotencyStore);
} // detail_category_and_local_widening_cover_every_variant

/// Covers: SI-07, IC-06, XA-04, BRANCH-NPM-ERROR-TRY-NEW-VALID
/// Contract: all nine test-support builders construct valid production objects with Default::default() overrides.
/// Arrange: Default::default() overrides for every builder in mock.rs.
/// Act: invoke all nine build_* builders.
/// Assert: every built value carries valid default disposition, operation, and nonce invariants.
#[test]
fn test_support_builders_produce_valid_defaults() {
    // Arrange
    let local_pre = build_npm_redirect_local_pre_effect_params(Default::default());
    let local_post = build_npm_redirect_local_post_custody_params(Default::default());
    let commit_params = build_npm_redirect_single_use_commit_error_params(Default::default());
    let fs_params = build_npm_redirect_filesystem_error_params(Default::default());
    let store_params = build_npm_redirect_idempotency_store_error_params(Default::default());
    let ctor_params = build_npm_redirect_error_constructor_params(Default::default());

    // Act
    let built_error = build_npm_redirect_error(NpmRedirectErrorOverrides::default());
    let split = build_npm_redirect_error_single_use_split(Default::default());
    let parts = build_npm_redirect_error_parts(Default::default());

    // Assert
    assert!(local_pre.unconsumed_presence_nonce.is_some());
    assert_eq!(
        local_post.operation,
        RedirectOperationKind::CompensateRestore
    );
    assert_eq!(
        commit_params.operation,
        RedirectOperationKind::BackupAndApply
    );
    assert_eq!(fs_params.operation, RedirectOperationKind::BackupAndApply);
    assert_eq!(
        store_params.operation,
        RedirectOperationKind::BackupAndApply
    );
    assert!(ctor_params.unconsumed_presence_nonce.is_some());
    assert!(built_error.has_unconsumed_presence_nonce());
    assert!(!split.error.has_unconsumed_presence_nonce());
    assert!(split.unconsumed_presence_nonce.is_some());
    assert!(parts.unconsumed_presence_nonce.is_some());
} // test_support_builders_produce_valid_defaults
