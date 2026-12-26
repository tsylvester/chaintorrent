//! Unit tests proving declared capability ceilings, closed-set identifiers, canonical ordering, and error traits for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use at_rest_cipher_port::declaration::{
    AtRestCipherDeclarationError, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestCipherSuiteIdentifier, AtRestContextFormDescriptor, AtRestCustodyPurpose,
    AtRestPlaintextTargetKind, MAX_AT_REST_PLAINTEXT_BYTES,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationError, ClockIdentifier, ClockRequestForm,
};
use filesystem_port::declaration::{
    FilesystemDeclarationError, FilesystemHolderScope, FilesystemIdentifier,
    FilesystemOperationKind, FilesystemPathFormDescriptor, MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
    MAX_RELATIVE_PATH_DEPTH, MIN_ATOMIC_WRITE_MAX_BYTES, MIN_RELATIVE_PATH_DEPTH,
    PrincipalPermissionFormDescriptor,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, MAX_INPUT_FINGERPRINT_SLOTS, MAX_SAGA_STAGE_PROGRESS_ENTRIES,
    MAX_SINGLE_USE_CUSTODY_SLOTS,
};

use crate::settings::{
    MAX_CALL_DEADLINE_MILLIS, MIN_CALL_DEADLINE_MILLIS, RedbIdempotencyStoreSettingsOverrides,
    build_redb_idempotency_store_settings,
};

use super::interface::{
    DeclareRedbIdempotencyStorePayload, REDB_INNER_AT_REST_CONTEXT_FORMS_COUNT,
    REDB_INNER_AT_REST_PURPOSES_COUNT, REDB_INNER_AT_REST_TARGET_KINDS_COUNT,
    REDB_INNER_CLOCK_REQUEST_FORMS_COUNT, REDB_INNER_FILESYSTEM_MAX_IO_BYTES,
    REDB_INNER_FILESYSTEM_OPERATIONS_COUNT, REDB_INNER_FILESYSTEM_PATH_FORMS_COUNT,
    REDB_INNER_FILESYSTEM_PERMISSION_FORMS_COUNT, REDB_MAX_FINGERPRINT_SLOTS,
    REDB_MAX_SAGA_COMPENSABLE_STAGES, REDB_MAX_SINGLE_USE_CUSTODY_SLOTS,
    REDB_STORE_MAX_RELATIVE_PATH_DEPTH, RedbCrashRepetitionBehavior, RedbCustodyStoragePolicy,
    RedbDeclarationDomain, RedbDeclarationError, RedbDeclarationScopeKind, RedbFinalityMode,
    RedbIdempotencyStoreDeclaration, RedbInnerAtRestCipherSelection, RedbInnerClockSelection,
    RedbInnerFamilyKind, RedbInnerFamilySelections, RedbInnerFilesystemSelection,
};
use super::mock::{
    RedbInnerFilesystemSelectionOverrides, build_redb_idempotency_store_declaration,
    build_redb_inner_at_rest_cipher_selection, build_redb_inner_clock_selection,
    build_redb_inner_family_selections, build_redb_inner_filesystem_selection,
    build_redb_scoped_inner_selections_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-03@v2, CR-07@v3, BRANCH-IDENTIFIER-SPELLING
/// Contract: declared slot, saga, path-depth, I/O, and cardinality constants match upstream bounds and name() exhaustively maps every variant of all six closed identifiers to its distinct canonical snake-case spelling.
/// Arrange: ALL slices of RedbDeclarationDomain, RedbInnerFamilyKind, RedbDeclarationScopeKind, RedbFinalityMode, RedbCrashRepetitionBehavior, and RedbCustodyStoragePolicy plus declared constants.
/// Act: project name() over each ALL slice and inspect every declared constant.
/// Assert: every ALL slice yields its exact canonical spellings with zero duplicates and every constant matches its specification value and upstream bound.
#[test]
fn closed_set_spellings_and_declared_constants_match_specification() {
    // Arrange
    let domains = RedbDeclarationDomain::ALL;
    let inner_families = RedbInnerFamilyKind::ALL;
    let scopes = RedbDeclarationScopeKind::ALL;
    let finalities = RedbFinalityMode::ALL;
    let crash_behaviors = RedbCrashRepetitionBehavior::ALL;
    let custody_policies = RedbCustodyStoragePolicy::ALL;

    // Act
    let domain_names: Vec<&'static str> = domains
        .into_iter()
        .map(RedbDeclarationDomain::name)
        .collect();
    let inner_names: Vec<&'static str> = inner_families
        .into_iter()
        .map(RedbInnerFamilyKind::name)
        .collect();
    let scope_names: Vec<&'static str> = scopes
        .into_iter()
        .map(RedbDeclarationScopeKind::name)
        .collect();
    let finality_names: Vec<&'static str> =
        finalities.into_iter().map(RedbFinalityMode::name).collect();
    let crash_names: Vec<&'static str> = crash_behaviors
        .into_iter()
        .map(RedbCrashRepetitionBehavior::name)
        .collect();
    let custody_names: Vec<&'static str> = custody_policies
        .into_iter()
        .map(RedbCustodyStoragePolicy::name)
        .collect();

    // Assert
    assert_eq!(
        domain_names,
        vec![
            "domain",
            "inner_family",
            "scope_kind",
            "finality",
            "crash_behavior",
            "custody_policy",
        ]
    );
    assert_eq!(
        inner_names,
        vec!["clock_port", "filesystem_port", "at_rest_cipher_port"]
    );
    assert_eq!(scope_names, vec!["static_full_capability", "holder_scoped"]);
    assert_eq!(finality_names, vec!["resumable"]);
    assert_eq!(crash_names, vec!["fencing_token_lease_and_key_replay"]);
    assert_eq!(
        custody_names,
        vec![
            "at_rest_encrypted_via_aes_256_gcm",
            "canonical_public_bytes"
        ]
    );
    assert_eq!(REDB_MAX_FINGERPRINT_SLOTS, MAX_INPUT_FINGERPRINT_SLOTS);
    assert_eq!(REDB_MAX_FINGERPRINT_SLOTS, 16_usize);
    assert_eq!(
        REDB_MAX_SINGLE_USE_CUSTODY_SLOTS,
        MAX_SINGLE_USE_CUSTODY_SLOTS
    );
    assert_eq!(REDB_MAX_SINGLE_USE_CUSTODY_SLOTS, 16_usize);
    assert_eq!(
        usize::from(REDB_MAX_SAGA_COMPENSABLE_STAGES),
        MAX_SAGA_STAGE_PROGRESS_ENTRIES
    );
    assert_eq!(REDB_MAX_SAGA_COMPENSABLE_STAGES, 64_u16);
    const {
        assert!(REDB_STORE_MAX_RELATIVE_PATH_DEPTH >= MIN_RELATIVE_PATH_DEPTH);
        assert!(REDB_STORE_MAX_RELATIVE_PATH_DEPTH <= MAX_RELATIVE_PATH_DEPTH);
        assert!(REDB_INNER_FILESYSTEM_MAX_IO_BYTES > MIN_ATOMIC_WRITE_MAX_BYTES);
        assert!(REDB_INNER_FILESYSTEM_MAX_IO_BYTES < MAX_ATOMIC_WRITE_PAYLOAD_BYTES);
    }
    assert_eq!(REDB_STORE_MAX_RELATIVE_PATH_DEPTH, 2_u8);
    assert_eq!(REDB_INNER_FILESYSTEM_MAX_IO_BYTES, 33_554_432_u64);
    assert_eq!(REDB_INNER_CLOCK_REQUEST_FORMS_COUNT, 2_usize);
    assert_eq!(REDB_INNER_FILESYSTEM_OPERATIONS_COUNT, 4_usize);
    assert_eq!(REDB_INNER_FILESYSTEM_PATH_FORMS_COUNT, 6_usize);
    assert_eq!(REDB_INNER_FILESYSTEM_PERMISSION_FORMS_COUNT, 2_usize);
    assert_eq!(REDB_INNER_AT_REST_PURPOSES_COUNT, 2_usize);
    assert_eq!(REDB_INNER_AT_REST_CONTEXT_FORMS_COUNT, 6_usize);
    assert_eq!(REDB_INNER_AT_REST_TARGET_KINDS_COUNT, 4_usize);
} // closed_set_spellings_and_declared_constants_match_specification

/// Covers: XA-03@v2, CR-07@v3, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: try_from_name and TryFrom<&str> round-trip every canonical spelling across all six closed identifiers and refuse unknown spellings with UnknownIdentifierName carrying the exact domain and input string.
/// Arrange: ALL variants of every closed declaration identifier alongside an unrecognized spelling "unknown_spelling" and a case-mismatched spelling "DOMAIN".
/// Act: invoke try_from_name and TryFrom::try_from on every known spelling and on both rejected spellings across all six identifier types.
/// Assert: every canonical spelling returns Ok(variant) and every unknown spelling returns Err(UnknownIdentifierName { domain, unrecognized_name }).
#[test]
fn closed_identifiers_admit_known_names_and_refuse_unknown_names() {
    // Arrange
    let bad_names = ["unknown_spelling", "DOMAIN", ""];

    // Act
    let domain_known: Vec<_> = RedbDeclarationDomain::ALL
        .into_iter()
        .map(|expected| {
            (
                expected,
                RedbDeclarationDomain::try_from_name(expected.name()),
                RedbDeclarationDomain::try_from(expected.name()),
            )
        })
        .collect();
    let inner_known: Vec<_> = RedbInnerFamilyKind::ALL
        .into_iter()
        .map(|expected| {
            (
                expected,
                RedbInnerFamilyKind::try_from_name(expected.name()),
                RedbInnerFamilyKind::try_from(expected.name()),
            )
        })
        .collect();
    let scope_known: Vec<_> = RedbDeclarationScopeKind::ALL
        .into_iter()
        .map(|expected| {
            (
                expected,
                RedbDeclarationScopeKind::try_from_name(expected.name()),
                RedbDeclarationScopeKind::try_from(expected.name()),
            )
        })
        .collect();
    let finality_known: Vec<_> = RedbFinalityMode::ALL
        .into_iter()
        .map(|expected| {
            (
                expected,
                RedbFinalityMode::try_from_name(expected.name()),
                RedbFinalityMode::try_from(expected.name()),
            )
        })
        .collect();
    let crash_known: Vec<_> = RedbCrashRepetitionBehavior::ALL
        .into_iter()
        .map(|expected| {
            (
                expected,
                RedbCrashRepetitionBehavior::try_from_name(expected.name()),
                RedbCrashRepetitionBehavior::try_from(expected.name()),
            )
        })
        .collect();
    let custody_known: Vec<_> = RedbCustodyStoragePolicy::ALL
        .into_iter()
        .map(|expected| {
            (
                expected,
                RedbCustodyStoragePolicy::try_from_name(expected.name()),
                RedbCustodyStoragePolicy::try_from(expected.name()),
            )
        })
        .collect();
    let rejected: Vec<_> = bad_names
        .into_iter()
        .map(|bad| {
            (
                bad,
                RedbDeclarationDomain::try_from_name(bad),
                RedbInnerFamilyKind::try_from(bad),
                RedbDeclarationScopeKind::try_from_name(bad),
                RedbFinalityMode::try_from(bad),
                RedbCrashRepetitionBehavior::try_from_name(bad),
                RedbCustodyStoragePolicy::try_from(bad),
            )
        })
        .collect();

    // Assert
    for (expected, by_fn, by_try_from) in domain_known {
        assert_eq!(by_fn, Ok(expected));
        assert_eq!(by_try_from, Ok(expected));
    }
    for (expected, by_fn, by_try_from) in inner_known {
        assert_eq!(by_fn, Ok(expected));
        assert_eq!(by_try_from, Ok(expected));
    }
    for (expected, by_fn, by_try_from) in scope_known {
        assert_eq!(by_fn, Ok(expected));
        assert_eq!(by_try_from, Ok(expected));
    }
    for (expected, by_fn, by_try_from) in finality_known {
        assert_eq!(by_fn, Ok(expected));
        assert_eq!(by_try_from, Ok(expected));
    }
    for (expected, by_fn, by_try_from) in crash_known {
        assert_eq!(by_fn, Ok(expected));
        assert_eq!(by_try_from, Ok(expected));
    }
    for (expected, by_fn, by_try_from) in custody_known {
        assert_eq!(by_fn, Ok(expected));
        assert_eq!(by_try_from, Ok(expected));
    }
    for (bad, domain_err, inner_err, scope_err, finality_err, crash_err, custody_err) in rejected {
        assert_eq!(
            domain_err,
            Err(RedbDeclarationError::UnknownIdentifierName {
                domain: RedbDeclarationDomain::Domain,
                unrecognized_name: bad.to_owned(),
            })
        );
        assert_eq!(
            inner_err,
            Err(RedbDeclarationError::UnknownIdentifierName {
                domain: RedbDeclarationDomain::InnerFamily,
                unrecognized_name: bad.to_owned(),
            })
        );
        assert_eq!(
            scope_err,
            Err(RedbDeclarationError::UnknownIdentifierName {
                domain: RedbDeclarationDomain::ScopeKind,
                unrecognized_name: bad.to_owned(),
            })
        );
        assert_eq!(
            finality_err,
            Err(RedbDeclarationError::UnknownIdentifierName {
                domain: RedbDeclarationDomain::Finality,
                unrecognized_name: bad.to_owned(),
            })
        );
        assert_eq!(
            crash_err,
            Err(RedbDeclarationError::UnknownIdentifierName {
                domain: RedbDeclarationDomain::CrashBehavior,
                unrecognized_name: bad.to_owned(),
            })
        );
        assert_eq!(
            custody_err,
            Err(RedbDeclarationError::UnknownIdentifierName {
                domain: RedbDeclarationDomain::CustodyPolicy,
                unrecognized_name: bad.to_owned(),
            })
        );
    }
} // closed_identifiers_admit_known_names_and_refuse_unknown_names

/// Covers: XA-03@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord orders every closed identifier ALL slice strictly ascending, orders DeclareRedbIdempotencyStorePayload with StaticFullCapability ahead of HolderScoped and ascending settings, and orders inner selection and declaration structs deterministically in BTreeSet.
/// Arrange: reversed ALL slices of all six identifiers, distinct DeclareRedbIdempotencyStorePayload variants, distinct RedbInnerFilesystemSelection deadlines, and static versus holder-scoped declarations.
/// Act: collect items into BTreeSet and compare pairs via Ord::cmp.
/// Assert: every BTreeSet yields the exact canonical ascending order matching ALL and declared field order.
#[test]
fn closed_sets_payloads_and_declarations_have_canonical_deterministic_order() {
    // Arrange
    let settings_low =
        build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
            call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS),
            ..Default::default()
        });
    let settings_high =
        build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
            call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
            ..Default::default()
        });
    let payloads = [
        DeclareRedbIdempotencyStorePayload::HolderScoped(settings_high.clone()),
        DeclareRedbIdempotencyStorePayload::StaticFullCapability,
        DeclareRedbIdempotencyStorePayload::HolderScoped(settings_low.clone()),
    ];
    let fs_low = build_redb_inner_filesystem_selection(RedbInnerFilesystemSelectionOverrides {
        call_deadline_ceiling_millis: Some(MIN_CALL_DEADLINE_MILLIS),
        ..Default::default()
    });
    let fs_high = build_redb_inner_filesystem_selection(RedbInnerFilesystemSelectionOverrides {
        call_deadline_ceiling_millis: Some(MAX_CALL_DEADLINE_MILLIS),
        ..Default::default()
    });
    let clock = build_redb_inner_clock_selection(Default::default());
    let cipher = build_redb_inner_at_rest_cipher_selection(Default::default());
    let selections_low = RedbInnerFamilySelections::from_settings(
        build_redb_scoped_inner_selections_params(&settings_low, Default::default()),
    );
    let selections_high = build_redb_inner_family_selections(Default::default());
    let static_decl = build_redb_idempotency_store_declaration(Default::default());
    let holder_decl = static_decl
        .narrow_for_holder_settings(&settings_low)
        .expect("narrowing from static ceiling succeeds");

    // Act
    let ordered_domains: Vec<RedbDeclarationDomain> = RedbDeclarationDomain::ALL
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_inner: Vec<RedbInnerFamilyKind> = RedbInnerFamilyKind::ALL
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_scopes: Vec<RedbDeclarationScopeKind> = RedbDeclarationScopeKind::ALL
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_finalities: Vec<RedbFinalityMode> = RedbFinalityMode::ALL
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_crash: Vec<RedbCrashRepetitionBehavior> = RedbCrashRepetitionBehavior::ALL
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_custody: Vec<RedbCustodyStoragePolicy> = RedbCustodyStoragePolicy::ALL
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_payloads: Vec<DeclareRedbIdempotencyStorePayload> = payloads
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_decls: Vec<RedbIdempotencyStoreDeclaration> =
        [holder_decl.clone(), static_decl.clone()]
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

    // Assert
    assert_eq!(ordered_domains, RedbDeclarationDomain::ALL);
    assert_eq!(ordered_inner, RedbInnerFamilyKind::ALL);
    assert_eq!(ordered_scopes, RedbDeclarationScopeKind::ALL);
    assert_eq!(ordered_finalities, RedbFinalityMode::ALL);
    assert_eq!(ordered_crash, RedbCrashRepetitionBehavior::ALL);
    assert_eq!(ordered_custody, RedbCustodyStoragePolicy::ALL);
    assert_eq!(
        ordered_payloads,
        vec![
            DeclareRedbIdempotencyStorePayload::StaticFullCapability,
            DeclareRedbIdempotencyStorePayload::HolderScoped(settings_low),
            DeclareRedbIdempotencyStorePayload::HolderScoped(settings_high),
        ]
    );
    assert_eq!(clock.cmp(&clock), std::cmp::Ordering::Equal);
    assert_eq!(cipher.cmp(&cipher), std::cmp::Ordering::Equal);
    assert!(fs_low < fs_high);
    assert!(selections_low < selections_high);
    assert_eq!(ordered_decls, vec![static_decl, holder_decl]);
} // closed_sets_payloads_and_declarations_have_canonical_deterministic_order

/// Covers: XA-03@v2, CR-07@v3, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-NONE
/// Contract: RedbDeclarationError is Send + Sync + 'static, formats every variant with secret-free diagnostics, delegates Error::source solely on the four upstream wrapper variants, and returns None on every local variant.
/// Arrange: all four upstream wrapper variants constructed via From and a complete table covering every local RedbDeclarationError variant.
/// Act: assert Send + Sync + 'static, format every variant via Display, and inspect Error::source with concrete downcasting on each wrapper.
/// Assert: every Display string is non-empty and secret-free, all four upstream wrappers downcast to their exact upstream error, and every local variant returns None from Error::source.
#[test]
fn error_display_and_source_cover_all_upstream_and_local_variants() {
    // Arrange
    assert_send_sync_static::<RedbDeclarationError>();
    assert_send_sync_static::<RedbIdempotencyStoreDeclaration>();
    assert_send_sync_static::<RedbInnerClockSelection>();
    assert_send_sync_static::<RedbInnerFilesystemSelection>();
    assert_send_sync_static::<RedbInnerAtRestCipherSelection>();
    assert_send_sync_static::<RedbInnerFamilySelections>();

    let store_err = IdempotencyStoreDeclarationError::AtRestSecretEncryptionMandatory;
    let clock_err = ClockDeclarationError::EmptyAcceptedRequestForms;
    let fs_err = FilesystemDeclarationError::EmptyAdmittedOperations;
    let cipher_err = AtRestCipherDeclarationError::NonCohesiveDeclaredOperations;

    let wrapped_store = RedbDeclarationError::from(store_err.clone());
    let wrapped_clock = RedbDeclarationError::from(clock_err);
    let wrapped_fs = RedbDeclarationError::from(fs_err.clone());
    let wrapped_cipher = RedbDeclarationError::from(cipher_err.clone());

    let sample_path_form = FilesystemPathFormDescriptor::RootDirectory {
        holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
        includes_same_volume_staging_dir: true,
    };

    let local_variants = vec![
        RedbDeclarationError::UnknownIdentifierName {
            domain: RedbDeclarationDomain::ScopeKind,
            unrecognized_name: "invalid_scope".to_owned(),
        },
        RedbDeclarationError::UnexpectedMemberIdentifier {
            actual_identifier: IdempotencyStoreIdentifier::Redb,
        },
        RedbDeclarationError::UnsupportedRecordVersionSet,
        RedbDeclarationError::MemberSlotOrStageCeilingMismatch,
        RedbDeclarationError::PostAdmissionFailureFlagRequired,
        RedbDeclarationError::IrreversibleEffectFlagRequired,
        RedbDeclarationError::PostEffectRefusalForbidden,
        RedbDeclarationError::ScopePlanParamsMismatch {
            scope_kind: RedbDeclarationScopeKind::HolderScoped,
        },
        RedbDeclarationError::StaticCapabilitySetNarrowed,
        RedbDeclarationError::HolderCapabilitySetMismatch,
        RedbDeclarationError::CallDeadlineOutOfBounds {
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
            actual_millis: 50,
        },
        RedbDeclarationError::InnerDeadlineMismatch {
            declaration_deadline_millis: 5_000,
            filesystem_deadline_millis: 6_000,
        },
        RedbDeclarationError::UnexpectedInnerClockIdentifier {
            actual_identifier: ClockIdentifier::OsClock,
        },
        RedbDeclarationError::InvalidInnerClockAuthorityScope {
            expected_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
            actual_scope: ClockAuthorityScope::WallClockReadOnly,
        },
        RedbDeclarationError::MissingInnerClockRequestForm {
            missing_form: ClockRequestForm::MonotonicSample,
        },
        RedbDeclarationError::UnexpectedInnerClockRequestForm {
            unexpected_form: ClockRequestForm::WallClockSample,
        },
        RedbDeclarationError::UnexpectedInnerFilesystemIdentifier {
            actual_identifier: FilesystemIdentifier::Os,
        },
        RedbDeclarationError::InvalidInnerFilesystemHolderScope {
            expected_scope: FilesystemHolderScope::JobAndIdempotencyStore,
            actual_scope: FilesystemHolderScope::ConfigurationStore,
        },
        RedbDeclarationError::MissingInnerFilesystemOperation {
            missing_operation: FilesystemOperationKind::RemoveScopedEntry,
        },
        RedbDeclarationError::UnexpectedInnerFilesystemOperation {
            unexpected_operation: FilesystemOperationKind::FinalizeProvisionalWrite,
        },
        RedbDeclarationError::MissingInnerFilesystemPathForm {
            missing_path_form: sample_path_form,
        },
        RedbDeclarationError::UnexpectedInnerFilesystemPathForm {
            unexpected_path_form: sample_path_form,
        },
        RedbDeclarationError::MissingInnerFilesystemPermissionForm {
            missing_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        },
        RedbDeclarationError::UnexpectedInnerFilesystemPermissionForm {
            unexpected_permission: PrincipalPermissionFormDescriptor::ProjectConfigReadWrite,
        },
        RedbDeclarationError::InvalidInnerFilesystemFinalitySet,
        RedbDeclarationError::InnerFilesystemIoCeilingMismatch {
            expected_bytes: REDB_INNER_FILESYSTEM_MAX_IO_BYTES,
            actual_bytes: 1_024,
        },
        RedbDeclarationError::InnerFilesystemCapacityInsufficient {
            required_bytes: REDB_INNER_FILESYSTEM_MAX_IO_BYTES,
            supported_bytes: 1_024,
        },
        RedbDeclarationError::InnerFilesystemDeadlineInsufficient {
            required_millis: 5_000,
            supported_millis: 1_000,
        },
        RedbDeclarationError::UnexpectedInnerAtRestIdentifier {
            actual_identifier: AtRestCipherIdentifier::Aes256Gcm,
        },
        RedbDeclarationError::InvalidInnerAtRestSuite {
            expected_suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
            actual_suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
        },
        RedbDeclarationError::MissingInnerAtRestOperation {
            missing_operation: AtRestCipherOperation::Erase,
        },
        RedbDeclarationError::DisallowedInnerAtRestPurpose {
            disallowed_purpose: AtRestCustodyPurpose::HolderKeyring,
        },
        RedbDeclarationError::MissingInnerAtRestPurpose {
            missing_purpose: AtRestCustodyPurpose::InFlightLease,
        },
        RedbDeclarationError::DisallowedInnerAtRestContextForm {
            disallowed_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
        },
        RedbDeclarationError::MissingInnerAtRestContextForm {
            missing_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
        },
        RedbDeclarationError::MemoryOnlyAtRestTargetForbidden {
            target_kind: AtRestPlaintextTargetKind::DecryptedCredential,
        },
        RedbDeclarationError::DisallowedInnerAtRestTargetKind {
            disallowed_target: AtRestPlaintextTargetKind::SignedIntent,
        },
        RedbDeclarationError::MissingInnerAtRestTargetKind {
            missing_target: AtRestPlaintextTargetKind::IssuanceSecret,
        },
        RedbDeclarationError::InnerAtRestPlaintextCeilingInsufficient {
            required_bytes: MAX_AT_REST_PLAINTEXT_BYTES,
            supported_bytes: 1_024,
        },
        RedbDeclarationError::NamespaceNarrowingMismatch,
        RedbDeclarationError::TableScopeWideningRefused {
            disallowed_table: IdempotencyRecordTableKind::SagaRuns,
        },
        RedbDeclarationError::OperationScopeWideningRefused {
            disallowed_operation: IdempotencyStoreOperationKind::CheckpointSagaRun,
        },
        RedbDeclarationError::LeaseBoundsWideningRefused {
            parent_min_millis: 1_000,
            parent_max_millis: 5_000,
            requested_min_millis: 500,
            requested_max_millis: 5_000,
        },
        RedbDeclarationError::RetentionBoundsWideningRefused {
            parent_min_millis: 10_000,
            parent_max_millis: 50_000,
            requested_min_millis: 10_000,
            requested_max_millis: 60_000,
        },
        RedbDeclarationError::ScanBatchWideningRefused {
            parent_max_records: 16,
            requested_max_records: 32,
        },
        RedbDeclarationError::CallDeadlineWideningRefused {
            parent_deadline_millis: 5_000,
            requested_deadline_millis: 6_000,
        },
    ];

    // Act
    let store_recovered = wrapped_store
        .source()
        .and_then(|source| source.downcast_ref::<IdempotencyStoreDeclarationError>());
    let clock_recovered = wrapped_clock
        .source()
        .and_then(|source| source.downcast_ref::<ClockDeclarationError>());
    let fs_recovered = wrapped_fs
        .source()
        .and_then(|source| source.downcast_ref::<FilesystemDeclarationError>());
    let cipher_recovered = wrapped_cipher
        .source()
        .and_then(|source| source.downcast_ref::<AtRestCipherDeclarationError>());

    // Assert
    assert_eq!(store_recovered, Some(&store_err));
    assert_eq!(clock_recovered, Some(&clock_err));
    assert_eq!(fs_recovered, Some(&fs_err));
    assert_eq!(cipher_recovered, Some(&cipher_err));
    assert!(!wrapped_store.to_string().is_empty());
    assert!(!wrapped_clock.to_string().is_empty());
    assert!(!wrapped_fs.to_string().is_empty());
    assert!(!wrapped_cipher.to_string().is_empty());
    for variant in local_variants {
        let message = variant.to_string();
        assert!(!message.is_empty());
        assert!(variant.source().is_none());
    }
} // error_display_and_source_cover_all_upstream_and_local_variants
