//! Unit tests covering closed declaration identifiers, canonical closed-set ordering,
//! `RedbStorageDeclarationError` traits, `declare_redb_storage`, `mock_declare_redb_storage`,
//! and seeded `proptest` invariants for [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use proptest::prelude::Strategy;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use storage_port::declaration::{
    StorageCheckpointForm, StorageCrashRepetitionBehavior, StorageCrossSlotRelation,
    StorageDeclarationError, StorageFinalityMode, StorageIdentifier, StorageInnerBackingKind,
    StorageRootIdentifier, StorageSchemaVersion, StorageTableSchemaForm, StorageTransactionForm,
};

use crate::settings::{
    MAX_REDB_CACHE_SIZE_BYTES, MAX_REDB_CALL_DEADLINE_MILLIS, MIN_REDB_CACHE_SIZE_BYTES,
    MIN_REDB_CALL_DEADLINE_MILLIS, RedbStorageSettingsOverrides, build_redb_storage_settings,
};

use super::{
    DeclareRedbStorageFn, DeclareRedbStoragePayload, DeclareRedbStorageSuccessReturn,
    REDB_STORAGE_MAX_OPERATIONS_PER_TRANSACTION, REDB_STORAGE_REQUIRED_CROSS_SLOT_RELATIONS_COUNT,
    REDB_STORAGE_SUPPORTED_CHECKPOINT_FORMS_COUNT, REDB_STORAGE_SUPPORTED_STORE_ROOTS_COUNT,
    REDB_STORAGE_SUPPORTED_TABLE_SCHEMAS_COUNT, REDB_STORAGE_SUPPORTED_TRANSACTION_FORMS_COUNT,
    RedbStorageDeclarationDomain, RedbStorageDeclarationError, RedbStorageDeclarationScopeKind,
    RedbStorageInnerFamilyKind, arb_redb_storage_declaration, build_declare_redb_storage_deps,
    build_declare_redb_storage_params, build_declare_redb_storage_success_return,
    build_redb_storage_declaration, declare_redb_storage, mock_declare_redb_storage,
};

const PROPTEST_SEED: u64 = 0xD3C1_A4A7_1045_0013;
const PROPTEST_SAMPLE_COUNT: usize = 32;

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-03@v2, SW-05@v2, ST-02, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME
/// Contract: every closed declaration identifier enum maps all variants to distinct canonical lowercase snake-case spellings that round-trip through try_from_name and TryFrom<&str>.
/// Arrange: ALL slices for RedbStorageDeclarationDomain, RedbStorageDeclarationScopeKind, and RedbStorageInnerFamilyKind.
/// Act: project name() across each ALL slice and admit every spelling via try_from_name and TryFrom::try_from.
/// Assert: spellings match the exact specification tables and both boundary admissions round-trip to the original variants.
#[test]
fn closed_identifiers_round_trip_canonical_spellings() {
    // Arrange
    let domains = RedbStorageDeclarationDomain::ALL;
    let scopes = RedbStorageDeclarationScopeKind::ALL;
    let families = RedbStorageInnerFamilyKind::ALL;

    // Act
    let domain_names: Vec<&'static str> = domains
        .into_iter()
        .map(RedbStorageDeclarationDomain::name)
        .collect();
    let domain_roundtrip: Vec<_> = domain_names
        .iter()
        .map(|name| {
            (
                RedbStorageDeclarationDomain::try_from_name(name),
                RedbStorageDeclarationDomain::try_from(*name),
            )
        })
        .collect();

    let scope_names: Vec<&'static str> = scopes
        .into_iter()
        .map(RedbStorageDeclarationScopeKind::name)
        .collect();
    let scope_roundtrip: Vec<_> = scope_names
        .iter()
        .map(|name| {
            (
                RedbStorageDeclarationScopeKind::try_from_name(name),
                RedbStorageDeclarationScopeKind::try_from(*name),
            )
        })
        .collect();

    let family_names: Vec<&'static str> = families
        .into_iter()
        .map(RedbStorageInnerFamilyKind::name)
        .collect();
    let family_roundtrip: Vec<_> = family_names
        .iter()
        .map(|name| {
            (
                RedbStorageInnerFamilyKind::try_from_name(name),
                RedbStorageInnerFamilyKind::try_from(*name),
            )
        })
        .collect();

    // Assert
    assert_eq!(domain_names, vec!["domain", "scope_kind", "inner_family"]);
    for (expected, (by_fn, by_try_from)) in domains.into_iter().zip(domain_roundtrip) {
        assert_eq!(by_fn, Ok(expected));
        assert_eq!(by_try_from, Ok(expected));
    }

    assert_eq!(scope_names, vec!["static_full_capability", "holder_scoped"]);
    for (expected, (by_fn, by_try_from)) in scopes.into_iter().zip(scope_roundtrip) {
        assert_eq!(by_fn, Ok(expected));
        assert_eq!(by_try_from, Ok(expected));
    }

    assert_eq!(family_names, vec!["filesystem_port"]);
    for (expected, (by_fn, by_try_from)) in families.into_iter().zip(family_roundtrip) {
        assert_eq!(by_fn, Ok(expected));
        assert_eq!(by_try_from, Ok(expected));
    }
} // closed_identifiers_round_trip_canonical_spellings

/// Covers: XA-03@v2, ST-02, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: unrecognized spellings fail closed with UnknownIdentifierName carrying the exact domain and unrecognized spelling across all three closed identifier enums.
/// Arrange: unknown spellings for domain, scope_kind, and inner_family including uppercase and empty strings.
/// Act: invoke try_from_name and TryFrom<&str> on each unrecognized spelling.
/// Assert: each call returns Err(UnknownIdentifierName { domain, unrecognized_name }) with matching domain.
#[test]
fn closed_identifiers_refuse_unknown_spellings_fail_closed() {
    // Arrange
    let bad_domain = "DOMAIN";
    let bad_scope = "unrestricted";
    let bad_family = "";

    // Act
    let domain_err = RedbStorageDeclarationDomain::try_from_name(bad_domain);
    let scope_err = RedbStorageDeclarationScopeKind::try_from(bad_scope);
    let family_err = RedbStorageInnerFamilyKind::try_from_name(bad_family);

    // Assert
    assert_eq!(
        domain_err,
        Err(RedbStorageDeclarationError::UnknownIdentifierName {
            domain: RedbStorageDeclarationDomain::Domain,
            unrecognized_name: bad_domain.to_owned(),
        })
    );
    assert_eq!(
        scope_err,
        Err(RedbStorageDeclarationError::UnknownIdentifierName {
            domain: RedbStorageDeclarationDomain::ScopeKind,
            unrecognized_name: bad_scope.to_owned(),
        })
    );
    assert_eq!(
        family_err,
        Err(RedbStorageDeclarationError::UnknownIdentifierName {
            domain: RedbStorageDeclarationDomain::InnerFamily,
            unrecognized_name: bad_family.to_owned(),
        })
    );
} // closed_identifiers_refuse_unknown_spellings_fail_closed

/// Covers: XA-03@v2, SW-05@v2, ST-02, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord orders all closed-set ALL slices strictly ascending and orders DeclareRedbStoragePayload, RedbStorageDeclaration, and DeclareRedbStorageSuccessReturn deterministically.
/// Arrange: reversed ALL slices, StaticFullCapability vs HolderScoped payloads, and built static vs holder-scoped declarations.
/// Act: collect reversed ALL slices into BTreeSets and compare payloads, declarations, and success returns under Ord.
/// Assert: every BTreeSet reproduces ALL in declaration order and StaticFullCapability orders ahead of HolderScoped.
#[test]
fn closed_sets_and_records_order_deterministically() {
    // Arrange
    let deps = build_declare_redb_storage_deps(Default::default());
    let params = build_declare_redb_storage_params(Default::default());
    let settings = build_redb_storage_settings(RedbStorageSettingsOverrides {
        scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
        ..Default::default()
    });
    let static_payload = DeclareRedbStoragePayload::StaticFullCapability;
    let holder_payload = DeclareRedbStoragePayload::HolderScoped(settings);
    let static_ret = declare_redb_storage(&deps, params, static_payload.clone());
    let holder_ret = declare_redb_storage(&deps, params, holder_payload.clone());

    // Act
    let ordered_domains: Vec<_> = RedbStorageDeclarationDomain::ALL
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_scopes: Vec<_> = RedbStorageDeclarationScopeKind::ALL
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_families: Vec<_> = RedbStorageInnerFamilyKind::ALL
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(ordered_domains, RedbStorageDeclarationDomain::ALL);
    assert_eq!(ordered_scopes, RedbStorageDeclarationScopeKind::ALL);
    assert_eq!(ordered_families, RedbStorageInnerFamilyKind::ALL);
    assert!(static_payload < holder_payload);
    let Ok(static_ok) = static_ret else {
        panic!("static full-capability declaration must succeed");
    };
    let Ok(holder_ok) = holder_ret else {
        panic!("holder-scoped declaration must succeed");
    };
    assert!(static_ok.declaration < holder_ok.declaration);
    assert!(static_ok < holder_ok);
} // closed_sets_and_records_order_deterministically

/// Covers: XA-03@v2, SW-05@v2, ST-02, BRANCH-DECLARE-STATIC-FULL-CAPABILITY
/// Contract: declare_redb_storage with StaticFullCapability constructs the unnarrowed StorageDeclaration across all 6 store roots, 17 table schemas, 51 transaction forms, 30 checkpoint forms, 5 cross-slot relations, V1..=V1, ScopedFilesystem, ACID resumable finality, None database_path, and ceiling cache/deadline bounds.
/// Arrange: built fieldless deps and params, StaticFullCapability payload, and DeclareRedbStorageFn signature binding.
/// Act: invoke declare_redb_storage and inspect all capability counts, finality flags, bounds, and declared inner families.
/// Assert: returned declaration matches every static full-capability invariant and constant.
#[test]
fn declare_redb_storage_static_full_capability_binds_full_catalog() {
    // Arrange
    let deps = build_declare_redb_storage_deps(Default::default());
    let params = build_declare_redb_storage_params(Default::default());
    let func: DeclareRedbStorageFn = declare_redb_storage;

    // Act
    let result = func(
        &deps,
        params,
        DeclareRedbStoragePayload::StaticFullCapability,
    );

    // Assert
    let Ok(DeclareRedbStorageSuccessReturn { declaration }) = result else {
        panic!("StaticFullCapability declaration must succeed");
    };
    let member = declaration.member_declaration();
    assert_eq!(
        declaration.scope_kind(),
        RedbStorageDeclarationScopeKind::StaticFullCapability
    );
    assert_eq!(declaration.member_id(), StorageIdentifier::Redb);
    assert_eq!(declaration.database_path(), None);
    assert_eq!(declaration.cache_size_bytes(), MAX_REDB_CACHE_SIZE_BYTES);
    assert_eq!(
        declaration.call_deadline_millis(),
        MAX_REDB_CALL_DEADLINE_MILLIS
    );
    assert_eq!(
        declaration.declared_inner_families(),
        BTreeSet::from([RedbStorageInnerFamilyKind::Filesystem])
    );
    assert_eq!(
        member.scoped_store_roots().len(),
        REDB_STORAGE_SUPPORTED_STORE_ROOTS_COUNT
    );
    assert_eq!(
        member.accepted_table_schemas().len(),
        REDB_STORAGE_SUPPORTED_TABLE_SCHEMAS_COUNT
    );
    assert_eq!(
        member.accepted_transaction_forms().len(),
        REDB_STORAGE_SUPPORTED_TRANSACTION_FORMS_COUNT
    );
    assert_eq!(
        member.accepted_checkpoint_forms().len(),
        REDB_STORAGE_SUPPORTED_CHECKPOINT_FORMS_COUNT
    );
    assert_eq!(
        member.min_retained_schema_version(),
        StorageSchemaVersion::V1
    );
    assert_eq!(
        member.max_supported_schema_version(),
        StorageSchemaVersion::V1
    );
    assert_eq!(
        member.max_operations_per_transaction(),
        REDB_STORAGE_MAX_OPERATIONS_PER_TRANSACTION
    );
    assert_eq!(
        member.cross_slot_relations().len(),
        REDB_STORAGE_REQUIRED_CROSS_SLOT_RELATIONS_COUNT
    );
    assert_eq!(
        member.inner_backing(),
        StorageInnerBackingKind::ScopedFilesystem
    );
    assert!(member.performs_irreversible_effect());
    assert_eq!(member.finality_mode(), Some(StorageFinalityMode::Resumable));
    assert_eq!(
        member.crash_repetition(),
        StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent
    );
    assert!(member.can_raise_post_admission_refusal());
    assert!(!member.refusal_can_follow_own_effect());
} // declare_redb_storage_static_full_capability_binds_full_catalog

/// Covers: ST-02, XA-03@v2, BRANCH-DECLARE-HOLDER-SCOPED-NO-TABLE-SCHEMAS
/// Contract: declare_redb_storage refuses HolderScoped settings whose scoped_store_roots contain only Temporary because no StorageTableId owns Temporary.
/// Arrange: built RedbStorageSettings scoped exclusively to StorageRootIdentifier::Temporary.
/// Act: invoke declare_redb_storage with HolderScoped(settings).
/// Assert: returns Err(RedbStorageDeclarationError::NoTableSchemasForScopedStoreRoots).
#[test]
fn declare_redb_storage_holder_scoped_refuses_temporary_only_roots() {
    // Arrange
    let deps = build_declare_redb_storage_deps(Default::default());
    let params = build_declare_redb_storage_params(Default::default());
    let temporary_only = build_redb_storage_settings(RedbStorageSettingsOverrides {
        scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::Temporary])),
        ..Default::default()
    });

    // Act
    let result = declare_redb_storage(
        &deps,
        params,
        DeclareRedbStoragePayload::HolderScoped(temporary_only),
    );

    // Assert
    assert_eq!(
        result,
        Err(RedbStorageDeclarationError::NoTableSchemasForScopedStoreRoots)
    );
} // declare_redb_storage_holder_scoped_refuses_temporary_only_roots

/// Covers: ST-02, SW-05@v2, XA-03@v2, BRANCH-DECLARE-HOLDER-SCOPED-VALID
/// Contract: declare_redb_storage with HolderScoped settings containing a table-owning root (even paired with Temporary) narrows table schemas, transaction forms, checkpoint forms, database_path, cache_size_bytes, and call_deadline_millis exactly to the holder's settings.
/// Arrange: built RedbStorageSettings scoped to PlaintextCas and Temporary with explicit min cache and deadline bounds.
/// Act: invoke declare_redb_storage with HolderScoped(settings).
/// Assert: returns HolderScoped declaration whose roots, 1 CasIndex schema, 3 transaction forms, 10 checkpoint forms, database_path, cache_size_bytes, and call_deadline_millis match settings.
#[test]
fn declare_redb_storage_holder_scoped_narrows_to_admitted_settings() {
    // Arrange
    let deps = build_declare_redb_storage_deps(Default::default());
    let params = build_declare_redb_storage_params(Default::default());
    let roots = BTreeSet::from([
        StorageRootIdentifier::PlaintextCas,
        StorageRootIdentifier::Temporary,
    ]);
    let settings = build_redb_storage_settings(RedbStorageSettingsOverrides {
        scoped_store_roots: Some(roots.clone()),
        database_path: Some("var/lib/chaintorrent/cas_holder.redb".to_owned()),
        cache_size_bytes: Some(MIN_REDB_CACHE_SIZE_BYTES),
        call_deadline_millis: Some(MIN_REDB_CALL_DEADLINE_MILLIS),
    });

    // Act
    let result = declare_redb_storage(
        &deps,
        params,
        DeclareRedbStoragePayload::HolderScoped(settings),
    );

    // Assert
    let Ok(DeclareRedbStorageSuccessReturn { declaration }) = result else {
        panic!("HolderScoped declaration with PlaintextCas + Temporary must succeed");
    };
    let member = declaration.member_declaration();
    assert_eq!(
        declaration.scope_kind(),
        RedbStorageDeclarationScopeKind::HolderScoped
    );
    assert_eq!(member.scoped_store_roots(), &roots);
    assert_eq!(
        member.accepted_table_schemas(),
        &BTreeSet::from([StorageTableSchemaForm::CasIndex {
            schema_version: StorageSchemaVersion::V1,
        }])
    );
    assert_eq!(member.accepted_transaction_forms().len(), 3);
    assert_eq!(member.accepted_checkpoint_forms().len(), 10);
    assert_eq!(
        declaration.database_path(),
        Some("var/lib/chaintorrent/cas_holder.redb")
    );
    assert_eq!(declaration.cache_size_bytes(), MIN_REDB_CACHE_SIZE_BYTES);
    assert_eq!(
        declaration.call_deadline_millis(),
        MIN_REDB_CALL_DEADLINE_MILLIS
    );
} // declare_redb_storage_holder_scoped_narrows_to_admitted_settings

/// Covers: XA-03@v2, SW-05@v2, ST-02, BRANCH-DECLARATION-TRY-NEW-MEMBER-OR-VERSION-INVALID
/// Contract: RedbStorageDeclarationError is Send + Sync + 'static, formats non-empty secret-free Display text on every variant, returns Some(inner) via Error::source strictly on StorageDeclaration(inner), and returns None on all other variants.
/// Arrange: one instance of every RedbStorageDeclarationError variant including a wrapped StorageDeclarationError.
/// Act: check Send + Sync + 'static, format each variant via Display, and inspect Error::source().
/// Assert: StorageDeclaration downcasts to the exact StorageDeclarationError while all 21 other variants return None from Error::source and non-empty Display output.
#[test]
fn declaration_error_surface_formats_and_exposes_upstream_source_only() {
    // Arrange
    assert_send_sync_static::<RedbStorageDeclarationError>();
    let inner = StorageDeclarationError::InvalidStorageDeclaration;
    let wrapped = RedbStorageDeclarationError::from(inner.clone());
    let local_variants = [
        RedbStorageDeclarationError::UnknownIdentifierName {
            domain: RedbStorageDeclarationDomain::ScopeKind,
            unrecognized_name: "bad".to_owned(),
        },
        RedbStorageDeclarationError::UnexpectedMemberIdentifier {
            actual_identifier: StorageIdentifier::Redb,
        },
        RedbStorageDeclarationError::UnsupportedSchemaVersionRange {
            min_retained: StorageSchemaVersion::V1,
            max_supported: StorageSchemaVersion::V1,
        },
        RedbStorageDeclarationError::UnexpectedOperationBatchCeiling {
            expected_max_operations: REDB_STORAGE_MAX_OPERATIONS_PER_TRANSACTION,
            actual_max_operations: 8,
        },
        RedbStorageDeclarationError::MissingRequiredCrossSlotRelation {
            missing_relation: StorageCrossSlotRelation::SeparateCasAndCiphertextBudgets,
        },
        RedbStorageDeclarationError::UnexpectedInnerBacking {
            actual_backing: StorageInnerBackingKind::None,
        },
        RedbStorageDeclarationError::InvalidFinalityContract,
        RedbStorageDeclarationError::ScopeSettingsMismatch {
            scope_kind: RedbStorageDeclarationScopeKind::HolderScoped,
        },
        RedbStorageDeclarationError::NoTableSchemasForScopedStoreRoots,
        RedbStorageDeclarationError::CacheSizeOutOfBounds {
            actual_bytes: 1,
            min_bytes: MIN_REDB_CACHE_SIZE_BYTES,
            max_bytes: MAX_REDB_CACHE_SIZE_BYTES,
        },
        RedbStorageDeclarationError::CallDeadlineOutOfBounds {
            actual_millis: 1,
            min_millis: MIN_REDB_CALL_DEADLINE_MILLIS,
            max_millis: MAX_REDB_CALL_DEADLINE_MILLIS,
        },
        RedbStorageDeclarationError::StoreRootScopeWideningRefused {
            disallowed_root: StorageRootIdentifier::OwnedCiphertext,
        },
        RedbStorageDeclarationError::CacheSizeWideningRefused {
            parent_cache_size_bytes: MIN_REDB_CACHE_SIZE_BYTES,
            requested_cache_size_bytes: MAX_REDB_CACHE_SIZE_BYTES,
        },
        RedbStorageDeclarationError::CallDeadlineWideningRefused {
            parent_deadline_millis: MIN_REDB_CALL_DEADLINE_MILLIS,
            requested_deadline_millis: MAX_REDB_CALL_DEADLINE_MILLIS,
        },
        RedbStorageDeclarationError::DatabasePathNarrowingMismatch,
        RedbStorageDeclarationError::PlanStoreRootOutOfScope {
            store_root: StorageRootIdentifier::PlaintextCas,
        },
        RedbStorageDeclarationError::PlanTableSchemaUnaccepted {
            table_schema: StorageTableSchemaForm::ALL[0],
        },
        RedbStorageDeclarationError::PlanTransactionFormUnaccepted {
            transaction_form: StorageTransactionForm::ALL[0],
        },
        RedbStorageDeclarationError::PlanBatchOperationsExceedCeiling {
            requested_operations: 16,
            max_operations: 8,
        },
        RedbStorageDeclarationError::PlanCheckpointFormUnaccepted {
            checkpoint_form: StorageCheckpointForm::ALL[0],
        },
        RedbStorageDeclarationError::PlanSchemaVersionOutsideRetainedRange {
            schema_version: StorageSchemaVersion::V1,
        },
    ];

    // Act
    let recovered = wrapped
        .source()
        .and_then(|source| source.downcast_ref::<StorageDeclarationError>());
    let wrapped_text = wrapped.to_string();

    // Assert
    assert_eq!(recovered, Some(&inner));
    assert!(!wrapped_text.is_empty());
    for err in local_variants {
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_none());
    }
} // declaration_error_surface_formats_and_exposes_upstream_source_only

/// Covers: XA-03@v2, SW-05@v2, ST-02, BRANCH-DECLARE-STATIC-FULL-CAPABILITY, BRANCH-DECLARE-HOLDER-SCOPED-VALID
/// Contract: mock_declare_redb_storage satisfies DeclareRedbStorageFn and seeded arb_redb_storage_declaration generates both StaticFullCapability and HolderScoped declarations satisfying all invariants.
/// Arrange: deterministic ChaCha TestRunner seeded with PROPTEST_SEED and mock_declare_redb_storage bound to DeclareRedbStorageFn.
/// Act: invoke mock_declare_redb_storage and draw PROPTEST_SAMPLE_COUNT bounded samples from arb_redb_storage_declaration.
/// Assert: mock returns the built static declaration and generated samples cover both scope kinds with consistent form counts and inner families.
#[test]
fn mock_and_seeded_declaration_generator_cover_both_scope_kinds() {
    // Arrange
    let deps = build_declare_redb_storage_deps(Default::default());
    let params = build_declare_redb_storage_params(Default::default());
    let mock_fn: DeclareRedbStorageFn = mock_declare_redb_storage;
    let [s0, s1, s2, s3, s4, s5, s6, s7] = PROPTEST_SEED.to_le_bytes();
    let seed_bytes = [
        s0, s1, s2, s3, s4, s5, s6, s7, s7, s6, s5, s4, s3, s2, s1, s0, s0, s2, s4, s6, s1, s3, s5,
        s7, 0x5A, 0xA5, 0x3C, 0xC3, s0, s3, s5, s7,
    ];
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes),
    );
    let strategy = arb_redb_storage_declaration();

    // Act
    let mock_result = mock_fn(
        &deps,
        params,
        DeclareRedbStoragePayload::StaticFullCapability,
    );
    let mut samples = Vec::with_capacity(PROPTEST_SAMPLE_COUNT);
    for _ in 0..PROPTEST_SAMPLE_COUNT {
        let Ok(tree) = strategy.new_tree(&mut runner) else {
            panic!("seeded declaration strategy must yield a value tree");
        };
        samples.push(tree.current());
    }

    // Assert
    let mut saw_static = false;
    let mut saw_holder = false;
    for decl in samples {
        assert_eq!(decl.member_id(), StorageIdentifier::Redb);
        assert_eq!(
            decl.declared_inner_families(),
            BTreeSet::from([RedbStorageInnerFamilyKind::Filesystem])
        );
        match decl.scope_kind() {
            RedbStorageDeclarationScopeKind::StaticFullCapability => {
                saw_static = true;
                assert_eq!(decl.database_path(), None);
            }
            RedbStorageDeclarationScopeKind::HolderScoped => {
                saw_holder = true;
                assert!(decl.database_path().is_some());
            }
        }
    }
    assert_eq!(
        mock_result,
        Ok(build_declare_redb_storage_success_return(Default::default()))
    );
    assert_eq!(
        build_redb_storage_declaration(Default::default()).scope_kind(),
        RedbStorageDeclarationScopeKind::StaticFullCapability
    );
    assert!(saw_static);
    assert!(saw_holder);
} // mock_and_seeded_declaration_generator_cover_both_scope_kinds
