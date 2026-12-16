//! Unit tests for closed-set ordering, identifier boundary admissions, and holder-scope, operation, permission, persistence, and effect predicates in [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleObjectRole};

use super::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptorOverrides, CompensableActionKind,
    CompensableWiringDescriptorOverrides, ContentShardingLayout, FilesystemCrashRepetitionPolicy,
    FilesystemDeclarationDomain, FilesystemDeclarationError, FilesystemDeclarationOverrides,
    FilesystemEffectDeclaration, FilesystemFinalityDeclarationOverrides, FilesystemFinalityMode,
    FilesystemHolderScope, FilesystemIdentifier, FilesystemInputSlot,
    FilesystemInputSlotFormsOverrides, FilesystemOperationKind,
    FilesystemOutputFormDescriptorOverrides, FilesystemPathFormDescriptor, FilesystemPathFormKind,
    FilesystemStagePlanParamsOverrides, PayloadPersistenceClass, PayloadPersistenceKind,
    PrincipalPermissionFormDescriptor, build_atomic_write_form_descriptor,
    build_compensable_wiring_descriptor, build_filesystem_declaration,
    build_filesystem_finality_declaration, build_filesystem_input_slot_forms,
    build_filesystem_output_form_descriptor, build_filesystem_stage_plan_params,
};

fn assert_identifier_all_strictly_ordered<T>(
    label: &str,
    all: &[T],
    name_fn: fn(T) -> &'static str,
    wire_fn: fn(T) -> u8,
) where
    T: Copy + Ord + std::fmt::Debug,
{
    assert!(!all.is_empty(), "{label}: ALL must be non-empty");
    assert_eq!(
        wire_fn(all[0]),
        1_u8,
        "{label}: wire codes must start at 1_u8"
    );
    let mut seen_names = BTreeSet::new();
    for pair in all.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{label}: ALL must be strictly ascending under Ord: {:?} vs {:?}",
            pair[0],
            pair[1]
        );
        assert!(
            wire_fn(pair[0]) < wire_fn(pair[1]),
            "{label}: wire_code must ascend strictly over ALL: {:?} vs {:?}",
            pair[0],
            pair[1]
        );
    }
    for &member in all {
        assert!(
            seen_names.insert(name_fn(member)),
            "{label}: duplicate canonical spelling {}",
            name_fn(member)
        );
    }
    let collected: BTreeSet<T> = all.iter().copied().rev().collect();
    let iterated: Vec<T> = collected.into_iter().collect();
    assert_eq!(iterated, all, "{label}: BTreeSet order must equal ALL");
}

/// Covers: SI-05, PR-04, BRANCH-CLOSED-SET-ORDER
/// Contract: every parameterless closed identifier enum's ALL slice is strictly ascending under derived Ord and wire_code starting at 1_u8 and matches BTreeSet iteration order.
/// Arrange: ALL slices across all thirteen closed identifier enums in declaration.
/// Act: verify adjacent Ord and wire_code inequalities, distinct spellings, and reverse-inserted BTreeSet iteration order.
/// Assert: all thirteen ALL slices are strictly ascending in Ord and wire_code with unique snake-case names and identical BTreeSet iteration order.
#[test]
fn closed_identifier_enums_order_strictly_with_all_and_wire_codes() {
    // Arrange
    let domain_all = &FilesystemDeclarationDomain::ALL;
    let id_all = &FilesystemIdentifier::ALL;
    let scope_all = &FilesystemHolderScope::ALL;
    let op_all = &FilesystemOperationKind::ALL;
    let path_kind_all = &FilesystemPathFormKind::ALL;
    let shard_all = &ContentShardingLayout::ALL;
    let perm_all = &PrincipalPermissionFormDescriptor::ALL;
    let persist_all = &PayloadPersistenceKind::ALL;
    let replace_all = &AtomicTargetReplacementPolicy::ALL;
    let finality_all = &FilesystemFinalityMode::ALL;
    let crash_all = &FilesystemCrashRepetitionPolicy::ALL;
    let action_all = &CompensableActionKind::ALL;
    let slot_all = &FilesystemInputSlot::ALL;

    // Act
    let reversed_domains: BTreeSet<_> = domain_all.iter().copied().rev().collect();
    let ordered_domains: Vec<_> = reversed_domains.into_iter().collect();

    // Assert
    assert_eq!(ordered_domains, domain_all);
    assert_identifier_all_strictly_ordered(
        "FilesystemDeclarationDomain",
        domain_all,
        FilesystemDeclarationDomain::name,
        FilesystemDeclarationDomain::wire_code,
    );
    assert_identifier_all_strictly_ordered(
        "FilesystemIdentifier",
        id_all,
        FilesystemIdentifier::name,
        FilesystemIdentifier::wire_code,
    );
    assert_identifier_all_strictly_ordered(
        "FilesystemHolderScope",
        scope_all,
        FilesystemHolderScope::name,
        FilesystemHolderScope::wire_code,
    );
    assert_identifier_all_strictly_ordered(
        "FilesystemOperationKind",
        op_all,
        FilesystemOperationKind::name,
        FilesystemOperationKind::wire_code,
    );
    assert_identifier_all_strictly_ordered(
        "FilesystemPathFormKind",
        path_kind_all,
        FilesystemPathFormKind::name,
        FilesystemPathFormKind::wire_code,
    );
    assert_identifier_all_strictly_ordered(
        "ContentShardingLayout",
        shard_all,
        ContentShardingLayout::name,
        ContentShardingLayout::wire_code,
    );
    assert_identifier_all_strictly_ordered(
        "PrincipalPermissionFormDescriptor",
        perm_all,
        PrincipalPermissionFormDescriptor::name,
        PrincipalPermissionFormDescriptor::wire_code,
    );
    assert_identifier_all_strictly_ordered(
        "PayloadPersistenceKind",
        persist_all,
        PayloadPersistenceKind::name,
        PayloadPersistenceKind::wire_code,
    );
    assert_identifier_all_strictly_ordered(
        "AtomicTargetReplacementPolicy",
        replace_all,
        AtomicTargetReplacementPolicy::name,
        AtomicTargetReplacementPolicy::wire_code,
    );
    assert_identifier_all_strictly_ordered(
        "FilesystemFinalityMode",
        finality_all,
        FilesystemFinalityMode::name,
        FilesystemFinalityMode::wire_code,
    );
    assert_identifier_all_strictly_ordered(
        "FilesystemCrashRepetitionPolicy",
        crash_all,
        FilesystemCrashRepetitionPolicy::name,
        FilesystemCrashRepetitionPolicy::wire_code,
    );
    assert_identifier_all_strictly_ordered(
        "CompensableActionKind",
        action_all,
        CompensableActionKind::name,
        CompensableActionKind::wire_code,
    );
    assert_identifier_all_strictly_ordered(
        "FilesystemInputSlot",
        slot_all,
        FilesystemInputSlot::name,
        FilesystemInputSlot::wire_code,
    );
} // closed_identifier_enums_order_strictly_with_all_and_wire_codes

/// Covers: SI-05, PR-04, BRANCH-CLOSED-SET-ORDER
/// Contract: parameterized closed-set enums and ordered descriptor/plan/declaration structs order deterministically by variant then declared fields.
/// Arrange: one sample per parameterized enum variant in declared order, single-field variations on parameterized enums and multi-value ordered structs, and the unique valid CompensableWiringDescriptor.
/// Act: compare adjacent parameterized variants, field variations, reflexive CompensableWiringDescriptor ordering, and BTreeSet insertion order.
/// Assert: every variant sequence and distinct struct pair orders strictly in declared order, and CompensableWiringDescriptor compares Ordering::Equal.
#[test]
fn parameterized_enums_and_ordered_structs_order_by_variant_and_declared_fields() {
    // Arrange
    let path_variants = [
        FilesystemPathFormDescriptor::RootDirectory {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            includes_same_volume_staging_dir: false,
        },
        FilesystemPathFormDescriptor::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            max_relative_depth: 1,
        },
        FilesystemPathFormDescriptor::IdentityPartitioned {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            optional_deployment_form: None,
            max_relative_depth: 1,
        },
        FilesystemPathFormDescriptor::ContentAddressedMerkle {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
            object_role: MerkleObjectRole::Plaintext,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            sharding_layout: ContentShardingLayout::TwoPrefixLevels,
        },
        FilesystemPathFormDescriptor::SameVolumeStagingTemp {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            scope_kind: IdempotencyScopeKind::StageExecution,
        },
    ];
    let named_depth_low = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        max_relative_depth: 2,
    };
    let named_depth_high = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        max_relative_depth: 5,
    };
    let persist_public = PayloadPersistenceClass::PublicOrAtRestCiphertext;
    let persist_secret_small = PayloadPersistenceClass::CustodyProtectedSecret {
        secret_form: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 16,
        },
    };
    let persist_secret_large = PayloadPersistenceClass::CustodyProtectedSecret {
        secret_form: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 64,
        },
    };
    let finality_comp =
        build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
            finality_mode: Some(FilesystemFinalityMode::Compensable),
            ..Default::default()
        });
    let finality_res =
        build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
            finality_mode: Some(FilesystemFinalityMode::Resumable),
            ..Default::default()
        });
    let effect_ro_false = FilesystemEffectDeclaration::ReadOnly {
        can_refuse_after_admission: false,
    };
    let effect_ro_true = FilesystemEffectDeclaration::ReadOnly {
        can_refuse_after_admission: true,
    };
    let effect_irrev = FilesystemEffectDeclaration::Irreversible(finality_comp);

    let write_low = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        max_payload_bytes: Some(1_024),
        ..Default::default()
    });
    let write_high = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        max_payload_bytes: Some(4_096),
        ..Default::default()
    });
    let wiring =
        build_compensable_wiring_descriptor(CompensableWiringDescriptorOverrides::default());
    let slots_low = build_filesystem_input_slot_forms(FilesystemInputSlotFormsOverrides {
        target_path_form: Some(named_depth_low),
        ..Default::default()
    });
    let slots_high = build_filesystem_input_slot_forms(FilesystemInputSlotFormsOverrides {
        target_path_form: Some(named_depth_high),
        ..Default::default()
    });
    let plan_low = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        call_deadline_millis: Some(1_000),
        ..Default::default()
    });
    let plan_high = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        call_deadline_millis: Some(9_000),
        ..Default::default()
    });
    let out_ro = build_filesystem_output_form_descriptor(FilesystemOutputFormDescriptorOverrides {
        plan_params: Some(build_filesystem_stage_plan_params(
            FilesystemStagePlanParamsOverrides {
                operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
                ..Default::default()
            },
        )),
    });
    let out_write =
        build_filesystem_output_form_descriptor(FilesystemOutputFormDescriptorOverrides {
            plan_params: Some(plan_low),
        });
    let decl_low = build_filesystem_declaration(FilesystemDeclarationOverrides {
        max_supported_deadline_millis: Some(10_000),
        ..Default::default()
    });
    let decl_high = build_filesystem_declaration(FilesystemDeclarationOverrides {
        max_supported_deadline_millis: Some(60_000),
        ..Default::default()
    });

    // Act
    let write_set: Vec<_> = BTreeSet::from([write_high, write_low])
        .into_iter()
        .collect();
    let finality_set: Vec<_> = BTreeSet::from([finality_res, finality_comp])
        .into_iter()
        .collect();

    // Assert
    for pair in path_variants.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert!(named_depth_low < named_depth_high);
    assert!(persist_public < persist_secret_small);
    assert!(persist_secret_small < persist_secret_large);
    assert!(effect_ro_false < effect_ro_true);
    assert!(effect_ro_true < effect_irrev);
    assert_eq!(wiring.cmp(&wiring), std::cmp::Ordering::Equal);
    assert_eq!(write_set, vec![write_low, write_high]);
    assert_eq!(finality_set, vec![finality_comp, finality_res]);
    assert!(slots_low < slots_high);
    assert!(plan_low < plan_high);
    assert!(out_ro < out_write);
    assert!(decl_low < decl_high);
} // parameterized_enums_and_ordered_structs_order_by_variant_and_declared_fields

macro_rules! verify_identifier_admissions {
    ($ty:ident, $domain:expr, $max_code:expr) => {{
        for member in $ty::ALL {
            let spelling = member.name();
            let code = member.wire_code();
            assert_eq!($ty::try_from_name(spelling), Ok(member));
            assert_eq!($ty::try_from(spelling), Ok(member));
            assert_eq!($ty::try_from_wire_code(code), Ok(member));
            assert_eq!($ty::try_from(code), Ok(member));
        }
        for bad_name in ["", "UNKNOWN", "os "] {
            let expected = Err(FilesystemDeclarationError::UnknownIdentifierName {
                domain: $domain,
                unrecognized_name: bad_name.to_owned(),
            });
            assert_eq!($ty::try_from_name(bad_name), expected);
            assert_eq!($ty::try_from(bad_name), expected);
        }
        for bad_code in [0_u8, $max_code + 1_u8, u8::MAX] {
            let expected = Err(FilesystemDeclarationError::UnknownWireCode {
                domain: $domain,
                wire_code: bad_code,
            });
            assert_eq!($ty::try_from_wire_code(bad_code), expected);
            assert_eq!($ty::try_from(bad_code), expected);
        }
    }};
}

/// Covers: SI-05, PR-04, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: all thirteen closed identifier enums admit every declared spelling and nonzero wire code via try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8> and fail closed on unknown spellings and 0_u8 or out-of-range codes.
/// Arrange: ALL variants, unrecognized names ("", "UNKNOWN", "os "), and invalid wire codes (0, N + 1, u8::MAX) across all thirteen domains.
/// Act: invoke name, wire_code, try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> on every domain.
/// Assert: valid spellings and codes round-trip to their unique variants and invalid inputs return UnknownIdentifierName or UnknownWireCode attributing the exact FilesystemDeclarationDomain.
#[test]
fn all_thirteen_identifiers_round_trip_known_names_and_wire_codes_and_refuse_unknowns() {
    // Arrange
    let domain_first = FilesystemDeclarationDomain::Domain;
    let domain_last = FilesystemDeclarationDomain::InputSlot;

    // Act
    let admitted_first = FilesystemDeclarationDomain::try_from_name(domain_first.name());
    let admitted_last = FilesystemDeclarationDomain::try_from_wire_code(domain_last.wire_code());
    let admitted_os = FilesystemIdentifier::try_from_name(FilesystemIdentifier::Os.name());

    // Assert
    assert_eq!(admitted_first, Ok(domain_first));
    assert_eq!(admitted_last, Ok(domain_last));
    assert_eq!(admitted_os, Ok(FilesystemIdentifier::Os));
    assert_eq!(domain_first.name(), "domain");
    assert_eq!(domain_first.wire_code(), 1_u8);
    assert_eq!(domain_last.name(), "input_slot");
    assert_eq!(domain_last.wire_code(), 13_u8);
    assert_eq!(FilesystemIdentifier::Os.name(), "os");
    assert_eq!(FilesystemIdentifier::Os.wire_code(), 1_u8);

    verify_identifier_admissions!(
        FilesystemDeclarationDomain,
        FilesystemDeclarationDomain::Domain,
        13_u8
    );
    verify_identifier_admissions!(
        FilesystemIdentifier,
        FilesystemDeclarationDomain::MemberIdentifier,
        1_u8
    );
    verify_identifier_admissions!(
        FilesystemHolderScope,
        FilesystemDeclarationDomain::HolderScope,
        10_u8
    );
    verify_identifier_admissions!(
        FilesystemOperationKind,
        FilesystemDeclarationDomain::OperationKind,
        6_u8
    );
    verify_identifier_admissions!(
        FilesystemPathFormKind,
        FilesystemDeclarationDomain::PathFormKind,
        5_u8
    );
    verify_identifier_admissions!(
        ContentShardingLayout,
        FilesystemDeclarationDomain::ContentShardingLayout,
        2_u8
    );
    verify_identifier_admissions!(
        PrincipalPermissionFormDescriptor,
        FilesystemDeclarationDomain::PrincipalPermissionForm,
        4_u8
    );
    verify_identifier_admissions!(
        PayloadPersistenceKind,
        FilesystemDeclarationDomain::PayloadPersistenceKind,
        2_u8
    );
    verify_identifier_admissions!(
        AtomicTargetReplacementPolicy,
        FilesystemDeclarationDomain::TargetReplacementPolicy,
        2_u8
    );
    verify_identifier_admissions!(
        FilesystemFinalityMode,
        FilesystemDeclarationDomain::FinalityMode,
        2_u8
    );
    verify_identifier_admissions!(
        FilesystemCrashRepetitionPolicy,
        FilesystemDeclarationDomain::CrashRepetitionPolicy,
        2_u8
    );
    verify_identifier_admissions!(
        CompensableActionKind,
        FilesystemDeclarationDomain::CompensableActionKind,
        2_u8
    );
    verify_identifier_admissions!(
        FilesystemInputSlot,
        FilesystemDeclarationDomain::InputSlot,
        5_u8
    );
} // all_thirteen_identifiers_round_trip_known_names_and_wire_codes_and_refuse_unknowns

/// Covers: SI-05, BRANCH-HOLDER-SCOPE-STRICT-PRINCIPAL-TRUE, BRANCH-HOLDER-SCOPE-STRICT-PRINCIPAL-PACKAGE-CONFIG, BRANCH-HOLDER-SCOPE-CUSTODY-SECRET-ALLOWED, BRANCH-HOLDER-SCOPE-CUSTODY-SECRET-DISALLOWED, BRANCH-OPERATION-KIND-READ-ONLY, BRANCH-OPERATION-KIND-IRREVERSIBLE-MUTATION, BRANCH-PERMISSION-DIRECTORY-POSTURE, BRANCH-PERMISSION-SCOPE-ADMITTED, BRANCH-PERMISSION-SCOPE-REFUSED-STRICT-STORE, BRANCH-PERSISTENCE-AND-EFFECT-PROJECTIONS
/// Contract: holder-scope, operation-kind, principal-permission, payload-persistence, and effect-declaration predicates and projections classify every closed variant deterministically.
/// Arrange: all FilesystemHolderScope, FilesystemOperationKind, and PrincipalPermissionFormDescriptor variants, plus PayloadPersistenceClass and FilesystemEffectDeclaration arms.
/// Act: evaluate requires_strict_owner_only_principal, allows_custody_protected_secret_envelope, is_irreversible_mutation, is_directory_posture, is_admitted_for_holder_scope, PayloadPersistenceClass::kind, and FilesystemEffectDeclaration::{is_irreversible, finality}.
/// Assert: only PackageManagerConfigScope relaxes strict owner-only principal, only CustodyKeyringStore and JobAndIdempotencyStore allow custody secrets, only ReadCommittedEntry is non-mutating, only DirectoryExclusive is directory posture, ProjectConfigReadWrite is refused on strict scopes and admitted on PackageManagerConfigScope, and persistence/effect projections match their closed arms.
#[test]
fn scope_operation_permission_persistence_and_effect_predicates_classify_all_variants() {
    // Arrange
    let finality =
        build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides::default());
    let read_only_effect = FilesystemEffectDeclaration::ReadOnly {
        can_refuse_after_admission: true,
    };
    let irreversible_effect = FilesystemEffectDeclaration::Irreversible(finality);
    let public_persistence = PayloadPersistenceClass::PublicOrAtRestCiphertext;
    let secret_persistence = PayloadPersistenceClass::CustodyProtectedSecret {
        secret_form: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 32,
        },
    };

    // Act
    let public_kind = public_persistence.kind();
    let secret_kind = secret_persistence.kind();
    let read_only_irreversible = read_only_effect.is_irreversible();
    let read_only_finality = read_only_effect.finality();
    let mutating_irreversible = irreversible_effect.is_irreversible();
    let mutating_finality = irreversible_effect.finality();

    // Assert
    for scope in FilesystemHolderScope::ALL {
        let expected_strict = scope != FilesystemHolderScope::PackageManagerConfigScope;
        let expected_secret = matches!(
            scope,
            FilesystemHolderScope::CustodyKeyringStore
                | FilesystemHolderScope::JobAndIdempotencyStore
        );
        assert_eq!(
            scope.requires_strict_owner_only_principal(),
            expected_strict
        );
        assert_eq!(
            scope.allows_custody_protected_secret_envelope(),
            expected_secret
        );
        assert!(
            PrincipalPermissionFormDescriptor::DirectoryExclusive
                .is_admitted_for_holder_scope(scope)
        );
        assert!(
            PrincipalPermissionFormDescriptor::FileReadWrite.is_admitted_for_holder_scope(scope)
        );
        assert!(
            PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile
                .is_admitted_for_holder_scope(scope)
        );
        assert_eq!(
            PrincipalPermissionFormDescriptor::ProjectConfigReadWrite
                .is_admitted_for_holder_scope(scope),
            !expected_strict
        );
    }

    for op in FilesystemOperationKind::ALL {
        assert_eq!(
            op.is_irreversible_mutation(),
            op != FilesystemOperationKind::ReadCommittedEntry
        );
    }

    assert!(PrincipalPermissionFormDescriptor::DirectoryExclusive.is_directory_posture());
    assert!(!PrincipalPermissionFormDescriptor::FileReadWrite.is_directory_posture());
    assert!(!PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile.is_directory_posture());
    assert!(!PrincipalPermissionFormDescriptor::ProjectConfigReadWrite.is_directory_posture());

    assert_eq!(
        public_kind,
        PayloadPersistenceKind::PublicOrAtRestCiphertext
    );
    assert_eq!(secret_kind, PayloadPersistenceKind::CustodyProtectedSecret);
    assert!(!read_only_irreversible);
    assert_eq!(read_only_finality, None);
    assert!(mutating_irreversible);
    assert_eq!(mutating_finality, Some(finality));
} // scope_operation_permission_persistence_and_effect_predicates_classify_all_variants
