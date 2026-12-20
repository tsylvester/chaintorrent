//! Unit tests covering closed-set ordering, canonical identifier spellings and wire codes, and store-root/inherited-property classifications in [`super`].

use std::collections::BTreeSet;

use super::{
    HostArchitectureIdentifier, HostTargetFormDescriptor, HostTargetSpecOverrides, PathSyntaxKind,
    PlatformPathsDeclarationDomain, PlatformPathsIdentifier, PlatformPathsInheritedProperty,
    PlatformPathsInputSlot, PlatformPathsIrreversibilityMode, PlatformPathsSlot,
    PlatformPathsSlotRelation, PlatformPathsTransientFailureClass, PrincipalPermissionScope,
    ST02_STORE_ROOT_COUNT, StoreRootFormDescriptor, StoreRootKind, StoreRootPersistenceClass,
    StoreRootRelocationMode, StoreRootSlotSpecConstructorParamsOverrides, build_host_target_spec,
    build_store_root_slot_spec,
};

fn assert_unit_identifier_order<T>(
    label: &str,
    all: &[T],
    name_fn: fn(T) -> &'static str,
    wire_fn: fn(T) -> u8,
) where
    T: Copy + Ord + std::fmt::Debug,
{
    assert!(!all.is_empty(), "{label}: ALL must be non-empty");
    assert_eq!(wire_fn(all[0]), 1_u8, "{label}: wire codes start at 1_u8");
    let mut seen_names = BTreeSet::new();
    for pair in all.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{label}: ALL must ascend strictly under Ord"
        );
        assert!(
            wire_fn(pair[0]) < wire_fn(pair[1]),
            "{label}: wire_code must ascend strictly over ALL"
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
    let ordered: Vec<T> = collected.into_iter().collect();
    assert_eq!(ordered, all, "{label}: BTreeSet order must equal ALL");
}

/// Covers: SI-03, SI-05, ST-02, BRANCH-CLOSED-SET-ORDER
/// Contract: every unit closed-set identifier's ALL slice is strictly ascending under derived Ord and wire_code and equals BTreeSet iteration order, and parameterized closed-set enums order by variant then field order.
/// Arrange: ALL slices for all thirteen unit identifiers plus distinct parameterized variants and single-field variations for PlatformPathsSlot, HostTargetFormDescriptor, and StoreRootFormDescriptor.
/// Act: check adjacent Ord/wire_code order, BTreeSet iteration order, and parameterized enum ordering comparisons.
/// Assert: all thirteen ALL slices are non-empty, start at wire code 1_u8, carry distinct canonical spellings, and ascend strictly in Ord and wire_code with matching BTreeSet order (with StoreRootKind::ALL length equal to ST02_STORE_ROOT_COUNT), and PlatformPathsSlot, HostTargetFormDescriptor, and StoreRootFormDescriptor order by variant then field declaration order.
#[test]
fn closed_set_identifiers_and_descriptors_follow_canonical_ord_and_all_order() {
    // Arrange
    let x86_user = build_host_target_spec(HostTargetSpecOverrides::default());
    let x86_service = build_host_target_spec(HostTargetSpecOverrides {
        permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
        ..Default::default()
    });
    let arm_user = build_host_target_spec(HostTargetSpecOverrides {
        architecture: Some(HostArchitectureIdentifier::Aarch64),
        ..Default::default()
    });
    let slot_spec_low = build_store_root_slot_spec(StoreRootSlotSpecConstructorParamsOverrides {
        max_path_bytes: Some(256),
        ..Default::default()
    });
    let slot_spec_high = build_store_root_slot_spec(StoreRootSlotSpecConstructorParamsOverrides {
        max_path_bytes: Some(512),
        ..Default::default()
    });
    let slots = [
        PlatformPathsSlot::Input(PlatformPathsInputSlot::HolderPrincipal),
        PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget),
        PlatformPathsSlot::Output(StoreRootKind::Config),
        PlatformPathsSlot::Output(StoreRootKind::Temporary),
    ];
    let host_targets = [
        HostTargetFormDescriptor::PosixAbsolute(x86_user),
        HostTargetFormDescriptor::PosixAbsolute(x86_service),
        HostTargetFormDescriptor::PosixAbsolute(arm_user),
        HostTargetFormDescriptor::WindowsAbsolute(x86_user),
    ];
    let root_descriptors = [
        StoreRootFormDescriptor::Config(slot_spec_low),
        StoreRootFormDescriptor::Config(slot_spec_high),
        StoreRootFormDescriptor::PlaintextCas(slot_spec_low),
        StoreRootFormDescriptor::CiphertextStore(slot_spec_low),
        StoreRootFormDescriptor::JobStore(slot_spec_low),
        StoreRootFormDescriptor::LogsAndMetrics(slot_spec_low),
        StoreRootFormDescriptor::Temporary(slot_spec_low),
    ];

    // Act
    let slots_set: Vec<PlatformPathsSlot> = slots
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let targets_set: Vec<HostTargetFormDescriptor> = host_targets
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let roots_set: Vec<StoreRootFormDescriptor> = root_descriptors
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_unit_identifier_order(
        "PlatformPathsDeclarationDomain",
        &PlatformPathsDeclarationDomain::ALL,
        PlatformPathsDeclarationDomain::name,
        PlatformPathsDeclarationDomain::wire_code,
    );
    assert_unit_identifier_order(
        "PlatformPathsIdentifier",
        &PlatformPathsIdentifier::ALL,
        PlatformPathsIdentifier::name,
        PlatformPathsIdentifier::wire_code,
    );
    assert_unit_identifier_order(
        "HostArchitectureIdentifier",
        &HostArchitectureIdentifier::ALL,
        HostArchitectureIdentifier::name,
        HostArchitectureIdentifier::wire_code,
    );
    assert_unit_identifier_order(
        "PathSyntaxKind",
        &PathSyntaxKind::ALL,
        PathSyntaxKind::name,
        PathSyntaxKind::wire_code,
    );
    assert_unit_identifier_order(
        "PrincipalPermissionScope",
        &PrincipalPermissionScope::ALL,
        PrincipalPermissionScope::name,
        PrincipalPermissionScope::wire_code,
    );
    assert_unit_identifier_order(
        "StoreRootKind",
        &StoreRootKind::ALL,
        StoreRootKind::name,
        StoreRootKind::wire_code,
    );
    assert_eq!(StoreRootKind::ALL.len(), ST02_STORE_ROOT_COUNT);
    assert_unit_identifier_order(
        "StoreRootPersistenceClass",
        &StoreRootPersistenceClass::ALL,
        StoreRootPersistenceClass::name,
        StoreRootPersistenceClass::wire_code,
    );
    assert_unit_identifier_order(
        "StoreRootRelocationMode",
        &StoreRootRelocationMode::ALL,
        StoreRootRelocationMode::name,
        StoreRootRelocationMode::wire_code,
    );
    assert_unit_identifier_order(
        "PlatformPathsInputSlot",
        &PlatformPathsInputSlot::ALL,
        PlatformPathsInputSlot::name,
        PlatformPathsInputSlot::wire_code,
    );
    assert_unit_identifier_order(
        "PlatformPathsSlotRelation",
        &PlatformPathsSlotRelation::ALL,
        PlatformPathsSlotRelation::name,
        PlatformPathsSlotRelation::wire_code,
    );
    assert_unit_identifier_order(
        "PlatformPathsInheritedProperty",
        &PlatformPathsInheritedProperty::ALL,
        PlatformPathsInheritedProperty::name,
        PlatformPathsInheritedProperty::wire_code,
    );
    assert_unit_identifier_order(
        "PlatformPathsIrreversibilityMode",
        &PlatformPathsIrreversibilityMode::ALL,
        PlatformPathsIrreversibilityMode::name,
        PlatformPathsIrreversibilityMode::wire_code,
    );
    assert_unit_identifier_order(
        "PlatformPathsTransientFailureClass",
        &PlatformPathsTransientFailureClass::ALL,
        PlatformPathsTransientFailureClass::name,
        PlatformPathsTransientFailureClass::wire_code,
    );
    assert_eq!(slots_set, slots);
    assert_eq!(targets_set, host_targets);
    assert_eq!(roots_set, root_descriptors);
} // closed_set_identifiers_and_descriptors_follow_canonical_ord_and_all_order

/// Covers: SI-03, SI-05, ST-02, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-WIRE-CODE
/// Contract: name() and wire_code() map every variant of all thirteen unit identifiers to its exact canonical lowercase snake-case spelling and 1..=N wire code, and PlatformPathsSlot::name delegates to its inner slot identifier.
/// Arrange: ALL slices of all thirteen unit identifiers plus Input and Output arms of PlatformPathsSlot.
/// Act: collect canonical spellings and wire codes across every variant.
/// Assert: every spelling and wire code matches the specification exactly, and PlatformPathsSlot::name delegates to PlatformPathsInputSlot::name and StoreRootKind::name.
#[test]
fn identifier_spellings_and_wire_codes_match_canonical_tables() {
    // Arrange
    let input_slots = PlatformPathsInputSlot::ALL;
    let output_roots = StoreRootKind::ALL;

    // Act
    let domain_names =
        PlatformPathsDeclarationDomain::ALL.map(PlatformPathsDeclarationDomain::name);
    let member_names = PlatformPathsIdentifier::ALL.map(PlatformPathsIdentifier::name);
    let arch_names = HostArchitectureIdentifier::ALL.map(HostArchitectureIdentifier::name);
    let syntax_names = PathSyntaxKind::ALL.map(PathSyntaxKind::name);
    let perm_names = PrincipalPermissionScope::ALL.map(PrincipalPermissionScope::name);
    let root_names = StoreRootKind::ALL.map(StoreRootKind::name);
    let persist_names = StoreRootPersistenceClass::ALL.map(StoreRootPersistenceClass::name);
    let reloc_names = StoreRootRelocationMode::ALL.map(StoreRootRelocationMode::name);
    let input_names = input_slots.map(PlatformPathsInputSlot::name);
    let relation_names = PlatformPathsSlotRelation::ALL.map(PlatformPathsSlotRelation::name);
    let prop_names = PlatformPathsInheritedProperty::ALL.map(PlatformPathsInheritedProperty::name);
    let irrev_names =
        PlatformPathsIrreversibilityMode::ALL.map(PlatformPathsIrreversibilityMode::name);
    let transient_names =
        PlatformPathsTransientFailureClass::ALL.map(PlatformPathsTransientFailureClass::name);
    let domain_codes =
        PlatformPathsDeclarationDomain::ALL.map(PlatformPathsDeclarationDomain::wire_code);
    let member_codes = PlatformPathsIdentifier::ALL.map(PlatformPathsIdentifier::wire_code);
    let arch_codes = HostArchitectureIdentifier::ALL.map(HostArchitectureIdentifier::wire_code);
    let syntax_codes = PathSyntaxKind::ALL.map(PathSyntaxKind::wire_code);
    let perm_codes = PrincipalPermissionScope::ALL.map(PrincipalPermissionScope::wire_code);
    let root_codes = StoreRootKind::ALL.map(StoreRootKind::wire_code);
    let persist_codes = StoreRootPersistenceClass::ALL.map(StoreRootPersistenceClass::wire_code);
    let reloc_codes = StoreRootRelocationMode::ALL.map(StoreRootRelocationMode::wire_code);
    let input_codes = input_slots.map(PlatformPathsInputSlot::wire_code);
    let relation_codes = PlatformPathsSlotRelation::ALL.map(PlatformPathsSlotRelation::wire_code);
    let prop_codes =
        PlatformPathsInheritedProperty::ALL.map(PlatformPathsInheritedProperty::wire_code);
    let irrev_codes =
        PlatformPathsIrreversibilityMode::ALL.map(PlatformPathsIrreversibilityMode::wire_code);
    let transient_codes =
        PlatformPathsTransientFailureClass::ALL.map(PlatformPathsTransientFailureClass::wire_code);

    // Assert
    assert_eq!(
        domain_names,
        [
            "declaration_domain",
            "platform_identifier",
            "host_architecture",
            "path_syntax",
            "principal_permission_scope",
            "store_root_kind",
            "store_root_persistence_class",
            "store_root_relocation_mode",
            "input_slot",
            "slot_relation",
            "inherited_property",
            "irreversibility_mode",
            "transient_failure_class",
        ]
    );
    assert_eq!(member_names, ["linux", "macos", "windows"]);
    assert_eq!(arch_names, ["x86_64", "aarch64"]);
    assert_eq!(syntax_names, ["posix_absolute", "windows_absolute"]);
    assert_eq!(
        perm_names,
        ["holder_user_exclusive", "service_principal_exclusive"]
    );
    assert_eq!(
        root_names,
        [
            "config",
            "plaintext_cas",
            "ciphertext_store",
            "job_store",
            "logs_and_metrics",
            "temporary",
        ]
    );
    assert_eq!(
        persist_names,
        ["durable_across_restart", "ephemeral_repointable"]
    );
    assert_eq!(
        reloc_names,
        [
            "repointable_migration_required",
            "repointable_migration_with_restart",
        ]
    );
    assert_eq!(input_names, ["holder_principal", "host_target"]);
    assert_eq!(
        relation_names,
        [
            "host_target_path_syntax_matches_member",
            "host_architecture_supported_by_member",
            "permission_scope_enforced_across_all_six_roots",
            "all_six_store_roots_distinct_and_non_coincident",
        ]
    );
    assert_eq!(
        prop_names,
        [
            "holder_principal_scope",
            "path_syntax",
            "principal_permission_scope",
        ]
    );
    assert_eq!(irrev_names, ["non_irreversible_read_only"]);
    assert_eq!(
        transient_names,
        [
            "os_environment_lookup_busy",
            "platform_directory_api_temporarily_unavailable",
        ]
    );
    for slot in input_slots {
        assert_eq!(PlatformPathsSlot::Input(slot).name(), slot.name());
    }
    for root in output_roots {
        assert_eq!(PlatformPathsSlot::Output(root).name(), root.name());
    }
    assert_eq!(
        domain_codes,
        [
            1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8, 7_u8, 8_u8, 9_u8, 10_u8, 11_u8, 12_u8, 13_u8,
        ]
    );
    assert_eq!(member_codes, [1_u8, 2_u8, 3_u8]);
    assert_eq!(arch_codes, [1_u8, 2_u8]);
    assert_eq!(syntax_codes, [1_u8, 2_u8]);
    assert_eq!(perm_codes, [1_u8, 2_u8]);
    assert_eq!(root_codes, [1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8]);
    assert_eq!(persist_codes, [1_u8, 2_u8]);
    assert_eq!(reloc_codes, [1_u8, 2_u8]);
    assert_eq!(input_codes, [1_u8, 2_u8]);
    assert_eq!(relation_codes, [1_u8, 2_u8, 3_u8, 4_u8]);
    assert_eq!(prop_codes, [1_u8, 2_u8, 3_u8]);
    assert_eq!(irrev_codes, [1_u8]);
    assert_eq!(transient_codes, [1_u8, 2_u8]);
} // identifier_spellings_and_wire_codes_match_canonical_tables

/// Covers: SI-05, ST-02, BRANCH-STORE-ROOT-PERSISTENCE-DURABLE, BRANCH-STORE-ROOT-PERSISTENCE-EPHEMERAL
/// Contract: StoreRootKind::persistence_class classifies Config, PlaintextCas, CiphertextStore, JobStore, and LogsAndMetrics as DurableAcrossRestart and Temporary as EphemeralRepointable.
/// Arrange: the five durable StoreRootKind variants and StoreRootKind::Temporary.
/// Act: invoke StoreRootKind::persistence_class on every variant.
/// Assert: the five durable roots return DurableAcrossRestart and Temporary returns EphemeralRepointable.
#[test]
fn store_root_persistence_class_distinguishes_durable_roots_from_temporary() {
    // Arrange
    let durable_roots = [
        StoreRootKind::Config,
        StoreRootKind::PlaintextCas,
        StoreRootKind::CiphertextStore,
        StoreRootKind::JobStore,
        StoreRootKind::LogsAndMetrics,
    ];
    let ephemeral_root = StoreRootKind::Temporary;

    // Act
    let durable_classes = durable_roots.map(StoreRootKind::persistence_class);
    let ephemeral_class = ephemeral_root.persistence_class();

    // Assert
    for class in durable_classes {
        assert_eq!(class, StoreRootPersistenceClass::DurableAcrossRestart);
    }
    assert_eq!(
        ephemeral_class,
        StoreRootPersistenceClass::EphemeralRepointable
    );
} // store_root_persistence_class_distinguishes_durable_roots_from_temporary

/// Covers: ST-02, BRANCH-STORE-ROOT-RELOCATION-MIGRATION-ONLY, BRANCH-STORE-ROOT-RELOCATION-MIGRATION-WITH-RESTART
/// Contract: StoreRootKind::relocation_mode classifies PlaintextCas and CiphertextStore as RepointableMigrationRequired and Config, JobStore, LogsAndMetrics, and Temporary as RepointableMigrationWithRestart.
/// Arrange: migration-only roots (PlaintextCas, CiphertextStore) and migration-with-restart roots (Config, JobStore, LogsAndMetrics, Temporary).
/// Act: invoke StoreRootKind::relocation_mode on every variant.
/// Assert: PlaintextCas and CiphertextStore return RepointableMigrationRequired, and the other four roots return RepointableMigrationWithRestart.
#[test]
fn store_root_relocation_mode_classifies_migration_and_restart_requirements() {
    // Arrange
    let migration_only_roots = [StoreRootKind::PlaintextCas, StoreRootKind::CiphertextStore];
    let restart_roots = [
        StoreRootKind::Config,
        StoreRootKind::JobStore,
        StoreRootKind::LogsAndMetrics,
        StoreRootKind::Temporary,
    ];

    // Act
    let migration_only_modes = migration_only_roots.map(StoreRootKind::relocation_mode);
    let restart_modes = restart_roots.map(StoreRootKind::relocation_mode);

    // Assert
    for mode in migration_only_modes {
        assert_eq!(mode, StoreRootRelocationMode::RepointableMigrationRequired);
    }
    for mode in restart_modes {
        assert_eq!(
            mode,
            StoreRootRelocationMode::RepointableMigrationWithRestart
        );
    }
} // store_root_relocation_mode_classifies_migration_and_restart_requirements

/// Covers: SI-05, BRANCH-INHERITED-PROPERTY-SOURCE-HOLDER-PRINCIPAL, BRANCH-INHERITED-PROPERTY-SOURCE-HOST-TARGET
/// Contract: PlatformPathsInheritedProperty::source_input_slot maps HolderPrincipalScope to HolderPrincipal and PathSyntax and PrincipalPermissionScope to HostTarget.
/// Arrange: all three PlatformPathsInheritedProperty variants.
/// Act: invoke source_input_slot on each variant.
/// Assert: HolderPrincipalScope maps to HolderPrincipal, and both PathSyntax and PrincipalPermissionScope map to HostTarget.
#[test]
fn inherited_property_source_input_slot_maps_every_property_deterministically() {
    // Arrange
    let holder_prop = PlatformPathsInheritedProperty::HolderPrincipalScope;
    let syntax_prop = PlatformPathsInheritedProperty::PathSyntax;
    let perm_prop = PlatformPathsInheritedProperty::PrincipalPermissionScope;

    // Act
    let holder_source = holder_prop.source_input_slot();
    let syntax_source = syntax_prop.source_input_slot();
    let perm_source = perm_prop.source_input_slot();

    // Assert
    assert_eq!(holder_source, PlatformPathsInputSlot::HolderPrincipal);
    assert_eq!(syntax_source, PlatformPathsInputSlot::HostTarget);
    assert_eq!(perm_source, PlatformPathsInputSlot::HostTarget);
} // inherited_property_source_input_slot_maps_every_property_deterministically
