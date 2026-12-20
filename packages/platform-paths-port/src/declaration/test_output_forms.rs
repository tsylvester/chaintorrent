//! Unit tests covering output-field inheritance and validated six-root output-form bundles in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use super::{
    OutputFieldInheritance, OutputFieldInheritanceParamsOverrides, PathSyntaxKind,
    PlatformPathsDeclarationError, PlatformPathsInheritedProperty, PlatformPathsInputSlot,
    PlatformPathsOutputForms, PlatformPathsOutputFormsConstructorParamsOverrides,
    PrincipalPermissionScope, ST02_STORE_ROOT_COUNT, StoreRootFormDescriptor,
    StoreRootFormDescriptorParamsOverrides, StoreRootKind,
    StoreRootSlotSpecConstructorParamsOverrides, UniformOutputFormsParamsOverrides,
    build_output_field_inheritance, build_output_field_inheritance_params,
    build_platform_paths_output_forms_constructor_params, build_store_root_form_descriptor_params,
    build_store_root_slot_spec, build_uniform_output_forms_params,
};

/// Covers: SI-05, ST-02, BRANCH-OUTPUT-FIELD-INHERITANCE-FOR-PROPERTY, BRANCH-OUTPUT-FIELD-INHERITANCE-COMPLETE-SET
/// Contract: OutputFieldInheritance::for_property binds each (StoreRootKind, PlatformPathsInheritedProperty) pair to its deterministic source_input_slot, and all_store_root_inheritances returns all 18 pairings in derived Ord order.
/// Arrange: OutputFieldInheritanceParams for HolderPrincipalScope and PathSyntax plus the independent 6x3 cartesian product of StoreRootKind::ALL and (PlatformPathsInheritedProperty, PlatformPathsInputSlot).
/// Act: call OutputFieldInheritance::for_property on both params and OutputFieldInheritance::all_store_root_inheritances.
/// Assert: single-property accessors return exact output_slot, inherited_property, and source_input_slot, and all_store_root_inheritances returns 18 elements whose projected (output_slot, inherited_property, source_input_slot) triples match the canonical cartesian product in Ord order.
#[test]
fn output_field_inheritance_resolves_input_slot_and_enumerates_all_eighteen_entries() {
    // Arrange
    let holder_params =
        build_output_field_inheritance_params(OutputFieldInheritanceParamsOverrides {
            output_slot: Some(StoreRootKind::JobStore),
            inherited_property: Some(PlatformPathsInheritedProperty::HolderPrincipalScope),
        });
    let syntax_params =
        build_output_field_inheritance_params(OutputFieldInheritanceParamsOverrides {
            output_slot: Some(StoreRootKind::Temporary),
            inherited_property: Some(PlatformPathsInheritedProperty::PathSyntax),
        });
    let expected_properties = [
        (
            PlatformPathsInheritedProperty::HolderPrincipalScope,
            PlatformPathsInputSlot::HolderPrincipal,
        ),
        (
            PlatformPathsInheritedProperty::PathSyntax,
            PlatformPathsInputSlot::HostTarget,
        ),
        (
            PlatformPathsInheritedProperty::PrincipalPermissionScope,
            PlatformPathsInputSlot::HostTarget,
        ),
    ];
    let expected_triples: Vec<(
        StoreRootKind,
        PlatformPathsInheritedProperty,
        PlatformPathsInputSlot,
    )> = StoreRootKind::ALL
        .into_iter()
        .flat_map(|root| {
            expected_properties
                .into_iter()
                .map(move |(prop, source_slot)| (root, prop, source_slot))
        })
        .collect();

    // Act
    let holder_entry = OutputFieldInheritance::for_property(holder_params);
    let syntax_entry = OutputFieldInheritance::for_property(syntax_params);
    let complete_set = OutputFieldInheritance::all_store_root_inheritances();

    // Assert
    assert_eq!(holder_entry.output_slot(), StoreRootKind::JobStore);
    assert_eq!(
        holder_entry.inherited_property(),
        PlatformPathsInheritedProperty::HolderPrincipalScope
    );
    assert_eq!(
        holder_entry.source_input_slot(),
        PlatformPathsInputSlot::HolderPrincipal
    );
    assert_eq!(syntax_entry.output_slot(), StoreRootKind::Temporary);
    assert_eq!(
        syntax_entry.inherited_property(),
        PlatformPathsInheritedProperty::PathSyntax
    );
    assert_eq!(
        syntax_entry.source_input_slot(),
        PlatformPathsInputSlot::HostTarget
    );
    let actual_triples: Vec<(
        StoreRootKind,
        PlatformPathsInheritedProperty,
        PlatformPathsInputSlot,
    )> = complete_set
        .iter()
        .map(|entry| {
            (
                entry.output_slot(),
                entry.inherited_property(),
                entry.source_input_slot(),
            )
        })
        .collect();
    assert_eq!(complete_set.len(), 18);
    assert_eq!(actual_triples, expected_triples);
} // output_field_inheritance_resolves_input_slot_and_enumerates_all_eighteen_entries

/// Covers: SI-03, SI-05, ST-02, BRANCH-OUTPUT-FORMS-UNIFORM-CONSTRUCT, BRANCH-OUTPUT-FORMS-TRY-NEW-VALID
/// Contract: PlatformPathsOutputForms::from_uniform_slot_spec and try_new construct identical validated 6-root bundles exposing holder_principal, slot_spec, store_roots, store_root, and inheritance.
/// Arrange: UniformOutputFormsParams and matching PlatformPathsOutputFormsConstructorParams for ProtocolBytes64 and a WindowsAbsolute 1_024-byte slot spec.
/// Act: build PlatformPathsOutputForms via from_uniform_slot_spec and via try_new.
/// Assert: both instances are equal, expose ProtocolBytes64 holder_principal, contain all six ST-02 store roots with uniform slot_spec, return matching store_root(kind) descriptors, and carry all 18 inheritance entries.
#[test]
fn output_forms_uniform_construct_and_try_new_produce_identical_validated_bundles() {
    // Arrange
    let slot_spec = build_store_root_slot_spec(StoreRootSlotSpecConstructorParamsOverrides {
        path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
        permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
        max_path_bytes: Some(1_024),
    });
    let uniform_params = build_uniform_output_forms_params(UniformOutputFormsParamsOverrides {
        holder_principal: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        slot_spec: Some(slot_spec),
    });
    let store_roots: BTreeMap<StoreRootKind, StoreRootFormDescriptor> = StoreRootKind::ALL
        .into_iter()
        .map(|store_root_kind| {
            (
                store_root_kind,
                StoreRootFormDescriptor::for_kind(build_store_root_form_descriptor_params(
                    StoreRootFormDescriptorParamsOverrides {
                        store_root_kind: Some(store_root_kind),
                        spec: Some(slot_spec),
                    },
                )),
            )
        })
        .collect();
    let raw_params = build_platform_paths_output_forms_constructor_params(
        PlatformPathsOutputFormsConstructorParamsOverrides {
            holder_principal: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            store_roots: Some(store_roots.clone()),
            inheritance: Some(OutputFieldInheritance::all_store_root_inheritances()),
        },
    );

    // Act
    let from_uniform = PlatformPathsOutputForms::from_uniform_slot_spec(uniform_params);
    let from_try_new = PlatformPathsOutputForms::try_new(raw_params).expect("valid output forms");

    // Assert
    assert_eq!(from_uniform, from_try_new);
    assert_eq!(
        from_try_new.holder_principal(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(from_try_new.slot_spec(), slot_spec);
    assert_eq!(from_try_new.store_roots().len(), ST02_STORE_ROOT_COUNT);
    assert_eq!(from_try_new.store_roots(), &store_roots);
    assert_eq!(
        from_try_new.inheritance(),
        &OutputFieldInheritance::all_store_root_inheritances()
    );
    for kind in StoreRootKind::ALL {
        assert_eq!(
            from_try_new.store_root(kind),
            StoreRootFormDescriptor::for_kind(build_store_root_form_descriptor_params(
                StoreRootFormDescriptorParamsOverrides {
                    store_root_kind: Some(kind),
                    spec: Some(slot_spec),
                }
            ))
        );
    }
} // output_forms_uniform_construct_and_try_new_produce_identical_validated_bundles

/// Covers: ST-02, BRANCH-OUTPUT-FORMS-MISSING-ROOT
/// Contract: PlatformPathsOutputForms::try_new refuses any store_roots map missing a StoreRootKind in StoreRootKind::ALL, reporting the first missing root in canonical order.
/// Arrange: valid constructor params with StoreRootKind::JobStore and StoreRootKind::Temporary removed.
/// Act: invoke PlatformPathsOutputForms::try_new.
/// Assert: returns Err(MissingStoreRootDescriptor { missing_root: StoreRootKind::JobStore }).
#[test]
fn output_forms_try_new_refuses_missing_store_root_in_canonical_order() {
    // Arrange
    let mut params = build_platform_paths_output_forms_constructor_params(
        PlatformPathsOutputFormsConstructorParamsOverrides::default(),
    );
    params.store_roots.remove(&StoreRootKind::JobStore);
    params.store_roots.remove(&StoreRootKind::Temporary);

    // Act
    let result = PlatformPathsOutputForms::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(PlatformPathsDeclarationError::MissingStoreRootDescriptor {
            missing_root: StoreRootKind::JobStore,
        })
    );
} // output_forms_try_new_refuses_missing_store_root_in_canonical_order

/// Covers: ST-02, BRANCH-OUTPUT-FORMS-KIND-MISMATCH
/// Contract: PlatformPathsOutputForms::try_new refuses a store_roots entry whose StoreRootFormDescriptor variant differs from its key slot.
/// Arrange: complete 6-root constructor params where PlaintextCas maps to StoreRootFormDescriptor::CiphertextStore.
/// Act: invoke PlatformPathsOutputForms::try_new.
/// Assert: returns Err(StoreRootDescriptorKindMismatch { slot: StoreRootKind::PlaintextCas, actual_kind: StoreRootKind::CiphertextStore }).
#[test]
fn output_forms_try_new_refuses_descriptor_kind_mismatch() {
    // Arrange
    let mut params = build_platform_paths_output_forms_constructor_params(
        PlatformPathsOutputFormsConstructorParamsOverrides::default(),
    );
    let slot_spec =
        build_store_root_slot_spec(StoreRootSlotSpecConstructorParamsOverrides::default());
    params.store_roots.insert(
        StoreRootKind::PlaintextCas,
        StoreRootFormDescriptor::CiphertextStore(slot_spec),
    );

    // Act
    let result = PlatformPathsOutputForms::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            PlatformPathsDeclarationError::StoreRootDescriptorKindMismatch {
                slot: StoreRootKind::PlaintextCas,
                actual_kind: StoreRootKind::CiphertextStore,
            }
        )
    );
} // output_forms_try_new_refuses_descriptor_kind_mismatch

/// Covers: SI-03, SI-05, ST-02, BRANCH-OUTPUT-FORMS-INCONSISTENT-SLOT-SPEC
/// Contract: PlatformPathsOutputForms::try_new refuses any store root whose StoreRootSlotSpec diverges from Config's slot_spec.
/// Arrange: complete kind-matched constructor params where LogsAndMetrics carries a different permission scope than Config.
/// Act: invoke PlatformPathsOutputForms::try_new.
/// Assert: returns Err(InconsistentStoreRootSlotSpec { slot: StoreRootKind::LogsAndMetrics }).
#[test]
fn output_forms_try_new_refuses_inconsistent_slot_spec_across_roots() {
    // Arrange
    let mut params = build_platform_paths_output_forms_constructor_params(
        PlatformPathsOutputFormsConstructorParamsOverrides::default(),
    );
    let divergent_spec = build_store_root_slot_spec(StoreRootSlotSpecConstructorParamsOverrides {
        permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
        ..Default::default()
    });
    params.store_roots.insert(
        StoreRootKind::LogsAndMetrics,
        StoreRootFormDescriptor::LogsAndMetrics(divergent_spec),
    );

    // Act
    let result = PlatformPathsOutputForms::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            PlatformPathsDeclarationError::InconsistentStoreRootSlotSpec {
                slot: StoreRootKind::LogsAndMetrics,
            }
        )
    );
} // output_forms_try_new_refuses_inconsistent_slot_spec_across_roots

/// Covers: SI-05, ST-02, BRANCH-OUTPUT-FORMS-INCOMPLETE-INHERITANCE
/// Contract: PlatformPathsOutputForms::try_new refuses an inheritance set that differs from OutputFieldInheritance::all_store_root_inheritances.
/// Arrange: complete consistent 6-root constructor params with one entry removed from inheritance and with an empty inheritance set.
/// Act: invoke PlatformPathsOutputForms::try_new on each incomplete inheritance input.
/// Assert: every call returns Err(IncompleteOutputFieldInheritance).
#[test]
fn output_forms_try_new_refuses_incomplete_output_field_inheritance() {
    // Arrange
    let mut missing_one = OutputFieldInheritance::all_store_root_inheritances();
    let removed = build_output_field_inheritance(OutputFieldInheritanceParamsOverrides::default());
    let _was_present = missing_one.remove(&removed);
    let cases = [
        (
            "BRANCH-OUTPUT-FORMS-INCOMPLETE-INHERITANCE:missing_one",
            build_platform_paths_output_forms_constructor_params(
                PlatformPathsOutputFormsConstructorParamsOverrides {
                    inheritance: Some(missing_one),
                    ..Default::default()
                },
            ),
            Err(PlatformPathsDeclarationError::IncompleteOutputFieldInheritance),
        ),
        (
            "BRANCH-OUTPUT-FORMS-INCOMPLETE-INHERITANCE:empty",
            build_platform_paths_output_forms_constructor_params(
                PlatformPathsOutputFormsConstructorParamsOverrides {
                    inheritance: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            Err(PlatformPathsDeclarationError::IncompleteOutputFieldInheritance),
        ),
    ];

    // Act
    let results = cases.map(|(case_name, params, expected)| {
        (
            case_name,
            PlatformPathsOutputForms::try_new(params),
            expected,
        )
    });

    // Assert
    for (case_name, result, expected) in results {
        assert_eq!(result, expected, "{case_name}");
    }
} // output_forms_try_new_refuses_incomplete_output_field_inheritance
