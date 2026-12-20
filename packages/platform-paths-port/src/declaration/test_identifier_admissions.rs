//! Unit tests covering boundary name (`try_from_name`, `TryFrom<&str>`) and wire-code (`try_from_wire_code`, `TryFrom<u8>`) admissions for all thirteen closed identifiers in [`super`].

use super::{
    HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsDeclarationDomain,
    PlatformPathsDeclarationError, PlatformPathsIdentifier, PlatformPathsInheritedProperty,
    PlatformPathsInputSlot, PlatformPathsIrreversibilityMode, PlatformPathsSlotRelation,
    PlatformPathsTransientFailureClass, PrincipalPermissionScope, StoreRootKind,
    StoreRootPersistenceClass, StoreRootRelocationMode,
};

fn assert_identifier_roundtrip_and_refusal<T>(
    label: &str,
    domain: PlatformPathsDeclarationDomain,
    all: &[T],
    name_fn: fn(T) -> &'static str,
    wire_fn: fn(T) -> u8,
    from_name: fn(&str) -> Result<T, PlatformPathsDeclarationError>,
    from_wire: fn(u8) -> Result<T, PlatformPathsDeclarationError>,
) where
    T: Copy
        + Eq
        + std::fmt::Debug
        + TryFrom<&'static str, Error = PlatformPathsDeclarationError>
        + TryFrom<u8, Error = PlatformPathsDeclarationError>,
{
    for (index, &member) in all.iter().enumerate() {
        let expected_code = u8::try_from(index)
            .expect("closed-set index fits in u8")
            .checked_add(1_u8)
            .expect("wire code fits in u8");
        assert_eq!(wire_fn(member), expected_code, "{label}: sequential code");
        assert_eq!(
            from_name(name_fn(member)),
            Ok(member),
            "{label}: try_from_name roundtrip"
        );
        assert_eq!(
            T::try_from(name_fn(member)),
            Ok(member),
            "{label}: TryFrom<&str> roundtrip"
        );
        assert_eq!(
            from_wire(wire_fn(member)),
            Ok(member),
            "{label}: try_from_wire_code roundtrip"
        );
        assert_eq!(
            T::try_from(wire_fn(member)),
            Ok(member),
            "{label}: TryFrom<u8> roundtrip"
        );
    }

    let first_upper = name_fn(all[0]).to_ascii_uppercase();
    for bad_name in ["", " ", "unrecognized_member", first_upper.as_str()] {
        assert_eq!(
            from_name(bad_name),
            Err(PlatformPathsDeclarationError::UnknownIdentifierName { domain }),
            "{label}: try_from_name refuses {bad_name:?}"
        );
    }
    assert_eq!(
        T::try_from("unrecognized_member"),
        Err(PlatformPathsDeclarationError::UnknownIdentifierName { domain }),
        "{label}: TryFrom<&str> refuses unknown spelling"
    );

    let last_member = all.last().copied().expect("ALL is non-empty");
    let past_max = wire_fn(last_member)
        .checked_add(1_u8)
        .expect("past-max wire code fits in u8");
    for bad_code in [0_u8, past_max, u8::MAX] {
        assert_eq!(
            from_wire(bad_code),
            Err(PlatformPathsDeclarationError::UnknownWireCode {
                domain,
                wire_code: bad_code,
            }),
            "{label}: try_from_wire_code refuses {bad_code}"
        );
        assert_eq!(
            T::try_from(bad_code),
            Err(PlatformPathsDeclarationError::UnknownWireCode {
                domain,
                wire_code: bad_code,
            }),
            "{label}: TryFrom<u8> refuses {bad_code}"
        );
    }
}

/// Covers: SI-03, SI-05, ST-02, BRANCH-ADMIT-NAME-VALID, BRANCH-ADMIT-NAME-UNKNOWN, BRANCH-ADMIT-WIRE-CODE-VALID, BRANCH-ADMIT-WIRE-CODE-UNKNOWN
/// Contract: try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> admit every canonical member and refuse unknown text and zero/out-of-range wire codes under the owning PlatformPathsDeclarationDomain.
/// Arrange: all thirteen closed unit identifier enums with their domains, valid spellings/codes, and invalid spellings/codes.
/// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across valid and invalid inputs for each enum.
/// Assert: every valid member carries sequential 1_u8..=N_u8 wire_code and roundtrips to Ok(member), cross-domain and unrecognized spellings return Err(UnknownIdentifierName { domain }), and zero or out-of-range wire codes return Err(UnknownWireCode { domain, wire_code }).
#[test]
fn identifier_boundary_admissions_accept_canonical_values_and_refuse_unknowns() {
    // Arrange
    let cross_domain_name = "linux";

    // Act
    let cross_domain_refusal = StoreRootKind::try_from_name(cross_domain_name);

    // Assert
    assert_eq!(
        cross_domain_refusal,
        Err(PlatformPathsDeclarationError::UnknownIdentifierName {
            domain: PlatformPathsDeclarationDomain::StoreRootKind,
        })
    );
    assert_identifier_roundtrip_and_refusal(
        "PlatformPathsDeclarationDomain",
        PlatformPathsDeclarationDomain::DeclarationDomain,
        &PlatformPathsDeclarationDomain::ALL,
        PlatformPathsDeclarationDomain::name,
        PlatformPathsDeclarationDomain::wire_code,
        PlatformPathsDeclarationDomain::try_from_name,
        PlatformPathsDeclarationDomain::try_from_wire_code,
    );
    assert_identifier_roundtrip_and_refusal(
        "PlatformPathsIdentifier",
        PlatformPathsDeclarationDomain::PlatformIdentifier,
        &PlatformPathsIdentifier::ALL,
        PlatformPathsIdentifier::name,
        PlatformPathsIdentifier::wire_code,
        PlatformPathsIdentifier::try_from_name,
        PlatformPathsIdentifier::try_from_wire_code,
    );
    assert_identifier_roundtrip_and_refusal(
        "HostArchitectureIdentifier",
        PlatformPathsDeclarationDomain::HostArchitecture,
        &HostArchitectureIdentifier::ALL,
        HostArchitectureIdentifier::name,
        HostArchitectureIdentifier::wire_code,
        HostArchitectureIdentifier::try_from_name,
        HostArchitectureIdentifier::try_from_wire_code,
    );
    assert_identifier_roundtrip_and_refusal(
        "PathSyntaxKind",
        PlatformPathsDeclarationDomain::PathSyntax,
        &PathSyntaxKind::ALL,
        PathSyntaxKind::name,
        PathSyntaxKind::wire_code,
        PathSyntaxKind::try_from_name,
        PathSyntaxKind::try_from_wire_code,
    );
    assert_identifier_roundtrip_and_refusal(
        "PrincipalPermissionScope",
        PlatformPathsDeclarationDomain::PrincipalPermissionScope,
        &PrincipalPermissionScope::ALL,
        PrincipalPermissionScope::name,
        PrincipalPermissionScope::wire_code,
        PrincipalPermissionScope::try_from_name,
        PrincipalPermissionScope::try_from_wire_code,
    );
    assert_identifier_roundtrip_and_refusal(
        "StoreRootKind",
        PlatformPathsDeclarationDomain::StoreRootKind,
        &StoreRootKind::ALL,
        StoreRootKind::name,
        StoreRootKind::wire_code,
        StoreRootKind::try_from_name,
        StoreRootKind::try_from_wire_code,
    );
    assert_identifier_roundtrip_and_refusal(
        "StoreRootPersistenceClass",
        PlatformPathsDeclarationDomain::StoreRootPersistenceClass,
        &StoreRootPersistenceClass::ALL,
        StoreRootPersistenceClass::name,
        StoreRootPersistenceClass::wire_code,
        StoreRootPersistenceClass::try_from_name,
        StoreRootPersistenceClass::try_from_wire_code,
    );
    assert_identifier_roundtrip_and_refusal(
        "StoreRootRelocationMode",
        PlatformPathsDeclarationDomain::StoreRootRelocationMode,
        &StoreRootRelocationMode::ALL,
        StoreRootRelocationMode::name,
        StoreRootRelocationMode::wire_code,
        StoreRootRelocationMode::try_from_name,
        StoreRootRelocationMode::try_from_wire_code,
    );
    assert_identifier_roundtrip_and_refusal(
        "PlatformPathsInputSlot",
        PlatformPathsDeclarationDomain::InputSlot,
        &PlatformPathsInputSlot::ALL,
        PlatformPathsInputSlot::name,
        PlatformPathsInputSlot::wire_code,
        PlatformPathsInputSlot::try_from_name,
        PlatformPathsInputSlot::try_from_wire_code,
    );
    assert_identifier_roundtrip_and_refusal(
        "PlatformPathsSlotRelation",
        PlatformPathsDeclarationDomain::SlotRelation,
        &PlatformPathsSlotRelation::ALL,
        PlatformPathsSlotRelation::name,
        PlatformPathsSlotRelation::wire_code,
        PlatformPathsSlotRelation::try_from_name,
        PlatformPathsSlotRelation::try_from_wire_code,
    );
    assert_identifier_roundtrip_and_refusal(
        "PlatformPathsInheritedProperty",
        PlatformPathsDeclarationDomain::InheritedProperty,
        &PlatformPathsInheritedProperty::ALL,
        PlatformPathsInheritedProperty::name,
        PlatformPathsInheritedProperty::wire_code,
        PlatformPathsInheritedProperty::try_from_name,
        PlatformPathsInheritedProperty::try_from_wire_code,
    );
    assert_identifier_roundtrip_and_refusal(
        "PlatformPathsIrreversibilityMode",
        PlatformPathsDeclarationDomain::IrreversibilityMode,
        &PlatformPathsIrreversibilityMode::ALL,
        PlatformPathsIrreversibilityMode::name,
        PlatformPathsIrreversibilityMode::wire_code,
        PlatformPathsIrreversibilityMode::try_from_name,
        PlatformPathsIrreversibilityMode::try_from_wire_code,
    );
    assert_identifier_roundtrip_and_refusal(
        "PlatformPathsTransientFailureClass",
        PlatformPathsDeclarationDomain::TransientFailureClass,
        &PlatformPathsTransientFailureClass::ALL,
        PlatformPathsTransientFailureClass::name,
        PlatformPathsTransientFailureClass::wire_code,
        PlatformPathsTransientFailureClass::try_from_name,
        PlatformPathsTransientFailureClass::try_from_wire_code,
    );
} // identifier_boundary_admissions_accept_canonical_values_and_refuse_unknowns
