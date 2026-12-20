//! Unit tests for wire-coded closed-set `ALL` ordering, identifier spellings, and boundary wire-code admissions.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use super::{
    WalletCrashRepetition, WalletCrossSlotRelation, WalletCustodyIsolationPosture,
    WalletDeclarationConformanceCheck, WalletDeclarationDomain, WalletDeclarationError,
    WalletEffectPosture, WalletEncodingVersion, WalletIdentifier, WalletInheritedProperty,
    WalletInnerFamilyKind, WalletInputSlot, WalletOperationKind, WalletOutputSlot,
    WalletPqAnchorRequirement, WalletPresenceTicketPolicy, WalletRequiredDeclarationSet,
    WalletSessionAuthPolicy, WalletSessionFormDescriptor, WalletSigningProtocol,
    WalletSigningRequestFormDescriptor,
};

fn assert_wire_coded_closed_set<T>(
    all: &[T],
    domain: WalletDeclarationDomain,
    name_fn: fn(T) -> &'static str,
    from_name_fn: fn(&str) -> Result<T, WalletDeclarationError>,
    wire_fn: fn(T) -> u8,
    from_wire_fn: fn(u8) -> Result<T, WalletDeclarationError>,
) where
    T: Copy
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = WalletDeclarationError>
        + TryFrom<u8, Error = WalletDeclarationError>,
{
    let set: BTreeSet<T> = all.iter().copied().collect();
    let ordered: Vec<T> = set.into_iter().collect();
    assert_eq!(ordered.as_slice(), all);
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(wire_fn(pair[0]) < wire_fn(pair[1]));
    }
    let mut seen_names = BTreeSet::new();
    for (idx, &variant) in all.iter().enumerate() {
        let expected_code = u8::try_from(idx.checked_add(1).expect("closed set index < 255"))
            .expect("closed set wire code fits in u8");
        assert_eq!(wire_fn(variant), expected_code);
        let spelling = name_fn(variant);
        assert!(!spelling.is_empty());
        assert!(seen_names.insert(spelling));
        assert_eq!(from_name_fn(spelling), Ok(variant));
        assert_eq!(T::try_from(spelling), Ok(variant));
        assert_eq!(from_wire_fn(expected_code), Ok(variant));
        assert_eq!(T::try_from(expected_code), Ok(variant));
    }
    for bad in ["", "none", "mock", "frame", " eip1193 "] {
        assert_eq!(
            from_name_fn(bad),
            Err(WalletDeclarationError::UnknownIdentifierName {
                domain,
                unrecognized_name: bad.to_owned(),
            })
        );
    }
    for bad_code in [0_u8, 255_u8] {
        assert_eq!(
            from_wire_fn(bad_code),
            Err(WalletDeclarationError::UnknownWireCode {
                domain,
                wire_code: bad_code,
            })
        );
    }
}

/// Covers: IW-07, BS32, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-WIRE-CODE-ADMIT-KNOWN, BRANCH-WIRE-CODE-REFUSE-UNKNOWN
/// Contract: every wire-coded closed set in declaration orders ALL strictly by Ord and ascending nonzero wire_code 1..=N, round-trips known names and wire codes, and fails closed on unknown names and 0/out-of-range codes.
/// Arrange: all 19 wire-coded closed sets plus WalletDeclarationConformanceCheck::ALL.
/// Act: verify ALL ordering, BTreeSet parity, spelling/wire round-trip, and boundary refusals across every closed set.
/// Assert: every closed set satisfies strict Ord and wire-code monotonicity, distinct spellings, and typed UnknownIdentifierName / UnknownWireCode refusals.
#[test]
fn closed_sets_order_and_round_trip_names_and_wire_codes() {
    // Arrange
    let checks_all = WalletDeclarationConformanceCheck::ALL;
    let check_set: BTreeSet<WalletDeclarationConformanceCheck> =
        checks_all.iter().copied().collect();

    // Act
    let ordered_checks: Vec<WalletDeclarationConformanceCheck> = check_set.into_iter().collect();

    // Assert
    assert_wire_coded_closed_set(
        &WalletDeclarationDomain::ALL,
        WalletDeclarationDomain::Domain,
        WalletDeclarationDomain::name,
        WalletDeclarationDomain::try_from_name,
        WalletDeclarationDomain::wire_code,
        WalletDeclarationDomain::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &WalletEncodingVersion::ALL,
        WalletDeclarationDomain::EncodingVersion,
        WalletEncodingVersion::name,
        WalletEncodingVersion::try_from_name,
        WalletEncodingVersion::wire_code,
        WalletEncodingVersion::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &WalletIdentifier::ALL,
        WalletDeclarationDomain::MemberIdentifier,
        WalletIdentifier::name,
        WalletIdentifier::try_from_name,
        WalletIdentifier::wire_code,
        WalletIdentifier::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &WalletSigningProtocol::ALL,
        WalletDeclarationDomain::SigningProtocol,
        WalletSigningProtocol::name,
        WalletSigningProtocol::try_from_name,
        WalletSigningProtocol::wire_code,
        WalletSigningProtocol::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &WalletOperationKind::ALL,
        WalletDeclarationDomain::OperationKind,
        WalletOperationKind::name,
        WalletOperationKind::try_from_name,
        WalletOperationKind::wire_code,
        WalletOperationKind::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &WalletCustodyIsolationPosture::ALL,
        WalletDeclarationDomain::CustodyIsolationPosture,
        WalletCustodyIsolationPosture::name,
        WalletCustodyIsolationPosture::try_from_name,
        WalletCustodyIsolationPosture::wire_code,
        WalletCustodyIsolationPosture::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &WalletPqAnchorRequirement::ALL,
        WalletDeclarationDomain::PqAnchorRequirement,
        WalletPqAnchorRequirement::name,
        WalletPqAnchorRequirement::try_from_name,
        WalletPqAnchorRequirement::wire_code,
        WalletPqAnchorRequirement::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &WalletPresenceTicketPolicy::ALL,
        WalletDeclarationDomain::PresenceTicketPolicy,
        WalletPresenceTicketPolicy::name,
        WalletPresenceTicketPolicy::try_from_name,
        WalletPresenceTicketPolicy::wire_code,
        WalletPresenceTicketPolicy::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &WalletSessionAuthPolicy::ALL,
        WalletDeclarationDomain::SessionAuthPolicy,
        WalletSessionAuthPolicy::name,
        WalletSessionAuthPolicy::try_from_name,
        WalletSessionAuthPolicy::wire_code,
        WalletSessionAuthPolicy::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &WalletInputSlot::ALL,
        WalletDeclarationDomain::InputSlot,
        WalletInputSlot::name,
        WalletInputSlot::try_from_name,
        WalletInputSlot::wire_code,
        WalletInputSlot::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &WalletOutputSlot::ALL,
        WalletDeclarationDomain::OutputSlot,
        WalletOutputSlot::name,
        WalletOutputSlot::try_from_name,
        WalletOutputSlot::wire_code,
        WalletOutputSlot::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &WalletInheritedProperty::ALL,
        WalletDeclarationDomain::InheritedProperty,
        WalletInheritedProperty::name,
        WalletInheritedProperty::try_from_name,
        WalletInheritedProperty::wire_code,
        WalletInheritedProperty::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &WalletRequiredDeclarationSet::ALL,
        WalletDeclarationDomain::RequiredDeclarationSet,
        WalletRequiredDeclarationSet::name,
        WalletRequiredDeclarationSet::try_from_name,
        WalletRequiredDeclarationSet::wire_code,
        WalletRequiredDeclarationSet::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &WalletCrossSlotRelation::ALL,
        WalletDeclarationDomain::CrossSlotRelation,
        WalletCrossSlotRelation::name,
        WalletCrossSlotRelation::try_from_name,
        WalletCrossSlotRelation::wire_code,
        WalletCrossSlotRelation::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &WalletInnerFamilyKind::ALL,
        WalletDeclarationDomain::InnerFamilyKind,
        WalletInnerFamilyKind::name,
        WalletInnerFamilyKind::try_from_name,
        WalletInnerFamilyKind::wire_code,
        WalletInnerFamilyKind::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &WalletEffectPosture::ALL,
        WalletDeclarationDomain::EffectPosture,
        WalletEffectPosture::name,
        WalletEffectPosture::try_from_name,
        WalletEffectPosture::wire_code,
        WalletEffectPosture::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &WalletCrashRepetition::ALL,
        WalletDeclarationDomain::CrashRepetition,
        WalletCrashRepetition::name,
        WalletCrashRepetition::try_from_name,
        WalletCrashRepetition::wire_code,
        WalletCrashRepetition::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &WalletSessionFormDescriptor::ALL,
        WalletDeclarationDomain::SessionForm,
        WalletSessionFormDescriptor::name,
        WalletSessionFormDescriptor::try_from_name,
        WalletSessionFormDescriptor::wire_code,
        WalletSessionFormDescriptor::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &WalletSigningRequestFormDescriptor::ALL,
        WalletDeclarationDomain::SigningRequestForm,
        WalletSigningRequestFormDescriptor::name,
        WalletSigningRequestFormDescriptor::try_from_name,
        WalletSigningRequestFormDescriptor::wire_code,
        WalletSigningRequestFormDescriptor::try_from_wire_code,
    );

    assert_eq!(WalletIdentifier::Eip1193.name(), "eip1193");
    assert_eq!(WalletIdentifier::WalletConnect.name(), "walletconnect");
    assert_eq!(ordered_checks.as_slice(), &checks_all);
    let mut check_names = BTreeSet::new();
    for pair in checks_all.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for check in checks_all {
        assert!(check_names.insert(check.name()));
    }
} // closed_sets_order_and_round_trip_names_and_wire_codes
