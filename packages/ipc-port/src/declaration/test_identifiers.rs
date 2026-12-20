//! Unit tests for closed-set ordering, identifier admission, caller authority tiers, auth mechanisms, and operation classifications in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use super::interface::InternalAdmissionReturn;
use super::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcCrossSlotRelation,
    IpcDeclarationDomain, IpcDeclarationError, IpcEncodingVersion, IpcFrameBoundFormDescriptor,
    IpcFrameDirection, IpcFrameEnvelopeFormDescriptor, IpcIdentifier, IpcInheritedPropertyKind,
    IpcOperationIdentifier, IpcPresenceConfirmationSurface, IpcPresenceNonceFormDescriptor,
    IpcPresenceReceiptFormDescriptor, IpcPrincipalAuthMechanism, IpcSlotIdentifier,
    IpcSupplyChainThreatKind,
};

fn assert_closed_set_invariants<T>(
    all: &[T],
    domain: IpcDeclarationDomain,
    name_fn: fn(T) -> &'static str,
    wire_fn: fn(T) -> u8,
    from_name: fn(&str) -> InternalAdmissionReturn<T>,
    from_wire: fn(u8) -> InternalAdmissionReturn<T>,
) where
    T: Copy
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = IpcDeclarationError>
        + TryFrom<u8, Error = IpcDeclarationError>,
{
    let mut names = BTreeSet::new();
    let mut codes = BTreeSet::new();
    for (idx, &item) in all.iter().enumerate() {
        let expected_code = u8::try_from(idx + 1).expect("closed set fits u8");
        assert_eq!(wire_fn(item), expected_code);
        assert!(names.insert(name_fn(item)));
        assert!(codes.insert(wire_fn(item)));
        assert_eq!(from_name(name_fn(item)), Ok(item));
        assert_eq!(T::try_from(name_fn(item)), Ok(item));
        assert_eq!(from_wire(expected_code), Ok(item));
        assert_eq!(T::try_from(expected_code), Ok(item));
        if idx > 0 {
            assert!(all[idx - 1] < item);
        }
    }
    let reversed_set: BTreeSet<T> = all.iter().rev().copied().collect();
    let ordered: Vec<T> = reversed_set.into_iter().collect();
    assert_eq!(ordered.as_slice(), all);

    for bad_name in ["", "UNKNOWN", " unknown", "unix_socket ", "named-pipe"] {
        assert_eq!(
            from_name(bad_name),
            Err(IpcDeclarationError::UnknownIdentifierName { domain })
        );
        assert_eq!(
            T::try_from(bad_name),
            Err(IpcDeclarationError::UnknownIdentifierName { domain })
        );
    }
    let out_of_range = u8::try_from(all.len() + 1).expect("len + 1 fits u8");
    for bad_code in [0_u8, out_of_range, u8::MAX] {
        assert_eq!(
            from_wire(bad_code),
            Err(IpcDeclarationError::UnknownWireCode {
                domain,
                wire_code: bad_code,
            })
        );
        assert_eq!(
            T::try_from(bad_code),
            Err(IpcDeclarationError::UnknownWireCode {
                domain,
                wire_code: bad_code,
            })
        );
    }
}

/// Covers: XA-01, XA-02, XA-09, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-NAME-AND-WIRE-CODE-TOTAL, BRANCH-IDENTIFIER-ADMIT-NAME-VALID, BRANCH-IDENTIFIER-ADMIT-NAME-UNKNOWN, BRANCH-IDENTIFIER-ADMIT-WIRE-CODE-VALID, BRANCH-IDENTIFIER-ADMIT-WIRE-CODE-UNKNOWN
/// Contract: all twelve closed-set identifiers declare strictly ascending ALL slices matching wire_code 1..=N and BTreeSet order, round-trip valid canonical names and wire codes, and reject unknown/zero inputs with their exact IpcDeclarationDomain.
/// Arrange: all twelve closed-set ALL slices and their owning IpcDeclarationDomain tags.
/// Act: verify ordering, canonical spellings, wire codes, TryFrom<&str>, TryFrom<u8>, and unknown-input refusals across every closed set.
/// Assert: every closed set maintains total bijection and deterministic ordering while rejecting invalid names and zero/out-of-range wire codes.
#[test]
fn all_twelve_closed_set_identifiers_obey_order_and_admission_contracts() {
    // Arrange & Act & Assert
    assert_closed_set_invariants(
        &IpcDeclarationDomain::ALL,
        IpcDeclarationDomain::Domain,
        IpcDeclarationDomain::name,
        IpcDeclarationDomain::wire_code,
        IpcDeclarationDomain::try_from_name,
        IpcDeclarationDomain::try_from_wire_code,
    );
    assert_closed_set_invariants(
        &IpcIdentifier::ALL,
        IpcDeclarationDomain::IpcIdentifier,
        IpcIdentifier::name,
        IpcIdentifier::wire_code,
        IpcIdentifier::try_from_name,
        IpcIdentifier::try_from_wire_code,
    );
    assert_closed_set_invariants(
        &IpcEncodingVersion::ALL,
        IpcDeclarationDomain::EncodingVersion,
        IpcEncodingVersion::name,
        IpcEncodingVersion::wire_code,
        IpcEncodingVersion::try_from_name,
        IpcEncodingVersion::try_from_wire_code,
    );
    assert_closed_set_invariants(
        &IpcFrameDirection::ALL,
        IpcDeclarationDomain::FrameDirection,
        IpcFrameDirection::name,
        IpcFrameDirection::wire_code,
        IpcFrameDirection::try_from_name,
        IpcFrameDirection::try_from_wire_code,
    );
    assert_closed_set_invariants(
        &IpcCallerAuthorityTier::ALL,
        IpcDeclarationDomain::CallerAuthorityTier,
        IpcCallerAuthorityTier::name,
        IpcCallerAuthorityTier::wire_code,
        IpcCallerAuthorityTier::try_from_name,
        IpcCallerAuthorityTier::try_from_wire_code,
    );
    assert_closed_set_invariants(
        &IpcPrincipalAuthMechanism::ALL,
        IpcDeclarationDomain::PrincipalAuthMechanism,
        IpcPrincipalAuthMechanism::name,
        IpcPrincipalAuthMechanism::wire_code,
        IpcPrincipalAuthMechanism::try_from_name,
        IpcPrincipalAuthMechanism::try_from_wire_code,
    );
    assert_closed_set_invariants(
        &IpcPresenceConfirmationSurface::ALL,
        IpcDeclarationDomain::PresenceConfirmationSurface,
        IpcPresenceConfirmationSurface::name,
        IpcPresenceConfirmationSurface::wire_code,
        IpcPresenceConfirmationSurface::try_from_name,
        IpcPresenceConfirmationSurface::try_from_wire_code,
    );
    assert_closed_set_invariants(
        &IpcOperationIdentifier::ALL,
        IpcDeclarationDomain::IpcOperation,
        IpcOperationIdentifier::name,
        IpcOperationIdentifier::wire_code,
        IpcOperationIdentifier::try_from_name,
        IpcOperationIdentifier::try_from_wire_code,
    );
    assert_closed_set_invariants(
        &IpcSupplyChainThreatKind::ALL,
        IpcDeclarationDomain::SupplyChainThreat,
        IpcSupplyChainThreatKind::name,
        IpcSupplyChainThreatKind::wire_code,
        IpcSupplyChainThreatKind::try_from_name,
        IpcSupplyChainThreatKind::try_from_wire_code,
    );
    assert_closed_set_invariants(
        &IpcSlotIdentifier::ALL,
        IpcDeclarationDomain::SlotKind,
        IpcSlotIdentifier::name,
        IpcSlotIdentifier::wire_code,
        IpcSlotIdentifier::try_from_name,
        IpcSlotIdentifier::try_from_wire_code,
    );
    assert_closed_set_invariants(
        &IpcInheritedPropertyKind::ALL,
        IpcDeclarationDomain::InheritedProperty,
        IpcInheritedPropertyKind::name,
        IpcInheritedPropertyKind::wire_code,
        IpcInheritedPropertyKind::try_from_name,
        IpcInheritedPropertyKind::try_from_wire_code,
    );
    assert_closed_set_invariants(
        &IpcCrossSlotRelation::ALL,
        IpcDeclarationDomain::CrossSlotRelation,
        IpcCrossSlotRelation::name,
        IpcCrossSlotRelation::wire_code,
        IpcCrossSlotRelation::try_from_name,
        IpcCrossSlotRelation::try_from_wire_code,
    );
} // all_twelve_closed_set_identifiers_obey_order_and_admission_contracts

/// Covers: XA-01, XA-02, BRANCH-CLOSED-SET-ORDER
/// Contract: parameterized form descriptors order deterministically by variant then fields in declared order across BTreeSet insertion.
/// Arrange: distinct instances of all five closed bounded form descriptor types differing by variant or single field.
/// Act: insert each descriptor pair into BTreeSet and compare via Ord.
/// Assert: derived Ord produces strictly ascending deterministic ordering on every form descriptor type.
#[test]
fn parameterized_form_descriptors_order_deterministically() {
    // Arrange
    let fb_low = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 256,
        max_outbound_frame_bytes: 256,
        max_inbound_queue_depth: 1,
    };
    let fb_high = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: 512,
        max_outbound_frame_bytes: 256,
        max_inbound_queue_depth: 1,
    };
    let cp_a = IpcControlPrincipalFormDescriptor::PackageCallerOnly;
    let cp_b = IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allows_local_presence_escalation: false,
    };
    let cp_c = IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        token_secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        },
        allows_local_presence_escalation: true,
    };
    let pn_low = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: 32,
        max_ttl_millis: 5_000,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let pn_high = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: 64,
        max_ttl_millis: 5_000,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let pr_low = IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let pr_high = IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        confirmation_surface: IpcPresenceConfirmationSurface::PlatformNativePrompt,
    };
    let fe_low = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound: fb_low,
        authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
        requires_idempotency_key: false,
    };
    let fe_high = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Outbound,
        frame_bound: fb_high,
        authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
        requires_idempotency_key: true,
    };

    // Act
    let cp_ordered: Vec<_> = BTreeSet::from([cp_c, cp_a, cp_b]).into_iter().collect();

    // Assert
    assert!(fb_low < fb_high);
    assert_eq!(cp_ordered, vec![cp_a, cp_b, cp_c]);
    assert!(pn_low < pn_high);
    assert!(pr_low < pr_high);
    assert!(fe_low < fe_high);
} // parameterized_form_descriptors_order_deterministically

/// Covers: XA-02, BRANCH-AUTHORITY-TIER-SATISFIED, BRANCH-AUTHORITY-TIER-INSUFFICIENT
/// Contract: IpcCallerAuthorityTier::satisfies_required_tier enforces monotonic privilege ordering AnyLocalCaller < ControlPrincipal < ControlPrincipalWithLocalPresence.
/// Arrange: all 3x3 pairs of (actual, required) across IpcCallerAuthorityTier::ALL.
/// Act: evaluate actual.satisfies_required_tier(required) on every pair.
/// Assert: returns true iff actual >= required and false strictly below required.
#[test]
fn caller_authority_tier_enforces_monotonic_privilege_order() {
    // Arrange
    let tiers = IpcCallerAuthorityTier::ALL;

    // Act & Assert
    for &actual in &tiers {
        for &required in &tiers {
            assert_eq!(actual.satisfies_required_tier(required), actual >= required);
        }
    }
} // caller_authority_tier_enforces_monotonic_privilege_order

/// Covers: XA-02, BRANCH-AUTH-MECHANISM-UNAUTHENTICATED-ANY-CALLER, BRANCH-AUTH-MECHANISM-UNAUTHENTICATED-REFUSES-CONTROL, BRANCH-AUTH-MECHANISM-PEER-CREDS, BRANCH-AUTH-MECHANISM-TOKEN-FILE
/// Contract: UnauthenticatedLocal admits AnyLocalCaller alone; OsPeerCredentials and UserOnlyTokenFile admit all tiers; only UserOnlyTokenFile requires a secret token.
/// Arrange: all three IpcPrincipalAuthMechanism variants and all three IpcCallerAuthorityTier variants.
/// Act: evaluate admits_authority_tier and requires_secret_token on every combination.
/// Assert: admission matrix and requires_secret_token match the least-authority specification exactly.
#[test]
fn auth_mechanism_admission_and_secret_token_requirements() {
    // Arrange
    let unauth = IpcPrincipalAuthMechanism::UnauthenticatedLocal;
    let peer = IpcPrincipalAuthMechanism::OsPeerCredentials;
    let token = IpcPrincipalAuthMechanism::UserOnlyTokenFile;

    // Act & Assert
    assert!(unauth.admits_authority_tier(IpcCallerAuthorityTier::AnyLocalCaller));
    assert!(!unauth.admits_authority_tier(IpcCallerAuthorityTier::ControlPrincipal));
    assert!(
        !unauth.admits_authority_tier(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence)
    );
    assert!(!unauth.requires_secret_token());

    for tier in IpcCallerAuthorityTier::ALL {
        assert!(peer.admits_authority_tier(tier));
        assert!(token.admits_authority_tier(tier));
    }
    assert!(!peer.requires_secret_token());
    assert!(token.requires_secret_token());
} // auth_mechanism_admission_and_secret_token_requirements

/// Covers: XA-02, XA-09, BRANCH-OPERATION-ANY-LOCAL-CALLER, BRANCH-OPERATION-CONTROL-READ-ONLY, BRANCH-OPERATION-CONTROL-REPAIR, BRANCH-OPERATION-CONTROL-UNPROTECTED-SETTINGS-MUTATION, BRANCH-OPERATION-PRESENCE-REQUIRED
/// Contract: every one of the 34 IpcOperationIdentifier variants classifies cleanly into its exact authority tier, local-presence requirement, mutating flag, and consent-trace requirement.
/// Arrange: all five classification buckets partitioning IpcOperationIdentifier::ALL (2 + 9 + 1 + 2 + 20 = 34).
/// Act: evaluate required_authority_tier, requires_local_presence, is_mutating, and requires_consent_trace_record on every variant.
/// Assert: all 34 operations match their exact tier and boolean flags with zero omissions.
#[test]
fn operation_identifier_classifies_all_thirty_four_operations() {
    // Arrange
    let any_local = [
        IpcOperationIdentifier::PackageResolve,
        IpcOperationIdentifier::PackageStatus,
    ];
    let control_ro = [
        IpcOperationIdentifier::StatusHealth,
        IpcOperationIdentifier::StatusJobs,
        IpcOperationIdentifier::StatusArchive,
        IpcOperationIdentifier::StatusFootprint,
        IpcOperationIdentifier::StatusIndependence,
        IpcOperationIdentifier::StatusDiagnostics,
        IpcOperationIdentifier::SettingsSchema,
        IpcOperationIdentifier::SettingsGet,
        IpcOperationIdentifier::SettingsExport,
    ];
    let control_repair = [IpcOperationIdentifier::JobRepair];
    let control_settings_mut = [
        IpcOperationIdentifier::SettingsSetUnprotected,
        IpcOperationIdentifier::SettingsResetUnprotected,
    ];
    let presence_req = [
        IpcOperationIdentifier::SettingsSetPresenceRequired,
        IpcOperationIdentifier::SettingsResetPresenceRequired,
        IpcOperationIdentifier::SettingsImport,
        IpcOperationIdentifier::JobCancel,
        IpcOperationIdentifier::IdentityCreate,
        IpcOperationIdentifier::IdentityImport,
        IpcOperationIdentifier::IdentityRotatePqCommitment,
        IpcOperationIdentifier::IdentityRegisterEnvelopeKeys,
        IpcOperationIdentifier::IdentityConnectWallet,
        IpcOperationIdentifier::IdentityExport,
        IpcOperationIdentifier::IdentityUpgradeCustody,
        IpcOperationIdentifier::DevicePair,
        IpcOperationIdentifier::DeviceAdmit,
        IpcOperationIdentifier::DeviceRescope,
        IpcOperationIdentifier::DeviceRevoke,
        IpcOperationIdentifier::EntitlementAcquire,
        IpcOperationIdentifier::EntitlementTransfer,
        IpcOperationIdentifier::PublishPackage,
        IpcOperationIdentifier::ClaimSubmit,
        IpcOperationIdentifier::AdminUninstall,
    ];

    // Act
    let total_partition = any_local.len()
        + control_ro.len()
        + control_repair.len()
        + control_settings_mut.len()
        + presence_req.len();

    // Assert
    assert_eq!(total_partition, IpcOperationIdentifier::ALL.len());
    for op in any_local {
        assert_eq!(
            op.required_authority_tier(),
            IpcCallerAuthorityTier::AnyLocalCaller
        );
        assert!(!op.requires_local_presence());
        assert!(!op.is_mutating());
        assert!(!op.requires_consent_trace_record());
    }
    for op in control_ro {
        assert_eq!(
            op.required_authority_tier(),
            IpcCallerAuthorityTier::ControlPrincipal
        );
        assert!(!op.requires_local_presence());
        assert!(!op.is_mutating());
        assert!(!op.requires_consent_trace_record());
    }
    for op in control_repair {
        assert_eq!(
            op.required_authority_tier(),
            IpcCallerAuthorityTier::ControlPrincipal
        );
        assert!(!op.requires_local_presence());
        assert!(op.is_mutating());
        assert!(!op.requires_consent_trace_record());
    }
    for op in control_settings_mut {
        assert_eq!(
            op.required_authority_tier(),
            IpcCallerAuthorityTier::ControlPrincipal
        );
        assert!(!op.requires_local_presence());
        assert!(op.is_mutating());
        assert!(op.requires_consent_trace_record());
    }
    for op in presence_req {
        assert_eq!(
            op.required_authority_tier(),
            IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
        );
        assert!(op.requires_local_presence());
        assert!(op.is_mutating());
        assert!(op.requires_consent_trace_record());
    }
} // operation_identifier_classifies_all_thirty_four_operations
