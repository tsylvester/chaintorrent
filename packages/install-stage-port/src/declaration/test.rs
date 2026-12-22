//! Unit tests for closed-set ordering, identifier metadata, boundary name/wire-code admission, and error formatting in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use super::interface::{
    ArtifactSignatureScheme, ConfigurableEndpointRole, FirstRunClosureDisclosure, HealthProbeBasis,
    IdentityOnboardingMode, InstallCheckpointKind, InstallComposedFamilyRole, InstallConsentItem,
    InstallControlSurface, InstallHealthState, InstallOperatingMode, InstallOperationKind,
    InstallStageCrashRepetitionBehavior, InstallStageDeclarationDomain,
    InstallStageDeclarationEncodingVersion, InstallStageDeclarationError, InstallStageFinalityMode,
    InstallStageIdentifier, InstallStageInnerFamilyKind, InstallStageInputSlot,
    InstallStageOutputSlot, InstallStageSlotRelation, InstallStoreRootKind, OnboardingEntrySurface,
    RedirectConsentDecision, RedirectFormDescriptor, RedirectScopeKind, RepairComponentKind,
    ServiceFacilityKind, ServiceLifecycleAction, StorePermissionScope,
    SubsetCollaboratorFamilyRole, SupportedPackageManager, SwarmClientProvisioningMode,
    TargetCpuArchitecture, TargetOperatingSystem, UninstallPreservationPolicy,
    UpdateSchemaTransitionKind,
};

struct IdentifierOrderSummary {
    is_non_empty: bool,
    codes: Vec<u8>,
    expected_codes: Vec<u8>,
    ord_strictly_ascending: bool,
    code_strictly_ascending: bool,
    btree_matches_all: bool,
}

fn check_identifier_order<T>(all: &[T], wire_code: fn(T) -> u8) -> IdentifierOrderSummary
where
    T: Copy + Ord,
{
    let mut set = BTreeSet::new();
    let mut codes = Vec::with_capacity(all.len());
    let mut expected_codes = Vec::with_capacity(all.len());
    let mut ord_strictly_ascending = true;
    let mut code_strictly_ascending = true;
    for (idx, &variant) in all.iter().enumerate() {
        set.insert(variant);
        codes.push(wire_code(variant));
        let expected_code = idx
            .checked_add(1)
            .and_then(|n| u8::try_from(n).ok())
            .expect("closed identifier count fits in u8");
        expected_codes.push(expected_code);
        if let Some(prev_idx) = idx.checked_sub(1) {
            let prev = all[prev_idx];
            ord_strictly_ascending &= prev < variant;
            code_strictly_ascending &= wire_code(prev) < wire_code(variant);
        }
    }
    let collected: Vec<T> = set.into_iter().collect();
    IdentifierOrderSummary {
        is_non_empty: !all.is_empty(),
        codes,
        expected_codes,
        ord_strictly_ascending,
        code_strictly_ascending,
        btree_matches_all: collected.as_slice() == all,
    }
}

fn assert_identifier_order_clean<T>(all: &[T], wire_code: fn(T) -> u8)
where
    T: Copy + Ord,
{
    let summary = check_identifier_order(all, wire_code);
    assert!(summary.is_non_empty);
    assert_eq!(summary.codes, summary.expected_codes);
    assert!(summary.ord_strictly_ascending);
    assert!(summary.code_strictly_ascending);
    assert!(summary.btree_matches_all);
}

fn assert_identifier_round_trip<T>(
    all: &[T],
    domain: InstallStageDeclarationDomain,
    name_fn: fn(T) -> &'static str,
    from_name: fn(&str) -> Result<T, InstallStageDeclarationError>,
    wire_code: fn(T) -> u8,
    from_code: fn(u8) -> Result<T, InstallStageDeclarationError>,
) where
    T: Copy
        + Eq
        + std::fmt::Debug
        + TryFrom<&'static str, Error = InstallStageDeclarationError>
        + TryFrom<u8, Error = InstallStageDeclarationError>,
{
    let mut seen_names = BTreeSet::new();
    let mut seen_codes = BTreeSet::new();
    for &variant in all {
        let spelling = name_fn(variant);
        let code = wire_code(variant);
        assert!(!spelling.is_empty());
        assert!(
            spelling
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        );
        assert!(seen_names.insert(spelling));
        assert!(code >= 1_u8);
        assert!(seen_codes.insert(code));
        assert_eq!(from_name(spelling), Ok(variant));
        assert_eq!(T::try_from(spelling), Ok(variant));
        assert_eq!(from_code(code), Ok(variant));
        assert_eq!(T::try_from(code), Ok(variant));
    }
    let bad_name = "unrecognized_install_identifier";
    let expected_name_err = Err(InstallStageDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: String::from(bad_name),
    });
    assert_eq!(from_name(bad_name), expected_name_err);
    assert_eq!(T::try_from(bad_name), expected_name_err);

    let out_of_range = u8::try_from(all.len())
        .ok()
        .and_then(|n| n.checked_add(1))
        .expect("closed identifier count + 1 fits in u8");
    for invalid_code in [0_u8, out_of_range, u8::MAX] {
        let expected_code_err = Err(InstallStageDeclarationError::UnknownWireCode {
            domain,
            wire_code: invalid_code,
        });
        assert_eq!(from_code(invalid_code), expected_code_err);
        assert_eq!(T::try_from(invalid_code), expected_code_err);
    }
}

macro_rules! check_all_identifiers {
    ($macro_fn:ident) => {
        $macro_fn!(
            InstallStageDeclarationDomain,
            InstallStageDeclarationDomain::Domain
        );
        $macro_fn!(
            InstallStageDeclarationEncodingVersion,
            InstallStageDeclarationDomain::EncodingVersion
        );
        $macro_fn!(
            InstallStageIdentifier,
            InstallStageDeclarationDomain::MemberIdentifier
        );
        $macro_fn!(
            OnboardingEntrySurface,
            InstallStageDeclarationDomain::EntrySurface
        );
        $macro_fn!(
            InstallControlSurface,
            InstallStageDeclarationDomain::ControlSurface
        );
        $macro_fn!(
            InstallOperationKind,
            InstallStageDeclarationDomain::Operation
        );
        $macro_fn!(
            InstallCheckpointKind,
            InstallStageDeclarationDomain::Checkpoint
        );
        $macro_fn!(
            TargetOperatingSystem,
            InstallStageDeclarationDomain::OperatingSystem
        );
        $macro_fn!(
            TargetCpuArchitecture,
            InstallStageDeclarationDomain::CpuArchitecture
        );
        $macro_fn!(
            ArtifactSignatureScheme,
            InstallStageDeclarationDomain::ArtifactSignature
        );
        $macro_fn!(
            ServiceFacilityKind,
            InstallStageDeclarationDomain::ServiceFacility
        );
        $macro_fn!(
            ServiceLifecycleAction,
            InstallStageDeclarationDomain::ServiceAction
        );
        $macro_fn!(
            InstallStoreRootKind,
            InstallStageDeclarationDomain::StoreRoot
        );
        $macro_fn!(
            StorePermissionScope,
            InstallStageDeclarationDomain::StorePermission
        );
        $macro_fn!(
            SupportedPackageManager,
            InstallStageDeclarationDomain::PackageManager
        );
        $macro_fn!(
            RedirectScopeKind,
            InstallStageDeclarationDomain::RedirectScope
        );
        $macro_fn!(
            RedirectConsentDecision,
            InstallStageDeclarationDomain::ConsentDecision
        );
        $macro_fn!(
            InstallOperatingMode,
            InstallStageDeclarationDomain::OperatingMode
        );
        $macro_fn!(
            InstallConsentItem,
            InstallStageDeclarationDomain::ConsentItem
        );
        $macro_fn!(
            FirstRunClosureDisclosure,
            InstallStageDeclarationDomain::ClosureDisclosure
        );
        $macro_fn!(
            SwarmClientProvisioningMode,
            InstallStageDeclarationDomain::SwarmProvisioning
        );
        $macro_fn!(
            IdentityOnboardingMode,
            InstallStageDeclarationDomain::IdentityOnboarding
        );
        $macro_fn!(
            ConfigurableEndpointRole,
            InstallStageDeclarationDomain::EndpointRole
        );
        $macro_fn!(
            InstallComposedFamilyRole,
            InstallStageDeclarationDomain::ComposedFamily
        );
        $macro_fn!(
            SubsetCollaboratorFamilyRole,
            InstallStageDeclarationDomain::SubsetCollaborator
        );
        $macro_fn!(
            InstallHealthState,
            InstallStageDeclarationDomain::HealthState
        );
        $macro_fn!(HealthProbeBasis, InstallStageDeclarationDomain::HealthProbe);
        $macro_fn!(
            UpdateSchemaTransitionKind,
            InstallStageDeclarationDomain::UpdateTransition
        );
        $macro_fn!(
            UninstallPreservationPolicy,
            InstallStageDeclarationDomain::UninstallPolicy
        );
        $macro_fn!(
            RepairComponentKind,
            InstallStageDeclarationDomain::RepairComponent
        );
        $macro_fn!(
            InstallStageInputSlot,
            InstallStageDeclarationDomain::InputSlot
        );
        $macro_fn!(
            InstallStageOutputSlot,
            InstallStageDeclarationDomain::OutputSlot
        );
        $macro_fn!(
            InstallStageFinalityMode,
            InstallStageDeclarationDomain::FinalityMode
        );
        $macro_fn!(
            InstallStageCrashRepetitionBehavior,
            InstallStageDeclarationDomain::CrashRepetition
        );
        $macro_fn!(
            InstallStageInnerFamilyKind,
            InstallStageDeclarationDomain::InnerFamily
        );
        $macro_fn!(
            InstallStageSlotRelation,
            InstallStageDeclarationDomain::SlotRelation
        );
    };
}

/// Covers: SI-01, SI-02, SI-03, SI-04, SI-05, SI-06, SI-07, SI-08, SI-09, SI-10, SI-11, SI-12, SI-13, SI-14, SI-15, SI-16, SI-17, SI-18, SI-19, SI-20, IC-01, IC-02, IC-03, IC-04, IC-05, IC-06, IC-07, IC-08, BRANCH-CLOSED-SET-ORDER
/// Contract: every parameterless closed identifier orders ALL in strictly ascending Ord and wire_code (1..=N) order matching BTreeSet, and RedirectFormDescriptor orders DeclinedNoMutation before AcceptedWithBackup ordered by (package_manager, scope).
/// Arrange: ALL arrays across all 36 closed identifiers plus three RedirectFormDescriptor values across DeclinedNoMutation and distinct RedirectScopeKind arms.
/// Act: inspect ALL order, wire_code sequences, and BTreeSet iteration across all 36 identifiers, and compare RedirectFormDescriptor values.
/// Assert: every identifier has non-empty strictly ascending Ord and 1..=N wire_code matching BTreeSet, domain count equals 36, composed-family count equals 19, inner-family count equals 32, and RedirectFormDescriptor orders DeclinedNoMutation < User < CustomRegistry.
#[test]
fn closed_set_identifiers_and_redirect_form_order_canonically() {
    // Arrange
    let declined = RedirectFormDescriptor::DeclinedNoMutation;
    let user_redirect = RedirectFormDescriptor::AcceptedWithBackup {
        package_manager: SupportedPackageManager::Npm,
        scope: RedirectScopeKind::User,
    };
    let custom_redirect = RedirectFormDescriptor::AcceptedWithBackup {
        package_manager: SupportedPackageManager::Npm,
        scope: RedirectScopeKind::CustomRegistry,
    };
    let mut redirect_set = BTreeSet::new();

    // Act
    macro_rules! verify_order {
        ($ty:ty, $_domain:expr) => {
            assert_identifier_order_clean(&<$ty>::ALL, <$ty>::wire_code);
        };
    }
    check_all_identifiers!(verify_order);
    redirect_set.insert(custom_redirect);
    redirect_set.insert(declined);
    redirect_set.insert(user_redirect);
    let ordered_redirects: Vec<RedirectFormDescriptor> = redirect_set.into_iter().collect();

    // Assert
    assert_eq!(InstallStageDeclarationDomain::ALL.len(), 36);
    assert_eq!(InstallComposedFamilyRole::ALL.len(), 19);
    assert_eq!(InstallStageInnerFamilyKind::ALL.len(), 32);
    assert_eq!(
        ordered_redirects,
        vec![declined, user_redirect, custom_redirect]
    );
} // closed_set_identifiers_and_redirect_form_order_canonically

/// Covers: IC-01, IC-02, IC-03, IC-04, IC-05, IC-06, IC-07, IC-08, BRANCH-IDENTIFIER-METADATA, BRANCH-ADMIT-NAME-KNOWN, BRANCH-ADMIT-NAME-UNKNOWN, BRANCH-ADMIT-WIRE-CODE-KNOWN, BRANCH-ADMIT-WIRE-CODE-UNKNOWN
/// Contract: every closed identifier maps each variant to a unique lowercase snake-case name and nonzero wire_code, round-trips try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>, and refuses unknown spellings and zero/out-of-range wire codes with its owning domain.
/// Arrange: all 36 closed identifier ALL slices paired with their InstallStageDeclarationDomain values.
/// Act: project name and wire_code, round-trip through try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>, and submit unrecognized text plus 0_u8, N+1, and u8::MAX.
/// Assert: every variant round-trips uniquely and every unknown name or wire code returns the exact domain-typed InstallStageDeclarationError.
#[test]
fn closed_set_identifiers_round_trip_names_and_wire_codes_and_refuse_unknowns() {
    // Arrange
    let member_spelling = InstallStageIdentifier::Coordinator.name();
    let version_spelling = InstallStageDeclarationEncodingVersion::V1.name();

    // Act
    macro_rules! verify_round_trip {
        ($ty:ty, $domain:expr) => {
            assert_identifier_round_trip(
                &<$ty>::ALL,
                $domain,
                <$ty>::name,
                <$ty>::try_from_name,
                <$ty>::wire_code,
                <$ty>::try_from_wire_code,
            );
        };
    }
    check_all_identifiers!(verify_round_trip);

    // Assert
    assert_eq!(member_spelling, "coordinator");
    assert_eq!(version_spelling, "v1");
} // closed_set_identifiers_round_trip_names_and_wire_codes_and_refuse_unknowns

/// Covers: SI-01, IC-04, IC-07, BRANCH-ADMIT-NAME-UNKNOWN, BRANCH-ADMIT-WIRE-CODE-UNKNOWN
/// Contract: InstallStageDeclarationError implements Send + Sync + 'static, secret-free Display, and std::error::Error with None source across representative variants.
/// Arrange: compile-time Send + Sync + 'static assertion and representative InstallStageDeclarationError variants paired with expected diagnostic reason fragments.
/// Act: format each variant via Display and inspect Error::source().
/// Assert: every Display string is non-empty and names its expected diagnostic reason while Error::source() returns None.
#[test]
fn declaration_error_is_thread_safe_and_formats_secret_free_diagnostics() {
    // Arrange
    fn assert_thread_safe<E: Error + Send + Sync + 'static>() {}
    assert_thread_safe::<InstallStageDeclarationError>();

    let error_cases = [
        (
            InstallStageDeclarationError::UnknownIdentifierName {
                domain: InstallStageDeclarationDomain::MemberIdentifier,
                unrecognized_name: String::from("bogus_member"),
            },
            "bogus_member",
        ),
        (
            InstallStageDeclarationError::UnknownWireCode {
                domain: InstallStageDeclarationDomain::FinalityMode,
                wire_code: 0_u8,
            },
            "finality_mode",
        ),
        (
            InstallStageDeclarationError::CacheOnlyRequiresNotApplicableDisclosure,
            "not_applicable_cache_only",
        ),
        (
            InstallStageDeclarationError::FullNetworkedRequiresClosureDisclosure,
            "disclosed_disk_and_bandwidth_doubling",
        ),
        (
            InstallStageDeclarationError::FullNetworkedRequiresIdentityOnboarding,
            "identity creation or import",
        ),
        (
            InstallStageDeclarationError::CredentialFormStatementMismatch,
            "compatibility statement form",
        ),
        (
            InstallStageDeclarationError::CredentialFormDerivativeMismatch,
            "credential form",
        ),
        (
            InstallStageDeclarationError::EnvelopeAlgebraCompositionMismatch,
            "envelope algebra",
        ),
        (
            InstallStageDeclarationError::DeliveryVerifierCompositionMismatch,
            "delivery verifier",
        ),
        (
            InstallStageDeclarationError::CounterLayoutCompositionMismatch,
            "counter layout",
        ),
        (
            InstallStageDeclarationError::CommitmentSchemeCompositionMismatch,
            "commitment scheme",
        ),
        (
            InstallStageDeclarationError::PrincipalFormCompositionMismatch,
            "chain-form or lattice parity",
        ),
        (
            InstallStageDeclarationError::HashCardCompositionMismatch,
            "deployment hash card",
        ),
        (
            InstallStageDeclarationError::ZeroConfigSchemaVersion,
            "at least 1",
        ),
        (
            InstallStageDeclarationError::EmptyRepairComponentSet,
            "target component",
        ),
        (
            InstallStageDeclarationError::NonIrreversibleStageDeclarationRefused,
            "irreversible effect",
        ),
        (
            InstallStageDeclarationError::PostEffectRefusalWithoutRefusalCapability,
            "can_refuse_after_admission",
        ),
        (
            InstallStageDeclarationError::EmptyAcceptedInputSlots,
            "accepted input slot",
        ),
        (
            InstallStageDeclarationError::EmptyEmittedOutputSlots,
            "emitted output slot",
        ),
        (
            InstallStageDeclarationError::EmptyInnerFamilySet,
            "inner family dependency",
        ),
        (
            InstallStageDeclarationError::EmptySlotRelationSet,
            "cross-slot relation",
        ),
        (
            InstallStageDeclarationError::EmptyOperationSet,
            "admitted operation",
        ),
        (
            InstallStageDeclarationError::EmptyCheckpointSet,
            "admitted recovery checkpoint",
        ),
    ];

    // Act
    let rendered: Vec<(String, &str, bool)> = error_cases
        .iter()
        .map(|(err, expected_reason)| (err.to_string(), *expected_reason, err.source().is_none()))
        .collect();

    // Assert
    for (message, expected_reason, source_is_none) in rendered {
        assert!(!message.is_empty());
        assert!(message.contains(expected_reason));
        assert!(source_is_none);
    }
} // declaration_error_is_thread_safe_and_formats_secret_free_diagnostics
