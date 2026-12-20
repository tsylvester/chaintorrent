//! Unit tests for closed-set ordering, canonical spellings, wire codes, boundary admission, operation classification, and finality narrowing in [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::MerkleCodecKind;

use super::interface::{
    CasAdmittedFinalityMode, CasCiphertextIsolationForm, CasCommitProvenanceForm,
    CasCommitProvenanceKind, CasCompensableRefusalProfile, CasCrashRepetitionBehavior,
    CasCrossSlotRelation, CasDeclarationDomain, CasDeclarationError, CasEvictionFormDescriptor,
    CasEvictionWarningKind, CasFinalityMode, CasFinalityModeNarrowing, CasHitAccessBoundaryForm,
    CasIdentifier, CasIndependentCiphertextGuarantee, CasInheritedProperty,
    CasInnerSelectionPolicy, CasInputSlotName, CasLocalHitBoundaryGuarantee, CasOperationKind,
    CasOutputSlotName, CasPinFormDescriptor, CasPinOperationKind, CasPolicyOperationKind,
    CasPrimaryExecutionScopeProfile, CasPrimaryFinalityProfile,
    CasPrimaryIrreversibleOperationKind, CasProvenanceAcceptanceProfile,
    CasPublicOutputCustodyGuarantee, CasQuotaFormDescriptor, CasQuotaMode,
    CasReadOnlyOperationKind, CasRootFormDescriptor, CasSymlinkPolicyForm, CasTarballLimitPreset,
    CasZeroSymlinkGuarantee,
};
use super::mock::{CasQuotaBytesConstructorParamsOverrides, build_cas_quota_bytes};

fn assert_strictly_ascending<T: Ord + Clone + std::fmt::Debug>(label: &str, items: &[T]) {
    assert!(!items.is_empty(), "{label}: ALL must be non-empty");
    for window in items.windows(2) {
        assert!(
            window[0] < window[1],
            "{label}: expected {:?} < {:?}",
            window[0],
            window[1]
        );
    }
    let set: BTreeSet<T> = items.iter().rev().cloned().collect();
    let ordered: Vec<T> = set.into_iter().collect();
    assert_eq!(
        ordered.as_slice(),
        items,
        "{label}: BTreeSet order must match ALL"
    );
}

fn assert_boundary_closed_set<T>(
    label: &str,
    domain: CasDeclarationDomain,
    all: &[T],
    name_of: fn(T) -> &'static str,
    code_of: fn(T) -> u8,
    from_name: fn(&str) -> Result<T, CasDeclarationError>,
    from_code: fn(u8) -> Result<T, CasDeclarationError>,
) where
    T: Copy
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = CasDeclarationError>
        + TryFrom<u8, Error = CasDeclarationError>,
{
    assert_strictly_ascending(label, all);
    let mut seen_names = BTreeSet::new();
    for (index, &variant) in all.iter().enumerate() {
        let one_based = index.checked_add(1).expect("index + 1 fits in usize");
        let expected_code = u8::try_from(one_based).expect("closed set fits in u8");
        let code = code_of(variant);
        assert_eq!(
            code, expected_code,
            "{label}: ascending wire_code for {variant:?}"
        );
        let spelling = name_of(variant);
        assert!(
            !spelling.is_empty(),
            "{label}: non-empty spelling for {variant:?}"
        );
        assert!(
            seen_names.insert(spelling),
            "{label}: duplicate spelling {spelling}"
        );
        assert_eq!(
            from_name(spelling),
            Ok(variant),
            "{label}: try_from_name({spelling})"
        );
        assert_eq!(
            T::try_from(spelling),
            Ok(variant),
            "{label}: TryFrom<&str>({spelling})"
        );
        assert_eq!(
            from_code(code),
            Ok(variant),
            "{label}: try_from_wire_code({code})"
        );
        assert_eq!(
            T::try_from(code),
            Ok(variant),
            "{label}: TryFrom<u8>({code})"
        );
    }
    assert_eq!(
        from_name("__unknown_cas_spelling__"),
        Err(CasDeclarationError::UnknownBoundarySpelling { domain }),
        "{label}: unknown name refused"
    );
    assert_eq!(
        T::try_from("__unknown_cas_spelling__"),
        Err(CasDeclarationError::UnknownBoundarySpelling { domain }),
        "{label}: TryFrom<&str> unknown name refused"
    );
    assert_eq!(
        from_code(0_u8),
        Err(CasDeclarationError::UnknownWireCode {
            domain,
            wire_code: 0_u8,
        }),
        "{label}: wire_code 0 refused"
    );
    let next_len = all.len().checked_add(1).expect("len + 1 fits in usize");
    let out_of_range = u8::try_from(next_len).expect("out-of-range code fits in u8");
    assert_eq!(
        from_code(out_of_range),
        Err(CasDeclarationError::UnknownWireCode {
            domain,
            wire_code: out_of_range,
        }),
        "{label}: out-of-range wire_code refused"
    );
    assert_eq!(
        T::try_from(out_of_range),
        Err(CasDeclarationError::UnknownWireCode {
            domain,
            wire_code: out_of_range,
        }),
        "{label}: TryFrom<u8> out-of-range wire_code refused"
    );
}

/// Covers: PR-04, PR-05, PR-06, BRANCH-CLOSED-SET-ORDER, BRANCH-CLOSED-IDENTIFIER-SPELLING, BRANCH-CLOSED-IDENTIFIER-WIRE-CODE, BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-CLOSED-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-CLOSED-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every boundary-admitted unit closed set orders ALL by ascending Ord and wire_code 1..=N, exposes distinct spellings, admits known spellings and wire codes, and refuses unknown spellings, 0_u8, and out-of-range wire codes.
/// Arrange: all twenty boundary-admitted unit closed sets with their CasDeclarationDomain variants and admission functions.
/// Act: check Ord/BTreeSet order, wire_code, name, try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across valid and invalid inputs.
/// Assert: every set has strictly ascending Ord and 1..=N wire_codes, distinct spellings, exact round-trip admissions, and typed UnknownBoundarySpelling / UnknownWireCode refusals, with CasDeclarationDomain::Domain spelling "domain" and CasIdentifier::Filesystem spelling "filesystem".
#[test]
fn boundary_admitted_closed_sets_order_spell_and_round_trip() {
    // Arrange & Act & Assert
    assert_boundary_closed_set(
        "CasDeclarationDomain",
        CasDeclarationDomain::Domain,
        &CasDeclarationDomain::ALL,
        CasDeclarationDomain::name,
        CasDeclarationDomain::wire_code,
        CasDeclarationDomain::try_from_name,
        CasDeclarationDomain::try_from_wire_code,
    );
    assert_eq!(CasDeclarationDomain::Domain.name(), "domain");
    assert_eq!(CasDeclarationDomain::ALL.len(), 20);

    assert_boundary_closed_set(
        "CasIdentifier",
        CasDeclarationDomain::Identifier,
        &CasIdentifier::ALL,
        CasIdentifier::name,
        CasIdentifier::wire_code,
        CasIdentifier::try_from_name,
        CasIdentifier::try_from_wire_code,
    );
    assert_eq!(CasIdentifier::Filesystem.name(), "filesystem");

    assert_boundary_closed_set(
        "CasOperationKind",
        CasDeclarationDomain::OperationKind,
        &CasOperationKind::ALL,
        CasOperationKind::name,
        CasOperationKind::wire_code,
        CasOperationKind::try_from_name,
        CasOperationKind::try_from_wire_code,
    );
    assert_boundary_closed_set(
        "CasFinalityMode",
        CasDeclarationDomain::FinalityMode,
        &CasFinalityMode::ALL,
        CasFinalityMode::name,
        CasFinalityMode::wire_code,
        CasFinalityMode::try_from_name,
        CasFinalityMode::try_from_wire_code,
    );
    assert_boundary_closed_set(
        "CasAdmittedFinalityMode",
        CasDeclarationDomain::AdmittedFinalityMode,
        &CasAdmittedFinalityMode::ALL,
        CasAdmittedFinalityMode::name,
        CasAdmittedFinalityMode::wire_code,
        CasAdmittedFinalityMode::try_from_name,
        CasAdmittedFinalityMode::try_from_wire_code,
    );
    assert_boundary_closed_set(
        "CasCrashRepetitionBehavior",
        CasDeclarationDomain::CrashRepetitionBehavior,
        &CasCrashRepetitionBehavior::ALL,
        CasCrashRepetitionBehavior::name,
        CasCrashRepetitionBehavior::wire_code,
        CasCrashRepetitionBehavior::try_from_name,
        CasCrashRepetitionBehavior::try_from_wire_code,
    );
    assert_boundary_closed_set(
        "CasPinFormDescriptor",
        CasDeclarationDomain::PinForm,
        &CasPinFormDescriptor::ALL,
        CasPinFormDescriptor::name,
        CasPinFormDescriptor::wire_code,
        CasPinFormDescriptor::try_from_name,
        CasPinFormDescriptor::try_from_wire_code,
    );
    assert_boundary_closed_set(
        "CasQuotaMode",
        CasDeclarationDomain::QuotaMode,
        &CasQuotaMode::ALL,
        CasQuotaMode::name,
        CasQuotaMode::wire_code,
        CasQuotaMode::try_from_name,
        CasQuotaMode::try_from_wire_code,
    );
    assert_boundary_closed_set(
        "CasEvictionFormDescriptor",
        CasDeclarationDomain::EvictionForm,
        &CasEvictionFormDescriptor::ALL,
        CasEvictionFormDescriptor::name,
        CasEvictionFormDescriptor::wire_code,
        CasEvictionFormDescriptor::try_from_name,
        CasEvictionFormDescriptor::try_from_wire_code,
    );
    assert_boundary_closed_set(
        "CasEvictionWarningKind",
        CasDeclarationDomain::EvictionWarningKind,
        &CasEvictionWarningKind::ALL,
        CasEvictionWarningKind::name,
        CasEvictionWarningKind::wire_code,
        CasEvictionWarningKind::try_from_name,
        CasEvictionWarningKind::try_from_wire_code,
    );
    assert_boundary_closed_set(
        "CasSymlinkPolicyForm",
        CasDeclarationDomain::SymlinkPolicy,
        &CasSymlinkPolicyForm::ALL,
        CasSymlinkPolicyForm::name,
        CasSymlinkPolicyForm::wire_code,
        CasSymlinkPolicyForm::try_from_name,
        CasSymlinkPolicyForm::try_from_wire_code,
    );
    assert_boundary_closed_set(
        "CasCiphertextIsolationForm",
        CasDeclarationDomain::CiphertextIsolation,
        &CasCiphertextIsolationForm::ALL,
        CasCiphertextIsolationForm::name,
        CasCiphertextIsolationForm::wire_code,
        CasCiphertextIsolationForm::try_from_name,
        CasCiphertextIsolationForm::try_from_wire_code,
    );
    assert_boundary_closed_set(
        "CasHitAccessBoundaryForm",
        CasDeclarationDomain::HitAccessBoundary,
        &CasHitAccessBoundaryForm::ALL,
        CasHitAccessBoundaryForm::name,
        CasHitAccessBoundaryForm::wire_code,
        CasHitAccessBoundaryForm::try_from_name,
        CasHitAccessBoundaryForm::try_from_wire_code,
    );
    assert_boundary_closed_set(
        "CasCommitProvenanceKind",
        CasDeclarationDomain::CommitProvenanceKind,
        &CasCommitProvenanceKind::ALL,
        CasCommitProvenanceKind::name,
        CasCommitProvenanceKind::wire_code,
        CasCommitProvenanceKind::try_from_name,
        CasCommitProvenanceKind::try_from_wire_code,
    );
    assert_boundary_closed_set(
        "CasInputSlotName",
        CasDeclarationDomain::InputSlotName,
        &CasInputSlotName::ALL,
        CasInputSlotName::name,
        CasInputSlotName::wire_code,
        CasInputSlotName::try_from_name,
        CasInputSlotName::try_from_wire_code,
    );
    assert_boundary_closed_set(
        "CasOutputSlotName",
        CasDeclarationDomain::OutputSlotName,
        &CasOutputSlotName::ALL,
        CasOutputSlotName::name,
        CasOutputSlotName::wire_code,
        CasOutputSlotName::try_from_name,
        CasOutputSlotName::try_from_wire_code,
    );
    assert_boundary_closed_set(
        "CasInheritedProperty",
        CasDeclarationDomain::InheritedProperty,
        &CasInheritedProperty::ALL,
        CasInheritedProperty::name,
        CasInheritedProperty::wire_code,
        CasInheritedProperty::try_from_name,
        CasInheritedProperty::try_from_wire_code,
    );
    assert_boundary_closed_set(
        "CasCrossSlotRelation",
        CasDeclarationDomain::CrossSlotRelation,
        &CasCrossSlotRelation::ALL,
        CasCrossSlotRelation::name,
        CasCrossSlotRelation::wire_code,
        CasCrossSlotRelation::try_from_name,
        CasCrossSlotRelation::try_from_wire_code,
    );
    assert_boundary_closed_set(
        "CasInnerSelectionPolicy",
        CasDeclarationDomain::InnerSelectionPolicy,
        &CasInnerSelectionPolicy::ALL,
        CasInnerSelectionPolicy::name,
        CasInnerSelectionPolicy::wire_code,
        CasInnerSelectionPolicy::try_from_name,
        CasInnerSelectionPolicy::try_from_wire_code,
    );
    assert_boundary_closed_set(
        "CasTarballLimitPreset",
        CasDeclarationDomain::TarballLimitPreset,
        &CasTarballLimitPreset::ALL,
        CasTarballLimitPreset::name,
        CasTarballLimitPreset::wire_code,
        CasTarballLimitPreset::try_from_name,
        CasTarballLimitPreset::try_from_wire_code,
    );
} // boundary_admitted_closed_sets_order_spell_and_round_trip

/// Covers: PR-04, PR-05, PR-06, BRANCH-CLOSED-SET-ORDER, BRANCH-CLOSED-IDENTIFIER-SPELLING, BRANCH-OPERATION-SUBSET-WIDEN
/// Contract: helper unit closed sets and parameterized closed sets satisfy strictly ascending Ord, canonical name() spellings, and exact operation-subset widening.
/// Arrange: ALL slices of all ten helper unit closed sets plus representative ordered sequences of CasRootFormDescriptor and all five parameterized closed sets.
/// Act: compare Ord/BTreeSet order, read name() on each helper unit variant, and invoke into_operation_kind() on all four operation-subset enums.
/// Assert: every ALL and parameterized sequence is strictly ascending, spellings match their canonical snake-case strings, and into_operation_kind() maps every variant to its exact CasOperationKind.
#[test]
fn helper_and_parameterized_closed_sets_order_spell_and_widen() {
    // Arrange
    let small_quota = build_cas_quota_bytes(CasQuotaBytesConstructorParamsOverrides {
        max_retained_bytes: Some(128),
    });
    let large_quota = build_cas_quota_bytes(CasQuotaBytesConstructorParamsOverrides {
        max_retained_bytes: Some(256),
    });
    let narrowing_seq = [
        CasFinalityModeNarrowing::Admitted(CasAdmittedFinalityMode::Compensable),
        CasFinalityModeNarrowing::Admitted(CasAdmittedFinalityMode::Resumable),
        CasFinalityModeNarrowing::Terminal(CasFinalityMode::Terminal),
    ];
    let quota_seq = [
        CasQuotaFormDescriptor::UnboundedRetention,
        CasQuotaFormDescriptor::BoundedBytes {
            max_retained_bytes: small_quota,
        },
        CasQuotaFormDescriptor::BoundedBytes {
            max_retained_bytes: large_quota,
        },
    ];
    let provenance_seq = [
        CasCommitProvenanceForm::PublicUpstreamIngest,
        CasCommitProvenanceForm::AuthorizedCiphertextDecryption {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            reauthorizable_after_eviction: false,
        },
        CasCommitProvenanceForm::AuthorizedCiphertextDecryption {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            reauthorizable_after_eviction: true,
        },
    ];
    let finality_profile_seq = [
        CasPrimaryFinalityProfile::ResumableOnly {
            can_raise_post_admission_refusal: false,
        },
        CasPrimaryFinalityProfile::ResumableOnly {
            can_raise_post_admission_refusal: true,
        },
        CasPrimaryFinalityProfile::CompensableOnly {
            refusal_profile: CasCompensableRefusalProfile::NoPostAdmissionRefusal,
        },
        CasPrimaryFinalityProfile::CompensableAndResumable {
            refusal_profile: CasCompensableRefusalProfile::MayRefuseAfterOwnEffect,
        },
    ];
    let prov_profile_seq = [
        CasProvenanceAcceptanceProfile::UpstreamOnly,
        CasProvenanceAcceptanceProfile::AuthorizedDecryptionOnly {
            primary_deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            additional_deployment_id_forms: BTreeSet::new(),
        },
        CasProvenanceAcceptanceProfile::AuthorizedDecryptionOnly {
            primary_deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            additional_deployment_id_forms: BTreeSet::from([
                DeploymentIdFormDescriptor::CanonicalBytes64,
            ]),
        },
        CasProvenanceAcceptanceProfile::UpstreamAndAuthorizedDecryption {
            primary_deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            additional_deployment_id_forms: BTreeSet::new(),
        },
    ];

    // Act
    assert_strictly_ascending("CasRootFormDescriptor", &CasRootFormDescriptor::ALL);
    assert_strictly_ascending("CasPinOperationKind", &CasPinOperationKind::ALL);
    assert_strictly_ascending("CasPolicyOperationKind", &CasPolicyOperationKind::ALL);
    assert_strictly_ascending("CasReadOnlyOperationKind", &CasReadOnlyOperationKind::ALL);
    assert_strictly_ascending(
        "CasPrimaryIrreversibleOperationKind",
        &CasPrimaryIrreversibleOperationKind::ALL,
    );
    assert_strictly_ascending(
        "CasCompensableRefusalProfile",
        &CasCompensableRefusalProfile::ALL,
    );
    assert_strictly_ascending(
        "CasPrimaryExecutionScopeProfile",
        &CasPrimaryExecutionScopeProfile::ALL,
    );
    assert_strictly_ascending("CasZeroSymlinkGuarantee", &CasZeroSymlinkGuarantee::ALL);
    assert_strictly_ascending(
        "CasIndependentCiphertextGuarantee",
        &CasIndependentCiphertextGuarantee::ALL,
    );
    assert_strictly_ascending(
        "CasLocalHitBoundaryGuarantee",
        &CasLocalHitBoundaryGuarantee::ALL,
    );
    assert_strictly_ascending(
        "CasPublicOutputCustodyGuarantee",
        &CasPublicOutputCustodyGuarantee::ALL,
    );
    assert_strictly_ascending("CasFinalityModeNarrowing", &narrowing_seq);
    assert_strictly_ascending("CasQuotaFormDescriptor", &quota_seq);
    assert_strictly_ascending("CasCommitProvenanceForm", &provenance_seq);
    assert_strictly_ascending("CasPrimaryFinalityProfile", &finality_profile_seq);
    assert_strictly_ascending("CasProvenanceAcceptanceProfile", &prov_profile_seq);

    let pin_widened = CasPinOperationKind::ALL.map(|k| (k.name(), k.into_operation_kind()));
    let policy_widened = CasPolicyOperationKind::ALL.map(|k| (k.name(), k.into_operation_kind()));
    let read_only_widened =
        CasReadOnlyOperationKind::ALL.map(|k| (k.name(), k.into_operation_kind()));
    let primary_widened =
        CasPrimaryIrreversibleOperationKind::ALL.map(|k| (k.name(), k.into_operation_kind()));

    // Assert
    assert_eq!(
        CasRootFormDescriptor::ALL,
        [
            CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        ]
    );
    assert_eq!(
        pin_widened,
        [
            ("pin_project", CasOperationKind::PinProject),
            ("unpin_project", CasOperationKind::UnpinProject),
        ]
    );
    assert_eq!(
        policy_widened,
        [
            (
                "enforce_quota_eviction",
                CasOperationKind::EnforceQuotaEviction
            ),
            ("inspect_cache_policy", CasOperationKind::InspectCachePolicy),
        ]
    );
    assert_eq!(
        read_only_widened,
        [
            ("serve_hit", CasOperationKind::ServeHit),
            ("inspect_cache_policy", CasOperationKind::InspectCachePolicy),
        ]
    );
    assert_eq!(
        primary_widened,
        [
            ("commit_artifact", CasOperationKind::CommitArtifact),
            ("pin_project", CasOperationKind::PinProject),
            ("unpin_project", CasOperationKind::UnpinProject),
        ]
    );
    assert_eq!(
        CasCompensableRefusalProfile::ALL.map(CasCompensableRefusalProfile::name),
        [
            "no_post_admission_refusal",
            "pre_effect_refusal_only",
            "may_refuse_after_own_effect",
        ]
    );
    assert_eq!(
        CasPrimaryExecutionScopeProfile::ALL.map(CasPrimaryExecutionScopeProfile::name),
        [
            "stage_execution_only",
            "inner_family_call_only",
            "stage_and_inner_family_call",
        ]
    );
    assert_eq!(
        CasZeroSymlinkGuarantee::ZeroSymlinks.name(),
        "zero_symlinks"
    );
    assert_eq!(
        CasIndependentCiphertextGuarantee::IndependentFromSeedHostObligations.name(),
        "independent_from_seed_host_obligations"
    );
    assert_eq!(
        CasLocalHitBoundaryGuarantee::LocalRetainedZeroRemoteZeroAuth.name(),
        "local_retained_zero_remote_zero_auth"
    );
    assert_eq!(
        CasPublicOutputCustodyGuarantee::PublicMultiUse.name(),
        "public_multi_use"
    );
} // helper_and_parameterized_closed_sets_order_spell_and_widen

/// Covers: PR-04, PR-05, PR-06, BRANCH-OPERATION-KIND-IRREVERSIBLE, BRANCH-OPERATION-KIND-READ-ONLY
/// Contract: CasOperationKind::performs_irreversible_effect returns false for ServeHit and InspectCachePolicy and true for the six mutating operations.
/// Arrange: all eight variants in CasOperationKind::ALL paired with their expected irreversible-effect booleans.
/// Act: evaluate performs_irreversible_effect() across all eight variants.
/// Assert: ServeHit and InspectCachePolicy return false while all six mutating operations return true.
#[test]
fn operation_kind_classifies_irreversible_and_read_only_operations() {
    // Arrange
    let cases = [
        (CasOperationKind::CommitArtifact, true),
        (CasOperationKind::FinalizeCommit, true),
        (CasOperationKind::CompensateCommit, true),
        (CasOperationKind::ServeHit, false),
        (CasOperationKind::PinProject, true),
        (CasOperationKind::UnpinProject, true),
        (CasOperationKind::EnforceQuotaEviction, true),
        (CasOperationKind::InspectCachePolicy, false),
    ];

    // Act & Assert
    for (kind, expected) in cases {
        assert_eq!(
            kind.performs_irreversible_effect(),
            expected,
            "unexpected performs_irreversible_effect for {kind:?}"
        );
    }
} // operation_kind_classifies_irreversible_and_read_only_operations

/// Covers: PR-04, PR-05, BRANCH-FINALITY-NARROW-ADMITTED, BRANCH-FINALITY-NARROW-TERMINAL, BRANCH-ADMITTED-FINALITY-WIDEN
/// Contract: CasFinalityMode::into_narrowing partitions Compensable and Resumable into Admitted while preserving Terminal, and CasAdmittedFinalityMode::into_finality_mode widens infallibly.
/// Arrange: all three CasFinalityMode variants and both CasAdmittedFinalityMode variants.
/// Act: call into_narrowing() on each CasFinalityMode and into_finality_mode() on each CasAdmittedFinalityMode.
/// Assert: Compensable and Resumable map to Admitted(...) and widen back identically, while Terminal maps to Terminal(CasFinalityMode::Terminal).
#[test]
fn finality_mode_narrows_and_admitted_finality_widens() {
    // Arrange
    let compensable = CasFinalityMode::Compensable;
    let resumable = CasFinalityMode::Resumable;
    let terminal = CasFinalityMode::Terminal;

    // Act
    let narrowed_compensable = compensable.into_narrowing();
    let narrowed_resumable = resumable.into_narrowing();
    let narrowed_terminal = terminal.into_narrowing();
    let widened_compensable = CasAdmittedFinalityMode::Compensable.into_finality_mode();
    let widened_resumable = CasAdmittedFinalityMode::Resumable.into_finality_mode();

    // Assert
    assert_eq!(
        narrowed_compensable,
        CasFinalityModeNarrowing::Admitted(CasAdmittedFinalityMode::Compensable)
    );
    assert_eq!(
        narrowed_resumable,
        CasFinalityModeNarrowing::Admitted(CasAdmittedFinalityMode::Resumable)
    );
    assert_eq!(
        narrowed_terminal,
        CasFinalityModeNarrowing::Terminal(CasFinalityMode::Terminal)
    );
    assert_eq!(widened_compensable, CasFinalityMode::Compensable);
    assert_eq!(widened_resumable, CasFinalityMode::Resumable);
} // finality_mode_narrows_and_admitted_finality_widens
