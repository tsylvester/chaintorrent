//! Unit tests covering all 13 `PreEffectPackageHostRefusalDetail` variants and all 14 `PackageHostRefusalDetail` variants: names, disposition mappings, widening, and narrowing.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, DeploymentIdFormDescriptor, build_deployment_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use crate::declaration::{
    AliasEvidencePolicy, CompetingAssetRootsConstructorParamsOverrides, PackageHostAuthorityScope,
    PackageHostDeclarationError, PackageHostIdentifier, PackageHostInputSlot,
    PackageNameConstructorParamsOverrides, PackageNamespaceIdentifier,
    PreParseRequestCeilingConstructorParamsOverrides, UpstreamRegistryAvailability,
    ValidatedPackageAliasKeyParamsOverrides, build_competing_asset_roots, build_package_alias_key,
    build_package_name, build_pre_parse_request_ceiling,
};

use super::interface::{
    PackageHostAuthorityViolation, PackageHostDisposition, PackageHostRefusalDetail,
    PackageHostRefusalDetailNarrowing, PackageHostSlot, PackumentSynthesisFailureReason,
    PreEffectPackageHostDisposition, PreEffectPackageHostRefusalDetail,
};

/// Covers: XA-01, XA-02, XA-04@v2, PR-01, PR-02, PR-09, BRANCH-REFUSAL-DETAIL-NAME
/// Contract: detail_name() maps every one of the 13 PreEffectPackageHostRefusalDetail variants and all 14 PackageHostRefusalDetail variants to their distinct canonical snake-case spellings.
/// Arrange: all 13 pre-effect refusal detail samples plus a ReplayedFailure sample.
/// Act: evaluate detail_name() on each PreEffectPackageHostRefusalDetail and widened PackageHostRefusalDetail.
/// Assert: every variant returns its exact declared spelling and all 14 detail names are pairwise distinct.
#[test]
fn refusal_details_map_to_distinct_canonical_detail_names() {
    // Arrange
    let pre_samples = [
        (
            PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                expected_slot: PackageHostSlot::Input(PackageHostInputSlot::LoopbackInboundRequest),
            },
            "receipt_form_refusal",
        ),
        (
            PreEffectPackageHostRefusalDetail::UnselectedIdentifier {
                identifier: PackageHostIdentifier::Npm,
            },
            "unselected_identifier",
        ),
        (
            PreEffectPackageHostRefusalDetail::LiveLeaseConflict,
            "live_lease_conflict",
        ),
        (
            PreEffectPackageHostRefusalDetail::KeyPayloadMismatch,
            "key_payload_mismatch",
        ),
        (
            PreEffectPackageHostRefusalDetail::AlreadyClaimedSingleUseOutput,
            "already_claimed_single_use_output",
        ),
        (
            PreEffectPackageHostRefusalDetail::Declaration(
                PackageHostDeclarationError::EmptyRawRequest,
            ),
            "declaration",
        ),
        (
            PreEffectPackageHostRefusalDetail::PreParseRequestSizeBounds {
                actual_bytes: 70_000,
                ceiling: build_pre_parse_request_ceiling(
                    PreParseRequestCeilingConstructorParamsOverrides::default(),
                ),
            },
            "pre_parse_request_size_bounds",
        ),
        (
            PreEffectPackageHostRefusalDetail::LeastAuthorityViolation {
                scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
                violation: PackageHostAuthorityViolation::WriteVerbOnReadOnlyEndpoint,
            },
            "least_authority_violation",
        ),
        (
            PreEffectPackageHostRefusalDetail::UnsupportedCommitmentOrDeploymentForm {
                namespace: PackageNamespaceIdentifier::Npm,
                commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
            "unsupported_commitment_or_deployment_form",
        ),
        (
            PreEffectPackageHostRefusalDetail::CompetingAliasRoots {
                alias_key: build_package_alias_key(
                    ValidatedPackageAliasKeyParamsOverrides::default(),
                ),
                evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
                competing_roots: build_competing_asset_roots(
                    CompetingAssetRootsConstructorParamsOverrides::default(),
                ),
            },
            "competing_alias_roots",
        ),
        (
            PreEffectPackageHostRefusalDetail::UnregisteredPackageAlias {
                alias_key: build_package_alias_key(
                    ValidatedPackageAliasKeyParamsOverrides::default(),
                ),
            },
            "unregistered_package_alias",
        ),
        (
            PreEffectPackageHostRefusalDetail::VerifiedTarballRootMismatch {
                alias_key: build_package_alias_key(
                    ValidatedPackageAliasKeyParamsOverrides::default(),
                ),
                expected_root: build_ct_merkle_512_root(
                    CtMerkle512RootConstructorParamsOverrides::default(),
                ),
                deployment_id: build_deployment_id(
                    DeploymentIdConstructorParamsOverrides::default(),
                ),
            },
            "verified_tarball_root_mismatch",
        ),
        (
            PreEffectPackageHostRefusalDetail::PackumentSynthesis {
                package_name: build_package_name(PackageNameConstructorParamsOverrides::default()),
                upstream_availability: UpstreamRegistryAvailability::Outage,
                reason: PackumentSynthesisFailureReason::NoDecryptableVersions,
            },
            "packument_synthesis",
        ),
    ];
    let replayed = PackageHostRefusalDetail::ReplayedFailure {
        outcome: build_observed_settlement_outcome(
            ObservedSettlementOutcomeConstructorParamsOverrides::default(),
        ),
    };

    // Act
    let evaluated_pre: Vec<(&'static str, &'static str, &'static str)> = pre_samples
        .into_iter()
        .map(|(pre_detail, expected_name)| {
            let pre_name = pre_detail.detail_name();
            let widened_name = pre_detail.into_refusal_detail().detail_name();
            (pre_name, widened_name, expected_name)
        })
        .collect();
    let replayed_name = replayed.detail_name();

    // Assert
    let mut seen_names = BTreeSet::new();
    for (pre_name, widened_name, expected_name) in evaluated_pre {
        assert_eq!(pre_name, expected_name);
        assert_eq!(widened_name, expected_name);
        assert!(seen_names.insert(widened_name));
    }
    assert_eq!(replayed_name, "replayed_failure");
    assert!(seen_names.insert(replayed_name));
    assert_eq!(seen_names.len(), 14);
} // refusal_details_map_to_distinct_canonical_detail_names

/// Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-REFUSAL-DETAIL-VALUE-REFUSAL-DISPOSITION
/// Contract: all 12 value-refusal variants on PreEffectPackageHostRefusalDetail and PackageHostRefusalDetail classify as ValueRefusal.
/// Arrange: the 12 non-LiveLeaseConflict PreEffectPackageHostRefusalDetail variants.
/// Act: project pre_effect_disposition() and widened disposition() for each of the 12 variants.
/// Assert: all 12 project PreEffectPackageHostDisposition::ValueRefusal and PackageHostDisposition::ValueRefusal.
#[test]
fn twelve_value_refusal_details_project_value_refusal_disposition() {
    // Arrange
    let value_refusal_samples = [
        PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
            expected_slot: PackageHostSlot::Input(PackageHostInputSlot::LoopbackInboundRequest),
        },
        PreEffectPackageHostRefusalDetail::UnselectedIdentifier {
            identifier: PackageHostIdentifier::Npm,
        },
        PreEffectPackageHostRefusalDetail::KeyPayloadMismatch,
        PreEffectPackageHostRefusalDetail::AlreadyClaimedSingleUseOutput,
        PreEffectPackageHostRefusalDetail::Declaration(
            PackageHostDeclarationError::EmptyRawRequest,
        ),
        PreEffectPackageHostRefusalDetail::PreParseRequestSizeBounds {
            actual_bytes: 70_000,
            ceiling: build_pre_parse_request_ceiling(
                PreParseRequestCeilingConstructorParamsOverrides::default(),
            ),
        },
        PreEffectPackageHostRefusalDetail::LeastAuthorityViolation {
            scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
            violation: PackageHostAuthorityViolation::WriteVerbOnReadOnlyEndpoint,
        },
        PreEffectPackageHostRefusalDetail::UnsupportedCommitmentOrDeploymentForm {
            namespace: PackageNamespaceIdentifier::Npm,
            commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        PreEffectPackageHostRefusalDetail::CompetingAliasRoots {
            alias_key: build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default()),
            evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
            competing_roots: build_competing_asset_roots(
                CompetingAssetRootsConstructorParamsOverrides::default(),
            ),
        },
        PreEffectPackageHostRefusalDetail::UnregisteredPackageAlias {
            alias_key: build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default()),
        },
        PreEffectPackageHostRefusalDetail::VerifiedTarballRootMismatch {
            alias_key: build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default()),
            expected_root: build_ct_merkle_512_root(
                CtMerkle512RootConstructorParamsOverrides::default(),
            ),
            deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
        },
        PreEffectPackageHostRefusalDetail::PackumentSynthesis {
            package_name: build_package_name(PackageNameConstructorParamsOverrides::default()),
            upstream_availability: UpstreamRegistryAvailability::Outage,
            reason: PackumentSynthesisFailureReason::NoDecryptableVersions,
        },
    ];

    // Act
    let projected = value_refusal_samples.map(|detail| {
        (
            detail.pre_effect_disposition(),
            detail.into_refusal_detail().disposition(),
        )
    });

    // Assert
    assert_eq!(
        projected,
        [(
            PreEffectPackageHostDisposition::ValueRefusal,
            PackageHostDisposition::ValueRefusal,
        ); 12]
    );
} // twelve_value_refusal_details_project_value_refusal_disposition

/// Covers: XA-04@v2, BRANCH-REFUSAL-DETAIL-LIVE-LEASE-PRE-EFFECT-DISPOSITION
/// Contract: LiveLeaseConflict classifies as PreEffectFailure on both PreEffectPackageHostRefusalDetail and PackageHostRefusalDetail.
/// Arrange: PreEffectPackageHostRefusalDetail::LiveLeaseConflict and PackageHostRefusalDetail::LiveLeaseConflict.
/// Act: evaluate pre_effect_disposition() and disposition().
/// Assert: pre_effect_disposition returns PreEffectPackageHostDisposition::PreEffectFailure and disposition returns PackageHostDisposition::PreEffectFailure.
#[test]
fn live_lease_conflict_projects_pre_effect_failure_disposition() {
    // Arrange
    let pre = PreEffectPackageHostRefusalDetail::LiveLeaseConflict;
    let wide = PackageHostRefusalDetail::LiveLeaseConflict;

    // Act
    let pre_disp = pre.pre_effect_disposition();
    let wide_disp = wide.disposition();

    // Assert
    assert_eq!(pre_disp, PreEffectPackageHostDisposition::PreEffectFailure);
    assert_eq!(wide_disp, PackageHostDisposition::PreEffectFailure);
} // live_lease_conflict_projects_pre_effect_failure_disposition

/// Covers: XA-04@v2, BRANCH-REFUSAL-DETAIL-REPLAYED-SETTLED-DISPOSITION
/// Contract: PackageHostRefusalDetail::ReplayedFailure classifies as SettledPostEffectFailure.
/// Arrange: PackageHostRefusalDetail::ReplayedFailure carrying a built ObservedSettlementOutcome.
/// Act: call disposition().
/// Assert: returns PackageHostDisposition::SettledPostEffectFailure.
#[test]
fn replayed_failure_projects_settled_post_effect_failure_disposition() {
    // Arrange
    let replayed = PackageHostRefusalDetail::ReplayedFailure {
        outcome: build_observed_settlement_outcome(
            ObservedSettlementOutcomeConstructorParamsOverrides::default(),
        ),
    };

    // Act
    let disp = replayed.disposition();

    // Assert
    assert_eq!(disp, PackageHostDisposition::SettledPostEffectFailure);
} // replayed_failure_projects_settled_post_effect_failure_disposition

/// Covers: XA-01, XA-02, XA-04@v2, PR-01, PR-02, PR-09, BRANCH-REFUSAL-DETAIL-WIDEN-AND-NARROW
/// Contract: into_refusal_detail widens every one of the 13 pre-effect variants into PackageHostRefusalDetail and into_narrowing partitions all 14 PackageHostRefusalDetail variants losslessly.
/// Arrange: all 13 pre-effect refusal detail samples and a ReplayedFailure outcome.
/// Act: widen each pre-effect detail then narrow it back via into_narrowing, and narrow ReplayedFailure via into_narrowing.
/// Assert: every pre-effect detail round-trips identically through PackageHostRefusalDetailNarrowing::PreEffect and ReplayedFailure narrows to PackageHostRefusalDetailNarrowing::ReplayedFailure with the intact outcome.
#[test]
fn refusal_detail_widening_and_narrowing_round_trip_losslessly() {
    // Arrange
    let pre_samples = [
        PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
            expected_slot: PackageHostSlot::Input(PackageHostInputSlot::LoopbackInboundRequest),
        },
        PreEffectPackageHostRefusalDetail::UnselectedIdentifier {
            identifier: PackageHostIdentifier::Npm,
        },
        PreEffectPackageHostRefusalDetail::LiveLeaseConflict,
        PreEffectPackageHostRefusalDetail::KeyPayloadMismatch,
        PreEffectPackageHostRefusalDetail::AlreadyClaimedSingleUseOutput,
        PreEffectPackageHostRefusalDetail::Declaration(
            PackageHostDeclarationError::EmptyRawRequest,
        ),
        PreEffectPackageHostRefusalDetail::PreParseRequestSizeBounds {
            actual_bytes: 70_000,
            ceiling: build_pre_parse_request_ceiling(
                PreParseRequestCeilingConstructorParamsOverrides::default(),
            ),
        },
        PreEffectPackageHostRefusalDetail::LeastAuthorityViolation {
            scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
            violation: PackageHostAuthorityViolation::WriteVerbOnReadOnlyEndpoint,
        },
        PreEffectPackageHostRefusalDetail::UnsupportedCommitmentOrDeploymentForm {
            namespace: PackageNamespaceIdentifier::Npm,
            commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        PreEffectPackageHostRefusalDetail::CompetingAliasRoots {
            alias_key: build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default()),
            evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
            competing_roots: build_competing_asset_roots(
                CompetingAssetRootsConstructorParamsOverrides::default(),
            ),
        },
        PreEffectPackageHostRefusalDetail::UnregisteredPackageAlias {
            alias_key: build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default()),
        },
        PreEffectPackageHostRefusalDetail::VerifiedTarballRootMismatch {
            alias_key: build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default()),
            expected_root: build_ct_merkle_512_root(
                CtMerkle512RootConstructorParamsOverrides::default(),
            ),
            deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
        },
        PreEffectPackageHostRefusalDetail::PackumentSynthesis {
            package_name: build_package_name(PackageNameConstructorParamsOverrides::default()),
            upstream_availability: UpstreamRegistryAvailability::Outage,
            reason: PackumentSynthesisFailureReason::NoDecryptableVersions,
        },
    ];
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let replayed = PackageHostRefusalDetail::ReplayedFailure {
        outcome: outcome.clone(),
    };

    // Act
    let round_tripped_pre = pre_samples
        .clone()
        .map(|pre_detail| pre_detail.into_refusal_detail().into_narrowing());
    let expected_pre = pre_samples.map(PackageHostRefusalDetailNarrowing::PreEffect);
    let narrowed_replayed = replayed.into_narrowing();

    // Assert
    assert_eq!(round_tripped_pre, expected_pre);
    assert_eq!(
        narrowed_replayed,
        PackageHostRefusalDetailNarrowing::ReplayedFailure(outcome)
    );
} // refusal_detail_widening_and_narrowing_round_trip_losslessly
