//! Unit tests for closed diagnostic identifiers, inner-family disposition mappers, and [`NpmPackageHostLocalCause`] projections in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use cas_port::declaration::CasIdentifier;
use cas_port::error::CasDisposition;
use hashing_port::error::HashingDisposition;
use package_host_port::declaration::{
    AliasEvidencePolicy, CompetingAssetRootsConstructorParamsOverrides, PackageHostAuthorityScope,
    PackageHostDeclarationError, PackageHostInnerSelection, PackageHostOperationKind,
    PackageNameConstructorParamsOverrides, PreParseRequestCeilingConstructorParamsOverrides,
    UpstreamRegistryAvailability, ValidatedPackageAliasKeyParamsOverrides,
    build_competing_asset_roots, build_package_alias_key, build_package_name,
    build_pre_parse_request_ceiling,
};
use package_host_port::error::{
    PackageHostAuthorityViolation, PackageHostDisposition, PackumentSynthesisFailureReason,
    PreEffectPackageHostDisposition,
};
use storage_port::error::StorageDisposition;

use crate::declaration::NpmPackageHostDeclarationError;

use super::{
    LoopbackTransportFailureKind, NpmPackageHostFailureCategory, NpmPackageHostInnerFamily,
    NpmPackageHostLocalCause, map_cas_disposition, map_hashing_disposition,
    map_storage_disposition,
};

/// Covers: XA-01, XA-02, XA-04@v2, PR-01, PR-02, PR-09, BRANCH-CLOSED-SET-ORDER
/// Contract: NpmPackageHostFailureCategory::ALL, LoopbackTransportFailureKind::ALL, and NpmPackageHostInnerFamily::ALL are strictly ascending in Ord and match BTreeSet iteration identically.
/// Arrange: ALL slices for NpmPackageHostFailureCategory, LoopbackTransportFailureKind, and NpmPackageHostInnerFamily.
/// Act: collect each ALL slice into a BTreeSet and back into a Vec.
/// Assert: adjacent pairs in every ALL slice are strictly ascending and BTreeSet iteration matches ALL identically.
#[test]
fn closed_identifier_sets_follow_strictly_ascending_ord_matching_all_and_btreeset() {
    // Arrange
    let categories = NpmPackageHostFailureCategory::ALL;
    let transport_kinds = LoopbackTransportFailureKind::ALL;
    let inner_families = NpmPackageHostInnerFamily::ALL;

    // Act
    let category_set: Vec<_> = categories
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let transport_set: Vec<_> = transport_kinds
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let family_set: Vec<_> = inner_families
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert!(categories.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(transport_kinds.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(inner_families.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(category_set, categories);
    assert_eq!(transport_set, transport_kinds);
    assert_eq!(family_set, inner_families);
} // closed_identifier_sets_follow_strictly_ascending_ord_matching_all_and_btreeset

/// Covers: XA-01, XA-02, XA-04@v2, PR-01, PR-02, PR-09, BRANCH-CLOSED-IDENTIFIER-SPELLING-AND-INNER-SELECTION
/// Contract: every closed identifier variant maps to its distinct canonical snake-case spelling and NpmPackageHostInnerFamily maps onto PackageHostInnerSelection::{Hashing, Storage, Cas}.
/// Arrange: expected canonical snake-case spelling arrays and PackageHostInnerSelection projections.
/// Act: map name() and into_inner_selection() across all three ALL slices and collect unique spellings.
/// Assert: all actual spellings and inner selections match expected canonical values with zero duplicates.
#[test]
fn closed_identifier_names_and_inner_selections_are_distinct_and_canonical() {
    // Arrange
    let expected_categories = [
        "loopback_transport",
        "call_deadline_exceeded",
        "concurrency_limit_reached",
        "pre_parse_request_bounds",
        "malformed_http_request",
        "least_authority_refusal",
        "declaration_refusal",
        "competing_alias_roots",
        "unregistered_alias",
        "verified_tarball_mismatch",
        "packument_synthesis",
        "inner_hashing",
        "inner_storage",
        "inner_cas",
    ];
    let expected_transport = [
        "bind_address_in_use",
        "bind_permission_denied",
        "listener_closed",
        "connection_reset",
        "unexpected_eof",
        "io_failure",
    ];
    let expected_families = ["hashing", "storage", "cas"];
    let expected_selections = [
        PackageHostInnerSelection::Hashing,
        PackageHostInnerSelection::Storage,
        PackageHostInnerSelection::Cas,
    ];

    // Act
    let actual_categories =
        NpmPackageHostFailureCategory::ALL.map(NpmPackageHostFailureCategory::name);
    let actual_transport =
        LoopbackTransportFailureKind::ALL.map(LoopbackTransportFailureKind::name);
    let actual_families = NpmPackageHostInnerFamily::ALL.map(NpmPackageHostInnerFamily::name);
    let actual_selections =
        NpmPackageHostInnerFamily::ALL.map(NpmPackageHostInnerFamily::into_inner_selection);
    let unique_categories: BTreeSet<_> = actual_categories.into_iter().collect();
    let unique_transport: BTreeSet<_> = actual_transport.into_iter().collect();
    let unique_families: BTreeSet<_> = actual_families.into_iter().collect();

    // Assert
    assert_eq!(actual_categories, expected_categories);
    assert_eq!(actual_transport, expected_transport);
    assert_eq!(actual_families, expected_families);
    assert_eq!(actual_selections, expected_selections);
    assert_eq!(
        unique_categories.len(),
        NpmPackageHostFailureCategory::ALL.len()
    );
    assert_eq!(
        unique_transport.len(),
        LoopbackTransportFailureKind::ALL.len()
    );
    assert_eq!(unique_families.len(), NpmPackageHostInnerFamily::ALL.len());
} // closed_identifier_names_and_inner_selections_are_distinct_and_canonical

/// Covers: XA-04@v2, BRANCH-MAP-INNER-DISPOSITION-PRE-EFFECT
/// Contract: map_hashing_disposition, map_storage_disposition, and map_cas_disposition map ValueRefusal and PreEffectFailure losslessly onto PackageHostDisposition without widening.
/// Arrange: ValueRefusal and PreEffectFailure variants for HashingDisposition, StorageDisposition, and CasDisposition.
/// Act: apply map_hashing_disposition, map_storage_disposition, and map_cas_disposition to each pre-effect pair.
/// Assert: every mapper returns [PackageHostDisposition::ValueRefusal, PackageHostDisposition::PreEffectFailure].
#[test]
fn inner_disposition_mappers_preserve_pre_effect_dispositions() {
    // Arrange
    let hashing_pre = [
        HashingDisposition::ValueRefusal,
        HashingDisposition::PreEffectFailure,
    ];
    let storage_pre = [
        StorageDisposition::ValueRefusal,
        StorageDisposition::PreEffectFailure,
    ];
    let cas_pre = [
        CasDisposition::ValueRefusal,
        CasDisposition::PreEffectFailure,
    ];
    let expected = [
        PackageHostDisposition::ValueRefusal,
        PackageHostDisposition::PreEffectFailure,
    ];

    // Act
    let mapped_hashing = hashing_pre.map(map_hashing_disposition);
    let mapped_storage = storage_pre.map(map_storage_disposition);
    let mapped_cas = cas_pre.map(map_cas_disposition);

    // Assert
    assert_eq!(mapped_hashing, expected);
    assert_eq!(mapped_storage, expected);
    assert_eq!(mapped_cas, expected);
} // inner_disposition_mappers_preserve_pre_effect_dispositions

/// Covers: XA-04@v2, BRANCH-MAP-INNER-DISPOSITION-POST-CUSTODY
/// Contract: map_hashing_disposition, map_storage_disposition, and map_cas_disposition preserve SettledPostEffectFailure and AmbiguousInFlightFailure losslessly without downgrading them to pre-effect refusals.
/// Arrange: SettledPostEffectFailure and AmbiguousInFlightFailure variants for HashingDisposition, StorageDisposition, and CasDisposition.
/// Act: apply map_hashing_disposition, map_storage_disposition, and map_cas_disposition to each post-custody pair.
/// Assert: every mapper returns [PackageHostDisposition::SettledPostEffectFailure, PackageHostDisposition::AmbiguousInFlightFailure].
#[test]
fn inner_disposition_mappers_preserve_post_custody_dispositions() {
    // Arrange
    let hashing_post = [
        HashingDisposition::SettledPostEffectFailure,
        HashingDisposition::AmbiguousInFlightFailure,
    ];
    let storage_post = [
        StorageDisposition::SettledPostEffectFailure,
        StorageDisposition::AmbiguousInFlightFailure,
    ];
    let cas_post = [
        CasDisposition::SettledPostEffectFailure,
        CasDisposition::AmbiguousInFlightFailure,
    ];
    let expected = [
        PackageHostDisposition::SettledPostEffectFailure,
        PackageHostDisposition::AmbiguousInFlightFailure,
    ];

    // Act
    let mapped_hashing = hashing_post.map(map_hashing_disposition);
    let mapped_storage = storage_post.map(map_storage_disposition);
    let mapped_cas = cas_post.map(map_cas_disposition);

    // Assert
    assert_eq!(mapped_hashing, expected);
    assert_eq!(mapped_storage, expected);
    assert_eq!(mapped_cas, expected);
} // inner_disposition_mappers_preserve_post_custody_dispositions

/// Covers: XA-01, XA-02, PR-01, BRANCH-LOCAL-CAUSE-PRE-EFFECT-OPERATIONAL
/// Contract: operational local causes map to their exact NpmPackageHostFailureCategory, PreEffectPackageHostDisposition::PreEffectFailure, and None competing_roots.
/// Arrange: all three operational NpmPackageHostLocalCause variants paired with their expected NpmPackageHostFailureCategory.
/// Act: project category(), pre_effect_disposition(), and competing_roots() for every operational cause.
/// Assert: every operational cause maps to its exact category, PreEffectFailure, and None competing_roots.
#[test]
fn local_cause_operational_variants_map_to_pre_effect_failure_and_no_competing_roots() {
    // Arrange
    let cases = [
        (
            NpmPackageHostLocalCause::LoopbackTransport {
                operation: PackageHostOperationKind::ServeLoopbackRequest,
                kind: LoopbackTransportFailureKind::ConnectionReset,
                bind_port: 4_873,
            },
            NpmPackageHostFailureCategory::LoopbackTransport,
        ),
        (
            NpmPackageHostLocalCause::CallDeadlineExceeded {
                operation: PackageHostOperationKind::ResolveClientEvidenceAlias,
                deadline_millis: 5_000,
            },
            NpmPackageHostFailureCategory::CallDeadlineExceeded,
        ),
        (
            NpmPackageHostLocalCause::ConcurrencyLimitReached {
                operation: PackageHostOperationKind::SynthesizePortablePackument,
                max_concurrent_requests: 64,
            },
            NpmPackageHostFailureCategory::ConcurrencyLimitReached,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|(cause, expected_category)| {
            (
                cause.category(),
                *expected_category,
                cause.pre_effect_disposition(),
                cause.competing_roots().cloned(),
            )
        })
        .collect();

    // Assert
    for (actual_category, expected_category, actual_disposition, actual_roots) in results {
        assert_eq!(actual_category, expected_category);
        assert_eq!(
            actual_disposition,
            PreEffectPackageHostDisposition::PreEffectFailure
        );
        assert_eq!(actual_roots, None);
    }
} // local_cause_operational_variants_map_to_pre_effect_failure_and_no_competing_roots

/// Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-LOCAL-CAUSE-VALUE-REFUSAL-AND-COMPETING-ROOTS
/// Contract: all nine value-refusal local causes map to their exact NpmPackageHostFailureCategory and PreEffectPackageHostDisposition::ValueRefusal, returning Some(competing_roots) exclusively on CompetingAliasRoots.
/// Arrange: all nine value-refusal NpmPackageHostLocalCause variants paired with expected categories and competing-roots flags.
/// Act: project category(), pre_effect_disposition(), and competing_roots() across all nine variants.
/// Assert: every variant returns its expected category and ValueRefusal, with Some(competing_roots) exclusively on CompetingAliasRoots.
#[test]
fn local_cause_value_refusal_variants_map_categories_and_competing_roots() {
    // Arrange
    let alias_key = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default());
    let competing_roots =
        build_competing_asset_roots(CompetingAssetRootsConstructorParamsOverrides::default());
    let ceiling = build_pre_parse_request_ceiling(
        PreParseRequestCeilingConstructorParamsOverrides::default(),
    );
    let package_name = build_package_name(PackageNameConstructorParamsOverrides::default());
    let cases = [
        (
            NpmPackageHostLocalCause::PreParseRequestBounds {
                actual_bytes: 131_072,
                ceiling,
            },
            NpmPackageHostFailureCategory::PreParseRequestBounds,
            false,
        ),
        (
            NpmPackageHostLocalCause::MalformedHttpRequest {
                operation: PackageHostOperationKind::ServeLoopbackRequest,
                raw_byte_length: 96,
            },
            NpmPackageHostFailureCategory::MalformedHttpRequest,
            false,
        ),
        (
            NpmPackageHostLocalCause::LeastAuthorityViolation {
                scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
                violation: PackageHostAuthorityViolation::SecretMaterialExposure {
                    secret_form: SecretFormDescriptor::IdentitySigningKey {
                        declared_byte_length: 32,
                    },
                },
            },
            NpmPackageHostFailureCategory::LeastAuthorityRefusal,
            false,
        ),
        (
            NpmPackageHostLocalCause::AdapterDeclaration(
                NpmPackageHostDeclarationError::IncompatibleCasMember {
                    actual_identifier: CasIdentifier::Filesystem,
                },
            ),
            NpmPackageHostFailureCategory::DeclarationRefusal,
            false,
        ),
        (
            NpmPackageHostLocalCause::PortDeclaration(PackageHostDeclarationError::EmptyRawRequest),
            NpmPackageHostFailureCategory::DeclarationRefusal,
            false,
        ),
        (
            NpmPackageHostLocalCause::CompetingAliasRoots {
                alias_key: alias_key.clone(),
                evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
                competing_roots: competing_roots.clone(),
            },
            NpmPackageHostFailureCategory::CompetingAliasRoots,
            true,
        ),
        (
            NpmPackageHostLocalCause::UnregisteredAlias {
                alias_key: alias_key.clone(),
            },
            NpmPackageHostFailureCategory::UnregisteredAlias,
            false,
        ),
        (
            NpmPackageHostLocalCause::VerifiedTarballMismatch { alias_key },
            NpmPackageHostFailureCategory::VerifiedTarballMismatch,
            false,
        ),
        (
            NpmPackageHostLocalCause::PackumentSynthesis {
                package_name,
                upstream_availability: UpstreamRegistryAvailability::Outage,
                reason: PackumentSynthesisFailureReason::NoDecryptableVersions,
            },
            NpmPackageHostFailureCategory::PackumentSynthesis,
            false,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|(cause, expected_category, expects_roots)| {
            (
                cause.category(),
                *expected_category,
                cause.pre_effect_disposition(),
                cause.competing_roots().cloned(),
                *expects_roots,
            )
        })
        .collect();

    // Assert
    for (actual_category, expected_category, actual_disposition, actual_roots, expects_roots) in
        results
    {
        assert_eq!(actual_category, expected_category);
        assert_eq!(
            actual_disposition,
            PreEffectPackageHostDisposition::ValueRefusal
        );
        if expects_roots {
            assert_eq!(actual_roots.as_ref(), Some(&competing_roots));
        } else {
            assert_eq!(actual_roots, None);
        }
    }
} // local_cause_value_refusal_variants_map_categories_and_competing_roots
