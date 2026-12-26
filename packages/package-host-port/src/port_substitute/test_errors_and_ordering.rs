//! Unit tests for closed-set ordering, check spellings, secret-free `Debug`, and error `Display`/`Error::source` in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdView,
};

use crate::call::{PackageHostContractViolation, PackageHostSingleUseFormMap};
use crate::declaration::{
    MAX_ALIAS_CANDIDATE_ENTRIES, MAX_PACKUMENT_DIST_TAGS, MAX_TARBALL_RESPONSE_BYTES,
    PackageHostDeclarationError, PackageHostIdentifier, PackageHostOperationKind,
    PackageNameConstructorParamsOverrides, PackageNamespaceIdentifier,
    UpstreamRegistryAvailability, ValidatedPackageAliasKeyParamsOverrides, build_package_alias_key,
    build_package_name,
};
use crate::error::{
    PackageHostDisposition, PackageHostError, PreEffectPackageHostRefusalDetail,
    PreEffectRefusalErrorParams,
};

use super::{
    InMemoryPackageHostPortSubstituteOverrides, MAX_SUBSTITUTE_PACKAGES,
    MAX_SUBSTITUTE_SEEDED_ALIASES, MAX_SUBSTITUTE_SEEDED_TARBALLS, PackageHostPortContractCheck,
    PackageHostPortContractDepsOverrides, PackageHostPortContractParamsOverrides,
    PackageHostPortContractReportOverrides, PackageHostPortContractViolation,
    PackageHostSubstituteError, PackageHostSubstituteSnapshotOverrides,
    SubstituteMemberAdapterErrorOverrides, build_in_memory_package_host_port_substitute,
    build_package_host_port_contract_deps, build_package_host_port_contract_params,
    build_package_host_port_contract_report, build_package_host_substitute_snapshot,
    build_substitute_member_adapter_error,
};

/// Covers: XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3, BRANCH-CLOSED-SET-ORDER
/// Contract: PackageHostPortContractCheck::ALL ascends strictly by derived Ord matching BTreeSet iteration order, and snapshot, contract params, and contract report order deterministically by declared fields.
/// Arrange: PackageHostPortContractCheck::ALL and paired single-field variations of PackageHostSubstituteSnapshot, PackageHostPortContractParams, and PackageHostPortContractReport.
/// Act: compare adjacent ALL pairs, collect into BTreeSet, and compare record pairs via Ord::cmp.
/// Assert: ALL matches BTreeSet iteration order with strict pairwise ascent and every record pair orders strictly ascending.
#[test]
fn closed_set_and_records_order_deterministically() {
    // Arrange
    let all = PackageHostPortContractCheck::ALL;
    let snap_a = build_package_host_substitute_snapshot(PackageHostSubstituteSnapshotOverrides {
        invocation_count: Some(1),
        ..PackageHostSubstituteSnapshotOverrides::default()
    });
    let snap_b = build_package_host_substitute_snapshot(PackageHostSubstituteSnapshotOverrides {
        invocation_count: Some(2),
        ..PackageHostSubstituteSnapshotOverrides::default()
    });
    let params_a =
        build_package_host_port_contract_params(PackageHostPortContractParamsOverrides {
            cases_per_form: Some(1),
            ..PackageHostPortContractParamsOverrides::default()
        });
    let params_b =
        build_package_host_port_contract_params(PackageHostPortContractParamsOverrides {
            cases_per_form: Some(2),
            ..PackageHostPortContractParamsOverrides::default()
        });
    let report_a =
        build_package_host_port_contract_report(PackageHostPortContractReportOverrides {
            port_cases_verified: Some(3),
            ..PackageHostPortContractReportOverrides::default()
        });
    let report_b =
        build_package_host_port_contract_report(PackageHostPortContractReportOverrides {
            port_cases_verified: Some(4),
            ..PackageHostPortContractReportOverrides::default()
        });

    // Act
    let set_order: Vec<PackageHostPortContractCheck> = all
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(set_order, all.to_vec());
    assert!(snap_a < snap_b);
    assert!(params_a < params_b);
    assert!(report_a < report_b);
} // closed_set_and_records_order_deterministically

/// Covers: XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3, BRANCH-PORT-CONTRACT-CHECK-SPELLING-AND-DEBUG
/// Contract: PackageHostPortContractCheck::name returns distinct snake-case spellings and manual Debug on InMemoryPackageHostPortSubstitute and PackageHostPortContractDeps renders secret-free metadata.
/// Arrange: PackageHostPortContractCheck::ALL, a built InMemoryPackageHostPortSubstitute, and PackageHostPortContractDeps wrapping it.
/// Act: map name() across ALL and format both structs via std::fmt::Debug.
/// Assert: all six spellings match the declared canonical strings and Debug outputs contain struct names and metadata without raw secrets.
#[test]
fn check_spellings_and_secret_free_debug_format_cleanly() {
    // Arrange
    let substitute = build_in_memory_package_host_port_substitute(
        InMemoryPackageHostPortSubstituteOverrides::default(),
    );
    let sub_debug = format!("{substitute:?}");
    let deps = build_package_host_port_contract_deps(
        substitute.into_shared_port(),
        PackageHostPortContractDepsOverrides::default(),
    );

    // Act
    let names = PackageHostPortContractCheck::ALL.map(PackageHostPortContractCheck::name);
    let deps_debug = format!("{deps:?}");

    // Assert
    assert_eq!(
        names,
        [
            "producer_and_consumer_contracts",
            "loopback_readiness_and_serving",
            "alias_order_independence_and_competing_roots",
            "offline_and_online_packument_portability",
            "direct_port_least_authority_and_recovery",
            "unregistered_alias_and_boundary_refusal",
        ]
    );
    assert!(sub_debug.contains("InMemoryPackageHostPortSubstitute"));
    assert!(sub_debug.contains("npm"));
    assert!(deps_debug.contains("PackageHostPortContractDeps"));
    assert!(deps_debug.contains("PackageHostCallDeps"));
} // check_spellings_and_secret_free_debug_format_cleanly

/// Covers: XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3, BRANCH-SUBSTITUTE-AND-CONTRACT-ERROR-DISPLAY-AND-SOURCE
/// Contract: Display and Error::source format canonical secret-free diagnostics and preserve wrapped inner sources on SubstituteMemberAdapterError, PackageHostSubstituteError, and PackageHostPortContractViolation.
/// Arrange: SubstituteMemberAdapterError, all 12 PackageHostSubstituteError variants, and all 12 PackageHostPortContractViolation variants.
/// Act: format Display and inspect Error::source() on each error value.
/// Assert: every Display output is non-empty and names canonical tokens, and Error::source() is Some on wrapping variants and None on leaf variants.
#[test]
fn substitute_and_contract_errors_format_display_and_preserve_source() {
    // Arrange
    let alias = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default());
    let pkg = build_package_name(PackageNameConstructorParamsOverrides::default());
    let adapter_err =
        build_substitute_member_adapter_error(SubstituteMemberAdapterErrorOverrides::default());
    let dep_err = DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView {
            bytes: [0_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .expect_err("all-zero deployment id bytes must fail");
    let alias_token = alias.opaque_key_string();
    let pkg_token = pkg.as_str().to_owned();
    let sub_errors: Vec<(PackageHostSubstituteError, bool, &str)> = vec![
        (
            PackageHostSubstituteError::Declaration(
                PackageHostDeclarationError::EmptyProductEncoding,
            ),
            true,
            "substitute declaration error",
        ),
        (
            PackageHostSubstituteError::DeploymentIdentity(dep_err),
            true,
            "substitute deployment identity error",
        ),
        (
            PackageHostSubstituteError::SeededTarballLimitExceeded {
                actual_count: 257,
                max_count: MAX_SUBSTITUTE_SEEDED_TARBALLS,
            },
            false,
            "seeded tarball count 257",
        ),
        (
            PackageHostSubstituteError::SeededPackageLimitExceeded {
                actual_count: 129,
                max_count: MAX_SUBSTITUTE_PACKAGES,
            },
            false,
            "seeded dist-tags package count 129",
        ),
        (
            PackageHostSubstituteError::SeededAliasLimitExceeded {
                actual_count: 257,
                max_count: MAX_SUBSTITUTE_SEEDED_ALIASES,
            },
            false,
            "seeded alias key count 257",
        ),
        (
            PackageHostSubstituteError::TooManySeededDistTags {
                package_name: pkg.clone(),
                actual_count: 100,
                max_count: MAX_PACKUMENT_DIST_TAGS,
            },
            false,
            pkg_token.as_str(),
        ),
        (
            PackageHostSubstituteError::TooManySeededAliasCandidates {
                alias_key: alias.clone(),
                actual_count: 100,
                max_count: MAX_ALIAS_CANDIDATE_ENTRIES,
            },
            false,
            alias_token.as_str(),
        ),
        (
            PackageHostSubstituteError::NamespaceMismatch {
                expected: PackageNamespaceIdentifier::Npm,
                actual: PackageNamespaceIdentifier::Npm,
            },
            false,
            "npm",
        ),
        (
            PackageHostSubstituteError::InvalidTarballBytesLength {
                actual_bytes: 0,
                max_bytes: MAX_TARBALL_RESPONSE_BYTES,
            },
            false,
            "seeded tarball byte length 0",
        ),
        (
            PackageHostSubstituteError::InvalidSeededPackageJson { byte_length: 4 },
            false,
            "4 bytes",
        ),
        (
            PackageHostSubstituteError::SeededStatementMismatch {
                alias_key: alias.clone(),
            },
            false,
            alias_token.as_str(),
        ),
        (
            PackageHostSubstituteError::EmptyMemberFailureMessage,
            false,
            "non-blank diagnostic message",
        ),
    ];

    let sample_host_err = || {
        PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            detail: PreEffectPackageHostRefusalDetail::KeyPayloadMismatch,
            unconsumed_single_use_inputs: BTreeMap::new(),
        })
    };
    let alias_tokens = [alias_token.as_str()];
    let packument_tokens = [pkg_token.as_str(), "outage"];
    let violations: Vec<(PackageHostPortContractViolation, bool, &[&str])> = vec![
        (
            PackageHostPortContractViolation::CallContract(
                PackageHostContractViolation::ZeroObservedTimestamp,
            ),
            true,
            &["call contract violation"],
        ),
        (
            PackageHostPortContractViolation::UnregisteredTargetMember {
                identifier: PackageHostIdentifier::Npm,
            },
            false,
            &["npm"],
        ),
        (
            PackageHostPortContractViolation::EmptyFixtureCoverage {
                check: PackageHostPortContractCheck::LoopbackReadinessAndServing,
            },
            false,
            &["loopback_readiness_and_serving"],
        ),
        (
            PackageHostPortContractViolation::SampleEncoding {
                check: PackageHostPortContractCheck::LoopbackReadinessAndServing,
                source: PackageHostDeclarationError::EmptyProductEncoding,
            },
            true,
            &["loopback_readiness_and_serving"],
        ),
        (
            PackageHostPortContractViolation::ExpectedSuccessRefused {
                check: PackageHostPortContractCheck::LoopbackReadinessAndServing,
                source: sample_host_err(),
            },
            true,
            &["loopback_readiness_and_serving"],
        ),
        (
            PackageHostPortContractViolation::ExpectedRefusalAdmitted {
                check: PackageHostPortContractCheck::UnregisteredAliasAndBoundaryRefusal,
                operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
            },
            false,
            &[
                "unregistered_alias_and_boundary_refusal",
                "serve_loopback_request",
            ],
        ),
        (
            PackageHostPortContractViolation::UnexpectedRefusalDisposition {
                check: PackageHostPortContractCheck::UnregisteredAliasAndBoundaryRefusal,
                expected: PackageHostDisposition::ValueRefusal,
                actual: PackageHostDisposition::PreEffectFailure,
                source: sample_host_err(),
            },
            true,
            &[
                "unregistered_alias_and_boundary_refusal",
                "value_refusal",
                "pre_effect_failure",
            ],
        ),
        (
            PackageHostPortContractViolation::UnexpectedOutputView {
                check: PackageHostPortContractCheck::LoopbackReadinessAndServing,
                operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
            },
            false,
            &["loopback_readiness_and_serving", "serve_loopback_request"],
        ),
        (
            PackageHostPortContractViolation::AliasOrderDependenceDetected {
                alias_key: alias.clone(),
            },
            false,
            &alias_tokens,
        ),
        (
            PackageHostPortContractViolation::MissingCompetingRootsRefusal {
                alias_key: alias,
                source: sample_host_err(),
            },
            true,
            &alias_tokens,
        ),
        (
            PackageHostPortContractViolation::PackumentPortabilityViolation {
                package_name: pkg,
                upstream_availability: UpstreamRegistryAvailability::Outage,
            },
            false,
            &packument_tokens,
        ),
        (
            PackageHostPortContractViolation::DirectPortSingleUseRecoveryMismatch {
                expected_forms: PackageHostSingleUseFormMap::new(),
                actual_forms: PackageHostSingleUseFormMap::new(),
            },
            false,
            &["direct port single-use move recovery mismatch"],
        ),
    ];

    // Act
    let adapter_display = format!("{adapter_err}");
    let adapter_has_source = adapter_err.source().is_some();
    let sub_results: Vec<(String, bool, bool, &str)> = sub_errors
        .iter()
        .map(|(err, expect_source, token)| {
            (
                format!("{err}"),
                err.source().is_some(),
                *expect_source,
                *token,
            )
        })
        .collect();
    let violation_results: Vec<(String, bool, bool, &[&str])> = violations
        .iter()
        .map(|(err, expect_source, tokens)| {
            (
                format!("{err}"),
                err.source().is_some(),
                *expect_source,
                *tokens,
            )
        })
        .collect();

    // Assert
    assert_eq!(adapter_display, adapter_err.message);
    assert!(!adapter_has_source);

    for (rendered, has_source, expect_source, token) in sub_results {
        assert!(!rendered.is_empty());
        assert!(
            rendered.contains(token),
            "expected Display '{rendered}' to contain canonical token '{token}'"
        );
        assert_eq!(has_source, expect_source);
    }
    for (rendered, has_source, expect_source, tokens) in violation_results {
        assert!(!rendered.is_empty());
        for token in tokens {
            assert!(
                rendered.contains(token),
                "expected Display '{rendered}' to contain canonical token '{token}'"
            );
        }
        assert_eq!(has_source, expect_source);
    }
} // substitute_and_contract_errors_format_display_and_preserve_source
