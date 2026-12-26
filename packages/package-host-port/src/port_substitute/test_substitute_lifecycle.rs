//! Unit tests for substitute construction, wiring, live mutation, and snapshot observation in [`super`].

use std::collections::BTreeMap;

use crate::declaration::{
    AliasStatementRecord, DistTagNameConstructorParamsOverrides, LedgerAliasCandidateOverrides,
    MAX_ALIAS_CANDIDATE_ENTRIES, MAX_PACKAGE_JSON_BYTES, MAX_PACKUMENT_DIST_TAGS,
    MAX_TARBALL_RESPONSE_BYTES, PackageHostIdentifier,
    PackageHostMemberDeclarationConstructorParamsOverrides,
    PackageIntegrityDigestConstructorParamsOverrides, PackageNameConstructorParamsOverrides,
    PackageVersionConstructorParamsOverrides, SignedAliasStatementConstructorParamsOverrides,
    UpstreamRegistryAvailability, ValidatedPackageAliasKeyParamsOverrides, build_dist_tag_name,
    build_ledger_alias_candidate, build_package_alias_key, build_package_host_member_declaration,
    build_package_integrity_digest, build_package_name, build_package_version,
    build_signed_alias_statement,
};
use crate::error::{
    PostCustodyPackageHostDisposition, PreEffectPackageHostDisposition,
    PreEffectPackageHostRefusalDetail,
};

use super::{
    InMemoryPackageHostPortSubstitute, InMemoryPackageHostPortSubstituteOverrides,
    MAX_SUBSTITUTE_PACKAGES, MAX_SUBSTITUTE_SEEDED_ALIASES, MAX_SUBSTITUTE_SEEDED_TARBALLS,
    PackageHostSubstituteConstructorParamsOverrides, PackageHostSubstituteError,
    PackageHostSubstituteOuterEdgeRefusal, SeededPackageTarballRecordOverrides,
    UpsertSeededAliasCandidatesParamsOverrides, UpsertSeededDistTagsParamsOverrides,
    UpsertSeededTarballParamsOverrides, build_in_memory_package_host_port_substitute,
    build_package_host_substitute_constructor_params, build_seeded_package_tarball_record,
    build_upsert_seeded_alias_candidates_params, build_upsert_seeded_dist_tags_params,
    build_upsert_seeded_tarball_params,
};

fn build_numbered_alias(index: usize) -> crate::declaration::PackageAliasKey {
    build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides {
        package_name: Some(build_package_name(PackageNameConstructorParamsOverrides {
            name: Some(format!("pkg-{index}")),
        })),
        version: Some(build_package_version(
            PackageVersionConstructorParamsOverrides {
                version: Some("1.0.0".to_owned()),
            },
        )),
        ..ValidatedPackageAliasKeyParamsOverrides::default()
    })
}

/// Covers: XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3, BRANCH-SUBSTITUTE-CONSTRUCT-BOUND-OR-INVARIANT-REFUSAL@v3
/// Contract: InMemoryPackageHostPortSubstitute::try_new refuses every collection ceiling breach, tarball/package.json bound breach, statement mismatch, and blank outer-edge member message.
/// Arrange: table of invalid PackageHostSubstituteConstructorParams covering tarball limit, package limit, alias limit, dist-tags limit, candidate limit, empty/oversized tarball, invalid package.json, statement mismatch, and blank member failure messages.
/// Act: call InMemoryPackageHostPortSubstitute::try_new on each invalid parameter set.
/// Assert: every case returns the exact expected PackageHostSubstituteError variant.
#[test]
fn try_new_refuses_bounds_and_invariant_violations() {
    // Arrange
    let default_alias = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default());
    let default_pkg = build_package_name(PackageNameConstructorParamsOverrides::default());

    let mut over_tarballs = BTreeMap::new();
    for idx in 0..=MAX_SUBSTITUTE_SEEDED_TARBALLS {
        let alias = build_numbered_alias(idx);
        let rec = build_seeded_package_tarball_record(SeededPackageTarballRecordOverrides {
            statement: Some(AliasStatementRecord::RecordedAbsence),
            ..SeededPackageTarballRecordOverrides::default()
        });
        over_tarballs.insert(alias, rec);
    }

    let mut over_packages = BTreeMap::new();
    for idx in 0..=MAX_SUBSTITUTE_PACKAGES {
        let pkg = build_package_name(PackageNameConstructorParamsOverrides {
            name: Some(format!("pkg-{idx}")),
        });
        over_packages.insert(pkg, BTreeMap::new());
    }

    let mut over_aliases = BTreeMap::new();
    for idx in 0..=MAX_SUBSTITUTE_SEEDED_ALIASES {
        over_aliases.insert(build_numbered_alias(idx), Vec::new());
    }

    let mut over_dist_tags = BTreeMap::new();
    let ver = build_package_version(PackageVersionConstructorParamsOverrides::default());
    for idx in 0..=MAX_PACKUMENT_DIST_TAGS {
        let tag = build_dist_tag_name(DistTagNameConstructorParamsOverrides {
            tag: Some(format!("tag-{idx}")),
        });
        over_dist_tags.insert(tag, ver.clone());
    }

    let over_candidates = vec![
        build_ledger_alias_candidate(LedgerAliasCandidateOverrides {
            statement: Some(AliasStatementRecord::RecordedAbsence),
            ..LedgerAliasCandidateOverrides::default()
        });
        MAX_ALIAS_CANDIDATE_ENTRIES + 1
    ];

    let wrong_integrity =
        build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides {
            digest_bytes: Some([0x99_u8; 64]),
            ..PackageIntegrityDigestConstructorParamsOverrides::default()
        });
    let mismatched_statement_rec =
        build_seeded_package_tarball_record(SeededPackageTarballRecordOverrides {
            integrity: Some(wrong_integrity),
            statement: Some(AliasStatementRecord::SignedStatement(
                build_signed_alias_statement(
                    SignedAliasStatementConstructorParamsOverrides::default(),
                ),
            )),
            ..SeededPackageTarballRecordOverrides::default()
        });

    let cases = [
        (
            build_package_host_substitute_constructor_params(
                PackageHostSubstituteConstructorParamsOverrides {
                    seeded_tarballs: Some(over_tarballs),
                    ..PackageHostSubstituteConstructorParamsOverrides::default()
                },
            ),
            PackageHostSubstituteError::SeededTarballLimitExceeded {
                actual_count: MAX_SUBSTITUTE_SEEDED_TARBALLS + 1,
                max_count: MAX_SUBSTITUTE_SEEDED_TARBALLS,
            },
        ),
        (
            build_package_host_substitute_constructor_params(
                PackageHostSubstituteConstructorParamsOverrides {
                    seeded_dist_tags: Some(over_packages),
                    ..PackageHostSubstituteConstructorParamsOverrides::default()
                },
            ),
            PackageHostSubstituteError::SeededPackageLimitExceeded {
                actual_count: MAX_SUBSTITUTE_PACKAGES + 1,
                max_count: MAX_SUBSTITUTE_PACKAGES,
            },
        ),
        (
            build_package_host_substitute_constructor_params(
                PackageHostSubstituteConstructorParamsOverrides {
                    seeded_alias_candidates: Some(over_aliases),
                    ..PackageHostSubstituteConstructorParamsOverrides::default()
                },
            ),
            PackageHostSubstituteError::SeededAliasLimitExceeded {
                actual_count: MAX_SUBSTITUTE_SEEDED_ALIASES + 1,
                max_count: MAX_SUBSTITUTE_SEEDED_ALIASES,
            },
        ),
        (
            build_package_host_substitute_constructor_params(
                PackageHostSubstituteConstructorParamsOverrides {
                    seeded_dist_tags: Some(BTreeMap::from([(default_pkg.clone(), over_dist_tags)])),
                    ..PackageHostSubstituteConstructorParamsOverrides::default()
                },
            ),
            PackageHostSubstituteError::TooManySeededDistTags {
                package_name: default_pkg,
                actual_count: MAX_PACKUMENT_DIST_TAGS + 1,
                max_count: MAX_PACKUMENT_DIST_TAGS,
            },
        ),
        (
            build_package_host_substitute_constructor_params(
                PackageHostSubstituteConstructorParamsOverrides {
                    seeded_alias_candidates: Some(BTreeMap::from([(
                        default_alias.clone(),
                        over_candidates,
                    )])),
                    ..PackageHostSubstituteConstructorParamsOverrides::default()
                },
            ),
            PackageHostSubstituteError::TooManySeededAliasCandidates {
                alias_key: default_alias.clone(),
                actual_count: MAX_ALIAS_CANDIDATE_ENTRIES + 1,
                max_count: MAX_ALIAS_CANDIDATE_ENTRIES,
            },
        ),
        (
            build_package_host_substitute_constructor_params(
                PackageHostSubstituteConstructorParamsOverrides {
                    seeded_tarballs: Some(BTreeMap::from([(
                        default_alias.clone(),
                        build_seeded_package_tarball_record(SeededPackageTarballRecordOverrides {
                            tarball_bytes: Some(Vec::new()),
                            ..SeededPackageTarballRecordOverrides::default()
                        }),
                    )])),
                    ..PackageHostSubstituteConstructorParamsOverrides::default()
                },
            ),
            PackageHostSubstituteError::InvalidTarballBytesLength {
                actual_bytes: 0,
                max_bytes: MAX_TARBALL_RESPONSE_BYTES,
            },
        ),
        (
            build_package_host_substitute_constructor_params(
                PackageHostSubstituteConstructorParamsOverrides {
                    seeded_tarballs: Some(BTreeMap::from([(
                        default_alias.clone(),
                        build_seeded_package_tarball_record(SeededPackageTarballRecordOverrides {
                            package_json_bytes: Some(b"not-json".to_vec()),
                            ..SeededPackageTarballRecordOverrides::default()
                        }),
                    )])),
                    ..PackageHostSubstituteConstructorParamsOverrides::default()
                },
            ),
            PackageHostSubstituteError::InvalidSeededPackageJson { byte_length: 8 },
        ),
        (
            build_package_host_substitute_constructor_params(
                PackageHostSubstituteConstructorParamsOverrides {
                    seeded_tarballs: Some(BTreeMap::from([(
                        default_alias.clone(),
                        build_seeded_package_tarball_record(SeededPackageTarballRecordOverrides {
                            package_json_bytes: Some(vec![b'a'; MAX_PACKAGE_JSON_BYTES + 1]),
                            ..SeededPackageTarballRecordOverrides::default()
                        }),
                    )])),
                    ..PackageHostSubstituteConstructorParamsOverrides::default()
                },
            ),
            PackageHostSubstituteError::InvalidSeededPackageJson {
                byte_length: MAX_PACKAGE_JSON_BYTES + 1,
            },
        ),
        (
            build_package_host_substitute_constructor_params(
                PackageHostSubstituteConstructorParamsOverrides {
                    seeded_tarballs: Some(BTreeMap::from([(
                        default_alias.clone(),
                        mismatched_statement_rec,
                    )])),
                    ..PackageHostSubstituteConstructorParamsOverrides::default()
                },
            ),
            PackageHostSubstituteError::SeededStatementMismatch {
                alias_key: default_alias.clone(),
            },
        ),
        (
            build_package_host_substitute_constructor_params(
                PackageHostSubstituteConstructorParamsOverrides {
                    seeded_alias_candidates: Some(BTreeMap::from([(
                        build_numbered_alias(7),
                        vec![build_ledger_alias_candidate(
                            LedgerAliasCandidateOverrides::default(),
                        )],
                    )])),
                    ..PackageHostSubstituteConstructorParamsOverrides::default()
                },
            ),
            PackageHostSubstituteError::SeededStatementMismatch {
                alias_key: build_numbered_alias(7),
            },
        ),
        (
            build_package_host_substitute_constructor_params(
                PackageHostSubstituteConstructorParamsOverrides {
                    outer_edge_refusal: Some(Some(
                        PackageHostSubstituteOuterEdgeRefusal::PreEffectMember {
                            member: PackageHostIdentifier::Npm,
                            disposition: PreEffectPackageHostDisposition::PreEffectFailure,
                            message: "   ".to_owned(),
                        },
                    )),
                    ..PackageHostSubstituteConstructorParamsOverrides::default()
                },
            ),
            PackageHostSubstituteError::EmptyMemberFailureMessage,
        ),
        (
            build_package_host_substitute_constructor_params(
                PackageHostSubstituteConstructorParamsOverrides {
                    outer_edge_refusal: Some(Some(
                        PackageHostSubstituteOuterEdgeRefusal::PostCustodyMember {
                            member: PackageHostIdentifier::Npm,
                            disposition: PostCustodyPackageHostDisposition::AmbiguousInFlight,
                            message: String::new(),
                        },
                    )),
                    ..PackageHostSubstituteConstructorParamsOverrides::default()
                },
            ),
            PackageHostSubstituteError::EmptyMemberFailureMessage,
        ),
    ];

    // Act & Assert
    for (params, expected) in cases {
        let actual = InMemoryPackageHostPortSubstitute::try_new(params)
            .expect_err("invalid constructor params must fail");
        assert_eq!(actual, expected);
    }
} // try_new_refuses_bounds_and_invariant_violations

/// Covers: XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3, BRANCH-SUBSTITUTE-CONSTRUCT-AND-WIRE-VALID
/// Contract: try_new seals valid initial state with zeroed counters and into_shared_port / into_call_deps wire under PackageHostIdentifier::Npm.
/// Arrange: valid default PackageHostSubstituteConstructorParams and a validated PackageHostMemberDeclaration.
/// Act: construct via try_new, inspect snapshot, wire into_call_deps and into_shared_port.
/// Assert: initial snapshot has zero counters and empty observed_operations, and call_deps registers Npm.
#[test]
fn try_new_and_wiring_helpers_register_under_npm() {
    // Arrange
    let params = build_package_host_substitute_constructor_params(
        PackageHostSubstituteConstructorParamsOverrides::default(),
    );
    let declaration = build_package_host_member_declaration(
        PackageHostMemberDeclarationConstructorParamsOverrides::default(),
    );

    // Act
    let substitute = InMemoryPackageHostPortSubstitute::try_new(params.clone())
        .expect("valid constructor params succeed");
    let snap = substitute.snapshot();
    let call_deps = substitute.into_call_deps(declaration);
    let shared_port = InMemoryPackageHostPortSubstitute::try_new(params)
        .expect("second substitute succeeds")
        .into_shared_port();

    // Assert
    assert_eq!(
        snap.upstream_availability,
        UpstreamRegistryAvailability::Available
    );
    assert!(!snap.outer_edge_refusal_active);
    assert_eq!(snap.invocation_count, 0);
    assert_eq!(snap.served_loopback_count, 0);
    assert_eq!(snap.resolved_alias_count, 0);
    assert_eq!(snap.synthesized_packument_count, 0);
    assert_eq!(snap.refused_count, 0);
    assert!(snap.observed_operations.is_empty());
    assert_eq!(call_deps.len(), 1);
    assert!(call_deps.get_member(PackageHostIdentifier::Npm).is_some());
    assert!(std::sync::Arc::strong_count(&shared_port) == 1);
} // try_new_and_wiring_helpers_register_under_npm

/// Covers: XA-01@v3, PR-02@v3, PR-09@v3, BRANCH-SUBSTITUTE-STATE-MUTATION-REFUSAL@v3, BRANCH-SUBSTITUTE-STATE-MUTATION-AND-SNAPSHOT
/// Contract: state mutators refuse invalid updates leaving prior state unchanged, and apply valid updates reflected by snapshot().
/// Arrange: built InMemoryPackageHostPortSubstitute alongside valid and invalid mutation payloads.
/// Act: invoke set_outer_edge_refusal, upsert_seeded_tarball, upsert_seeded_alias_candidates, upsert_seeded_dist_tags, and set_upstream_availability.
/// Assert: invalid mutations return exact PackageHostSubstituteError with unchanged state; valid mutations succeed and update snapshot().
#[test]
fn state_mutators_validate_before_mutating_and_update_snapshot() {
    // Arrange
    let substitute = build_in_memory_package_host_port_substitute(
        InMemoryPackageHostPortSubstituteOverrides::default(),
    );
    let bad_refusal = PackageHostSubstituteOuterEdgeRefusal::PreEffectMember {
        member: PackageHostIdentifier::Npm,
        disposition: PreEffectPackageHostDisposition::ValueRefusal,
        message: " \t ".to_owned(),
    };
    let good_refusal = PackageHostSubstituteOuterEdgeRefusal::PreEffectRefusal(
        PreEffectPackageHostRefusalDetail::LiveLeaseConflict,
    );
    let bad_tarball = build_upsert_seeded_tarball_params(UpsertSeededTarballParamsOverrides {
        record: Some(build_seeded_package_tarball_record(
            SeededPackageTarballRecordOverrides {
                tarball_bytes: Some(Vec::new()),
                ..SeededPackageTarballRecordOverrides::default()
            },
        )),
        ..UpsertSeededTarballParamsOverrides::default()
    });
    let good_tarball =
        build_upsert_seeded_tarball_params(UpsertSeededTarballParamsOverrides::default());
    let good_candidates = build_upsert_seeded_alias_candidates_params(
        UpsertSeededAliasCandidatesParamsOverrides::default(),
    );
    let bad_candidates =
        build_upsert_seeded_alias_candidates_params(UpsertSeededAliasCandidatesParamsOverrides {
            alias_key: Some(build_numbered_alias(99)),
            ..UpsertSeededAliasCandidatesParamsOverrides::default()
        });
    let good_tags =
        build_upsert_seeded_dist_tags_params(UpsertSeededDistTagsParamsOverrides::default());

    // Act
    let refusal_err = substitute
        .set_outer_edge_refusal(Some(bad_refusal))
        .expect_err("blank member message must be refused");
    let snap_after_bad = substitute.snapshot();
    substitute
        .set_outer_edge_refusal(Some(good_refusal))
        .expect("valid outer-edge refusal succeeds");
    substitute.set_upstream_availability(UpstreamRegistryAvailability::Outage);
    let tarball_err = substitute
        .upsert_seeded_tarball(bad_tarball)
        .expect_err("empty tarball must be refused");
    substitute
        .upsert_seeded_tarball(good_tarball)
        .expect("valid tarball upsert succeeds");
    let cand_err = substitute
        .upsert_seeded_alias_candidates(bad_candidates)
        .expect_err("mismatched statement alias must be refused");
    substitute
        .upsert_seeded_alias_candidates(good_candidates)
        .expect("valid alias candidate upsert succeeds");
    substitute
        .upsert_seeded_dist_tags(good_tags)
        .expect("valid dist-tags upsert succeeds");
    let snap_after_good = substitute.snapshot();

    // Assert
    assert_eq!(
        refusal_err,
        PackageHostSubstituteError::EmptyMemberFailureMessage
    );
    assert!(!snap_after_bad.outer_edge_refusal_active);
    assert_eq!(
        tarball_err,
        PackageHostSubstituteError::InvalidTarballBytesLength {
            actual_bytes: 0,
            max_bytes: MAX_TARBALL_RESPONSE_BYTES,
        }
    );
    assert_eq!(
        cand_err,
        PackageHostSubstituteError::SeededStatementMismatch {
            alias_key: build_numbered_alias(99),
        }
    );
    assert!(snap_after_good.outer_edge_refusal_active);
    assert_eq!(
        snap_after_good.upstream_availability,
        UpstreamRegistryAvailability::Outage
    );
} // state_mutators_validate_before_mutating_and_update_snapshot
