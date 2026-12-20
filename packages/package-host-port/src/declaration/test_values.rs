//! Unit tests covering validated value objects (`PreParseRequestCeiling`, `PackageName`, `PackageVersion`, `PackageAliasKey`, `DistTagName`, `PackageIntegrityDigest`, `CanonicalRegistryHost`, `CanonicalTarballUrl`, `SignedAliasStatement`, `CompetingAssetRoots`, and `LoopbackRegistryRoute`) for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use super::interface::{
    CanonicalRegistryHost, CanonicalTarballUrl, CompetingAssetRoots, DistTagName,
    INTEGRITY_SHA512_BYTE_LENGTH, IntegrityAlgorithmIdentifier, LoopbackRegistryRoute,
    MAX_ALIAS_CANDIDATE_ENTRIES, MAX_ALIAS_SIGNATURE_BYTES, MAX_PRE_PARSE_REQUEST_CEILING_BYTES,
    MIN_PRE_PARSE_REQUEST_CEILING_BYTES, PackageAliasKey, PackageHostDeclarationError,
    PackageIntegrityDigest, PackageName, PackageNamespaceIdentifier, PackageVersion,
    PreParseRequestCeiling, SemverPreIdentifier, SignedAliasStatement,
};
use super::mock::{
    CanonicalRegistryHostConstructorParamsOverrides, CanonicalTarballUrlConstructorParamsOverrides,
    CanonicalTarballUrlFromAliasParamsOverrides, CompetingAssetRootsConstructorParamsOverrides,
    DistTagNameConstructorParamsOverrides, PackageAliasKeyConstructorParamsOverrides,
    PackageIntegrityDigestConstructorParamsOverrides, PackageNameConstructorParamsOverrides,
    PackageVersionConstructorParamsOverrides, PreParseRequestCeilingConstructorParamsOverrides,
    SignedAliasStatementConstructorParamsOverrides, ValidatedPackageAliasKeyParamsOverrides,
    build_canonical_registry_host, build_canonical_registry_host_constructor_params,
    build_canonical_tarball_url_constructor_params, build_canonical_tarball_url_from_alias_params,
    build_competing_asset_roots_constructor_params, build_dist_tag_name_constructor_params,
    build_package_alias_key, build_package_alias_key_constructor_params,
    build_package_integrity_digest, build_package_integrity_digest_constructor_params,
    build_package_name, build_package_name_constructor_params, build_package_version,
    build_package_version_constructor_params, build_pre_parse_request_ceiling_constructor_params,
    build_signed_alias_statement_constructor_params, build_validated_package_alias_key_params,
};

/// Covers: XA-01, XA-02, BRANCH-PRE-PARSE-CEILING-OUT-OF-BOUNDS, BRANCH-PRE-PARSE-CEILING-VALID, BRANCH-ADMIT-RAW-BYTES-EMPTY, BRANCH-ADMIT-RAW-BYTES-EXCEEDS-CEILING, BRANCH-ADMIT-RAW-BYTES-WITHIN-CEILING
/// Contract: PreParseRequestCeiling validates inclusive byte bounds and refuses empty or oversized raw byte slices ahead of parsing.
/// Arrange: out-of-bounds ceilings (255, 65537), valid ceiling (256), empty slice, exact 256-byte slice, and 257-byte slice.
/// Act: call PreParseRequestCeiling::try_new and admit_raw_bytes across all cases.
/// Assert: out-of-bounds return PreParseCeilingOutOfBounds; empty returns EmptyRawRequest; 257 returns RawRequestExceedsPreParseCeiling; 256 admits unchanged.
#[test]
fn pre_parse_request_ceiling_enforces_bounds_and_raw_byte_admission() {
    // Arrange
    let too_small = build_pre_parse_request_ceiling_constructor_params(
        PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(MIN_PRE_PARSE_REQUEST_CEILING_BYTES - 1),
        },
    );
    let too_large = build_pre_parse_request_ceiling_constructor_params(
        PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(MAX_PRE_PARSE_REQUEST_CEILING_BYTES + 1),
        },
    );
    let valid_params = build_pre_parse_request_ceiling_constructor_params(
        PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(MIN_PRE_PARSE_REQUEST_CEILING_BYTES),
        },
    );
    let exact_bytes = [b'x'; 256];
    let over_bytes = [b'x'; 257];

    // Act
    let small_err = PreParseRequestCeiling::try_new(too_small);
    let large_err = PreParseRequestCeiling::try_new(too_large);
    let ceiling = PreParseRequestCeiling::try_new(valid_params)
        .expect("256 lies within inclusive ceiling bounds");
    let empty_err = ceiling.admit_raw_bytes(&[]);
    let over_err = ceiling.admit_raw_bytes(&over_bytes);
    let admitted = ceiling.admit_raw_bytes(&exact_bytes);

    // Assert
    assert_eq!(
        small_err,
        Err(PackageHostDeclarationError::PreParseCeilingOutOfBounds {
            attempted_bytes: 255,
            min_bytes: MIN_PRE_PARSE_REQUEST_CEILING_BYTES,
            max_bytes: MAX_PRE_PARSE_REQUEST_CEILING_BYTES,
        })
    );
    assert_eq!(
        large_err,
        Err(PackageHostDeclarationError::PreParseCeilingOutOfBounds {
            attempted_bytes: 65_537,
            min_bytes: MIN_PRE_PARSE_REQUEST_CEILING_BYTES,
            max_bytes: MAX_PRE_PARSE_REQUEST_CEILING_BYTES,
        })
    );
    assert_eq!(ceiling.max_bytes(), 256);
    assert_eq!(empty_err, Err(PackageHostDeclarationError::EmptyRawRequest));
    assert_eq!(
        over_err,
        Err(
            PackageHostDeclarationError::RawRequestExceedsPreParseCeiling {
                actual_bytes: 257,
                ceiling_bytes: 256,
            }
        )
    );
    assert_eq!(admitted, Ok(exact_bytes.as_slice()));
} // pre_parse_request_ceiling_enforces_bounds_and_raw_byte_admission

/// Covers: PR-01, PR-02, PR-09, XA-01, BRANCH-PACKAGE-NAME-INVALID, BRANCH-PACKAGE-NAME-VALID-UNSCOPED-OR-SCOPED, BRANCH-PACKAGE-VERSION-INVALID, BRANCH-PACKAGE-VERSION-VALID-AND-SEMVER-ORDER, BRANCH-ALIAS-KEY-INVALID-SPECIFIER, BRANCH-ALIAS-KEY-VALID-AND-INFALLIBLE, BRANCH-DIST-TAG-NAME-INVALID-OR-SEMVER-COLLISION, BRANCH-DIST-TAG-NAME-VALID
/// Contract: PackageName, PackageVersion, PackageAliasKey, and DistTagName admit canonical npm/SemVer inputs, order versions by SemVer 2.0.0 §11, and reject invalid/colliding inputs.
/// Arrange: invalid/valid names, invalid/valid SemVer strings, alias specifiers, and dist-tags including a SemVer-colliding tag.
/// Act: invoke try_new and from_validated constructors and inspect projections and Ord order.
/// Assert: exact error variants on every invalid input and exact projections/orderings on valid inputs.
#[test]
fn package_name_version_alias_key_and_dist_tag_enforce_grammar_and_ordering() {
    // Arrange
    let long_name = "a".repeat(215);
    let long_ver = format!("1.0.0+{}", "a".repeat(255));
    let long_tag = "a".repeat(129);
    let bad_names = [
        "",
        ".hidden",
        "_private",
        "..",
        "Upper",
        "@scope",
        "@scope/",
        "@/pkg",
        "@scope/a/b",
        "@scope/.dot",
        "a%2fb",
        long_name.as_str(),
    ];
    let bad_versions = [
        "1.0",
        "01.0.0",
        "1.0.0-",
        "1.0.0+",
        "1.0.0-01",
        "999999999999999999999.0.0",
        "1.0.0-bad_char",
        long_ver.as_str(),
    ];
    let bad_tags = [
        "",
        ".latest",
        "-next",
        "bad tag",
        "1.0.0",
        long_tag.as_str(),
    ];

    // Act
    let unscoped = build_package_name(PackageNameConstructorParamsOverrides {
        name: Some("lodash.merge".to_owned()),
    });
    let scoped = build_package_name(PackageNameConstructorParamsOverrides {
        name: Some("@org-1/pkg_2".to_owned()),
    });
    let v_pre_num = build_package_version(PackageVersionConstructorParamsOverrides {
        version: Some("1.2.3-2+build.1".to_owned()),
    });
    let v_pre_num_hi = build_package_version(PackageVersionConstructorParamsOverrides {
        version: Some("1.2.3-10".to_owned()),
    });
    let v_pre_alpha = build_package_version(PackageVersionConstructorParamsOverrides {
        version: Some("1.2.3-alpha.1".to_owned()),
    });
    let v_stable = build_package_version(PackageVersionConstructorParamsOverrides {
        version: Some("1.2.3".to_owned()),
    });
    let parsed_alias = PackageAliasKey::try_new(build_package_alias_key_constructor_params(
        PackageAliasKeyConstructorParamsOverrides {
            specifier: Some("@org-1/pkg_2@1.2.3".to_owned()),
        },
    ))
    .expect("valid scoped alias specifier");
    let validated_alias = PackageAliasKey::from_validated(
        build_validated_package_alias_key_params(ValidatedPackageAliasKeyParamsOverrides {
            package_name: Some(scoped.clone()),
            version: Some(v_stable.clone()),
            ..ValidatedPackageAliasKeyParamsOverrides::default()
        }),
    );
    let tag = DistTagName::try_new(build_dist_tag_name_constructor_params(
        DistTagNameConstructorParamsOverrides {
            tag: Some("next-1.0".to_owned()),
        },
    ))
    .expect("valid non-semver dist-tag");

    // Assert
    for bad in bad_names {
        let params = build_package_name_constructor_params(PackageNameConstructorParamsOverrides {
            name: Some(bad.to_owned()),
        });
        assert_eq!(
            PackageName::try_new(params),
            Err(PackageHostDeclarationError::InvalidPackageName {
                byte_length: bad.len(),
            })
        );
    }
    assert_eq!(unscoped.as_str(), "lodash.merge");
    assert_eq!(unscoped.scope(), None);
    assert_eq!(unscoped.unscoped_name(), "lodash.merge");
    assert_eq!(unscoped.namespace(), PackageNamespaceIdentifier::Npm);
    assert_eq!(scoped.scope(), Some("org-1"));
    assert_eq!(scoped.unscoped_name(), "pkg_2");

    for bad in bad_versions {
        let params =
            build_package_version_constructor_params(PackageVersionConstructorParamsOverrides {
                version: Some(bad.to_owned()),
            });
        assert_eq!(
            PackageVersion::try_new(params),
            Err(PackageHostDeclarationError::InvalidPackageVersion {
                byte_length: bad.len(),
            })
        );
    }
    assert!(v_pre_num < v_pre_num_hi);
    assert!(v_pre_num_hi < v_pre_alpha);
    assert!(v_pre_alpha < v_stable);
    assert_eq!(v_pre_num.major(), 1);
    assert_eq!(v_pre_num.minor(), 2);
    assert_eq!(v_pre_num.patch(), 3);
    assert!(v_pre_num.is_prerelease());
    assert_eq!(
        v_pre_num.prerelease_identifiers(),
        &[SemverPreIdentifier::Numeric(2)]
    );
    assert_eq!(v_pre_num.build_metadata(), Some("build.1"));
    assert_eq!(v_pre_num.as_str(), "1.2.3-2+build.1");

    assert_eq!(
        PackageAliasKey::try_new(build_package_alias_key_constructor_params(
            PackageAliasKeyConstructorParamsOverrides {
                specifier: Some("@only-scope".to_owned()),
            },
        )),
        Err(PackageHostDeclarationError::InvalidPackageAliasSpecifier { byte_length: 11 })
    );
    assert_eq!(
        PackageAliasKey::try_new(build_package_alias_key_constructor_params(
            PackageAliasKeyConstructorParamsOverrides {
                specifier: Some("BadName@1.0.0".to_owned()),
            },
        )),
        Err(PackageHostDeclarationError::InvalidPackageName { byte_length: 7 })
    );
    assert_eq!(parsed_alias, validated_alias);
    assert_eq!(parsed_alias.opaque_key_string(), "@org-1/pkg_2@1.2.3");

    for bad in bad_tags {
        assert_eq!(
            DistTagName::try_new(build_dist_tag_name_constructor_params(
                DistTagNameConstructorParamsOverrides {
                    tag: Some(bad.to_owned()),
                },
            )),
            Err(PackageHostDeclarationError::InvalidDistTagName {
                byte_length: bad.len(),
            })
        );
    }
    assert_eq!(tag.as_str(), "next-1.0");
} // package_name_version_alias_key_and_dist_tag_enforce_grammar_and_ordering

/// Covers: PR-01, PR-02, PR-09, XA-01, XA-02, BRANCH-INTEGRITY-DIGEST-ALL-ZERO-REFUSED, BRANCH-INTEGRITY-DIGEST-INVALID-SRI, BRANCH-INTEGRITY-DIGEST-VALID-AND-SRI-ROUNDTRIP, BRANCH-CANONICAL-HOST-REFUSED-NON-PORTABLE-OR-MALFORMED, BRANCH-CANONICAL-HOST-VALID, BRANCH-CANONICAL-TARBALL-URL-MISMATCH-OR-MALFORMED, BRANCH-CANONICAL-TARBALL-URL-VALID-AND-INFALLIBLE, BRANCH-SIGNED-STATEMENT-REFUSED, BRANCH-SIGNED-STATEMENT-VALID, BRANCH-COMPETING-ROOTS-BOUNDS-REFUSED, BRANCH-COMPETING-ROOTS-VALID, BRANCH-LOOPBACK-ROUTE-REFUSED, BRANCH-LOOPBACK-ROUTE-VALID
/// Contract: integrity digests, canonical hosts/tarball URLs, signed statements, competing roots, and loopback routes enforce all refusal and canonical round-trip invariants.
/// Arrange: valid and invalid fixtures across all six value object families via their mock builders.
/// Act: invoke boundary constructors and projections across valid and failing inputs.
/// Assert: exact whole-error equality on every refusal and exact projections/round-trips on valid inputs.
#[test]
fn integrity_host_tarball_statement_roots_and_route_enforce_invariants() {
    // Arrange
    let zero_digest_params = build_package_integrity_digest_constructor_params(
        PackageIntegrityDigestConstructorParamsOverrides {
            digest_bytes: Some([0_u8; INTEGRITY_SHA512_BYTE_LENGTH]),
            ..PackageIntegrityDigestConstructorParamsOverrides::default()
        },
    );
    let valid_digest =
        build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides::default());
    let zero_sri = format!("sha512-{}AA==", "A".repeat(84));
    let host =
        build_canonical_registry_host(CanonicalRegistryHostConstructorParamsOverrides::default());
    let alias_key = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default());
    let mismatched_url = "https://registry.npmjs.org/@chaintorrent/example-pkg/-/wrong-1.0.0.tgz";
    let too_many_roots: BTreeSet<_> = (1_u8..=65_u8)
        .map(|b| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                bytes: Some([b; 64]),
            })
        })
        .collect();

    // Act
    let sri = valid_digest.to_sri_string();
    let derived_url =
        CanonicalTarballUrl::from_host_and_alias(build_canonical_tarball_url_from_alias_params(
            &host,
            &alias_key,
            CanonicalTarballUrlFromAliasParamsOverrides,
        ));
    let reparsed_url =
        CanonicalTarballUrl::try_new(build_canonical_tarball_url_constructor_params(
            CanonicalTarballUrlConstructorParamsOverrides {
                url: Some(derived_url.as_str().to_owned()),
            },
        ))
        .expect("canonical tarball URL round-trips");
    let stmt = SignedAliasStatement::try_new(build_signed_alias_statement_constructor_params(
        SignedAliasStatementConstructorParamsOverrides::default(),
    ))
    .expect("valid signed alias statement");
    let valid_roots = CompetingAssetRoots::try_new(build_competing_asset_roots_constructor_params(
        CompetingAssetRootsConstructorParamsOverrides::default(),
    ))
    .expect("valid competing roots");

    // Assert
    assert_eq!(
        PackageIntegrityDigest::try_new(zero_digest_params),
        Err(PackageHostDeclarationError::AllZeroIntegrityDigest)
    );
    assert_eq!(
        PackageIntegrityDigest::try_from_sri_str(&zero_sri),
        Err(PackageHostDeclarationError::AllZeroIntegrityDigest)
    );
    for bad_sri in ["", "sha256-aaaa", "sha512-notvalid!", "sha512-AAAA"] {
        assert_eq!(
            PackageIntegrityDigest::try_from_sri_str(bad_sri),
            Err(PackageHostDeclarationError::InvalidSriIntegrity {
                byte_length: bad_sri.len(),
            })
        );
    }
    assert_eq!(
        PackageIntegrityDigest::try_from_sri_str(&sri),
        Ok(valid_digest)
    );
    assert_eq!(
        valid_digest.algorithm(),
        IntegrityAlgorithmIdentifier::Sha512
    );
    assert_eq!(valid_digest.as_bytes().len(), INTEGRITY_SHA512_BYTE_LENGTH);

    for bad_host in [
        "http://registry.npmjs.org",
        "https://127.0.0.1",
        "https://registry.npmjs.org:443",
        "https://app.localhost",
        "https://pkg.local",
        "https://a",
        "https://-bad.example",
        "https://bad-.example",
        "https://registry.npmjs.org/path",
    ] {
        assert_eq!(
            CanonicalRegistryHost::try_new(build_canonical_registry_host_constructor_params(
                CanonicalRegistryHostConstructorParamsOverrides {
                    origin: Some(bad_host.to_owned()),
                },
            )),
            Err(PackageHostDeclarationError::InvalidCanonicalRegistryHost {
                byte_length: bad_host.len(),
            })
        );
    }
    assert_eq!(
        derived_url.as_str(),
        "https://registry.npmjs.org/@chaintorrent/example-pkg/-/example-pkg-1.0.0.tgz"
    );
    assert_eq!(reparsed_url, derived_url);
    assert_eq!(reparsed_url.canonical_host(), &host);
    assert_eq!(reparsed_url.alias_key(), &alias_key);
    assert_eq!(
        CanonicalTarballUrl::try_new(build_canonical_tarball_url_constructor_params(
            CanonicalTarballUrlConstructorParamsOverrides {
                url: Some(mismatched_url.to_owned()),
            },
        )),
        Err(PackageHostDeclarationError::InvalidCanonicalTarballUrl {
            byte_length: mismatched_url.len(),
        })
    );

    assert_eq!(
        SignedAliasStatement::try_new(build_signed_alias_statement_constructor_params(
            SignedAliasStatementConstructorParamsOverrides {
                source_key_id: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ..SignedAliasStatementConstructorParamsOverrides::default()
            },
        )),
        Err(PackageHostDeclarationError::AllZeroSourceKeyId)
    );
    assert_eq!(
        SignedAliasStatement::try_new(build_signed_alias_statement_constructor_params(
            SignedAliasStatementConstructorParamsOverrides {
                signature_bytes: Some(Vec::new()),
                ..SignedAliasStatementConstructorParamsOverrides::default()
            },
        )),
        Err(PackageHostDeclarationError::InvalidAliasSignatureLength {
            actual_bytes: 0,
            max_bytes: MAX_ALIAS_SIGNATURE_BYTES,
        })
    );
    assert_eq!(stmt.covered_integrity(), valid_digest);
    assert_eq!(stmt.signature_bytes().len(), 64);

    assert_eq!(
        CompetingAssetRoots::try_new(build_competing_asset_roots_constructor_params(
            CompetingAssetRootsConstructorParamsOverrides {
                roots: Some(BTreeSet::new()),
            },
        )),
        Err(PackageHostDeclarationError::EmptyCompetingRoots)
    );
    assert_eq!(
        CompetingAssetRoots::try_new(build_competing_asset_roots_constructor_params(
            CompetingAssetRootsConstructorParamsOverrides {
                roots: Some(too_many_roots),
            },
        )),
        Err(PackageHostDeclarationError::TooManyAliasCandidates {
            actual_count: 65,
            max_count: MAX_ALIAS_CANDIDATE_ENTRIES,
        })
    );
    assert_eq!(valid_roots.roots().len(), 2);

    assert_eq!(
        LoopbackRegistryRoute::try_from_request_target("/-/ping"),
        Ok(LoopbackRegistryRoute::ReadinessPing)
    );
    assert_eq!(
        LoopbackRegistryRoute::try_from_request_target("/@chaintorrent%2fexample-pkg"),
        Ok(LoopbackRegistryRoute::Packument {
            package_name: build_package_name(PackageNameConstructorParamsOverrides::default()),
        })
    );
    assert_eq!(
        LoopbackRegistryRoute::try_from_request_target(
            "/@chaintorrent/example-pkg/-/example-pkg-1.0.0.tgz"
        ),
        Ok(LoopbackRegistryRoute::Tarball { alias_key })
    );
    for bad_route in [
        "/-/admin",
        "no-leading-slash",
        "/@chaintorrent%2fexample-pkg?foo=bar",
        "/@chaintorrent/example-pkg/-/other-1.0.0.tgz",
        "/lodash%2fextra",
        "/../secret",
    ] {
        assert_eq!(
            LoopbackRegistryRoute::try_from_request_target(bad_route),
            Err(PackageHostDeclarationError::InvalidLoopbackRegistryRoute {
                byte_length: bad_route.len(),
            })
        );
    }
} // integrity_host_tarball_statement_roots_and_route_enforce_invariants
