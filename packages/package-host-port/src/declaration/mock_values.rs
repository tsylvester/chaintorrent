//! `test-support` builders for validated value objects in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use super::interface::{
    CanonicalRegistryHost, CanonicalRegistryHostConstructorParams, CanonicalTarballUrl,
    CanonicalTarballUrlConstructorParams, CanonicalTarballUrlFromAliasParams, CompetingAssetRoots,
    CompetingAssetRootsConstructorParams, DistTagName, DistTagNameConstructorParams,
    INTEGRITY_SHA512_BYTE_LENGTH, IntegrityAlgorithmIdentifier, PackageAliasKey,
    PackageAliasKeyConstructorParams, PackageIntegrityDigest,
    PackageIntegrityDigestConstructorParams, PackageName, PackageNameConstructorParams,
    PackageNamespaceIdentifier, PackageVersion, PackageVersionConstructorParams,
    PreParseRequestCeiling, PreParseRequestCeilingConstructorParams, SignedAliasStatement,
    SignedAliasStatementConstructorParams, ValidatedPackageAliasKeyParams,
};

const DEFAULT_PRE_PARSE_CEILING_BYTES: u32 = 4_096;
const DEFAULT_PACKAGE_NAME: &str = "@chaintorrent/example-pkg";
const DEFAULT_PACKAGE_VERSION: &str = "1.0.0";
const DEFAULT_DIST_TAG: &str = "latest";
const DEFAULT_INTEGRITY_BYTE: u8 = 0x5A;
const DEFAULT_SOURCE_KEY_BYTE: u8 = 0x3C;
const DEFAULT_SIGNATURE_BYTE: u8 = 0x7E;
const DEFAULT_REGISTRY_ORIGIN: &str = "https://registry.npmjs.org";

/// Optional field overrides for [`build_pre_parse_request_ceiling_constructor_params`] and [`build_pre_parse_request_ceiling`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PreParseRequestCeilingConstructorParamsOverrides {
    /// Optional replacement `max_bytes` ceiling.
    pub max_bytes: Option<u32>,
}

/// Builds valid [`PreParseRequestCeilingConstructorParams`].
#[must_use]
pub fn build_pre_parse_request_ceiling_constructor_params(
    overrides: PreParseRequestCeilingConstructorParamsOverrides,
) -> PreParseRequestCeilingConstructorParams {
    PreParseRequestCeilingConstructorParams {
        max_bytes: overrides
            .max_bytes
            .unwrap_or(DEFAULT_PRE_PARSE_CEILING_BYTES),
    }
}

/// Builds a valid [`PreParseRequestCeiling`] via [`PreParseRequestCeiling::try_new`].
#[must_use]
pub fn build_pre_parse_request_ceiling(
    overrides: PreParseRequestCeilingConstructorParamsOverrides,
) -> PreParseRequestCeiling {
    PreParseRequestCeiling::try_new(build_pre_parse_request_ceiling_constructor_params(
        overrides,
    ))
    .expect("built PreParseRequestCeilingConstructorParams satisfy ceiling invariants")
}

/// Optional field overrides for [`build_package_name_constructor_params`] and [`build_package_name`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackageNameConstructorParamsOverrides {
    /// Optional replacement npm package name string.
    pub name: Option<String>,
}

/// Builds valid [`PackageNameConstructorParams`].
#[must_use]
pub fn build_package_name_constructor_params(
    overrides: PackageNameConstructorParamsOverrides,
) -> PackageNameConstructorParams {
    PackageNameConstructorParams {
        name: overrides
            .name
            .unwrap_or_else(|| DEFAULT_PACKAGE_NAME.to_owned()),
    }
}

/// Builds a valid [`PackageName`] via [`PackageName::try_new`].
#[must_use]
pub fn build_package_name(overrides: PackageNameConstructorParamsOverrides) -> PackageName {
    PackageName::try_new(build_package_name_constructor_params(overrides))
        .expect("built PackageNameConstructorParams satisfy PackageName invariants")
}

/// Optional field overrides for [`build_package_version_constructor_params`] and [`build_package_version`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackageVersionConstructorParamsOverrides {
    /// Optional replacement SemVer 2.0.0 string.
    pub version: Option<String>,
}

/// Builds valid [`PackageVersionConstructorParams`].
#[must_use]
pub fn build_package_version_constructor_params(
    overrides: PackageVersionConstructorParamsOverrides,
) -> PackageVersionConstructorParams {
    PackageVersionConstructorParams {
        version: overrides
            .version
            .unwrap_or_else(|| DEFAULT_PACKAGE_VERSION.to_owned()),
    }
}

/// Builds a valid [`PackageVersion`] via [`PackageVersion::try_new`].
#[must_use]
pub fn build_package_version(
    overrides: PackageVersionConstructorParamsOverrides,
) -> PackageVersion {
    PackageVersion::try_new(build_package_version_constructor_params(overrides))
        .expect("built PackageVersionConstructorParams satisfy PackageVersion invariants")
}

/// Optional field overrides for [`build_package_alias_key_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackageAliasKeyConstructorParamsOverrides {
    /// Optional replacement `<package>@<version>` specifier.
    pub specifier: Option<String>,
}

/// Builds valid [`PackageAliasKeyConstructorParams`].
#[must_use]
pub fn build_package_alias_key_constructor_params(
    overrides: PackageAliasKeyConstructorParamsOverrides,
) -> PackageAliasKeyConstructorParams {
    PackageAliasKeyConstructorParams {
        specifier: overrides
            .specifier
            .unwrap_or_else(|| format!("{DEFAULT_PACKAGE_NAME}@{DEFAULT_PACKAGE_VERSION}")),
    }
}

/// Optional field overrides for [`build_validated_package_alias_key_params`] and [`build_package_alias_key`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidatedPackageAliasKeyParamsOverrides {
    /// Optional replacement namespace.
    pub namespace: Option<PackageNamespaceIdentifier>,
    /// Optional replacement package name.
    pub package_name: Option<PackageName>,
    /// Optional replacement package version.
    pub version: Option<PackageVersion>,
}

/// Builds valid [`ValidatedPackageAliasKeyParams`].
#[must_use]
pub fn build_validated_package_alias_key_params(
    overrides: ValidatedPackageAliasKeyParamsOverrides,
) -> ValidatedPackageAliasKeyParams {
    ValidatedPackageAliasKeyParams {
        namespace: overrides
            .namespace
            .unwrap_or(PackageNamespaceIdentifier::Npm),
        package_name: overrides.package_name.unwrap_or_else(|| {
            build_package_name(PackageNameConstructorParamsOverrides::default())
        }),
        version: overrides.version.unwrap_or_else(|| {
            build_package_version(PackageVersionConstructorParamsOverrides::default())
        }),
    }
}

/// Builds a valid [`PackageAliasKey`] via [`PackageAliasKey::from_validated`].
#[must_use]
pub fn build_package_alias_key(
    overrides: ValidatedPackageAliasKeyParamsOverrides,
) -> PackageAliasKey {
    PackageAliasKey::from_validated(build_validated_package_alias_key_params(overrides))
}

/// Optional field overrides for [`build_dist_tag_name_constructor_params`] and [`build_dist_tag_name`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DistTagNameConstructorParamsOverrides {
    /// Optional replacement dist-tag string.
    pub tag: Option<String>,
}

/// Builds valid [`DistTagNameConstructorParams`].
#[must_use]
pub fn build_dist_tag_name_constructor_params(
    overrides: DistTagNameConstructorParamsOverrides,
) -> DistTagNameConstructorParams {
    DistTagNameConstructorParams {
        tag: overrides.tag.unwrap_or_else(|| DEFAULT_DIST_TAG.to_owned()),
    }
}

/// Builds a valid [`DistTagName`] via [`DistTagName::try_new`].
#[must_use]
pub fn build_dist_tag_name(overrides: DistTagNameConstructorParamsOverrides) -> DistTagName {
    DistTagName::try_new(build_dist_tag_name_constructor_params(overrides))
        .expect("built DistTagNameConstructorParams satisfy DistTagName invariants")
}

/// Optional field overrides for [`build_package_integrity_digest_constructor_params`] and [`build_package_integrity_digest`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackageIntegrityDigestConstructorParamsOverrides {
    /// Optional replacement SRI algorithm identifier.
    pub algorithm: Option<IntegrityAlgorithmIdentifier>,
    /// Optional replacement `64`-byte digest buffer.
    pub digest_bytes: Option<[u8; INTEGRITY_SHA512_BYTE_LENGTH]>,
}

/// Builds valid [`PackageIntegrityDigestConstructorParams`].
#[must_use]
pub fn build_package_integrity_digest_constructor_params(
    overrides: PackageIntegrityDigestConstructorParamsOverrides,
) -> PackageIntegrityDigestConstructorParams {
    PackageIntegrityDigestConstructorParams {
        algorithm: overrides
            .algorithm
            .unwrap_or(IntegrityAlgorithmIdentifier::Sha512),
        digest_bytes: overrides
            .digest_bytes
            .unwrap_or([DEFAULT_INTEGRITY_BYTE; INTEGRITY_SHA512_BYTE_LENGTH]),
    }
}

/// Builds a valid [`PackageIntegrityDigest`] via [`PackageIntegrityDigest::try_new`].
#[must_use]
pub fn build_package_integrity_digest(
    overrides: PackageIntegrityDigestConstructorParamsOverrides,
) -> PackageIntegrityDigest {
    PackageIntegrityDigest::try_new(build_package_integrity_digest_constructor_params(overrides))
        .expect("built PackageIntegrityDigestConstructorParams satisfy digest invariants")
}

/// Optional field overrides for [`build_canonical_registry_host_constructor_params`] and [`build_canonical_registry_host`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CanonicalRegistryHostConstructorParamsOverrides {
    /// Optional replacement canonical HTTPS origin string.
    pub origin: Option<String>,
}

/// Builds valid [`CanonicalRegistryHostConstructorParams`].
#[must_use]
pub fn build_canonical_registry_host_constructor_params(
    overrides: CanonicalRegistryHostConstructorParamsOverrides,
) -> CanonicalRegistryHostConstructorParams {
    CanonicalRegistryHostConstructorParams {
        origin: overrides
            .origin
            .unwrap_or_else(|| DEFAULT_REGISTRY_ORIGIN.to_owned()),
    }
}

/// Builds a valid [`CanonicalRegistryHost`] via [`CanonicalRegistryHost::try_new`].
#[must_use]
pub fn build_canonical_registry_host(
    overrides: CanonicalRegistryHostConstructorParamsOverrides,
) -> CanonicalRegistryHost {
    CanonicalRegistryHost::try_new(build_canonical_registry_host_constructor_params(overrides))
        .expect("built CanonicalRegistryHostConstructorParams satisfy host invariants")
}

/// Optional field overrides for [`build_canonical_tarball_url_from_alias_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CanonicalTarballUrlFromAliasParamsOverrides;

/// Builds [`CanonicalTarballUrlFromAliasParams`] taking the handed `canonical_host` and `alias_key` borrows ahead of overrides.
#[must_use]
pub fn build_canonical_tarball_url_from_alias_params<'a>(
    canonical_host: &'a CanonicalRegistryHost,
    alias_key: &'a PackageAliasKey,
    _overrides: CanonicalTarballUrlFromAliasParamsOverrides,
) -> CanonicalTarballUrlFromAliasParams<'a> {
    CanonicalTarballUrlFromAliasParams {
        canonical_host,
        alias_key,
    }
}

/// Optional field overrides for [`build_canonical_tarball_url_constructor_params`] and [`build_canonical_tarball_url`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CanonicalTarballUrlConstructorParamsOverrides {
    /// Optional replacement canonical tarball URL string.
    pub url: Option<String>,
}

/// Builds valid [`CanonicalTarballUrlConstructorParams`].
#[must_use]
pub fn build_canonical_tarball_url_constructor_params(
    overrides: CanonicalTarballUrlConstructorParamsOverrides,
) -> CanonicalTarballUrlConstructorParams {
    let url = overrides.url.unwrap_or_else(|| {
        let host = build_canonical_registry_host(
            CanonicalRegistryHostConstructorParamsOverrides::default(),
        );
        let alias_key = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default());
        CanonicalTarballUrl::from_host_and_alias(CanonicalTarballUrlFromAliasParams {
            canonical_host: &host,
            alias_key: &alias_key,
        })
        .as_str()
        .to_owned()
    });
    CanonicalTarballUrlConstructorParams { url }
}

/// Builds a valid [`CanonicalTarballUrl`] via [`CanonicalTarballUrl::try_new`].
#[must_use]
pub fn build_canonical_tarball_url(
    overrides: CanonicalTarballUrlConstructorParamsOverrides,
) -> CanonicalTarballUrl {
    CanonicalTarballUrl::try_new(build_canonical_tarball_url_constructor_params(overrides))
        .expect("built CanonicalTarballUrlConstructorParams satisfy tarball URL invariants")
}

/// Optional field overrides for [`build_signed_alias_statement_constructor_params`] and [`build_signed_alias_statement`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignedAliasStatementConstructorParamsOverrides {
    /// Optional replacement `64`-byte `SourceKey` identifier.
    pub source_key_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement covered alias key.
    pub covered_alias: Option<PackageAliasKey>,
    /// Optional replacement covered SRI digest.
    pub covered_integrity: Option<PackageIntegrityDigest>,
    /// Optional replacement signature bytes.
    pub signature_bytes: Option<Vec<u8>>,
}

/// Builds valid [`SignedAliasStatementConstructorParams`].
#[must_use]
pub fn build_signed_alias_statement_constructor_params(
    overrides: SignedAliasStatementConstructorParamsOverrides,
) -> SignedAliasStatementConstructorParams {
    SignedAliasStatementConstructorParams {
        source_key_id: overrides
            .source_key_id
            .unwrap_or([DEFAULT_SOURCE_KEY_BYTE; BYTES64_IDENTIFIER_BYTES]),
        covered_alias: overrides.covered_alias.unwrap_or_else(|| {
            build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default())
        }),
        covered_integrity: overrides.covered_integrity.unwrap_or_else(|| {
            build_package_integrity_digest(
                PackageIntegrityDigestConstructorParamsOverrides::default(),
            )
        }),
        signature_bytes: overrides
            .signature_bytes
            .unwrap_or_else(|| vec![DEFAULT_SIGNATURE_BYTE; 64]),
    }
}

/// Builds a valid [`SignedAliasStatement`] via [`SignedAliasStatement::try_new`].
#[must_use]
pub fn build_signed_alias_statement(
    overrides: SignedAliasStatementConstructorParamsOverrides,
) -> SignedAliasStatement {
    SignedAliasStatement::try_new(build_signed_alias_statement_constructor_params(overrides))
        .expect("built SignedAliasStatementConstructorParams satisfy statement invariants")
}

/// Optional field overrides for [`build_competing_asset_roots_constructor_params`] and [`build_competing_asset_roots`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CompetingAssetRootsConstructorParamsOverrides {
    /// Optional replacement non-empty set of competing roots.
    pub roots: Option<BTreeSet<CtMerkle512Root>>,
}

/// Builds valid [`CompetingAssetRootsConstructorParams`].
#[must_use]
pub fn build_competing_asset_roots_constructor_params(
    overrides: CompetingAssetRootsConstructorParamsOverrides,
) -> CompetingAssetRootsConstructorParams {
    let roots = overrides.roots.unwrap_or_else(|| {
        let mut set = BTreeSet::new();
        set.insert(build_ct_merkle_512_root(
            CtMerkle512RootConstructorParamsOverrides {
                bytes: Some([0x11_u8; 64]),
            },
        ));
        set.insert(build_ct_merkle_512_root(
            CtMerkle512RootConstructorParamsOverrides {
                bytes: Some([0x22_u8; 64]),
            },
        ));
        set
    });
    CompetingAssetRootsConstructorParams { roots }
}

/// Builds a valid [`CompetingAssetRoots`] via [`CompetingAssetRoots::try_new`].
#[must_use]
pub fn build_competing_asset_roots(
    overrides: CompetingAssetRootsConstructorParamsOverrides,
) -> CompetingAssetRoots {
    CompetingAssetRoots::try_new(build_competing_asset_roots_constructor_params(overrides))
        .expect("built CompetingAssetRootsConstructorParams satisfy competing-root invariants")
}
