//! `test-support` builders for validated value objects in [`super`].

#![allow(clippy::expect_used)]

use package_host_port::declaration::{
    PackageAliasKey, PackageIntegrityDigest, PackageIntegrityDigestConstructorParamsOverrides,
    ValidatedPackageAliasKeyParamsOverrides, build_package_alias_key,
    build_package_integrity_digest,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{
    ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES,
    SignatureSchemeId,
};

use super::interface::{
    AdmitTarballBytesParams, AttestationStatementConstructorParams,
    AttestationStatementFromPartsParams, AttestationStatementPreimage, IngestCallBudget,
    IngestCallBudgetConstructorParams, IngestIdentifier, PublishedSourceKey,
    PublishedSourceKeyConstructorParams, UpstreamTarballSizeCeiling,
    UpstreamTarballSizeCeilingConstructorParams,
};

pub(super) const DEFAULT_TARBALL_CEILING_BYTES: u32 = 65_536;
pub(super) const DEFAULT_DEADLINE_MILLIS: u64 = 15_000;
pub(super) const DEFAULT_MAX_ATTEMPTS: u8 = 3;
pub(super) const DEFAULT_BASE_BACKOFF_MILLIS: u64 = 250;
pub(super) const DEFAULT_SOURCE_KEY_ID_BYTE: u8 = 0x3C;
pub(super) const DEFAULT_ACTIVE_FROM_UNIX_MILLIS: u64 = 1_700_000_000_000;
pub(super) const DEFAULT_OBSERVED_AT_UNIX_MILLIS: u64 = 1_700_000_100_000;

pub(super) fn default_sec1_public_key_for_scheme(scheme_id: SignatureSchemeId) -> Vec<u8> {
    match scheme_id {
        SignatureSchemeId::EcdsaP384 => {
            let mut pk = vec![0x44_u8; ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES];
            pk[0] = 0x02_u8;
            pk
        }
        SignatureSchemeId::EcdsaP256
        | SignatureSchemeId::MlDsa87
        | SignatureSchemeId::MlDsa65
        | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
        | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
        | SignatureSchemeId::Ed25519
        | SignatureSchemeId::Secp256k1 => {
            let mut pk = vec![0x22_u8; ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES];
            pk[0] = 0x02_u8;
            pk
        }
    }
}

/// Optional field overrides for [`build_upstream_tarball_size_ceiling_constructor_params`] and [`build_upstream_tarball_size_ceiling`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UpstreamTarballSizeCeilingConstructorParamsOverrides {
    /// Optional replacement `max_bytes` ceiling.
    pub max_bytes: Option<u32>,
}

/// Builds valid [`UpstreamTarballSizeCeilingConstructorParams`].
#[must_use]
pub fn build_upstream_tarball_size_ceiling_constructor_params(
    overrides: UpstreamTarballSizeCeilingConstructorParamsOverrides,
) -> UpstreamTarballSizeCeilingConstructorParams {
    UpstreamTarballSizeCeilingConstructorParams {
        max_bytes: overrides.max_bytes.unwrap_or(DEFAULT_TARBALL_CEILING_BYTES),
    }
}

/// Builds a valid [`UpstreamTarballSizeCeiling`] via [`UpstreamTarballSizeCeiling::try_new`].
#[must_use]
pub fn build_upstream_tarball_size_ceiling(
    overrides: UpstreamTarballSizeCeilingConstructorParamsOverrides,
) -> UpstreamTarballSizeCeiling {
    UpstreamTarballSizeCeiling::try_new(build_upstream_tarball_size_ceiling_constructor_params(
        overrides,
    ))
    .expect("built UpstreamTarballSizeCeilingConstructorParams satisfy ceiling invariants")
}

/// Optional field overrides for [`build_admit_tarball_bytes_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdmitTarballBytesParamsOverrides {
    /// Optional replacement HTTP `Content-Length` header value.
    pub declared_content_length: Option<Option<u64>>,
}

/// Builds [`AdmitTarballBytesParams`] taking the handed `raw_bytes` borrow ahead of overrides.
#[must_use]
pub fn build_admit_tarball_bytes_params<'a>(
    raw_bytes: &'a [u8],
    overrides: AdmitTarballBytesParamsOverrides,
) -> AdmitTarballBytesParams<'a> {
    AdmitTarballBytesParams {
        raw_bytes,
        declared_content_length: overrides
            .declared_content_length
            .unwrap_or_else(|| u64::try_from(raw_bytes.len()).ok()),
    }
}

/// Optional field overrides for [`build_ingest_call_budget_constructor_params`] and [`build_ingest_call_budget`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IngestCallBudgetConstructorParamsOverrides {
    /// Optional replacement process-boundary deadline in milliseconds.
    pub deadline_millis: Option<u64>,
    /// Optional replacement maximum attempt count.
    pub max_attempts: Option<u8>,
    /// Optional replacement retry base backoff in milliseconds.
    pub base_backoff_millis: Option<u64>,
}

/// Builds valid [`IngestCallBudgetConstructorParams`].
#[must_use]
pub fn build_ingest_call_budget_constructor_params(
    overrides: IngestCallBudgetConstructorParamsOverrides,
) -> IngestCallBudgetConstructorParams {
    IngestCallBudgetConstructorParams {
        deadline_millis: overrides.deadline_millis.unwrap_or(DEFAULT_DEADLINE_MILLIS),
        max_attempts: overrides.max_attempts.unwrap_or(DEFAULT_MAX_ATTEMPTS),
        base_backoff_millis: overrides
            .base_backoff_millis
            .unwrap_or(DEFAULT_BASE_BACKOFF_MILLIS),
    }
}

/// Builds a valid [`IngestCallBudget`] via [`IngestCallBudget::try_new`].
#[must_use]
pub fn build_ingest_call_budget(
    overrides: IngestCallBudgetConstructorParamsOverrides,
) -> IngestCallBudget {
    IngestCallBudget::try_new(build_ingest_call_budget_constructor_params(overrides))
        .expect("built IngestCallBudgetConstructorParams satisfy call-budget invariants")
}

/// Optional field overrides for [`build_published_source_key_constructor_params`] and [`build_published_source_key`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublishedSourceKeyConstructorParamsOverrides {
    /// Optional replacement upstream ingest source identifier.
    pub source_id: Option<IngestIdentifier>,
    /// Optional replacement external signature scheme (`EcdsaP256` by default).
    pub scheme_id: Option<SignatureSchemeId>,
    /// Optional replacement `64`-byte `SourceKey` identifier.
    pub key_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `SEC1` public-key byte vector.
    pub public_key_bytes: Option<Vec<u8>>,
    /// Optional replacement activation timestamp in Unix milliseconds.
    pub active_from_unix_millis: Option<u64>,
    /// Optional replacement revocation timestamp in Unix milliseconds.
    pub revoked_at_unix_millis: Option<Option<u64>>,
}

/// Builds valid [`PublishedSourceKeyConstructorParams`].
#[must_use]
pub fn build_published_source_key_constructor_params(
    overrides: PublishedSourceKeyConstructorParamsOverrides,
) -> PublishedSourceKeyConstructorParams {
    let scheme_id = overrides.scheme_id.unwrap_or(SignatureSchemeId::EcdsaP256);
    PublishedSourceKeyConstructorParams {
        source_id: overrides.source_id.unwrap_or(IngestIdentifier::Npm),
        scheme_id,
        key_id: overrides
            .key_id
            .unwrap_or([DEFAULT_SOURCE_KEY_ID_BYTE; BYTES64_IDENTIFIER_BYTES]),
        public_key_bytes: overrides
            .public_key_bytes
            .unwrap_or_else(|| default_sec1_public_key_for_scheme(scheme_id)),
        active_from_unix_millis: overrides
            .active_from_unix_millis
            .unwrap_or(DEFAULT_ACTIVE_FROM_UNIX_MILLIS),
        revoked_at_unix_millis: overrides.revoked_at_unix_millis.unwrap_or(None),
    }
}

/// Builds a valid [`PublishedSourceKey`] via [`PublishedSourceKey::try_new`].
#[must_use]
pub fn build_published_source_key(
    overrides: PublishedSourceKeyConstructorParamsOverrides,
) -> PublishedSourceKey {
    PublishedSourceKey::try_new(build_published_source_key_constructor_params(overrides))
        .expect("built PublishedSourceKeyConstructorParams satisfy SourceKey invariants")
}

/// Optional field overrides for [`build_attestation_statement_from_parts_params`] and [`build_attestation_statement_preimage`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AttestationStatementFromPartsParamsOverrides {
    /// Optional replacement target alias key.
    pub alias_key: Option<PackageAliasKey>,
    /// Optional replacement W3C SRI `sha512` tarball integrity digest.
    pub covered_integrity: Option<PackageIntegrityDigest>,
}

/// Builds valid [`AttestationStatementFromPartsParams`].
#[must_use]
pub fn build_attestation_statement_from_parts_params(
    overrides: AttestationStatementFromPartsParamsOverrides,
) -> AttestationStatementFromPartsParams {
    AttestationStatementFromPartsParams {
        alias_key: overrides.alias_key.unwrap_or_else(|| {
            build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default())
        }),
        covered_integrity: overrides.covered_integrity.unwrap_or_else(|| {
            build_package_integrity_digest(
                PackageIntegrityDigestConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Builds a valid [`AttestationStatementPreimage`] via [`AttestationStatementPreimage::from_alias_and_integrity`].
#[must_use]
pub fn build_attestation_statement_preimage(
    overrides: AttestationStatementFromPartsParamsOverrides,
) -> AttestationStatementPreimage {
    AttestationStatementPreimage::from_alias_and_integrity(
        build_attestation_statement_from_parts_params(overrides),
    )
}

/// Optional field overrides for [`build_attestation_statement_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AttestationStatementConstructorParamsOverrides {
    /// Optional replacement canonical `"<package>@<version>:sha512-<b64>"` statement string.
    pub statement: Option<String>,
}

/// Builds valid [`AttestationStatementConstructorParams`].
#[must_use]
pub fn build_attestation_statement_constructor_params(
    overrides: AttestationStatementConstructorParamsOverrides,
) -> AttestationStatementConstructorParams {
    AttestationStatementConstructorParams {
        statement: overrides.statement.unwrap_or_else(|| {
            build_attestation_statement_preimage(
                AttestationStatementFromPartsParamsOverrides::default(),
            )
            .as_str()
            .to_owned()
        }),
    }
}
