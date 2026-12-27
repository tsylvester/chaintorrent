//! Local `Resolutions` `V1` storage index entry codec storing zero `package.json` metadata (`PR-02`, `PR-09`, `XA-01`).

use std::collections::{BTreeMap, BTreeSet};

use package_host_port::declaration::{
    AliasStatementRecord, DistTagName, DistTagNameConstructorParams, INTEGRITY_SHA512_BYTE_LENGTH,
    IntegrityAlgorithmIdentifier, MAX_PACKUMENT_DIST_TAGS, PackageAliasKey,
    PackageAliasKeyConstructorParams, PackageHostDeclarationError, PackageIntegrityDigest,
    PackageIntegrityDigestConstructorParams, PackageNamespaceIdentifier, SignedAliasStatement,
    SignedAliasStatementConstructorParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, DeploymentIdView,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH,
};
use storage_port::declaration::MAX_TABLE_RECORD_VALUE_BYTES;

use crate::error::{LocalNpmPackageHostErrorParams, NpmPackageHostError, NpmPackageHostLocalCause};

use super::interface::{NpmResolutionIndexEntry, RESOLUTION_INDEX_RECORD_VERSION_V1};

const STATEMENT_TAG_ABSENT: u8 = 0_u8;
const STATEMENT_TAG_SIGNED: u8 = 1_u8;

fn port_decl_error(err: PackageHostDeclarationError) -> NpmPackageHostError {
    NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
        cause: NpmPackageHostLocalCause::PortDeclaration(err),
        misrouted_single_use_inputs: BTreeMap::new(),
    })
}

fn push_u16_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) -> Result<(), NpmPackageHostError> {
    let len_u16 = u16::try_from(bytes.len())
        .map_err(|_| port_decl_error(PackageHostDeclarationError::MalformedCanonicalFrame))?;
    buf.extend_from_slice(&len_u16.to_be_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

fn read_byte(slice: &[u8], cursor: &mut usize) -> Result<u8, NpmPackageHostError> {
    let byte = slice
        .get(*cursor)
        .copied()
        .ok_or_else(|| port_decl_error(PackageHostDeclarationError::MalformedCanonicalFrame))?;
    *cursor = cursor
        .checked_add(1)
        .ok_or_else(|| port_decl_error(PackageHostDeclarationError::MalformedCanonicalFrame))?;
    Ok(byte)
}

fn read_u16(slice: &[u8], cursor: &mut usize) -> Result<u16, NpmPackageHostError> {
    let end = cursor
        .checked_add(2)
        .ok_or_else(|| port_decl_error(PackageHostDeclarationError::MalformedCanonicalFrame))?;
    let bytes = slice
        .get(*cursor..end)
        .ok_or_else(|| port_decl_error(PackageHostDeclarationError::MalformedCanonicalFrame))?;
    let arr: [u8; 2] = bytes
        .try_into()
        .map_err(|_| port_decl_error(PackageHostDeclarationError::MalformedCanonicalFrame))?;
    *cursor = end;
    Ok(u16::from_be_bytes(arr))
}

fn read_exact_slice<'a>(
    slice: &'a [u8],
    cursor: &mut usize,
    len: usize,
) -> Result<&'a [u8], NpmPackageHostError> {
    let end = cursor
        .checked_add(len)
        .ok_or_else(|| port_decl_error(PackageHostDeclarationError::MalformedCanonicalFrame))?;
    let out = slice
        .get(*cursor..end)
        .ok_or_else(|| port_decl_error(PackageHostDeclarationError::MalformedCanonicalFrame))?;
    *cursor = end;
    Ok(out)
}

fn read_fixed_64(slice: &[u8], cursor: &mut usize) -> Result<[u8; 64], NpmPackageHostError> {
    let raw = read_exact_slice(slice, cursor, 64)?;
    raw.try_into()
        .map_err(|_| port_decl_error(PackageHostDeclarationError::MalformedCanonicalFrame))
}

/// Encodes an [`NpmResolutionIndexEntry`] into a deterministic `V1`-framed byte vector within `MAX_TABLE_RECORD_VALUE_BYTES` (`4_096`), carrying zero `package.json` metadata (`PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, PR-02, PR-09, BRANCH-RESOLUTION-INDEX-CODEC-VALID-AND-MALFORMED
/// // Contract: encode_resolution_index_entry and decode_resolution_index_entry round-trip a canonical Resolutions V1 index entry within MAX_TABLE_RECORD_VALUE_BYTES.
/// // Arrange: an NpmResolutionIndexEntry carrying alias_key, asset_root, deployment_id, integrity, RecordedAbsence, and one dist-tag.
/// // Act: encode via encode_resolution_index_entry and decode via decode_resolution_index_entry.
/// // Assert: encoded bytes start with RESOLUTION_INDEX_RECORD_VERSION_V1, fit within MAX_TABLE_RECORD_VALUE_BYTES, and decode identically.
/// use std::collections::BTreeSet;
///
/// use adapter_package_host_npm::adapter::{
///     NpmResolutionIndexEntry, RESOLUTION_INDEX_RECORD_VERSION_V1, decode_resolution_index_entry,
///     encode_resolution_index_entry,
/// };
/// use package_host_port::declaration::{
///     AliasStatementRecord, DistTagName, DistTagNameConstructorParams, INTEGRITY_SHA512_BYTE_LENGTH,
///     IntegrityAlgorithmIdentifier, PackageAliasKey, PackageAliasKeyConstructorParams,
///     PackageIntegrityDigest, PackageIntegrityDigestConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView,
/// };
/// use protocol_products::merkle_commitment::{
///     CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH,
/// };
/// use storage_port::declaration::MAX_TABLE_RECORD_VALUE_BYTES;
///
/// // Arrange
/// let entry = NpmResolutionIndexEntry {
///     alias_key: PackageAliasKey::try_new(PackageAliasKeyConstructorParams {
///         specifier: "example-pkg@1.0.0".to_owned(),
///     })?,
///     asset_root: CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
///         bytes: [0x2A_u8; MERKLE_ROOT_BYTE_LENGTH],
///     })?,
///     deployment_id: DeploymentId::try_new(DeploymentIdConstructorParams {
///         form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///         view: DeploymentIdView {
///             bytes: [0x3B_u8; BYTES64_IDENTIFIER_BYTES],
///         },
///     })?,
///     integrity: PackageIntegrityDigest::try_new(PackageIntegrityDigestConstructorParams {
///         algorithm: IntegrityAlgorithmIdentifier::Sha512,
///         digest_bytes: [0x4C_u8; INTEGRITY_SHA512_BYTE_LENGTH],
///     })?,
///     statement: AliasStatementRecord::RecordedAbsence,
///     dist_tags: BTreeSet::from([DistTagName::try_new(DistTagNameConstructorParams {
///         tag: "latest".to_owned(),
///     })?]),
/// };
///
/// // Act
/// let encoded = encode_resolution_index_entry(&entry)?;
/// let decoded = decode_resolution_index_entry(&encoded)?;
///
/// // Assert
/// assert_eq!(encoded[0], RESOLUTION_INDEX_RECORD_VERSION_V1);
/// assert!(encoded.len() <= MAX_TABLE_RECORD_VALUE_BYTES);
/// assert_eq!(decoded, entry);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn encode_resolution_index_entry(
    entry: &NpmResolutionIndexEntry,
) -> Result<Vec<u8>, NpmPackageHostError> {
    if entry.dist_tags.len() > MAX_PACKUMENT_DIST_TAGS {
        return Err(port_decl_error(
            PackageHostDeclarationError::TooManyPackumentDistTags {
                actual_count: entry.dist_tags.len(),
                max_count: MAX_PACKUMENT_DIST_TAGS,
            },
        ));
    }
    let deployment_view = entry
        .deployment_id
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        })
        .map_err(|err| port_decl_error(PackageHostDeclarationError::DeploymentIdentity(err)))?;

    let mut out = Vec::new();
    out.push(RESOLUTION_INDEX_RECORD_VERSION_V1);
    out.push(entry.alias_key.namespace().wire_code());
    let alias_spec = entry.alias_key.opaque_key_string();
    push_u16_prefixed(&mut out, alias_spec.as_bytes())?;
    out.extend_from_slice(entry.asset_root.as_bytes());
    out.extend_from_slice(&deployment_view.bytes);
    out.push(entry.integrity.algorithm().wire_code());
    out.extend_from_slice(entry.integrity.as_bytes());

    match &entry.statement {
        AliasStatementRecord::RecordedAbsence => {
            out.push(STATEMENT_TAG_ABSENT);
        }
        AliasStatementRecord::SignedStatement(signed) => {
            if signed.covered_alias() != &entry.alias_key {
                return Err(port_decl_error(
                    PackageHostDeclarationError::AliasStatementKeyMismatch {
                        expected_alias: entry.alias_key.clone(),
                        covered_alias: signed.covered_alias().clone(),
                    },
                ));
            }
            if signed.covered_integrity() != entry.integrity {
                return Err(port_decl_error(
                    PackageHostDeclarationError::AliasStatementIntegrityMismatch,
                ));
            }
            out.push(STATEMENT_TAG_SIGNED);
            out.extend_from_slice(signed.source_key_id());
            push_u16_prefixed(&mut out, signed.signature_bytes())?;
        }
    }

    let tag_count = u16::try_from(entry.dist_tags.len())
        .map_err(|_| port_decl_error(PackageHostDeclarationError::MalformedCanonicalFrame))?;
    out.extend_from_slice(&tag_count.to_be_bytes());
    for tag in &entry.dist_tags {
        push_u16_prefixed(&mut out, tag.as_str().as_bytes())?;
    }

    if out.len() > MAX_TABLE_RECORD_VALUE_BYTES {
        return Err(port_decl_error(
            PackageHostDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: out.len(),
                max_bytes: MAX_TABLE_RECORD_VALUE_BYTES,
            },
        ));
    }
    Ok(out)
}

/// Decodes and validates a `V1`-framed `Resolutions` storage index entry fail-closed (`XA-01`, `PR-02`, `PR-09`).
pub fn decode_resolution_index_entry(
    raw_bytes: &[u8],
) -> Result<NpmResolutionIndexEntry, NpmPackageHostError> {
    if raw_bytes.is_empty() {
        return Err(port_decl_error(
            PackageHostDeclarationError::EmptyProductEncoding,
        ));
    }
    if raw_bytes.len() > MAX_TABLE_RECORD_VALUE_BYTES {
        return Err(port_decl_error(
            PackageHostDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: raw_bytes.len(),
                max_bytes: MAX_TABLE_RECORD_VALUE_BYTES,
            },
        ));
    }

    let mut cursor = 0_usize;
    let version = read_byte(raw_bytes, &mut cursor)?;
    if version != RESOLUTION_INDEX_RECORD_VERSION_V1 {
        return Err(port_decl_error(
            PackageHostDeclarationError::UnsupportedEncodingVersion { wire_code: version },
        ));
    }

    let ns_code = read_byte(raw_bytes, &mut cursor)?;
    let namespace =
        PackageNamespaceIdentifier::try_from_wire_code(ns_code).map_err(port_decl_error)?;

    let alias_len = usize::from(read_u16(raw_bytes, &mut cursor)?);
    let alias_slice = read_exact_slice(raw_bytes, &mut cursor, alias_len)?;
    let alias_str = std::str::from_utf8(alias_slice)
        .map_err(|_| port_decl_error(PackageHostDeclarationError::MalformedCanonicalFrame))?;
    let alias_key = PackageAliasKey::try_new(PackageAliasKeyConstructorParams {
        specifier: alias_str.to_owned(),
    })
    .map_err(port_decl_error)?;
    if alias_key.namespace() != namespace {
        return Err(port_decl_error(
            PackageHostDeclarationError::MalformedCanonicalFrame,
        ));
    }

    let root_bytes: [u8; MERKLE_ROOT_BYTE_LENGTH] = read_fixed_64(raw_bytes, &mut cursor)?;
    let asset_root =
        CtMerkle512Root::try_new(CtMerkle512RootConstructorParams { bytes: root_bytes })
            .map_err(|err| port_decl_error(PackageHostDeclarationError::MerkleCommitment(err)))?;

    let dep_bytes: [u8; BYTES64_IDENTIFIER_BYTES] = read_fixed_64(raw_bytes, &mut cursor)?;
    let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView { bytes: dep_bytes },
    })
    .map_err(|err| port_decl_error(PackageHostDeclarationError::DeploymentIdentity(err)))?;

    let alg_code = read_byte(raw_bytes, &mut cursor)?;
    let algorithm =
        IntegrityAlgorithmIdentifier::try_from_wire_code(alg_code).map_err(port_decl_error)?;
    let digest_bytes: [u8; INTEGRITY_SHA512_BYTE_LENGTH] = read_fixed_64(raw_bytes, &mut cursor)?;
    let integrity = PackageIntegrityDigest::try_new(PackageIntegrityDigestConstructorParams {
        algorithm,
        digest_bytes,
    })
    .map_err(port_decl_error)?;

    let stmt_tag = read_byte(raw_bytes, &mut cursor)?;
    let statement = match stmt_tag {
        STATEMENT_TAG_ABSENT => AliasStatementRecord::RecordedAbsence,
        STATEMENT_TAG_SIGNED => {
            let source_key_id = read_fixed_64(raw_bytes, &mut cursor)?;
            let sig_len = usize::from(read_u16(raw_bytes, &mut cursor)?);
            let sig_slice = read_exact_slice(raw_bytes, &mut cursor, sig_len)?;
            let signed = SignedAliasStatement::try_new(SignedAliasStatementConstructorParams {
                source_key_id,
                covered_alias: alias_key.clone(),
                covered_integrity: integrity,
                signature_bytes: sig_slice.to_vec(),
            })
            .map_err(port_decl_error)?;
            AliasStatementRecord::SignedStatement(signed)
        }
        _ => {
            return Err(port_decl_error(
                PackageHostDeclarationError::MalformedCanonicalFrame,
            ));
        }
    };

    let tag_count = usize::from(read_u16(raw_bytes, &mut cursor)?);
    if tag_count > MAX_PACKUMENT_DIST_TAGS {
        return Err(port_decl_error(
            PackageHostDeclarationError::TooManyPackumentDistTags {
                actual_count: tag_count,
                max_count: MAX_PACKUMENT_DIST_TAGS,
            },
        ));
    }
    let mut dist_tags = BTreeSet::new();
    let mut prev_tag: Option<DistTagName> = None;
    for _ in 0..tag_count {
        let tag_len = usize::from(read_u16(raw_bytes, &mut cursor)?);
        let tag_slice = read_exact_slice(raw_bytes, &mut cursor, tag_len)?;
        let tag_str = std::str::from_utf8(tag_slice)
            .map_err(|_| port_decl_error(PackageHostDeclarationError::MalformedCanonicalFrame))?;
        let tag = DistTagName::try_new(DistTagNameConstructorParams {
            tag: tag_str.to_owned(),
        })
        .map_err(port_decl_error)?;
        if let Some(prev) = &prev_tag
            && &tag <= prev
        {
            return Err(port_decl_error(
                PackageHostDeclarationError::NonCanonicalReencoding,
            ));
        }
        prev_tag = Some(tag.clone());
        dist_tags.insert(tag);
    }

    if cursor != raw_bytes.len() {
        return Err(port_decl_error(
            PackageHostDeclarationError::MalformedCanonicalFrame,
        ));
    }

    Ok(NpmResolutionIndexEntry {
        alias_key,
        asset_root,
        deployment_id,
        integrity,
        statement,
        dist_tags,
    })
}
