//! Private checked canonical `V1` big-endian length-framed binary encoding/decoding helpers for [`super`].

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, DeploymentIdView,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH,
};

use super::interface::{
    AliasStatementRecord, CanonicalRegistryHost, CanonicalRegistryHostConstructorParams,
    CanonicalTarballUrl, CanonicalTarballUrlConstructorParams, DistTagName,
    DistTagNameConstructorParams, ENCODING_VERSION_TAG_BYTES, INTEGRITY_SHA512_BYTE_LENGTH,
    IntegrityAlgorithmIdentifier, MAX_PACKAGE_JSON_BYTES, PackageAliasKey,
    PackageHostDeclarationError, PackageHostEncodingVersion, PackageIntegrityDigest,
    PackageIntegrityDigestConstructorParams, PackageName, PackageNameConstructorParams,
    PackageNamespaceIdentifier, PackageVersion, PackageVersionConstructorParams,
    SignedAliasStatement, SignedAliasStatementConstructorParams, ValidatedPackageAliasKeyParams,
};

pub(super) struct FrameWriter {
    bytes: Vec<u8>,
    max_bytes: usize,
}

impl FrameWriter {
    pub(super) fn new_v1(max_bytes: usize) -> Result<Self, PackageHostDeclarationError> {
        let bytes = vec![PackageHostEncodingVersion::V1.wire_code()];
        if bytes.len() > max_bytes {
            return Err(PackageHostDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: bytes.len(),
                max_bytes,
            });
        }
        Ok(Self { bytes, max_bytes })
    }

    fn ensure_additional(&self, add: usize) -> Result<(), PackageHostDeclarationError> {
        let Some(next_len) = self.bytes.len().checked_add(add) else {
            return Err(PackageHostDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: usize::MAX,
                max_bytes: self.max_bytes,
            });
        };
        if next_len > self.max_bytes {
            return Err(PackageHostDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: next_len,
                max_bytes: self.max_bytes,
            });
        }
        Ok(())
    }

    pub(super) fn push_u8(&mut self, value: u8) -> Result<(), PackageHostDeclarationError> {
        self.ensure_additional(1)?;
        self.bytes.push(value);
        Ok(())
    }

    pub(super) fn push_u32(&mut self, value: u32) -> Result<(), PackageHostDeclarationError> {
        self.ensure_additional(4)?;
        self.bytes.extend_from_slice(&value.to_be_bytes());
        Ok(())
    }

    pub(super) fn push_fixed(&mut self, slice: &[u8]) -> Result<(), PackageHostDeclarationError> {
        self.ensure_additional(slice.len())?;
        self.bytes.extend_from_slice(slice);
        Ok(())
    }

    pub(super) fn push_len_prefixed(
        &mut self,
        slice: &[u8],
    ) -> Result<(), PackageHostDeclarationError> {
        let Ok(len_u32) = u32::try_from(slice.len()) else {
            return Err(PackageHostDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: slice.len(),
                max_bytes: self.max_bytes,
            });
        };
        let Some(total_add) = slice.len().checked_add(4) else {
            return Err(PackageHostDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: usize::MAX,
                max_bytes: self.max_bytes,
            });
        };
        self.ensure_additional(total_add)?;
        self.bytes.extend_from_slice(&len_u32.to_be_bytes());
        self.bytes.extend_from_slice(slice);
        Ok(())
    }

    pub(super) fn push_str(&mut self, text: &str) -> Result<(), PackageHostDeclarationError> {
        self.push_len_prefixed(text.as_bytes())
    }

    pub(super) fn push_count(&mut self, count: usize) -> Result<(), PackageHostDeclarationError> {
        let Ok(count_u32) = u32::try_from(count) else {
            return Err(PackageHostDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: count,
                max_bytes: self.max_bytes,
            });
        };
        self.push_u32(count_u32)
    }

    pub(super) fn push_ct_root(
        &mut self,
        root: CtMerkle512Root,
    ) -> Result<(), PackageHostDeclarationError> {
        self.push_fixed(root.as_bytes())
    }

    pub(super) fn push_deployment_id(
        &mut self,
        deployment_id: &DeploymentId,
    ) -> Result<(), PackageHostDeclarationError> {
        let view = deployment_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            })
            .map_err(PackageHostDeclarationError::DeploymentIdentity)?;
        self.push_fixed(&view.bytes)
    }

    pub(super) fn push_integrity(
        &mut self,
        integrity: PackageIntegrityDigest,
    ) -> Result<(), PackageHostDeclarationError> {
        self.push_u8(integrity.algorithm().wire_code())?;
        self.push_fixed(integrity.as_bytes())
    }

    pub(super) fn push_alias_key(
        &mut self,
        alias_key: &PackageAliasKey,
    ) -> Result<(), PackageHostDeclarationError> {
        self.push_u8(alias_key.namespace().wire_code())?;
        self.push_str(alias_key.package_name().as_str())?;
        self.push_str(alias_key.version().as_str())
    }

    pub(super) fn push_statement_record(
        &mut self,
        statement: &AliasStatementRecord,
    ) -> Result<(), PackageHostDeclarationError> {
        match statement {
            AliasStatementRecord::RecordedAbsence => self.push_u8(0_u8),
            AliasStatementRecord::SignedStatement(signed) => {
                self.push_u8(1_u8)?;
                self.push_fixed(signed.source_key_id())?;
                self.push_alias_key(signed.covered_alias())?;
                self.push_integrity(signed.covered_integrity())?;
                self.push_len_prefixed(signed.signature_bytes())
            }
        }
    }

    pub(super) fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

pub(super) struct FrameReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> FrameReader<'a> {
    pub(super) fn new_v1(
        canonical_bytes: &'a [u8],
        max_bytes: usize,
    ) -> Result<Self, PackageHostDeclarationError> {
        if canonical_bytes.is_empty() {
            return Err(PackageHostDeclarationError::EmptyProductEncoding);
        }
        if canonical_bytes.len() > max_bytes {
            return Err(PackageHostDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: canonical_bytes.len(),
                max_bytes,
            });
        }
        let version_byte = canonical_bytes[0];
        let version =
            PackageHostEncodingVersion::try_from_wire_code(version_byte).map_err(|_| {
                PackageHostDeclarationError::UnsupportedEncodingVersion {
                    wire_code: version_byte,
                }
            })?;
        match version {
            PackageHostEncodingVersion::V1 => {}
        }
        let Some(body) = canonical_bytes.get(ENCODING_VERSION_TAG_BYTES..) else {
            return Err(PackageHostDeclarationError::MalformedCanonicalFrame);
        };
        Ok(Self {
            bytes: body,
            offset: 0,
        })
    }

    pub(super) fn read_exact(
        &mut self,
        len: usize,
    ) -> Result<&'a [u8], PackageHostDeclarationError> {
        let Some(end) = self.offset.checked_add(len) else {
            return Err(PackageHostDeclarationError::MalformedCanonicalFrame);
        };
        let Some(slice) = self.bytes.get(self.offset..end) else {
            return Err(PackageHostDeclarationError::MalformedCanonicalFrame);
        };
        self.offset = end;
        Ok(slice)
    }

    pub(super) fn read_u8(&mut self) -> Result<u8, PackageHostDeclarationError> {
        let slice = self.read_exact(1)?;
        Ok(slice[0])
    }

    pub(super) fn read_u32(&mut self) -> Result<u32, PackageHostDeclarationError> {
        let slice = self.read_exact(4)?;
        let Ok(arr) = <[u8; 4]>::try_from(slice) else {
            return Err(PackageHostDeclarationError::MalformedCanonicalFrame);
        };
        Ok(u32::from_be_bytes(arr))
    }

    pub(super) fn read_fixed_64(
        &mut self,
    ) -> Result<[u8; BYTES64_IDENTIFIER_BYTES], PackageHostDeclarationError> {
        let slice = self.read_exact(BYTES64_IDENTIFIER_BYTES)?;
        let Ok(arr) = <[u8; BYTES64_IDENTIFIER_BYTES]>::try_from(slice) else {
            return Err(PackageHostDeclarationError::MalformedCanonicalFrame);
        };
        Ok(arr)
    }

    pub(super) fn read_len_prefixed(&mut self) -> Result<&'a [u8], PackageHostDeclarationError> {
        let len_u32 = self.read_u32()?;
        let Ok(len) = usize::try_from(len_u32) else {
            return Err(PackageHostDeclarationError::MalformedCanonicalFrame);
        };
        self.read_exact(len)
    }

    pub(super) fn read_string(&mut self) -> Result<String, PackageHostDeclarationError> {
        let slice = self.read_len_prefixed()?;
        let Ok(text) = std::str::from_utf8(slice) else {
            return Err(PackageHostDeclarationError::MalformedCanonicalFrame);
        };
        Ok(text.to_owned())
    }

    pub(super) fn read_count(&mut self) -> Result<usize, PackageHostDeclarationError> {
        let count_u32 = self.read_u32()?;
        usize::try_from(count_u32).map_err(|_| PackageHostDeclarationError::MalformedCanonicalFrame)
    }

    pub(super) fn read_ct_root(&mut self) -> Result<CtMerkle512Root, PackageHostDeclarationError> {
        let slice = self.read_exact(MERKLE_ROOT_BYTE_LENGTH)?;
        let Ok(bytes) = <[u8; MERKLE_ROOT_BYTE_LENGTH]>::try_from(slice) else {
            return Err(PackageHostDeclarationError::MalformedCanonicalFrame);
        };
        CtMerkle512Root::try_new(CtMerkle512RootConstructorParams { bytes })
            .map_err(PackageHostDeclarationError::MerkleCommitment)
    }

    pub(super) fn read_deployment_id(
        &mut self,
    ) -> Result<DeploymentId, PackageHostDeclarationError> {
        let bytes = self.read_fixed_64()?;
        DeploymentId::try_new(DeploymentIdConstructorParams {
            form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
            view: DeploymentIdView { bytes },
        })
        .map_err(PackageHostDeclarationError::DeploymentIdentity)
    }

    pub(super) fn read_integrity(
        &mut self,
    ) -> Result<PackageIntegrityDigest, PackageHostDeclarationError> {
        let alg_code = self.read_u8()?;
        let algorithm = IntegrityAlgorithmIdentifier::try_from_wire_code(alg_code)?;
        let slice = self.read_exact(INTEGRITY_SHA512_BYTE_LENGTH)?;
        let Ok(digest_bytes) = <[u8; INTEGRITY_SHA512_BYTE_LENGTH]>::try_from(slice) else {
            return Err(PackageHostDeclarationError::MalformedCanonicalFrame);
        };
        PackageIntegrityDigest::try_new(PackageIntegrityDigestConstructorParams {
            algorithm,
            digest_bytes,
        })
    }

    pub(super) fn read_package_name(&mut self) -> Result<PackageName, PackageHostDeclarationError> {
        let name = self.read_string()?;
        PackageName::try_new(PackageNameConstructorParams { name })
    }

    pub(super) fn read_package_version(
        &mut self,
    ) -> Result<PackageVersion, PackageHostDeclarationError> {
        let version = self.read_string()?;
        PackageVersion::try_new(PackageVersionConstructorParams { version })
    }

    pub(super) fn read_dist_tag_name(
        &mut self,
    ) -> Result<DistTagName, PackageHostDeclarationError> {
        let tag = self.read_string()?;
        DistTagName::try_new(DistTagNameConstructorParams { tag })
    }

    pub(super) fn read_canonical_host(
        &mut self,
    ) -> Result<CanonicalRegistryHost, PackageHostDeclarationError> {
        let origin = self.read_string()?;
        CanonicalRegistryHost::try_new(CanonicalRegistryHostConstructorParams { origin })
    }

    pub(super) fn read_canonical_tarball_url(
        &mut self,
    ) -> Result<CanonicalTarballUrl, PackageHostDeclarationError> {
        let url = self.read_string()?;
        CanonicalTarballUrl::try_new(CanonicalTarballUrlConstructorParams { url })
    }

    pub(super) fn read_alias_key(
        &mut self,
    ) -> Result<PackageAliasKey, PackageHostDeclarationError> {
        let ns_code = self.read_u8()?;
        let namespace = PackageNamespaceIdentifier::try_from_wire_code(ns_code)?;
        let package_name = self.read_package_name()?;
        let version = self.read_package_version()?;
        Ok(PackageAliasKey::from_validated(
            ValidatedPackageAliasKeyParams {
                namespace,
                package_name,
                version,
            },
        ))
    }

    pub(super) fn read_statement_record(
        &mut self,
    ) -> Result<AliasStatementRecord, PackageHostDeclarationError> {
        match self.read_u8()? {
            0_u8 => Ok(AliasStatementRecord::RecordedAbsence),
            1_u8 => {
                let source_key_id = self.read_fixed_64()?;
                let covered_alias = self.read_alias_key()?;
                let covered_integrity = self.read_integrity()?;
                let signature_bytes = self.read_len_prefixed()?.to_vec();
                let signed =
                    SignedAliasStatement::try_new(SignedAliasStatementConstructorParams {
                        source_key_id,
                        covered_alias,
                        covered_integrity,
                        signature_bytes,
                    })?;
                Ok(AliasStatementRecord::SignedStatement(signed))
            }
            _ => Err(PackageHostDeclarationError::MalformedCanonicalFrame),
        }
    }

    pub(super) fn finish_exact(self) -> Result<(), PackageHostDeclarationError> {
        if self.offset != self.bytes.len() {
            return Err(PackageHostDeclarationError::MalformedCanonicalFrame);
        }
        Ok(())
    }
}

pub(super) fn validate_package_json_bytes(bytes: &[u8]) -> Result<(), PackageHostDeclarationError> {
    let len = bytes.len();
    if len == 0 || len > MAX_PACKAGE_JSON_BYTES {
        return Err(PackageHostDeclarationError::InvalidTarballPackageJson { byte_length: len });
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Err(PackageHostDeclarationError::InvalidTarballPackageJson { byte_length: len });
    };
    let trimmed = text.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err(PackageHostDeclarationError::InvalidTarballPackageJson { byte_length: len });
    }
    Ok(())
}
