//! Private checked canonical `V1` big-endian length-framed binary encoding/decoding helpers for [`super`].

use package_host_port::declaration::{
    CanonicalTarballUrl, CanonicalTarballUrlConstructorParams, ENCODING_VERSION_TAG_BYTES,
    INTEGRITY_SHA512_BYTE_LENGTH, IntegrityAlgorithmIdentifier, PackageAliasKey,
    PackageIntegrityDigest, PackageIntegrityDigestConstructorParams, PackageName,
    PackageNameConstructorParams, PackageNamespaceIdentifier, PackageVersion,
    PackageVersionConstructorParams, SignedAliasStatement, SignedAliasStatementConstructorParams,
    ValidatedPackageAliasKeyParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, DeploymentIdView, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams, ParameterSetDigestView,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentReceiptParams,
    HandshakeKeyCommitmentView, SignatureSchemeId, TlsCipherSuiteIdentifier,
    TlsKeyExchangeGroupIdentifier, TlsPeerAuthenticationMode, TlsProfileDescriptor,
    TlsProfileDescriptorConstructorParams, TlsProfileDescriptorFormDescriptor,
    TlsProfileDescriptorReceiptParams, TlsProfileDescriptorView, WebPkiTlsProfileView,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH,
};

use super::interface::{
    IngestDeclarationError, IngestEncodingVersion, IngestIdentifier, PublishedSourceKey,
    PublishedSourceKeyConstructorParams, UpstreamReleaseAttestation,
};

pub(super) struct FrameWriter {
    bytes: Vec<u8>,
    max_bytes: usize,
}

impl FrameWriter {
    pub(super) fn new_v1(max_bytes: usize) -> Result<Self, IngestDeclarationError> {
        let bytes = vec![IngestEncodingVersion::V1.wire_code()];
        if bytes.len() > max_bytes {
            return Err(IngestDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: bytes.len(),
                max_bytes,
            });
        }
        Ok(Self { bytes, max_bytes })
    }

    fn ensure_additional(&self, add: usize) -> Result<(), IngestDeclarationError> {
        let Some(next_len) = self.bytes.len().checked_add(add) else {
            return Err(IngestDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: usize::MAX,
                max_bytes: self.max_bytes,
            });
        };
        if next_len > self.max_bytes {
            return Err(IngestDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: next_len,
                max_bytes: self.max_bytes,
            });
        }
        Ok(())
    }

    pub(super) fn push_u8(&mut self, value: u8) -> Result<(), IngestDeclarationError> {
        self.ensure_additional(1)?;
        self.bytes.push(value);
        Ok(())
    }

    pub(super) fn push_bool(&mut self, value: bool) -> Result<(), IngestDeclarationError> {
        self.push_u8(u8::from(value))
    }

    pub(super) fn push_u16(&mut self, value: u16) -> Result<(), IngestDeclarationError> {
        self.ensure_additional(2)?;
        self.bytes.extend_from_slice(&value.to_be_bytes());
        Ok(())
    }

    pub(super) fn push_u32(&mut self, value: u32) -> Result<(), IngestDeclarationError> {
        self.ensure_additional(4)?;
        self.bytes.extend_from_slice(&value.to_be_bytes());
        Ok(())
    }

    pub(super) fn push_u64(&mut self, value: u64) -> Result<(), IngestDeclarationError> {
        self.ensure_additional(8)?;
        self.bytes.extend_from_slice(&value.to_be_bytes());
        Ok(())
    }

    pub(super) fn push_fixed(&mut self, slice: &[u8]) -> Result<(), IngestDeclarationError> {
        self.ensure_additional(slice.len())?;
        self.bytes.extend_from_slice(slice);
        Ok(())
    }

    pub(super) fn push_len_prefixed(&mut self, slice: &[u8]) -> Result<(), IngestDeclarationError> {
        let Ok(len_u32) = u32::try_from(slice.len()) else {
            return Err(IngestDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: slice.len(),
                max_bytes: self.max_bytes,
            });
        };
        let Some(total_add) = slice.len().checked_add(4) else {
            return Err(IngestDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: usize::MAX,
                max_bytes: self.max_bytes,
            });
        };
        self.ensure_additional(total_add)?;
        self.bytes.extend_from_slice(&len_u32.to_be_bytes());
        self.bytes.extend_from_slice(slice);
        Ok(())
    }

    pub(super) fn push_str(&mut self, text: &str) -> Result<(), IngestDeclarationError> {
        self.push_len_prefixed(text.as_bytes())
    }

    pub(super) fn push_count(&mut self, count: usize) -> Result<(), IngestDeclarationError> {
        let Ok(count_u32) = u32::try_from(count) else {
            return Err(IngestDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: count,
                max_bytes: self.max_bytes,
            });
        };
        self.push_u32(count_u32)
    }

    pub(super) fn push_ct_root(
        &mut self,
        root: CtMerkle512Root,
    ) -> Result<(), IngestDeclarationError> {
        self.push_fixed(root.as_bytes())
    }

    pub(super) fn push_deployment_id(
        &mut self,
        deployment_id: &DeploymentId,
    ) -> Result<(), IngestDeclarationError> {
        let view = deployment_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            })
            .map_err(IngestDeclarationError::DeploymentIdentity)?;
        self.push_fixed(&view.bytes)
    }

    pub(super) fn push_parameter_set_digest(
        &mut self,
        parameter_set: &ParameterSetDigest,
    ) -> Result<(), IngestDeclarationError> {
        let view = parameter_set
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            })
            .map_err(IngestDeclarationError::DeploymentIdentity)?;
        self.push_fixed(&view.bytes)
    }

    pub(super) fn push_integrity(
        &mut self,
        integrity: PackageIntegrityDigest,
    ) -> Result<(), IngestDeclarationError> {
        self.push_u8(integrity.algorithm().wire_code())?;
        self.push_fixed(integrity.as_bytes())
    }

    pub(super) fn push_alias_key(
        &mut self,
        alias_key: &PackageAliasKey,
    ) -> Result<(), IngestDeclarationError> {
        self.push_u8(alias_key.namespace().wire_code())?;
        self.push_str(alias_key.package_name().as_str())?;
        self.push_str(alias_key.version().as_str())
    }

    pub(super) fn push_signed_statement(
        &mut self,
        signed: &SignedAliasStatement,
    ) -> Result<(), IngestDeclarationError> {
        self.push_fixed(signed.source_key_id())?;
        self.push_alias_key(signed.covered_alias())?;
        self.push_integrity(signed.covered_integrity())?;
        self.push_len_prefixed(signed.signature_bytes())
    }

    pub(super) fn push_upstream_attestation(
        &mut self,
        attestation: &UpstreamReleaseAttestation,
    ) -> Result<(), IngestDeclarationError> {
        match attestation {
            UpstreamReleaseAttestation::RecordedAbsence => self.push_u8(0_u8),
            UpstreamReleaseAttestation::VerifiedSignature {
                scheme_id,
                signed_statement,
            } => {
                self.push_u8(1_u8)?;
                self.push_u16(scheme_id.wire_code())?;
                self.push_signed_statement(signed_statement)
            }
        }
    }

    pub(super) fn push_webpki_tls_profile(
        &mut self,
        tls_profile: &TlsProfileDescriptor,
    ) -> Result<(), IngestDeclarationError> {
        let decoded = tls_profile
            .decode_receipt(TlsProfileDescriptorReceiptParams {
                accepted_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            })
            .map_err(IngestDeclarationError::KeyCommitment)?;
        let TlsProfileDescriptorView::WebPkiBrowserEndpoint(webpki) = decoded else {
            return Err(IngestDeclarationError::InvalidUpstreamTlsProfileForm {
                actual_form: tls_profile.form_descriptor(),
            });
        };
        self.push_u16(webpki.primary_group.wire_code())?;
        self.push_u16(webpki.fallback_floor_group.wire_code())?;
        self.push_u16(webpki.cipher_suite.wire_code())?;
        self.push_u8(webpki.peer_authentication_mode.wire_code())?;
        self.push_bool(webpki.classical_only_ecdhe_enabled)?;
        self.push_bool(webpki.kyber_draft_enabled)?;
        self.push_bool(webpki.fips203_ek_validation_required)?;
        self.push_bool(webpki.hedged_encapsulation_rng_required)?;
        self.push_bool(webpki.zero_rtt_early_data_enabled)
    }

    pub(super) fn push_published_source_key(
        &mut self,
        key: &PublishedSourceKey,
    ) -> Result<(), IngestDeclarationError> {
        self.push_u8(key.source_id().wire_code())?;
        self.push_u16(key.scheme_id().wire_code())?;
        self.push_fixed(key.key_id())?;
        self.push_len_prefixed(key.public_key_bytes())?;
        self.push_u64(key.active_from_unix_millis())?;
        match key.revoked_at_unix_millis() {
            None => self.push_u8(0_u8),
            Some(revoked_at) => {
                self.push_u8(1_u8)?;
                self.push_u64(revoked_at)
            }
        }
    }

    pub(super) fn push_handshake_key_commitment(
        &mut self,
        commitment: &HandshakeKeyCommitment,
    ) -> Result<(), IngestDeclarationError> {
        let view = commitment
            .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                accepted_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            })
            .map_err(IngestDeclarationError::KeyCommitment)?;
        self.push_u16(view.scheme_id.wire_code())?;
        self.push_fixed(&view.commitment)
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
    ) -> Result<Self, IngestDeclarationError> {
        if canonical_bytes.is_empty() {
            return Err(IngestDeclarationError::EmptyProductEncoding);
        }
        if canonical_bytes.len() > max_bytes {
            return Err(IngestDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: canonical_bytes.len(),
                max_bytes,
            });
        }
        let version_byte = canonical_bytes[0];
        let version = IngestEncodingVersion::try_from_wire_code(version_byte).map_err(|_| {
            IngestDeclarationError::UnsupportedEncodingVersion {
                wire_code: version_byte,
            }
        })?;
        match version {
            IngestEncodingVersion::V1 => {}
        }
        let Some(body) = canonical_bytes.get(ENCODING_VERSION_TAG_BYTES..) else {
            return Err(IngestDeclarationError::MalformedCanonicalFrame);
        };
        Ok(Self {
            bytes: body,
            offset: 0,
        })
    }

    pub(super) fn read_exact(&mut self, len: usize) -> Result<&'a [u8], IngestDeclarationError> {
        let Some(end) = self.offset.checked_add(len) else {
            return Err(IngestDeclarationError::MalformedCanonicalFrame);
        };
        let Some(slice) = self.bytes.get(self.offset..end) else {
            return Err(IngestDeclarationError::MalformedCanonicalFrame);
        };
        self.offset = end;
        Ok(slice)
    }

    pub(super) fn read_u8(&mut self) -> Result<u8, IngestDeclarationError> {
        let slice = self.read_exact(1)?;
        Ok(slice[0])
    }

    pub(super) fn read_bool(&mut self) -> Result<bool, IngestDeclarationError> {
        match self.read_u8()? {
            0_u8 => Ok(false),
            1_u8 => Ok(true),
            _ => Err(IngestDeclarationError::MalformedCanonicalFrame),
        }
    }

    pub(super) fn read_u16(&mut self) -> Result<u16, IngestDeclarationError> {
        let slice = self.read_exact(2)?;
        let Ok(arr) = <[u8; 2]>::try_from(slice) else {
            return Err(IngestDeclarationError::MalformedCanonicalFrame);
        };
        Ok(u16::from_be_bytes(arr))
    }

    pub(super) fn read_u32(&mut self) -> Result<u32, IngestDeclarationError> {
        let slice = self.read_exact(4)?;
        let Ok(arr) = <[u8; 4]>::try_from(slice) else {
            return Err(IngestDeclarationError::MalformedCanonicalFrame);
        };
        Ok(u32::from_be_bytes(arr))
    }

    pub(super) fn read_u64(&mut self) -> Result<u64, IngestDeclarationError> {
        let slice = self.read_exact(8)?;
        let Ok(arr) = <[u8; 8]>::try_from(slice) else {
            return Err(IngestDeclarationError::MalformedCanonicalFrame);
        };
        Ok(u64::from_be_bytes(arr))
    }

    pub(super) fn read_fixed_64(
        &mut self,
    ) -> Result<[u8; BYTES64_IDENTIFIER_BYTES], IngestDeclarationError> {
        let slice = self.read_exact(BYTES64_IDENTIFIER_BYTES)?;
        let Ok(arr) = <[u8; BYTES64_IDENTIFIER_BYTES]>::try_from(slice) else {
            return Err(IngestDeclarationError::MalformedCanonicalFrame);
        };
        Ok(arr)
    }

    pub(super) fn read_len_prefixed(&mut self) -> Result<&'a [u8], IngestDeclarationError> {
        let len_u32 = self.read_u32()?;
        let Ok(len) = usize::try_from(len_u32) else {
            return Err(IngestDeclarationError::MalformedCanonicalFrame);
        };
        self.read_exact(len)
    }

    pub(super) fn read_string(&mut self) -> Result<String, IngestDeclarationError> {
        let slice = self.read_len_prefixed()?;
        let Ok(text) = std::str::from_utf8(slice) else {
            return Err(IngestDeclarationError::MalformedCanonicalFrame);
        };
        Ok(text.to_owned())
    }

    pub(super) fn read_count(&mut self) -> Result<usize, IngestDeclarationError> {
        let count_u32 = self.read_u32()?;
        usize::try_from(count_u32).map_err(|_| IngestDeclarationError::MalformedCanonicalFrame)
    }

    pub(super) fn read_ct_root(&mut self) -> Result<CtMerkle512Root, IngestDeclarationError> {
        let slice = self.read_exact(MERKLE_ROOT_BYTE_LENGTH)?;
        let Ok(bytes) = <[u8; MERKLE_ROOT_BYTE_LENGTH]>::try_from(slice) else {
            return Err(IngestDeclarationError::MalformedCanonicalFrame);
        };
        CtMerkle512Root::try_new(CtMerkle512RootConstructorParams { bytes })
            .map_err(IngestDeclarationError::MerkleCommitment)
    }

    pub(super) fn read_deployment_id(&mut self) -> Result<DeploymentId, IngestDeclarationError> {
        let bytes = self.read_fixed_64()?;
        DeploymentId::try_new(DeploymentIdConstructorParams {
            form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
            view: DeploymentIdView { bytes },
        })
        .map_err(IngestDeclarationError::DeploymentIdentity)
    }

    pub(super) fn read_parameter_set_digest(
        &mut self,
    ) -> Result<ParameterSetDigest, IngestDeclarationError> {
        let bytes = self.read_fixed_64()?;
        ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
            form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            view: ParameterSetDigestView { bytes },
        })
        .map_err(IngestDeclarationError::DeploymentIdentity)
    }

    pub(super) fn read_integrity(
        &mut self,
    ) -> Result<PackageIntegrityDigest, IngestDeclarationError> {
        let alg_code = self.read_u8()?;
        let algorithm = IntegrityAlgorithmIdentifier::try_from_wire_code(alg_code)
            .map_err(IngestDeclarationError::PackageHostDeclaration)?;
        let slice = self.read_exact(INTEGRITY_SHA512_BYTE_LENGTH)?;
        let Ok(digest_bytes) = <[u8; INTEGRITY_SHA512_BYTE_LENGTH]>::try_from(slice) else {
            return Err(IngestDeclarationError::MalformedCanonicalFrame);
        };
        PackageIntegrityDigest::try_new(PackageIntegrityDigestConstructorParams {
            algorithm,
            digest_bytes,
        })
        .map_err(IngestDeclarationError::PackageHostDeclaration)
    }

    pub(super) fn read_canonical_tarball_url(
        &mut self,
    ) -> Result<CanonicalTarballUrl, IngestDeclarationError> {
        let url = self.read_string()?;
        CanonicalTarballUrl::try_new(CanonicalTarballUrlConstructorParams { url })
            .map_err(IngestDeclarationError::PackageHostDeclaration)
    }

    pub(super) fn read_alias_key(&mut self) -> Result<PackageAliasKey, IngestDeclarationError> {
        let ns_code = self.read_u8()?;
        let namespace = PackageNamespaceIdentifier::try_from_wire_code(ns_code)
            .map_err(IngestDeclarationError::PackageHostDeclaration)?;
        let name = self.read_string()?;
        let package_name = PackageName::try_new(PackageNameConstructorParams { name })
            .map_err(IngestDeclarationError::PackageHostDeclaration)?;
        let version_text = self.read_string()?;
        let version = PackageVersion::try_new(PackageVersionConstructorParams {
            version: version_text,
        })
        .map_err(IngestDeclarationError::PackageHostDeclaration)?;
        Ok(PackageAliasKey::from_validated(
            ValidatedPackageAliasKeyParams {
                namespace,
                package_name,
                version,
            },
        ))
    }

    pub(super) fn read_signed_statement(
        &mut self,
    ) -> Result<SignedAliasStatement, IngestDeclarationError> {
        let source_key_id = self.read_fixed_64()?;
        let covered_alias = self.read_alias_key()?;
        let covered_integrity = self.read_integrity()?;
        let signature_bytes = self.read_len_prefixed()?.to_vec();
        SignedAliasStatement::try_new(SignedAliasStatementConstructorParams {
            source_key_id,
            covered_alias,
            covered_integrity,
            signature_bytes,
        })
        .map_err(IngestDeclarationError::PackageHostDeclaration)
    }

    pub(super) fn read_upstream_attestation(
        &mut self,
    ) -> Result<UpstreamReleaseAttestation, IngestDeclarationError> {
        match self.read_u8()? {
            0_u8 => Ok(UpstreamReleaseAttestation::RecordedAbsence),
            1_u8 => {
                let scheme_code = self.read_u16()?;
                let scheme_id = SignatureSchemeId::try_from_wire_code(scheme_code)
                    .map_err(IngestDeclarationError::KeyCommitment)?;
                let signed_statement = self.read_signed_statement()?;
                Ok(UpstreamReleaseAttestation::VerifiedSignature {
                    scheme_id,
                    signed_statement,
                })
            }
            _ => Err(IngestDeclarationError::MalformedCanonicalFrame),
        }
    }

    pub(super) fn read_webpki_tls_profile(
        &mut self,
    ) -> Result<TlsProfileDescriptor, IngestDeclarationError> {
        let primary_group = TlsKeyExchangeGroupIdentifier::try_from_wire_code(self.read_u16()?)
            .map_err(IngestDeclarationError::KeyCommitment)?;
        let fallback_floor_group =
            TlsKeyExchangeGroupIdentifier::try_from_wire_code(self.read_u16()?)
                .map_err(IngestDeclarationError::KeyCommitment)?;
        let cipher_suite = TlsCipherSuiteIdentifier::try_from_wire_code(self.read_u16()?)
            .map_err(IngestDeclarationError::KeyCommitment)?;
        let peer_authentication_mode =
            TlsPeerAuthenticationMode::try_from_wire_code(self.read_u8()?)
                .map_err(IngestDeclarationError::KeyCommitment)?;
        let classical_only_ecdhe_enabled = self.read_bool()?;
        let kyber_draft_enabled = self.read_bool()?;
        let fips203_ek_validation_required = self.read_bool()?;
        let hedged_encapsulation_rng_required = self.read_bool()?;
        let zero_rtt_early_data_enabled = self.read_bool()?;
        TlsProfileDescriptor::try_new(TlsProfileDescriptorConstructorParams {
            form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            view: TlsProfileDescriptorView::WebPkiBrowserEndpoint(WebPkiTlsProfileView {
                primary_group,
                fallback_floor_group,
                cipher_suite,
                peer_authentication_mode,
                classical_only_ecdhe_enabled,
                kyber_draft_enabled,
                fips203_ek_validation_required,
                hedged_encapsulation_rng_required,
                zero_rtt_early_data_enabled,
            }),
        })
        .map_err(IngestDeclarationError::KeyCommitment)
    }

    pub(super) fn read_published_source_key(
        &mut self,
    ) -> Result<PublishedSourceKey, IngestDeclarationError> {
        let source_id = IngestIdentifier::try_from_wire_code(self.read_u8()?)?;
        let scheme_id = SignatureSchemeId::try_from_wire_code(self.read_u16()?)
            .map_err(IngestDeclarationError::KeyCommitment)?;
        let key_id = self.read_fixed_64()?;
        let public_key_bytes = self.read_len_prefixed()?.to_vec();
        let active_from_unix_millis = self.read_u64()?;
        let revoked_at_unix_millis = match self.read_u8()? {
            0_u8 => None,
            1_u8 => Some(self.read_u64()?),
            _ => return Err(IngestDeclarationError::MalformedCanonicalFrame),
        };
        PublishedSourceKey::try_new(PublishedSourceKeyConstructorParams {
            source_id,
            scheme_id,
            key_id,
            public_key_bytes,
            active_from_unix_millis,
            revoked_at_unix_millis,
        })
    }

    pub(super) fn read_handshake_key_commitment(
        &mut self,
    ) -> Result<HandshakeKeyCommitment, IngestDeclarationError> {
        let scheme_id = SignatureSchemeId::try_from_wire_code(self.read_u16()?)
            .map_err(IngestDeclarationError::KeyCommitment)?;
        let commitment = self.read_fixed_64()?;
        HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
            form_descriptor: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            view: HandshakeKeyCommitmentView {
                scheme_id,
                commitment,
            },
        })
        .map_err(IngestDeclarationError::KeyCommitment)
    }

    pub(super) fn finish_exact(self) -> Result<(), IngestDeclarationError> {
        if self.offset != self.bytes.len() {
            return Err(IngestDeclarationError::MalformedCanonicalFrame);
        }
        Ok(())
    }
}
