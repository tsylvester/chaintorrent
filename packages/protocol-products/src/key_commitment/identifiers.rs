//! Closed domain, signature-scheme, replay-keying, DID-representation, and TLS-profile identifier implementations, capability classifications, and `cSHAKE256-512` public-key commitment preimage framing (`S42`, `IW-03`, `X33`, `XA-11`).

use canonical_codec::field_frame::ByteLengthBounds;

use super::interface::{
    COMPOSITE_MLDSA65_P384_PUBLIC_KEY_BYTES, COMPOSITE_MLDSA87_P384_PUBLIC_KEY_BYTES,
    ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES,
    ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES,
    ED25519_PUBLIC_KEY_BYTES, InternalAdmissionReturn, InternalPreimageDimensionsReturn,
    KEY_COMMITMENT_DOMAIN_TAG, KEY_COMMITMENT_PREIMAGE_LENGTH_BYTES,
    KEY_COMMITMENT_PREIMAGE_SCHEME_BYTES, KeyCommitmentDomain, KeyCommitmentDomainAdmissionReturn,
    KeyCommitmentEncodingVersion, KeyCommitmentEncodingVersionAdmissionReturn,
    KeyCommitmentPreimageReturn, ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_87_PUBLIC_KEY_BYTES,
    PreimageDimensions, SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES, SECP256K1_RAW_PUBLIC_KEY_BYTES,
    SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES, SignatureSchemeId, SignatureSchemeIdAdmissionReturn,
};
use super::interface_error::KeyCommitmentError;

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: KeyCommitmentDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if name_of(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(KeyCommitmentError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

pub(super) fn admit_by_u8_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: KeyCommitmentDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if code_of(*variant) == wire_code {
            return Ok(*variant);
        }
    }
    Err(KeyCommitmentError::UnknownU8WireCode { domain, wire_code })
}

pub(super) fn admit_by_u16_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u16,
    domain: KeyCommitmentDomain,
    wire_code: u16,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if code_of(*variant) == wire_code {
            return Ok(*variant);
        }
    }
    Err(KeyCommitmentError::UnknownU16WireCode { domain, wire_code })
}

impl KeyCommitmentDomain {
    /// Complete ordered array of all thirteen closed [`KeyCommitmentDomain`] variants.
    pub const ALL: [Self; 13] = [
        Self::Domain,
        Self::EncodingVersion,
        Self::SignatureScheme,
        Self::ReplayKeyingMode,
        Self::DidVerificationMethodEncoding,
        Self::DidKeyAgreementSuite,
        Self::TlsKeyExchangeGroup,
        Self::TlsCipherSuite,
        Self::TlsPeerAuthenticationMode,
        Self::HandshakeKeyCommitmentForm,
        Self::PqKeyCommitmentForm,
        Self::DidDocumentAnchorForm,
        Self::TlsProfileDescriptorForm,
    ];

    /// Total canonical lowercase snake-case spelling for this domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::EncodingVersion => "encoding_version",
            Self::SignatureScheme => "signature_scheme",
            Self::ReplayKeyingMode => "replay_keying_mode",
            Self::DidVerificationMethodEncoding => "did_verification_method_encoding",
            Self::DidKeyAgreementSuite => "did_key_agreement_suite",
            Self::TlsKeyExchangeGroup => "tls_key_exchange_group",
            Self::TlsCipherSuite => "tls_cipher_suite",
            Self::TlsPeerAuthenticationMode => "tls_peer_authentication_mode",
            Self::HandshakeKeyCommitmentForm => "handshake_key_commitment_form",
            Self::PqKeyCommitmentForm => "pq_key_commitment_form",
            Self::DidDocumentAnchorForm => "did_document_anchor_form",
            Self::TlsProfileDescriptorForm => "tls_profile_descriptor_form",
        }
    }

    /// Admits boundary text into its owning [`KeyCommitmentDomain`] variant.
    pub fn try_from_name(name: &str) -> KeyCommitmentDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=13_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::EncodingVersion => 2,
            Self::SignatureScheme => 3,
            Self::ReplayKeyingMode => 4,
            Self::DidVerificationMethodEncoding => 5,
            Self::DidKeyAgreementSuite => 6,
            Self::TlsKeyExchangeGroup => 7,
            Self::TlsCipherSuite => 8,
            Self::TlsPeerAuthenticationMode => 9,
            Self::HandshakeKeyCommitmentForm => 10,
            Self::PqKeyCommitmentForm => 11,
            Self::DidDocumentAnchorForm => 12,
            Self::TlsProfileDescriptorForm => 13,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`KeyCommitmentDomain`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> KeyCommitmentDomainAdmissionReturn {
        admit_by_u8_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for KeyCommitmentDomain {
    type Error = KeyCommitmentError;

    fn try_from(value: &str) -> KeyCommitmentDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for KeyCommitmentDomain {
    type Error = KeyCommitmentError;

    fn try_from(value: u8) -> KeyCommitmentDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl KeyCommitmentEncodingVersion {
    /// Complete ordered array of all closed [`KeyCommitmentEncodingVersion`] variants.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Total canonical lowercase snake-case spelling for this encoding-version identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Admits boundary text into its owning [`KeyCommitmentEncodingVersion`] variant.
    pub fn try_from_name(name: &str) -> KeyCommitmentEncodingVersionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            KeyCommitmentDomain::EncodingVersion,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`KeyCommitmentEncodingVersion`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> KeyCommitmentEncodingVersionAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            KeyCommitmentDomain::EncodingVersion,
            wire_code,
        )
    }
}

impl TryFrom<&str> for KeyCommitmentEncodingVersion {
    type Error = KeyCommitmentError;

    fn try_from(value: &str) -> KeyCommitmentEncodingVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for KeyCommitmentEncodingVersion {
    type Error = KeyCommitmentError;

    fn try_from(value: u8) -> KeyCommitmentEncodingVersionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

pub(super) fn checked_preimage_dimensions(
    public_key_bytes: usize,
) -> InternalPreimageDimensionsReturn {
    let overflow = || KeyCommitmentError::PreimageFrameLengthOverflow { public_key_bytes };
    let pk_len_u32 = u32::try_from(public_key_bytes).map_err(|_| overflow())?;
    let capacity = KEY_COMMITMENT_DOMAIN_TAG
        .len()
        .checked_add(KEY_COMMITMENT_PREIMAGE_SCHEME_BYTES)
        .and_then(|n| n.checked_add(KEY_COMMITMENT_PREIMAGE_LENGTH_BYTES))
        .and_then(|n| n.checked_add(public_key_bytes))
        .ok_or_else(overflow)?;
    Ok(PreimageDimensions {
        pk_len_u32,
        capacity,
    })
}

impl SignatureSchemeId {
    /// Complete ordered array of all eight closed [`SignatureSchemeId`] variants.
    pub const ALL: [Self; 8] = [
        Self::MlDsa87,
        Self::MlDsa65,
        Self::CompositeMlDsa87EcdsaP384Sha512,
        Self::CompositeMlDsa65EcdsaP384Sha512,
        Self::Ed25519,
        Self::Secp256k1,
        Self::EcdsaP256,
        Self::EcdsaP384,
    ];

    /// Total canonical lowercase snake-case spelling for this signature scheme.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa87 => "ml_dsa_87",
            Self::MlDsa65 => "ml_dsa_65",
            Self::CompositeMlDsa87EcdsaP384Sha512 => "composite_mldsa87_ecdsa_p384_sha512",
            Self::CompositeMlDsa65EcdsaP384Sha512 => "composite_mldsa65_ecdsa_p384_sha512",
            Self::Ed25519 => "ed25519",
            Self::Secp256k1 => "secp256k1",
            Self::EcdsaP256 => "ecdsa_p256",
            Self::EcdsaP384 => "ecdsa_p384",
        }
    }

    /// Admits boundary text into its owning [`SignatureSchemeId`] variant.
    pub fn try_from_name(name: &str) -> SignatureSchemeIdAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            KeyCommitmentDomain::SignatureScheme,
            name,
        )
    }

    /// Distinct nonzero `u16` wire code (`0x0001_u16..=0x0008_u16`).
    #[must_use]
    pub const fn wire_code(self) -> u16 {
        match self {
            Self::MlDsa87 => 0x0001,
            Self::MlDsa65 => 0x0002,
            Self::CompositeMlDsa87EcdsaP384Sha512 => 0x0003,
            Self::CompositeMlDsa65EcdsaP384Sha512 => 0x0004,
            Self::Ed25519 => 0x0005,
            Self::Secp256k1 => 0x0006,
            Self::EcdsaP256 => 0x0007,
            Self::EcdsaP384 => 0x0008,
        }
    }

    /// Admits a boundary `u16` wire code into its owning [`SignatureSchemeId`] variant.
    pub fn try_from_wire_code(wire_code: u16) -> SignatureSchemeIdAdmissionReturn {
        admit_by_u16_wire_code(
            &Self::ALL,
            Self::wire_code,
            KeyCommitmentDomain::SignatureScheme,
            wire_code,
        )
    }

    /// Returns `true` for pure post-quantum `ML-DSA` and `RFC 10073` `P-384` hybrid schemes.
    #[must_use]
    pub const fn is_post_quantum_or_hybrid(self) -> bool {
        match self {
            Self::MlDsa87
            | Self::MlDsa65
            | Self::CompositeMlDsa87EcdsaP384Sha512
            | Self::CompositeMlDsa65EcdsaP384Sha512 => true,
            Self::Ed25519 | Self::Secp256k1 | Self::EcdsaP256 | Self::EcdsaP384 => false,
        }
    }

    /// Returns `true` for schemes admitted in handshake key commitments (PQ/hybrid plus launch-stage `Ed25519`).
    #[must_use]
    pub const fn is_admitted_for_handshake_binding(self) -> bool {
        match self {
            Self::MlDsa87
            | Self::MlDsa65
            | Self::CompositeMlDsa87EcdsaP384Sha512
            | Self::CompositeMlDsa65EcdsaP384Sha512
            | Self::Ed25519 => true,
            Self::Secp256k1 | Self::EcdsaP256 | Self::EcdsaP384 => false,
        }
    }

    /// Returns `true` solely for [`SignatureSchemeId::MlDsa87`] (`X33` rotation and migration authority).
    #[must_use]
    pub const fn has_pq_rotation_and_migration_authority(self) -> bool {
        match self {
            Self::MlDsa87 => true,
            Self::MlDsa65
            | Self::CompositeMlDsa87EcdsaP384Sha512
            | Self::CompositeMlDsa65EcdsaP384Sha512
            | Self::Ed25519
            | Self::Secp256k1
            | Self::EcdsaP256
            | Self::EcdsaP384 => false,
        }
    }

    /// Returns `true` solely for [`SignatureSchemeId::Secp256k1`].
    #[must_use]
    pub const fn supports_public_key_recovery(self) -> bool {
        match self {
            Self::Secp256k1 => true,
            Self::MlDsa87
            | Self::MlDsa65
            | Self::CompositeMlDsa87EcdsaP384Sha512
            | Self::CompositeMlDsa65EcdsaP384Sha512
            | Self::Ed25519
            | Self::EcdsaP256
            | Self::EcdsaP384 => false,
        }
    }

    /// Returns the inclusive canonical public-key `ByteLengthBounds` for `self`.
    #[must_use]
    pub const fn public_key_byte_bounds(self) -> ByteLengthBounds {
        match self {
            Self::MlDsa87 => ByteLengthBounds {
                min_bytes: ML_DSA_87_PUBLIC_KEY_BYTES,
                max_bytes: ML_DSA_87_PUBLIC_KEY_BYTES,
            },
            Self::MlDsa65 => ByteLengthBounds {
                min_bytes: ML_DSA_65_PUBLIC_KEY_BYTES,
                max_bytes: ML_DSA_65_PUBLIC_KEY_BYTES,
            },
            Self::CompositeMlDsa87EcdsaP384Sha512 => ByteLengthBounds {
                min_bytes: COMPOSITE_MLDSA87_P384_PUBLIC_KEY_BYTES,
                max_bytes: COMPOSITE_MLDSA87_P384_PUBLIC_KEY_BYTES,
            },
            Self::CompositeMlDsa65EcdsaP384Sha512 => ByteLengthBounds {
                min_bytes: COMPOSITE_MLDSA65_P384_PUBLIC_KEY_BYTES,
                max_bytes: COMPOSITE_MLDSA65_P384_PUBLIC_KEY_BYTES,
            },
            Self::Ed25519 => ByteLengthBounds {
                min_bytes: ED25519_PUBLIC_KEY_BYTES,
                max_bytes: ED25519_PUBLIC_KEY_BYTES,
            },
            Self::Secp256k1 => ByteLengthBounds {
                min_bytes: SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES,
                max_bytes: SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES,
            },
            Self::EcdsaP256 => ByteLengthBounds {
                min_bytes: ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES,
                max_bytes: ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES,
            },
            Self::EcdsaP384 => ByteLengthBounds {
                min_bytes: ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES,
                max_bytes: ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES,
            },
        }
    }

    /// Frames the injective domain-separated commitment preimage `b"CT-KEY-COMMIT-V1" || u16be(scheme_id) || u32be(|pk|) || pk` (`S42`).
    pub fn frame_commitment_preimage(self, public_key_bytes: &[u8]) -> KeyCommitmentPreimageReturn {
        let bounds = self.public_key_byte_bounds();
        let actual_bytes = public_key_bytes.len();
        if actual_bytes < bounds.min_bytes || actual_bytes > bounds.max_bytes {
            return Err(KeyCommitmentError::PublicKeyLengthOutOfBounds {
                scheme_id: self,
                min_bytes: bounds.min_bytes,
                max_bytes: bounds.max_bytes,
                actual_bytes,
            });
        }
        let valid_interior_ec_width = match self {
            Self::Secp256k1 => {
                actual_bytes == SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES
                    || actual_bytes == SECP256K1_RAW_PUBLIC_KEY_BYTES
                    || actual_bytes == SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES
            }
            Self::EcdsaP256 => {
                actual_bytes == ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES
                    || actual_bytes == ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES
            }
            Self::EcdsaP384 => {
                actual_bytes == ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES
                    || actual_bytes == ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES
            }
            Self::MlDsa87
            | Self::MlDsa65
            | Self::CompositeMlDsa87EcdsaP384Sha512
            | Self::CompositeMlDsa65EcdsaP384Sha512
            | Self::Ed25519 => true,
        };
        if !valid_interior_ec_width {
            return Err(KeyCommitmentError::InvalidEllipticCurvePublicKeyWidth {
                scheme_id: self,
                actual_bytes,
            });
        }
        let dims = checked_preimage_dimensions(actual_bytes)?;
        let mut preimage = Vec::with_capacity(dims.capacity);
        preimage.extend_from_slice(KEY_COMMITMENT_DOMAIN_TAG);
        preimage.extend_from_slice(&self.wire_code().to_be_bytes());
        preimage.extend_from_slice(&dims.pk_len_u32.to_be_bytes());
        preimage.extend_from_slice(public_key_bytes);
        Ok(preimage)
    }
}

impl TryFrom<&str> for SignatureSchemeId {
    type Error = KeyCommitmentError;

    fn try_from(value: &str) -> SignatureSchemeIdAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u16> for SignatureSchemeId {
    type Error = KeyCommitmentError;

    fn try_from(value: u16) -> SignatureSchemeIdAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
