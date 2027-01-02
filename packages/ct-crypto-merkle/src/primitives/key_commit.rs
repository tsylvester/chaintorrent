//! Closed `KeyCommitmentSchemeId` capabilities, injective `CT-KEY-COMMIT-V1` preimage framing,
//! and constant-time `KeyCommitment64` derivation and verification (`S42`).

use ct_canonical_frame::field_frame::ByteLengthBounds;
use subtle::{Choice, ConstantTimeEq};
use tiny_keccak::{CShake, Hasher};

use super::interface::{
    BYTES64_DIGEST_BYTES, COMPOSITE_MLDSA65_P384_PUBLIC_KEY_BYTES,
    COMPOSITE_MLDSA87_P384_PUBLIC_KEY_BYTES, CryptoPrimitivesError, DeriveKeyCommitmentParams,
    DeriveKeyCommitmentPayload, Digest64, ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES,
    ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES,
    ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES, ED25519_PUBLIC_KEY_BYTES,
    InternalPreimageDimensionsReturn, KEY_COMMITMENT_DOMAIN_TAG,
    KEY_COMMITMENT_PREIMAGE_LENGTH_BYTES, KEY_COMMITMENT_PREIMAGE_SCHEME_BYTES, KeyCommitment64,
    KeyCommitment64ConstructorParams, KeyCommitment64Return, KeyCommitmentPreimageReturn,
    KeyCommitmentSchemeId, KeyCommitmentSchemeIdAdmissionReturn, ML_DSA_65_PUBLIC_KEY_BYTES,
    ML_DSA_87_PUBLIC_KEY_BYTES, PreimageDimensions, SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES,
    SECP256K1_RAW_PUBLIC_KEY_BYTES, SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES,
    VerifyKeyCommitmentReturn,
};

pub(super) fn checked_preimage_dimensions(
    public_key_bytes: usize,
) -> InternalPreimageDimensionsReturn {
    let overflow = || CryptoPrimitivesError::PreimageLengthOverflow { public_key_bytes };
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

fn validate_public_key_width(
    scheme_id: KeyCommitmentSchemeId,
    public_key_bytes: &[u8],
) -> InternalPreimageDimensionsReturn {
    let bounds = scheme_id.public_key_byte_bounds();
    let actual_bytes = public_key_bytes.len();
    if actual_bytes < bounds.min_bytes || actual_bytes > bounds.max_bytes {
        return Err(CryptoPrimitivesError::PublicKeyLengthOutOfBounds {
            scheme_id,
            min_bytes: bounds.min_bytes,
            max_bytes: bounds.max_bytes,
            actual_bytes,
        });
    }
    let valid_interior_ec_width = match scheme_id {
        KeyCommitmentSchemeId::Secp256k1 => {
            actual_bytes == SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES
                || actual_bytes == SECP256K1_RAW_PUBLIC_KEY_BYTES
                || actual_bytes == SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES
        }
        KeyCommitmentSchemeId::EcdsaP256 => {
            actual_bytes == ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES
                || actual_bytes == ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES
        }
        KeyCommitmentSchemeId::EcdsaP384 => {
            actual_bytes == ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES
                || actual_bytes == ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES
        }
        KeyCommitmentSchemeId::MlDsa87
        | KeyCommitmentSchemeId::MlDsa65
        | KeyCommitmentSchemeId::CompositeMlDsa87EcdsaP384Sha512
        | KeyCommitmentSchemeId::CompositeMlDsa65EcdsaP384Sha512
        | KeyCommitmentSchemeId::Ed25519 => true,
    };
    if !valid_interior_ec_width {
        return Err(CryptoPrimitivesError::InvalidEllipticCurvePublicKeyWidth {
            scheme_id,
            actual_bytes,
        });
    }
    checked_preimage_dimensions(actual_bytes)
}

impl KeyCommitmentSchemeId {
    /// Complete ordered array of all eight closed [`KeyCommitmentSchemeId`] variants.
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

    /// Returns the total canonical lowercase snake-case spelling for this signature scheme.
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

    /// Admits boundary text into its owning [`KeyCommitmentSchemeId`] variant.
    pub fn try_from_name(name: &str) -> KeyCommitmentSchemeIdAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(CryptoPrimitivesError::UnknownKeyCommitmentSchemeName {
            unrecognized_name: name.to_owned(),
        })
    }

    /// Returns the distinct nonzero `u16` wire code (`0x0001_u16..=0x0008_u16`).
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

    /// Admits a boundary `u16` wire code into its owning [`KeyCommitmentSchemeId`] variant.
    pub fn try_from_wire_code(wire_code: u16) -> KeyCommitmentSchemeIdAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == wire_code {
                return Ok(variant);
            }
        }
        Err(CryptoPrimitivesError::UnknownKeyCommitmentSchemeWireCode { wire_code })
    }

    /// Returns `true` for post-quantum `ML-DSA` and `RFC 10073` `P-384` hybrid schemes.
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

    /// Returns `true` solely for [`KeyCommitmentSchemeId::MlDsa87`] (`X33` PQ rotation authority).
    #[must_use]
    pub const fn has_pq_rotation_authority(self) -> bool {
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

    /// Returns the inclusive canonical public-key [`ByteLengthBounds`] for `self`.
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

    /// Frames injective `b"CT-KEY-COMMIT-V1" || u16be(scheme_id) || u32be(|pk|) || pk` (`S42`).
    pub fn frame_commitment_preimage(self, public_key_bytes: &[u8]) -> KeyCommitmentPreimageReturn {
        let dims = validate_public_key_width(self, public_key_bytes)?;
        let mut preimage = Vec::with_capacity(dims.capacity);
        preimage.extend_from_slice(KEY_COMMITMENT_DOMAIN_TAG);
        preimage.extend_from_slice(&self.wire_code().to_be_bytes());
        preimage.extend_from_slice(&dims.pk_len_u32.to_be_bytes());
        preimage.extend_from_slice(public_key_bytes);
        Ok(preimage)
    }
}

impl TryFrom<&str> for KeyCommitmentSchemeId {
    type Error = CryptoPrimitivesError;

    fn try_from(value: &str) -> KeyCommitmentSchemeIdAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u16> for KeyCommitmentSchemeId {
    type Error = CryptoPrimitivesError;

    fn try_from(value: u16) -> KeyCommitmentSchemeIdAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ConstantTimeEq for KeyCommitment64 {
    fn ct_eq(&self, other: &Self) -> Choice {
        let scheme_eq = self
            .scheme_id
            .wire_code()
            .to_be_bytes()
            .ct_eq(&other.scheme_id.wire_code().to_be_bytes());
        let bytes_eq = self.bytes.ct_eq(&other.bytes);
        scheme_eq & bytes_eq
    }
}

impl PartialEq for KeyCommitment64 {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl core::hash::Hash for KeyCommitment64 {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.scheme_id.hash(state);
        self.bytes.hash(state);
    }
}

impl KeyCommitment64 {
    /// Admits a non-zero `64`-byte `CT-KEY-COMMIT-V1` commitment bound to `params.scheme_id`.
    pub fn try_new(params: KeyCommitment64ConstructorParams) -> KeyCommitment64Return {
        if bool::from(params.bytes.ct_eq(&[0_u8; BYTES64_DIGEST_BYTES])) {
            return Err(CryptoPrimitivesError::AllZeroKeyCommitment);
        }
        Ok(Self {
            scheme_id: params.scheme_id,
            bytes: params.bytes,
        })
    }

    /// Derives `cSHAKE256(b"CT-KEY-COMMIT-V1" || u16be(scheme_id) || u32be(|pk|) || pk, L = 512,
    /// N = b"", S = b"CT-KEY-COMMIT-V1")` directly into a `64`-byte [`KeyCommitment64`] without
    /// intermediate preimage heap allocation (`S42`).
    pub fn derive(
        params: DeriveKeyCommitmentParams,
        payload: DeriveKeyCommitmentPayload<'_>,
    ) -> KeyCommitment64Return {
        let dims = validate_public_key_width(params.scheme_id, payload.public_key_bytes)?;
        let mut cshake = CShake::v256(b"", KEY_COMMITMENT_DOMAIN_TAG);
        cshake.update(KEY_COMMITMENT_DOMAIN_TAG);
        cshake.update(&params.scheme_id.wire_code().to_be_bytes());
        cshake.update(&dims.pk_len_u32.to_be_bytes());
        cshake.update(payload.public_key_bytes);

        let mut bytes = [0_u8; BYTES64_DIGEST_BYTES];
        cshake.finalize(&mut bytes);
        Self::try_new(KeyCommitment64ConstructorParams {
            scheme_id: params.scheme_id,
            bytes,
        })
    }

    /// Verifies in constant time that `payload.public_key_bytes` derives `self` under
    /// `self.scheme_id()`.
    pub fn verify_public_key(
        &self,
        payload: DeriveKeyCommitmentPayload<'_>,
    ) -> VerifyKeyCommitmentReturn {
        let derived = Self::derive(
            DeriveKeyCommitmentParams {
                scheme_id: self.scheme_id,
            },
            payload,
        )?;
        if bool::from(self.ct_eq(&derived)) {
            Ok(())
        } else {
            Err(CryptoPrimitivesError::KeyCommitmentMismatch {
                scheme_id: self.scheme_id,
            })
        }
    }

    /// Returns the bound [`KeyCommitmentSchemeId`].
    #[must_use]
    pub const fn scheme_id(&self) -> KeyCommitmentSchemeId {
        self.scheme_id
    }

    /// Borrows the non-zero `64`-byte commitment array.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; BYTES64_DIGEST_BYTES] {
        &self.bytes
    }

    /// Copies out the non-zero `64`-byte commitment array by value.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; BYTES64_DIGEST_BYTES] {
        self.bytes
    }

    /// Projects the `64`-byte commitment onto [`Digest64`].
    #[must_use]
    pub const fn to_digest64(self) -> Digest64 {
        Digest64 { bytes: self.bytes }
    }

    /// Compares the `64`-byte commitment digest against `candidate` in constant time.
    #[must_use]
    pub fn ct_matches_bytes(&self, candidate: &[u8; BYTES64_DIGEST_BYTES]) -> bool {
        bool::from(self.bytes.ct_eq(candidate))
    }
}
