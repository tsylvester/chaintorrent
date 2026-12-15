//! Closed identifier methods, curve geometry/secret-descriptor projections, and secret-free `Display` / `Error` implementations for [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;

use super::interface::{
    BLS12_381_G1_COMPRESSED_BYTES, BLS12_381_G1_EVM_BYTES, BLS12_381_G2_COMPRESSED_BYTES,
    BLS12_381_G2_EVM_BYTES, BLS12_381_SCALAR_MODULUS_BE, BLS12_381_TARGET_GROUP_BYTES,
    BN254_G1_COMPRESSED_BYTES, BN254_G1_EVM_BYTES, BN254_G2_COMPRESSED_BYTES, BN254_G2_EVM_BYTES,
    BN254_SCALAR_MODULUS_BE, BN254_TARGET_GROUP_BYTES, IdentityPointPolicy,
    IdentityPointPolicyFromNameReturn, PairingCapabilityError, PairingCurveFromNameReturn,
    PairingCurveIdentifier, PairingGroupFromNameReturn, PairingGroupIdentifier,
    PairingIdentifierDomain, PairingVerifierFormFromNameReturn, PairingVerifierFormIdentifier,
    SCALAR_CANONICAL_BYTES, ScalarZeroPolicy, ScalarZeroPolicyFromNameReturn,
    SourceGroupEncodingFormat, SourceGroupEncodingFormatFromNameReturn,
    TargetGroupEncodingFromNameReturn, TargetGroupEncodingIdentifier,
};

impl PairingIdentifierDomain {
    /// Complete ordered array of all seven closed [`PairingIdentifierDomain`] variants in ascending `tag` order (`1_u8..=7_u8`).
    pub const ALL: [Self; 7] = [
        Self::Curve,
        Self::VerifierForm,
        Self::TargetGroupEncoding,
        Self::SourceGroupEncodingFormat,
        Self::Group,
        Self::ScalarZeroPolicy,
        Self::IdentityPointPolicy,
    ];

    /// Returns the total canonical snake-case spelling for this identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Curve => "curve",
            Self::VerifierForm => "verifier_form",
            Self::TargetGroupEncoding => "target_group_encoding",
            Self::SourceGroupEncodingFormat => "source_group_encoding_format",
            Self::Group => "group",
            Self::ScalarZeroPolicy => "scalar_zero_policy",
            Self::IdentityPointPolicy => "identity_point_policy",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=7_u8`) for this identifier domain.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Curve => 1_u8,
            Self::VerifierForm => 2_u8,
            Self::TargetGroupEncoding => 3_u8,
            Self::SourceGroupEncodingFormat => 4_u8,
            Self::Group => 5_u8,
            Self::ScalarZeroPolicy => 6_u8,
            Self::IdentityPointPolicy => 7_u8,
        }
    }
}

impl PairingCurveIdentifier {
    /// Complete ordered array of all closed [`PairingCurveIdentifier`] variants in ascending `tag` order (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::Bn254, Self::Bls12_381];

    /// Returns the canonical snake-case spelling (`"bn254"` or `"bls12_381"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bn254 => "bn254",
            Self::Bls12_381 => "bls12_381",
        }
    }

    /// Admits boundary curve identifier text without retaining unrecognized text.
    pub fn from_name(name: &str) -> PairingCurveFromNameReturn {
        match name {
            "bn254" => Ok(Self::Bn254),
            "bls12_381" => Ok(Self::Bls12_381),
            _ => Err(PairingCapabilityError::UnrecognizedIdentifier {
                domain: PairingIdentifierDomain::Curve,
            }),
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Bn254 => 1_u8,
            Self::Bls12_381 => 2_u8,
        }
    }

    /// Returns the `32`-byte big-endian prime subgroup order `r` for this curve.
    #[must_use]
    pub const fn scalar_modulus_be(self) -> [u8; SCALAR_CANONICAL_BYTES] {
        match self {
            Self::Bn254 => BN254_SCALAR_MODULUS_BE,
            Self::Bls12_381 => BLS12_381_SCALAR_MODULUS_BE,
        }
    }

    /// Returns the canonical on-chain [`PairingVerifierFormIdentifier`] for this curve.
    #[must_use]
    pub const fn verifier_form(self) -> PairingVerifierFormIdentifier {
        match self {
            Self::Bn254 => PairingVerifierFormIdentifier::G1ArithmeticOnly,
            Self::Bls12_381 => PairingVerifierFormIdentifier::BothSourceGroupsMsm,
        }
    }

    /// Returns the canonical exact `(p^12 - 1) / r` [`TargetGroupEncodingIdentifier`] for this curve.
    #[must_use]
    pub const fn canonical_target_group_encoding(self) -> TargetGroupEncodingIdentifier {
        match self {
            Self::Bn254 => TargetGroupEncodingIdentifier::Bn254Eip197,
            Self::Bls12_381 => TargetGroupEncodingIdentifier::Bls12_381Cfrg,
        }
    }

    /// Returns the encoded `G1` wire byte length for `(self, format)`.
    #[must_use]
    pub const fn g1_encoded_byte_length(self, format: SourceGroupEncodingFormat) -> usize {
        match self {
            Self::Bn254 => match format {
                SourceGroupEncodingFormat::EvmPrecompile => BN254_G1_EVM_BYTES,
                SourceGroupEncodingFormat::Compressed => BN254_G1_COMPRESSED_BYTES,
            },
            Self::Bls12_381 => match format {
                SourceGroupEncodingFormat::EvmPrecompile => BLS12_381_G1_EVM_BYTES,
                SourceGroupEncodingFormat::Compressed => BLS12_381_G1_COMPRESSED_BYTES,
            },
        }
    }

    /// Returns the encoded `G2` wire byte length for `(self, format)`.
    #[must_use]
    pub const fn g2_encoded_byte_length(self, format: SourceGroupEncodingFormat) -> usize {
        match self {
            Self::Bn254 => match format {
                SourceGroupEncodingFormat::EvmPrecompile => BN254_G2_EVM_BYTES,
                SourceGroupEncodingFormat::Compressed => BN254_G2_COMPRESSED_BYTES,
            },
            Self::Bls12_381 => match format {
                SourceGroupEncodingFormat::EvmPrecompile => BLS12_381_G2_EVM_BYTES,
                SourceGroupEncodingFormat::Compressed => BLS12_381_G2_COMPRESSED_BYTES,
            },
        }
    }

    /// Returns the exact `(p^12 - 1) / r` `12`-coefficient `GT` byte length (`384` or `576`).
    #[must_use]
    pub const fn target_group_byte_length(self) -> usize {
        match self {
            Self::Bn254 => BN254_TARGET_GROUP_BYTES,
            Self::Bls12_381 => BLS12_381_TARGET_GROUP_BYTES,
        }
    }

    /// Returns the `32`-byte memory-only [`SecretFormDescriptor::EphemeralPairingSecret`] for `Fr` scalars on this curve.
    #[must_use]
    pub const fn ephemeral_scalar_secret_form(self) -> SecretFormDescriptor {
        match self {
            Self::Bn254 | Self::Bls12_381 => SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: SCALAR_CANONICAL_BYTES,
            },
        }
    }

    /// Returns the `384`-byte or `576`-byte memory-only [`SecretFormDescriptor::EphemeralPairingSecret`] for `GT` elements on this curve.
    #[must_use]
    pub const fn ephemeral_target_group_secret_form(self) -> SecretFormDescriptor {
        SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: self.target_group_byte_length(),
        }
    }
}

impl PairingVerifierFormIdentifier {
    /// Complete ordered array of all closed [`PairingVerifierFormIdentifier`] variants in ascending `tag` order (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::G1ArithmeticOnly, Self::BothSourceGroupsMsm];

    /// Returns the canonical snake-case spelling for this verifier-form capability.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::G1ArithmeticOnly => "g1_arithmetic_and_pairing_product",
            Self::BothSourceGroupsMsm => "g1_and_g2_msm_with_pairing_product",
        }
    }

    /// Admits boundary verifier-form identifier text.
    pub fn from_name(name: &str) -> PairingVerifierFormFromNameReturn {
        match name {
            "g1_arithmetic_and_pairing_product" => Ok(Self::G1ArithmeticOnly),
            "g1_and_g2_msm_with_pairing_product" => Ok(Self::BothSourceGroupsMsm),
            _ => Err(PairingCapabilityError::UnrecognizedIdentifier {
                domain: PairingIdentifierDomain::VerifierForm,
            }),
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::G1ArithmeticOnly => 1_u8,
            Self::BothSourceGroupsMsm => 2_u8,
        }
    }

    /// Returns `true` iff verifier precompiles expose native `G2` arithmetic (`true` on `BLS12-381`, `false` on `BN254`).
    #[must_use]
    pub const fn supports_verifier_g2_arithmetic(self) -> bool {
        match self {
            Self::G1ArithmeticOnly => false,
            Self::BothSourceGroupsMsm => true,
        }
    }
}

impl TargetGroupEncodingIdentifier {
    /// Complete ordered array of all closed [`TargetGroupEncodingIdentifier`] variants in ascending `tag` order (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::Bn254Eip197, Self::Bls12_381Cfrg];

    /// Returns the canonical snake-case spelling for this target-group `GT` encoding.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bn254Eip197 => "bn254_eip197_optimal_ate_exact",
            Self::Bls12_381Cfrg => "bls12_381_cfrg_optimal_ate_exact",
        }
    }

    /// Admits boundary target-group encoding identifier text.
    pub fn from_name(name: &str) -> TargetGroupEncodingFromNameReturn {
        match name {
            "bn254_eip197_optimal_ate_exact" => Ok(Self::Bn254Eip197),
            "bls12_381_cfrg_optimal_ate_exact" => Ok(Self::Bls12_381Cfrg),
            _ => Err(PairingCapabilityError::UnrecognizedIdentifier {
                domain: PairingIdentifierDomain::TargetGroupEncoding,
            }),
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Bn254Eip197 => 1_u8,
            Self::Bls12_381Cfrg => 2_u8,
        }
    }

    /// Returns the owning [`PairingCurveIdentifier`] of this target-group encoding.
    #[must_use]
    pub const fn curve(self) -> PairingCurveIdentifier {
        match self {
            Self::Bn254Eip197 => PairingCurveIdentifier::Bn254,
            Self::Bls12_381Cfrg => PairingCurveIdentifier::Bls12_381,
        }
    }

    /// Returns the unpadded `12`-coefficient `Fp12` byte length (`384` or `576`).
    #[must_use]
    pub const fn encoded_byte_length(self) -> usize {
        match self {
            Self::Bn254Eip197 => BN254_TARGET_GROUP_BYTES,
            Self::Bls12_381Cfrg => BLS12_381_TARGET_GROUP_BYTES,
        }
    }
}

impl SourceGroupEncodingFormat {
    /// Complete ordered array of all closed [`SourceGroupEncodingFormat`] variants in ascending `tag` order (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::EvmPrecompile, Self::Compressed];

    /// Returns the canonical snake-case spelling (`"evm_precompile"` or `"compressed"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EvmPrecompile => "evm_precompile",
            Self::Compressed => "compressed",
        }
    }

    /// Admits boundary source-group encoding format text.
    pub fn from_name(name: &str) -> SourceGroupEncodingFormatFromNameReturn {
        match name {
            "evm_precompile" => Ok(Self::EvmPrecompile),
            "compressed" => Ok(Self::Compressed),
            _ => Err(PairingCapabilityError::UnrecognizedIdentifier {
                domain: PairingIdentifierDomain::SourceGroupEncodingFormat,
            }),
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::EvmPrecompile => 1_u8,
            Self::Compressed => 2_u8,
        }
    }
}

impl PairingGroupIdentifier {
    /// Complete ordered array of all closed [`PairingGroupIdentifier`] variants in ascending `tag` order (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::G1, Self::G2];

    /// Returns the canonical snake-case spelling (`"g1"` or `"g2"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::G1 => "g1",
            Self::G2 => "g2",
        }
    }

    /// Admits boundary source-group identifier text.
    pub fn from_name(name: &str) -> PairingGroupFromNameReturn {
        match name {
            "g1" => Ok(Self::G1),
            "g2" => Ok(Self::G2),
            _ => Err(PairingCapabilityError::UnrecognizedIdentifier {
                domain: PairingIdentifierDomain::Group,
            }),
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::G1 => 1_u8,
            Self::G2 => 2_u8,
        }
    }
}

impl ScalarZeroPolicy {
    /// Complete ordered array of all closed [`ScalarZeroPolicy`] variants in ascending `tag` order (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::Allow, Self::Reject];

    /// Returns the canonical snake-case spelling (`"allow_zero"` or `"require_non_zero"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Allow => "allow_zero",
            Self::Reject => "require_non_zero",
        }
    }

    /// Admits boundary scalar zero-policy identifier text.
    pub fn from_name(name: &str) -> ScalarZeroPolicyFromNameReturn {
        match name {
            "allow_zero" => Ok(Self::Allow),
            "require_non_zero" => Ok(Self::Reject),
            _ => Err(PairingCapabilityError::UnrecognizedIdentifier {
                domain: PairingIdentifierDomain::ScalarZeroPolicy,
            }),
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Allow => 1_u8,
            Self::Reject => 2_u8,
        }
    }
}

impl IdentityPointPolicy {
    /// Complete ordered array of all closed [`IdentityPointPolicy`] variants in ascending `tag` order (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::Allow, Self::Reject];

    /// Returns the canonical snake-case spelling (`"allow_identity"` or `"reject_identity"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Allow => "allow_identity",
            Self::Reject => "reject_identity",
        }
    }

    /// Admits boundary identity-point policy identifier text.
    pub fn from_name(name: &str) -> IdentityPointPolicyFromNameReturn {
        match name {
            "allow_identity" => Ok(Self::Allow),
            "reject_identity" => Ok(Self::Reject),
            _ => Err(PairingCapabilityError::UnrecognizedIdentifier {
                domain: PairingIdentifierDomain::IdentityPointPolicy,
            }),
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Allow => 1_u8,
            Self::Reject => 2_u8,
        }
    }
}

impl Display for PairingCapabilityError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnrecognizedIdentifier { domain } => {
                write!(
                    f,
                    "unrecognized pairing identifier in domain {}",
                    domain.name()
                )
            }
            Self::VerifierFormIncompatibleWithCurve {
                curve,
                verifier_form,
            } => write!(
                f,
                "verifier form {} is incompatible with curve {}",
                verifier_form.name(),
                curve.name()
            ),
            Self::TargetEncodingIncompatibleWithCurve {
                curve,
                target_group_encoding,
            } => write!(
                f,
                "target-group encoding {} is incompatible with curve {}",
                target_group_encoding.name(),
                curve.name()
            ),
            Self::ScalarModulusIncompatibleWithCurve { curve } => write!(
                f,
                "scalar modulus disagrees with prime subgroup order of curve {}",
                curve.name()
            ),
            Self::CollaboratorCurveMismatch { expected, actual } => write!(
                f,
                "collaborator curve mismatch: expected {}, actual {}",
                expected.name(),
                actual.name()
            ),
            Self::CollaboratorVerifierFormMismatch { expected, actual } => write!(
                f,
                "collaborator verifier form mismatch: expected {}, actual {}",
                expected.name(),
                actual.name()
            ),
            Self::CollaboratorTargetEncodingMismatch { expected, actual } => write!(
                f,
                "collaborator target-group encoding mismatch: expected {}, actual {}",
                expected.name(),
                actual.name()
            ),
            Self::CollaboratorScalarModulusMismatch { curve } => write!(
                f,
                "collaborator scalar modulus mismatch for curve {}",
                curve.name()
            ),
            Self::InvalidScalarByteLength {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "invalid scalar byte length: expected {expected_bytes}, actual {actual_bytes}"
            ),
            Self::NonCanonicalScalar { curve } => write!(
                f,
                "non-canonical unreduced scalar encoding for curve {}",
                curve.name()
            ),
            Self::ZeroScalarDisallowed { curve } => {
                write!(f, "zero scalar is disallowed on curve {}", curve.name())
            }
            Self::InvalidPointByteLength {
                curve,
                group,
                format,
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "invalid {} {} point byte length on {}: expected {expected_bytes}, actual {actual_bytes}",
                format.name(),
                group.name(),
                curve.name()
            ),
            Self::MalformedPointEncodingFlags {
                curve,
                group,
                format,
            } => write!(
                f,
                "malformed {} point flags or padding for {} on {}",
                format.name(),
                group.name(),
                curve.name()
            ),
            Self::CoordinateOutOfField { curve, group } => write!(
                f,
                "base-field coordinate out of field for {} on {}",
                group.name(),
                curve.name()
            ),
            Self::PointNotOnCurve { curve, group } => write!(
                f,
                "decoded coordinates are not on the {} curve/twist locus of {}",
                group.name(),
                curve.name()
            ),
            Self::PointOutsidePrimeSubgroup { curve, group } => write!(
                f,
                "point lies outside the prime-order r-torsion subgroup of {} on {}",
                group.name(),
                curve.name()
            ),
            Self::IdentityPointDisallowed { curve, group } => write!(
                f,
                "identity point is disallowed in {} on {}",
                group.name(),
                curve.name()
            ),
            Self::EmptyMsmTerms { group } => {
                write!(
                    f,
                    "multi-scalar multiplication terms must not be empty in {}",
                    group.name()
                )
            }
            Self::MsmTermsExceedMaximum {
                group,
                actual_terms,
                max_terms,
            } => write!(
                f,
                "{} multi-scalar multiplication term count {actual_terms} exceeds maximum {max_terms}",
                group.name()
            ),
            Self::EmptyPairingTerms => {
                write!(f, "pairing-product terms slice must not be empty")
            }
            Self::PairingTermsExceedMaximum {
                actual_pairs,
                max_pairs,
            } => write!(
                f,
                "pairing-product pair count {actual_pairs} exceeds maximum {max_pairs}"
            ),
            Self::SecretWrapper { source } => {
                write!(f, "secret wrapper custody error: {source}")
            }
        }
    }
}

impl Error for PairingCapabilityError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper { source } => Some(source),
            Self::UnrecognizedIdentifier { .. }
            | Self::VerifierFormIncompatibleWithCurve { .. }
            | Self::TargetEncodingIncompatibleWithCurve { .. }
            | Self::ScalarModulusIncompatibleWithCurve { .. }
            | Self::CollaboratorCurveMismatch { .. }
            | Self::CollaboratorVerifierFormMismatch { .. }
            | Self::CollaboratorTargetEncodingMismatch { .. }
            | Self::CollaboratorScalarModulusMismatch { .. }
            | Self::InvalidScalarByteLength { .. }
            | Self::NonCanonicalScalar { .. }
            | Self::ZeroScalarDisallowed { .. }
            | Self::InvalidPointByteLength { .. }
            | Self::MalformedPointEncodingFlags { .. }
            | Self::CoordinateOutOfField { .. }
            | Self::PointNotOnCurve { .. }
            | Self::PointOutsidePrimeSubgroup { .. }
            | Self::IdentityPointDisallowed { .. }
            | Self::EmptyMsmTerms { .. }
            | Self::MsmTermsExceedMaximum { .. }
            | Self::EmptyPairingTerms
            | Self::PairingTermsExceedMaximum { .. } => None,
        }
    }
}
