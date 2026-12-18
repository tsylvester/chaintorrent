//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::MlweEnvelopePopError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::MlweEnvelopePopError;

impl Display for MlweEnvelopePopError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownSecurityCategoryName { unrecognized_name } => write!(
                f,
                "unrecognized Module-LWE security category name: {unrecognized_name}"
            ),
            Self::UnknownParameterPresetName { unrecognized_name } => write!(
                f,
                "unrecognized Module-LWE parameter preset name: {unrecognized_name}"
            ),
            Self::UnknownPackedComponentName { unrecognized_name } => write!(
                f,
                "unrecognized Module-LWE packed component name: {unrecognized_name}"
            ),
            Self::UnsupportedEnvelopeAlgebra { algebra } => write!(
                f,
                "envelope algebra {} is not a Module-LWE recipient delivery algebra",
                algebra.name()
            ),
            Self::CategoryMismatch {
                expected_category,
                actual_category,
            } => write!(
                f,
                "Module-LWE security category mismatch: expected {}, got {}",
                expected_category.name(),
                actual_category.name()
            ),
            Self::IncompatibleCredentialForm {
                envelope_algebra,
                credential_form,
            } => write!(
                f,
                "envelope algebra {} does not admit credential form {}",
                envelope_algebra.name(),
                credential_form.name()
            ),
            Self::PrimaryDegreeRequired { actual_degree } => write!(
                f,
                "Module-LWE envelope requires Primary256 degree, got {}",
                actual_degree.name()
            ),
            Self::ModulusSplittingNotFiveModEight {
                modulus,
                actual_kind,
            } => write!(
                f,
                "Module-LWE modulus {modulus} has splitting {}, expected five_mod_eight",
                actual_kind.name()
            ),
            Self::RecipientRankOutOfBounds {
                min_nu_env,
                max_nu_env,
                actual_nu_env,
            } => write!(
                f,
                "Module-LWE recipient rank {actual_nu_env} out of bounds [{min_nu_env}, {max_nu_env}]"
            ),
            Self::PayloadDimensionOutOfBounds {
                min_len,
                max_len,
                actual_len,
            } => write!(
                f,
                "credential tail dimension {actual_len} out of bounds [{min_len}, {max_len}]"
            ),
            Self::KemModulusTooSmallForZeroError {
                modulus,
                nu_env,
                kem_message_scale,
                required_strict_lower_bound,
            } => write!(
                f,
                "prime modulus {modulus} at nu_env={nu_env} yields kem_message_scale={kem_message_scale}, must exceed {required_strict_lower_bound}"
            ),
            Self::PayloadBoundExceedsWrapFreeLimit {
                modulus,
                max_payload_abs_bound,
                actual_payload_abs_bound,
            } => write!(
                f,
                "payload_abs_bound {actual_payload_abs_bound} outside 1..={max_payload_abs_bound} for modulus {modulus}"
            ),
            Self::PackedWidthOutsideProductBounds {
                component,
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "packed width {actual_bytes}B for {} outside product bounds [{min_bytes}, {max_bytes}]",
                component.name()
            ),
            Self::PopAbdlopConfigurationInvalid => write!(
                f,
                "T1 short-key PoP ABDLOP configuration violates Primary256 CompositeCrt(p, q_2) or row/evaluation invariants"
            ),
            Self::PopNormBoundInvalid {
                pop_bound_squared,
                min_cbd2_bound_squared,
                pop_modulus,
            } => write!(
                f,
                "T1 PoP bound_squared {pop_bound_squared} violates min {min_cbd2_bound_squared}, wrap-free q_pop={pop_modulus}, or 2*B_pop < p"
            ),
            Self::PopRejectionBudgetOutOfBounds {
                min_trials,
                max_trials,
                actual_trials,
            } => write!(
                f,
                "T1 PoP rejection trial budget {actual_trials} out of bounds [{min_trials}, {max_trials}]"
            ),
            Self::ZeroMatrixSeed => write!(f, "Module-LWE public matrix_seed_b cannot be all-zero"),
            Self::ZeroParameterSetDigest => {
                write!(f, "deployment parameter_set_digest cannot be all-zero")
            }
            Self::InvalidRegistrationContext => write!(
                f,
                "T1 PoP registration context carries zero digest, zero wire/scheme code, or invalid 20/64-byte principal"
            ),
            Self::SeedByteLengthOutOfBounds {
                min_byte_length,
                max_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "sampler seed byte length {actual_byte_length} out of bounds [{min_byte_length}, {max_byte_length}]"
            ),
            Self::SingleUseSeedNotSecret {
                actual_payload_kind,
            } => write!(
                f,
                "single-use wrap seed must carry secret payload, got {}",
                actual_payload_kind.name()
            ),
            Self::TranscriptContextExceedsMaximum {
                max_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "transcript_context length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::ParameterSetMismatch => {
                write!(
                    f,
                    "operand parameter set, ring, or seed disagrees with target Module-LWE parameters"
                )
            }
            Self::VectorLengthMismatch {
                expected_length,
                actual_length,
            } => write!(
                f,
                "polynomial vector length mismatch: expected {expected_length}, got {actual_length}"
            ),
            Self::PackedByteLengthMismatch {
                component,
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "packed byte length mismatch on {}: expected {expected_bytes}B, got {actual_bytes}B",
                component.name()
            ),
            Self::SecretMaterialKindMismatch {
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "SecretWrapper material kind mismatch: expected {}, got {}",
                expected_kind.name(),
                actual_kind.name()
            ),
            Self::SecretCoefficientOutOfBounds {
                polynomial_index,
                coefficient_index,
                max_abs_bound,
            } => write!(
                f,
                "secret coefficient at polynomial {polynomial_index}, index {coefficient_index} exceeds magnitude bound {max_abs_bound}"
            ),
            Self::DegenerateZeroPublicKey => {
                write!(
                    f,
                    "recipient Module-LWE public key vector t_B cannot be all-zero"
                )
            }
            Self::DegenerateZeroSecretKey => {
                write!(
                    f,
                    "recipient Module-LWE secret key vector s_B cannot be all-zero"
                )
            }
            Self::DegenerateZeroWrapCoins => {
                write!(f, "Module-LWE wrap coins cannot be algebraically all-zero")
            }
            Self::DegenerateZeroCredentialPayload => {
                write!(
                    f,
                    "credential tail payload e_rest cannot be algebraically all-zero"
                )
            }
            Self::DegenerateZeroCiphertext => {
                write!(
                    f,
                    "Module-LWE envelope ciphertext component cannot be all-zero"
                )
            }
            Self::SecretKeyPublicKeyMismatch => write!(
                f,
                "recipient secret key s_B does not form a valid short CBD_2 preimage of public key (seed_B, t_B)"
            ),
            Self::PopRejectionBudgetExhausted { max_trials } => write!(
                f,
                "T1 short-key PoP rejection sampling exhausted budget of {max_trials} trials"
            ),
            Self::InvalidPopProofEncoding => {
                write!(
                    f,
                    "T1 short-key PoP wire payload failed length or canonical framing checks"
                )
            }
            Self::PopChallengeMismatch => write!(
                f,
                "replayed E84 QROM symmetric challenge disagrees with T1 PoP proof challenge"
            ),
            Self::PopQuadraticNormRelationMismatch => {
                write!(
                    f,
                    "T1 PoP RO3-batched R_{{q_pop}} quadratic norm verification failed"
                )
            }
            Self::PopLinearKeyRelationMismatch => write!(
                f,
                "T1 PoP primary-factor R_p linear Module-LWE key relation failed"
            ),
            Self::KemDecryptionNoiseOutOfBounds {
                coefficient_index,
                max_kem_noise,
            } => write!(
                f,
                "KEM decryption noise at index {coefficient_index} exceeded bound {max_kem_noise}"
            ),
            Self::StreamNoiseOutOfBounds {
                polynomial_index,
                coefficient_index,
                max_stream_noise,
            } => write!(
                f,
                "stream unmasking noise at polynomial {polynomial_index}, index {coefficient_index} exceeded bound {max_stream_noise}"
            ),
            Self::PayloadCoefficientOutOfBounds {
                polynomial_index,
                coefficient_index,
                max_payload_abs_bound,
            } => write!(
                f,
                "credential payload coefficient at polynomial {polynomial_index}, index {coefficient_index} exceeded bound {max_payload_abs_bound}"
            ),
            Self::SecretWrapper(inner) => Display::fmt(inner, f),
            Self::SingleUseWrapper(inner) => Display::fmt(inner, f),
            Self::CredentialForms(inner) => Display::fmt(inner, f),
            Self::EnvelopeForms(inner) => Display::fmt(inner, f),
            Self::LatticeRing(inner) => Display::fmt(inner, f),
            Self::DiscreteGaussian(inner) => Display::fmt(inner, f),
            Self::AbdlopCommitment(inner) => Display::fmt(inner, f),
        }
    }
}

impl Error for MlweEnvelopePopError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(inner) => Some(inner),
            Self::SingleUseWrapper(inner) => Some(inner),
            Self::CredentialForms(inner) => Some(inner),
            Self::EnvelopeForms(inner) => Some(inner),
            Self::LatticeRing(inner) => Some(inner),
            Self::DiscreteGaussian(inner) => Some(inner),
            Self::AbdlopCommitment(inner) => Some(inner),
            Self::UnknownSecurityCategoryName { .. }
            | Self::UnknownParameterPresetName { .. }
            | Self::UnknownPackedComponentName { .. }
            | Self::UnsupportedEnvelopeAlgebra { .. }
            | Self::CategoryMismatch { .. }
            | Self::IncompatibleCredentialForm { .. }
            | Self::PrimaryDegreeRequired { .. }
            | Self::ModulusSplittingNotFiveModEight { .. }
            | Self::RecipientRankOutOfBounds { .. }
            | Self::PayloadDimensionOutOfBounds { .. }
            | Self::KemModulusTooSmallForZeroError { .. }
            | Self::PayloadBoundExceedsWrapFreeLimit { .. }
            | Self::PackedWidthOutsideProductBounds { .. }
            | Self::PopAbdlopConfigurationInvalid
            | Self::PopNormBoundInvalid { .. }
            | Self::PopRejectionBudgetOutOfBounds { .. }
            | Self::ZeroMatrixSeed
            | Self::ZeroParameterSetDigest
            | Self::InvalidRegistrationContext
            | Self::SeedByteLengthOutOfBounds { .. }
            | Self::SingleUseSeedNotSecret { .. }
            | Self::TranscriptContextExceedsMaximum { .. }
            | Self::ParameterSetMismatch
            | Self::VectorLengthMismatch { .. }
            | Self::PackedByteLengthMismatch { .. }
            | Self::SecretMaterialKindMismatch { .. }
            | Self::SecretCoefficientOutOfBounds { .. }
            | Self::DegenerateZeroPublicKey
            | Self::DegenerateZeroSecretKey
            | Self::DegenerateZeroWrapCoins
            | Self::DegenerateZeroCredentialPayload
            | Self::DegenerateZeroCiphertext
            | Self::SecretKeyPublicKeyMismatch
            | Self::PopRejectionBudgetExhausted { .. }
            | Self::InvalidPopProofEncoding
            | Self::PopChallengeMismatch
            | Self::PopQuadraticNormRelationMismatch
            | Self::PopLinearKeyRelationMismatch
            | Self::KemDecryptionNoiseOutOfBounds { .. }
            | Self::StreamNoiseOutOfBounds { .. }
            | Self::PayloadCoefficientOutOfBounds { .. } => None,
        }
    }
}
