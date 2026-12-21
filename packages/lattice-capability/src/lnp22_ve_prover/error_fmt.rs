//! Secret-free exhaustive `std::fmt::Display` and `std::error::Error` implementations for
//! [`super::Lnp22VeProverError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface_error::Lnp22VeProverError;

impl Display for Lnp22VeProverError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownParameterPresetName { unrecognized_name } => {
                write!(f, "unknown LNP22 VE parameter preset '{unrecognized_name}'")
            }
            Self::UnknownHintInvariantKindName { unrecognized_name } => {
                write!(f, "unknown LNP22 VE hint-invariant kind '{unrecognized_name}'")
            }
            Self::UnknownExactNormClaimKindName { unrecognized_name } => {
                write!(f, "unknown LNP22 VE exact-norm claim kind '{unrecognized_name}'")
            }
            Self::UnknownWireSectionName { unrecognized_name } => {
                write!(f, "unknown LNP22 VE wire section '{unrecognized_name}'")
            }
            Self::PrimaryDegreeRequired { actual_degree } => write!(
                f,
                "LNP22 VE requires CyclotomicDegree::Primary256, received '{}'",
                actual_degree.name()
            ),
            Self::ModulusSplittingNotFiveModEight {
                modulus,
                actual_kind,
            } => write!(
                f,
                "LNP22 VE requires FiveModEight prime modulus, modulus {modulus} has '{}'",
                actual_kind.name()
            ),
            Self::UnsupportedVerifierForm { verifier_form } => write!(
                f,
                "verifier form '{}' is not supported for this LNP22 VE operation",
                verifier_form.name()
            ),
            Self::UnsupportedCredentialForm { credential_form } => write!(
                f,
                "credential form '{}' is not a lattice-backed C12-MP or Alternative D suite",
                credential_form.name()
            ),
            Self::CategoryVerifierMismatch {
                expected_capability,
                verifier_form,
            } => write!(
                f,
                "verifier form '{}' disagrees with expected capability choice '{}'",
                verifier_form.name(),
                expected_capability.name()
            ),
            Self::BindingRegimeMismatch {
                expected_regime,
                actual_regime,
            } => write!(
                f,
                "ABDLOP binding regime mismatch: expected '{}', received '{}'",
                expected_regime.name(),
                actual_regime.name()
            ),
            Self::HintInvariantKindMismatch {
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "LNP22 VE hint-invariant kind mismatch: expected '{}', received '{}'",
                expected_kind.name(),
                actual_kind.name()
            ),
            Self::ModuleRankOutOfBounds {
                min_rank,
                max_rank,
                actual_rank,
            } => write!(
                f,
                "LNP22 VE module rank {actual_rank} lies outside {min_rank}..={max_rank}"
            ),
            Self::CredentialTailDimensionOutOfBounds {
                min_len,
                max_len,
                actual_len,
            } => write!(
                f,
                "LNP22 VE credential tail dimension {actual_len} lies outside {min_len}..={max_len}"
            ),
            Self::RecipientRankOutOfBounds {
                min_nu_env,
                max_nu_env,
                actual_nu_env,
            } => write!(
                f,
                "LNP22 VE recipient Module-LWE rank {actual_nu_env} lies outside {min_nu_env}..={max_nu_env}"
            ),
            Self::AbdlopConfigurationInvalid => {
                f.write_str("LNP22 VE ABDLOP composite-CRT, KEM-scale, or dimension configuration is invalid")
            }
            Self::ExactNormThresholdInvalid => {
                f.write_str("LNP22 VE exact zero-slack norm bound is zero, unordered, or exceeds wrap-free limit")
            }
            Self::WrapFreeModulusTooSmall {
                claim_kind,
                bound_squared,
                projection_l2_bound_squared,
                modulus,
            } => write!(
                f,
                "claim '{}' violates E77 Theorem 5.3 wrap-free bound: 3 * {bound_squared} + {projection_l2_bound_squared} >= {modulus}",
                claim_kind.name()
            ),
            Self::RejectionBudgetOutOfBounds {
                min_trials,
                max_trials,
                actual_trials,
            } => write!(
                f,
                "LNP22 VE rejection trial budget {actual_trials} lies outside {min_trials}..={max_trials}"
            ),
            Self::ProofWireWidthOutsideProductBounds {
                binding_regime,
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "LNP22 VE '{}' encoded proof length {actual_bytes} lies outside {min_bytes}..={max_bytes}",
                binding_regime.name()
            ),
            Self::ZeroParameterSetDigest => {
                f.write_str("LNP22 VE 64-byte parameter_set_digest must not be all-zero")
            }
            Self::ParameterSetMismatch => {
                f.write_str("LNP22 VE operand disagrees with governing Lnp22VeParameterSet")
            }
            Self::ParameterSetDigestMismatch => {
                f.write_str("LNP22 VE parameter_set_digest disagrees with prepared public parameters")
            }
            Self::IdentityScopeMismatch {
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "LNP22 VE identity scope mismatch: expected '{}', received '{}'",
                expected_scope.name(),
                actual_scope.name()
            ),
            Self::HolderAssistedGrantRefusedForEntitlement { purpose } => write!(
                f,
                "holder-assisted purpose '{}' is refused under entitlement identity scope (CD-08)",
                purpose.name()
            ),
            Self::PurposeDisallowedForStatement {
                statement_form,
                purpose,
            } => write!(
                f,
                "delivery purpose '{}' is disallowed for statement form '{}'",
                purpose.name(),
                statement_form.name()
            ),
            Self::WitnessOriginMismatch {
                expected_origin,
                actual_origin,
            } => write!(
                f,
                "witness origin mismatch: expected '{}', received '{}'",
                expected_origin.name(),
                actual_origin.name()
            ),
            Self::MissingSharedT3ContextDigest => {
                f.write_str("Alternative D conjunctive statement requires a non-zero shared_t3_context_digest")
            }
            Self::UnexpectedSharedT3ContextDigest => {
                f.write_str("pure-PQ unchained LNP22 statement must not carry a shared_t3_context_digest")
            }
            Self::SeedByteLengthOutOfBounds {
                min_byte_length,
                max_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "proving seed byte length {actual_byte_length} lies outside {min_byte_length}..={max_byte_length}"
            ),
            Self::SingleUseCoinNotSecret { actual_kind } => write!(
                f,
                "single-use proving coin must carry secret payload, received '{}'",
                actual_kind.name()
            ),
            Self::TranscriptContextExceedsMaximum {
                max_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "transcript_context length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::VectorLengthMismatch {
                expected_length,
                actual_length,
            } => write!(
                f,
                "LNP22 VE vector length mismatch: expected {expected_length}, received {actual_length}"
            ),
            Self::PolynomialDegreeMismatch {
                expected_degree,
                actual_degree,
            } => write!(
                f,
                "polynomial degree mismatch: expected '{}', received '{}'",
                expected_degree.name(),
                actual_degree.name()
            ),
            Self::DegenerateZeroPublicComponent => {
                f.write_str("LNP22 VE public seed, matrix, syndrome, hint, key, or envelope component is all-zero")
            }
            Self::DegenerateZeroWitnessMaterial => {
                f.write_str("LNP22 VE secret witness material is all-zero or violates binary/CBD2 amplitude bounds")
            }
            Self::CosetPerturbationOutOfBounds { max_coset_r_linf } => write!(
                f,
                "transfer coset perturbation r is zero or exceeds L_inf bound {max_coset_r_linf}"
            ),
            Self::AHeadInfinityBoundExceeded { max_a_head_linf } => write!(
                f,
                "credential head vector a_head exceeds L_inf ceiling {max_a_head_linf}"
            ),
            Self::CredentialSyndromeMismatch { row_index } => write!(
                f,
                "credential syndrome equation a_head + A_rest * e_rest == u (mod p) failed at row {row_index}"
            ),
            Self::CredentialNormBoundExceeded {
                max_linf,
                max_l2_squared,
            } => write!(
                f,
                "credential e = (a_head, e_rest) exceeds exact bound (L_inf <= {max_linf}, L_2^2 <= {max_l2_squared})"
            ),
            Self::HintInvariantNormExceeded {
                claim_kind,
                max_l2_squared,
            } => write!(
                f,
                "exact norm claim '{}' exceeds zero-slack squared L2 bound {max_l2_squared}",
                claim_kind.name()
            ),
            Self::EnvelopeCiphertextWitnessMismatch => {
                f.write_str("witness (e_rest, wrap_coins) failed to reproduce envelope E_n = (u_kem, v_kem, ct_pay)")
            }
            Self::ParallelRepetitionForbidden {
                requested_executions,
            } => write!(
                f,
                "outer parallel repetition FS[Pi^t] is forbidden (X31): requested {requested_executions} executions, expected 1"
            ),
            Self::ProvingRejectionBudgetExhausted { max_trials } => write!(
                f,
                "deterministic LNP22 VE rejection-sampling budget exhausted after {max_trials} trials"
            ),
            Self::RoundChallengeDigestZero { round_index } => write!(
                f,
                "E84 QROM round challenge digest at round {round_index} is all-zero or out of stage order"
            ),
            Self::DuplicateRoundChallengeDigest {
                first_index,
                second_index,
            } => write!(
                f,
                "duplicate E84 QROM round challenge digests at rounds {first_index} and {second_index}"
            ),
            Self::InvalidProofTranscriptEncoding { section } => write!(
                f,
                "invalid LNP22 VE fixed-width proof transcript wire encoding in section '{}'",
                section.name()
            ),
            Self::ProofChallengeMismatch => {
                f.write_str("LNP22 VE symmetric challenge failed stage verification or structural symmetry/norm bounds")
            }
            Self::SecretWrapper(err) => write!(f, "secret wrapper error: {err}"),
            Self::SingleUseWrapper(err) => write!(f, "single-use wrapper error: {err}"),
            Self::CredentialForms(err) => write!(f, "credential forms error: {err}"),
            Self::EnvelopeForms(err) => write!(f, "envelope forms error: {err}"),
            Self::DeliveryStatements(err) => write!(f, "delivery statements error: {err}"),
            Self::LatticeRing(err) => write!(f, "lattice ring error: {err}"),
            Self::DiscreteGaussian(err) => write!(f, "discrete Gaussian error: {err}"),
            Self::C12MpKem(err) => write!(f, "C12-MP KEM error: {err}"),
            Self::AbdlopCommitment(err) => write!(f, "ABDLOP commitment error: {err}"),
            Self::MlweEnvelopePop(err) => write!(f, "Module-LWE envelope/PoP error: {err}"),
        }
    }
}

impl Error for Lnp22VeProverError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(err) => Some(err),
            Self::SingleUseWrapper(err) => Some(err),
            Self::CredentialForms(err) => Some(err),
            Self::EnvelopeForms(err) => Some(err),
            Self::DeliveryStatements(err) => Some(err),
            Self::LatticeRing(err) => Some(err),
            Self::DiscreteGaussian(err) => Some(err),
            Self::C12MpKem(err) => Some(err),
            Self::AbdlopCommitment(err) => Some(err),
            Self::MlweEnvelopePop(err) => Some(err),
            Self::UnknownParameterPresetName { .. }
            | Self::UnknownHintInvariantKindName { .. }
            | Self::UnknownExactNormClaimKindName { .. }
            | Self::UnknownWireSectionName { .. }
            | Self::PrimaryDegreeRequired { .. }
            | Self::ModulusSplittingNotFiveModEight { .. }
            | Self::UnsupportedVerifierForm { .. }
            | Self::UnsupportedCredentialForm { .. }
            | Self::CategoryVerifierMismatch { .. }
            | Self::BindingRegimeMismatch { .. }
            | Self::HintInvariantKindMismatch { .. }
            | Self::ModuleRankOutOfBounds { .. }
            | Self::CredentialTailDimensionOutOfBounds { .. }
            | Self::RecipientRankOutOfBounds { .. }
            | Self::AbdlopConfigurationInvalid
            | Self::ExactNormThresholdInvalid
            | Self::WrapFreeModulusTooSmall { .. }
            | Self::RejectionBudgetOutOfBounds { .. }
            | Self::ProofWireWidthOutsideProductBounds { .. }
            | Self::ZeroParameterSetDigest
            | Self::ParameterSetMismatch
            | Self::ParameterSetDigestMismatch
            | Self::IdentityScopeMismatch { .. }
            | Self::HolderAssistedGrantRefusedForEntitlement { .. }
            | Self::PurposeDisallowedForStatement { .. }
            | Self::WitnessOriginMismatch { .. }
            | Self::MissingSharedT3ContextDigest
            | Self::UnexpectedSharedT3ContextDigest
            | Self::SeedByteLengthOutOfBounds { .. }
            | Self::SingleUseCoinNotSecret { .. }
            | Self::TranscriptContextExceedsMaximum { .. }
            | Self::VectorLengthMismatch { .. }
            | Self::PolynomialDegreeMismatch { .. }
            | Self::DegenerateZeroPublicComponent
            | Self::DegenerateZeroWitnessMaterial
            | Self::CosetPerturbationOutOfBounds { .. }
            | Self::AHeadInfinityBoundExceeded { .. }
            | Self::CredentialSyndromeMismatch { .. }
            | Self::CredentialNormBoundExceeded { .. }
            | Self::HintInvariantNormExceeded { .. }
            | Self::EnvelopeCiphertextWitnessMismatch
            | Self::ParallelRepetitionForbidden { .. }
            | Self::ProvingRejectionBudgetExhausted { .. }
            | Self::RoundChallengeDigestZero { .. }
            | Self::DuplicateRoundChallengeDigest { .. }
            | Self::InvalidProofTranscriptEncoding { .. }
            | Self::ProofChallengeMismatch => None,
        }
    }
}
