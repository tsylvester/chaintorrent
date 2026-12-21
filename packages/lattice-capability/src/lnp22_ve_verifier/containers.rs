//! Validated [`Lnp22VeVerifiedDeliveryReceipt`] constructor and getters, `4`-stage `E84` round-digest validator,
//! and stateless [`Lnp22VeVerifierEngine::new`] constructor for [`super`].

use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, MAX_LNP22_REGIME_A_PROOF_BYTES,
    MAX_LNP22_REGIME_B_PROOF_BYTES, MIN_LNP22_REGIME_A_PROOF_BYTES, MIN_LNP22_REGIME_B_PROOF_BYTES,
    VerifierForm,
};

use crate::abdlop_commitment::{
    AbdlopBindingRegime, CSHAKE256_512_DIGEST_BYTES, E84_QROM_STAGE_COUNT, FiatShamirStage,
    IAbdlopCommitmentCapability, QromChainingDigest,
};
use crate::lnp22_ve_prover::Lnp22VeHintInvariantKind;
use crate::ntt_ring::ILatticeRingCapability;

use super::interface::{
    LNP22_VE_LINEAR_EQUATION_COUNT, Lnp22VeVerificationStage, Lnp22VeVerifiedDeliveryReceipt,
    Lnp22VeVerifiedDeliveryReceiptConstructorParams, Lnp22VeVerifiedDeliveryReceiptTryNewReturn,
    Lnp22VeVerifierEngine, Lnp22VeVerifierEngineConstructorParams, Lnp22VeVerifierError,
};

/// Returns `true` iff `bytes` is empty or consists solely of `0_u8`.
pub(super) fn is_all_zero_bytes(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

/// Enforces `FiatShamirStage::ALL` ordering, non-zero digest bytes, and pairwise uniqueness across all `4` `E84` rounds.
pub(super) fn validate_verifier_round_digests(
    digests: &[QromChainingDigest; E84_QROM_STAGE_COUNT],
) -> Result<(), Lnp22VeVerifierError> {
    for (round_index, expected_stage) in FiatShamirStage::ALL.iter().copied().enumerate() {
        let Some(entry) = digests.get(round_index) else {
            return Err(Lnp22VeVerifierError::RoundChallengeDigestZero { round_index });
        };
        if entry.stage != expected_stage {
            return Err(Lnp22VeVerifierError::RoundChallengeStageOrderInvalid {
                expected_stage,
                actual_stage: entry.stage,
                round_index,
            });
        }
        if is_all_zero_bytes(&entry.bytes) {
            return Err(Lnp22VeVerifierError::RoundChallengeDigestZero { round_index });
        }
    }
    for first_index in 0..E84_QROM_STAGE_COUNT {
        let start_second = first_index.saturating_add(1);
        for second_index in start_second..E84_QROM_STAGE_COUNT {
            if let (Some(a), Some(b)) = (digests.get(first_index), digests.get(second_index))
                && a.bytes == b.bytes
            {
                return Err(Lnp22VeVerifierError::DuplicateRoundChallengeDigest {
                    first_index,
                    second_index,
                });
            }
        }
    }
    Ok(())
}

impl Lnp22VeVerifiedDeliveryReceipt {
    /// Validates all public verification receipt invariants and fixes `final_stage` to
    /// [`Lnp22VeVerificationStage::QromRoundChainAndExactNorms`].
    pub fn try_new(
        params: Lnp22VeVerifiedDeliveryReceiptConstructorParams,
    ) -> Lnp22VeVerifiedDeliveryReceiptTryNewReturn {
        if is_all_zero_bytes(&params.parameter_set_digest) {
            return Err(Lnp22VeVerifierError::ZeroParameterSetDigest);
        }
        if !params.verifier_form.uses_lattice_verifier()
            || params.statement_form.verifier_form() != params.verifier_form
        {
            return Err(Lnp22VeVerifierError::UnsupportedVerifierForm {
                verifier_form: params.verifier_form,
            });
        }
        let expected_regime = if params.verifier_form.is_statistically_binding_regime_a() {
            AbdlopBindingRegime::StatisticallyBindingRegimeA
        } else {
            AbdlopBindingRegime::CompressingRegimeB
        };
        if params.binding_regime != expected_regime {
            return Err(Lnp22VeVerifierError::BindingRegimeMismatch {
                expected_regime,
                actual_regime: params.binding_regime,
            });
        }
        if params.purpose == DeliveryPurpose::Grant && params.verifier_form.is_conjunctive_hybrid()
        {
            return Err(
                Lnp22VeVerifierError::HolderAssistedGrantRefusedForEntitlement {
                    purpose: params.purpose,
                },
            );
        }
        if !params.statement_form.admits_purpose(params.purpose) {
            return Err(Lnp22VeVerifierError::PurposeDisallowedForStatement {
                statement_form: params.statement_form,
                purpose: params.purpose,
            });
        }
        match (
            params.statement_form.carries_shared_t3_context_digest(),
            params.shared_t3_context_digest,
        ) {
            (true, Some(t3)) => {
                if is_all_zero_bytes(&t3) {
                    return Err(Lnp22VeVerifierError::MissingSharedT3ContextDigest);
                }
            }
            (true, None) => return Err(Lnp22VeVerifierError::MissingSharedT3ContextDigest),
            (false, Some(_)) => return Err(Lnp22VeVerifierError::UnexpectedSharedT3ContextDigest),
            (false, None) => {}
        }

        validate_verifier_round_digests(&params.round_challenge_digests)?;

        if params.verified_linear_equations != LNP22_VE_LINEAR_EQUATION_COUNT {
            return Err(Lnp22VeVerifierError::VerifiedEquationCountInvalid {
                expected_count: LNP22_VE_LINEAR_EQUATION_COUNT,
                actual_count: params.verified_linear_equations,
            });
        }
        let expected_claims = params.hint_invariant_kind.exact_norm_claim_count();
        if params.verified_exact_norm_claims != expected_claims {
            return Err(Lnp22VeVerifierError::VerifiedExactClaimCountInvalid {
                expected_count: expected_claims,
                actual_count: params.verified_exact_norm_claims,
            });
        }

        let (min_bytes, max_bytes) = match params.binding_regime {
            AbdlopBindingRegime::CompressingRegimeB => (
                MIN_LNP22_REGIME_B_PROOF_BYTES,
                MAX_LNP22_REGIME_B_PROOF_BYTES,
            ),
            AbdlopBindingRegime::StatisticallyBindingRegimeA => (
                MIN_LNP22_REGIME_A_PROOF_BYTES,
                MAX_LNP22_REGIME_A_PROOF_BYTES,
            ),
        };
        if !(min_bytes..=max_bytes).contains(&params.verified_proof_byte_length) {
            return Err(Lnp22VeVerifierError::ProofWireWidthOutOfBounds {
                binding_regime: params.binding_regime,
                min_bytes,
                max_bytes,
                actual_bytes: params.verified_proof_byte_length,
            });
        }

        Ok(Self {
            statement_form: params.statement_form,
            verifier_form: params.verifier_form,
            binding_regime: params.binding_regime,
            hint_invariant_kind: params.hint_invariant_kind,
            purpose: params.purpose,
            parameter_set_digest: params.parameter_set_digest,
            shared_t3_context_digest: params.shared_t3_context_digest,
            round_challenge_digests: params.round_challenge_digests,
            verified_linear_equations: params.verified_linear_equations,
            verified_exact_norm_claims: params.verified_exact_norm_claims,
            verified_proof_byte_length: params.verified_proof_byte_length,
            final_stage: Lnp22VeVerificationStage::QromRoundChainAndExactNorms,
        })
    }

    /// Returns the verified closed [`DeliveryStatementFormDescriptor`].
    #[must_use]
    pub const fn statement_form(&self) -> DeliveryStatementFormDescriptor {
        self.statement_form
    }

    /// Returns the verified lattice-using [`VerifierForm`].
    #[must_use]
    pub const fn verifier_form(&self) -> VerifierForm {
        self.verifier_form
    }

    /// Returns the verified [`AbdlopBindingRegime`].
    #[must_use]
    pub const fn binding_regime(&self) -> AbdlopBindingRegime {
        self.binding_regime
    }

    /// Returns the verified [`Lnp22VeHintInvariantKind`].
    #[must_use]
    pub const fn hint_invariant_kind(&self) -> Lnp22VeHintInvariantKind {
        self.hint_invariant_kind
    }

    /// Returns the verified settlement [`DeliveryPurpose`].
    #[must_use]
    pub const fn purpose(&self) -> DeliveryPurpose {
        self.purpose
    }

    /// Borrows the verified `64`-byte `parameter_set_digest`.
    #[must_use]
    pub const fn parameter_set_digest(&self) -> &[u8; CSHAKE256_512_DIGEST_BYTES] {
        &self.parameter_set_digest
    }

    /// Returns the optional verified `64`-byte `Alternative D` `shared_t3_context_digest`.
    #[must_use]
    pub const fn shared_t3_context_digest(&self) -> Option<&[u8; CSHAKE256_512_DIGEST_BYTES]> {
        self.shared_t3_context_digest.as_ref()
    }

    /// Borrows the `4` verified `E84` `cSHAKE256-512` [`QromChainingDigest`] entries.
    #[must_use]
    pub const fn round_challenge_digests(&self) -> &[QromChainingDigest; E84_QROM_STAGE_COUNT] {
        &self.round_challenge_digests
    }

    /// Returns the verified `1`-step unchained `R_p`-linear equation count (`4`).
    #[must_use]
    pub const fn verified_linear_equations(&self) -> usize {
        self.verified_linear_equations
    }

    /// Returns the verified exact (`c_bar = 1, α_slack = 1`) integer norm claim count (`7` or `5`).
    #[must_use]
    pub const fn verified_exact_norm_claims(&self) -> usize {
        self.verified_exact_norm_claims
    }

    /// Returns the verified fixed-width proof byte length.
    #[must_use]
    pub const fn verified_proof_byte_length(&self) -> usize {
        self.verified_proof_byte_length
    }

    /// Returns the final completed verification stage ([`Lnp22VeVerificationStage::QromRoundChainAndExactNorms`]).
    #[must_use]
    pub const fn final_stage(&self) -> Lnp22VeVerificationStage {
        self.final_stage
    }
}

impl<R, A> Lnp22VeVerifierEngine<R, A>
where
    R: ILatticeRingCapability,
    A: IAbdlopCommitmentCapability,
{
    /// Constructs a stateless deterministic [`Lnp22VeVerifierEngine`] from injected ring and `ABDLOP` capabilities.
    #[must_use]
    pub fn new(params: Lnp22VeVerifierEngineConstructorParams<R, A>) -> Self {
        Self {
            lattice_ring: params.lattice_ring,
            abdlop_commitment: params.abdlop_commitment,
        }
    }
}
