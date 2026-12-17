//! Single-call post-response `BN254` `8`-pair (`R_M`) and `10`-pair (`R_T`) hash-weighted pairing-product evaluation (`0` `G2` arithmetic operations) for [`SchnorrVerifierCapability`].

use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    GroupScalarMulParams, GroupScalarMulPayload, GroupUnaryParams, GroupUnaryPayload,
    IPairingCapability, PairingProductParams, PairingProductPayload, PairingTerm,
    ScalarBinaryParams, ScalarBinaryPayload, ScalarUnaryParams, ScalarUnaryPayload,
};

use crate::schnorr_prover::{SchnorrMintFirstMessages, SchnorrTransferFirstMessages};

use super::interface::{
    BN254_WEIGHTED_MINT_G1_MSM_COUNT, BN254_WEIGHTED_MINT_PAIRING_TERM_COUNT,
    BN254_WEIGHTED_TRANSFER_G1_MSM_COUNT, BN254_WEIGHTED_TRANSFER_PAIRING_TERM_COUNT,
};
use super::interface_capability::{VerifyMintMaterialPayload, VerifyTransferMaterialPayload};
use super::interface_error::SchnorrVerifierError;
use super::interface_material::{
    InternalModeReceiptReturn, SchnorrBn254WeightedPairingReceipt, SchnorrVerificationModeReceipt,
    SchnorrVerifierCapability,
};

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> SchnorrVerifierCapability<P, H> {
    pub(super) fn evaluate_bn254_mint_weighted_pairing(
        &self,
        payload: &VerifyMintMaterialPayload<'_, P::G1Element, P::G2Element, P::Scalar>,
        reconstructed_first_messages: &SchnorrMintFirstMessages<P::G1Element, P::G2Element>,
        transcript_bytes: &[u8],
    ) -> InternalModeReceiptReturn<P::Scalar> {
        let p = self.pairing();
        let anchor = payload.anchor;
        let pk_b = &payload.statement.recipient_public_key;
        let env_n = &payload.statement.new_envelope;
        let proof = payload.proof;
        let neg_c = p.scalar_neg(
            ScalarUnaryParams,
            ScalarUnaryPayload {
                scalar: &proof.challenge_c,
            },
        );
        let weights =
            self.derive_bn254_batching_weights(transcript_bytes, &proof.scalars_be_bytes)?;

        let eta1_s_sigma = p.scalar_mul(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &weights.eta1,
                rhs: &proof.response_s_sigma,
            },
        );
        let eta2_s_r = p.scalar_mul(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &weights.eta2,
                rhs: &proof.response_s_r,
            },
        );
        let tail_sum = p.scalar_add(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &eta1_s_sigma,
                rhs: &eta2_s_r,
            },
        );
        let g2_merged_exp = p.scalar_add(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &proof.response_s_alpha,
                rhs: &tail_sum,
            },
        );
        let neg_g1 = p.g1_neg(
            GroupUnaryParams,
            GroupUnaryPayload {
                element: &anchor.g1,
            },
        );
        let neg_eta1 = p.scalar_neg(
            ScalarUnaryParams,
            ScalarUnaryPayload {
                scalar: &weights.eta1,
            },
        );
        let neg_eta1_c = p.scalar_mul(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &neg_eta1,
                rhs: &proof.challenge_c,
            },
        );
        let eta2_s_sigma = p.scalar_mul(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &weights.eta2,
                rhs: &proof.response_s_sigma,
            },
        );
        let neg_eta2 = p.scalar_neg(
            ScalarUnaryParams,
            ScalarUnaryPayload {
                scalar: &weights.eta2,
            },
        );
        let neg_eta2_c = p.scalar_mul(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &neg_eta2,
                rhs: &proof.challenge_c,
            },
        );

        let g1_mul_base = |scalar: &P::Scalar| {
            p.g1_mul(
                GroupScalarMulParams,
                GroupScalarMulPayload {
                    element: &anchor.g1,
                    scalar,
                },
            )
        };
        let terms = [
            PairingTerm {
                g1: g1_mul_base(&g2_merged_exp),
                g2: anchor.g2.clone(),
            },
            PairingTerm {
                g1: neg_g1,
                g2: reconstructed_first_messages.r_hpub_g2.clone(),
            },
            PairingTerm {
                g1: g1_mul_base(&neg_c),
                g2: anchor.hpub_g2.clone(),
            },
            PairingTerm {
                g1: g1_mul_base(&neg_eta1),
                g2: reconstructed_first_messages.r_d1_g2.clone(),
            },
            PairingTerm {
                g1: g1_mul_base(&neg_eta1_c),
                g2: env_n.d1_g2.clone(),
            },
            PairingTerm {
                g1: g1_mul_base(&eta2_s_sigma),
                g2: pk_b.pk2_g2.clone(),
            },
            PairingTerm {
                g1: g1_mul_base(&neg_eta2),
                g2: reconstructed_first_messages.r_d2_g2.clone(),
            },
            PairingTerm {
                g1: g1_mul_base(&neg_eta2_c),
                g2: env_n.d2_g2.clone(),
            },
        ];

        let equation_holds = p
            .pairing_product_is_one(
                PairingProductParams,
                PairingProductPayload { terms: &terms },
            )
            .map_err(SchnorrVerifierError::PairingCapability)?;
        if !equation_holds {
            return Err(SchnorrVerifierError::Bn254WeightedPairingEquationFailed);
        }

        Ok(SchnorrVerificationModeReceipt::Bn254HashWeightedPairing(
            SchnorrBn254WeightedPairingReceipt {
                weight_eta1: weights.eta1,
                weight_eta1_be_bytes: weights.eta1_be_bytes,
                weight_eta2: weights.eta2,
                weight_eta2_be_bytes: weights.eta2_be_bytes,
                g1_msm_count: BN254_WEIGHTED_MINT_G1_MSM_COUNT,
                pairing_term_count: BN254_WEIGHTED_MINT_PAIRING_TERM_COUNT,
            },
        ))
    }

    pub(super) fn evaluate_bn254_transfer_weighted_pairing(
        &self,
        payload: &VerifyTransferMaterialPayload<'_, P::G1Element, P::G2Element, P::Scalar>,
        reconstructed_first_messages: &SchnorrTransferFirstMessages<P::G1Element, P::G2Element>,
        transcript_bytes: &[u8],
    ) -> InternalModeReceiptReturn<P::Scalar> {
        let p = self.pairing();
        let anchor = payload.anchor;
        let pk_s = &payload.statement.author_public_key;
        let pk_b = &payload.statement.recipient_public_key;
        let env_o = &payload.statement.previous_envelope;
        let env_n = &payload.statement.new_envelope;
        let proof = payload.proof;
        let neg_c = p.scalar_neg(
            ScalarUnaryParams,
            ScalarUnaryPayload {
                scalar: &proof.challenge_c,
            },
        );
        let weights =
            self.derive_bn254_batching_weights(transcript_bytes, &proof.scalars_be_bytes)?;

        let eta1_s_sigma = p.scalar_mul(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &weights.eta1,
                rhs: &proof.response_s_sigma,
            },
        );
        let eta2_s_s = p.scalar_mul(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &weights.eta2,
                rhs: &proof.response_s_s,
            },
        );
        let tail_sum = p.scalar_add(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &eta1_s_sigma,
                rhs: &eta2_s_s,
            },
        );
        let g2_merged_exp = p.scalar_add(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &proof.response_s_y_s,
                rhs: &tail_sum,
            },
        );
        let neg_g1 = p.g1_neg(
            GroupUnaryParams,
            GroupUnaryPayload {
                element: &anchor.g1,
            },
        );
        let neg_eta1 = p.scalar_neg(
            ScalarUnaryParams,
            ScalarUnaryPayload {
                scalar: &weights.eta1,
            },
        );
        let neg_eta1_c = p.scalar_mul(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &neg_eta1,
                rhs: &proof.challenge_c,
            },
        );
        let neg_eta2 = p.scalar_neg(
            ScalarUnaryParams,
            ScalarUnaryPayload {
                scalar: &weights.eta2,
            },
        );
        let neg_eta2_s_y_s = p.scalar_mul(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &neg_eta2,
                rhs: &proof.response_s_y_s,
            },
        );
        let eta2_s_sigma = p.scalar_mul(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &weights.eta2,
                rhs: &proof.response_s_sigma,
            },
        );
        let neg_eta2_c = p.scalar_mul(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &neg_eta2,
                rhs: &proof.challenge_c,
            },
        );
        let eta2_c = p.scalar_mul(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &weights.eta2,
                rhs: &proof.challenge_c,
            },
        );

        let g1_mul_base = |scalar: &P::Scalar| {
            p.g1_mul(
                GroupScalarMulParams,
                GroupScalarMulPayload {
                    element: &anchor.g1,
                    scalar,
                },
            )
        };
        let terms = [
            PairingTerm {
                g1: g1_mul_base(&g2_merged_exp),
                g2: anchor.g2.clone(),
            },
            PairingTerm {
                g1: neg_g1,
                g2: reconstructed_first_messages.r_pk2_g2.clone(),
            },
            PairingTerm {
                g1: g1_mul_base(&neg_c),
                g2: pk_s.pk2_g2.clone(),
            },
            PairingTerm {
                g1: g1_mul_base(&neg_eta1),
                g2: reconstructed_first_messages.r_d1_g2.clone(),
            },
            PairingTerm {
                g1: g1_mul_base(&neg_eta1_c),
                g2: env_n.d1_g2.clone(),
            },
            PairingTerm {
                g1: g1_mul_base(&neg_eta2_s_y_s),
                g2: env_o.d1_g2.clone(),
            },
            PairingTerm {
                g1: g1_mul_base(&eta2_s_sigma),
                g2: pk_b.pk2_g2.clone(),
            },
            PairingTerm {
                g1: g1_mul_base(&neg_eta2),
                g2: reconstructed_first_messages.r_d2_g2.clone(),
            },
            PairingTerm {
                g1: g1_mul_base(&neg_eta2_c),
                g2: env_n.d2_g2.clone(),
            },
            PairingTerm {
                g1: g1_mul_base(&eta2_c),
                g2: env_o.d2_g2.clone(),
            },
        ];

        let equation_holds = p
            .pairing_product_is_one(
                PairingProductParams,
                PairingProductPayload { terms: &terms },
            )
            .map_err(SchnorrVerifierError::PairingCapability)?;
        if !equation_holds {
            return Err(SchnorrVerifierError::Bn254WeightedPairingEquationFailed);
        }

        Ok(SchnorrVerificationModeReceipt::Bn254HashWeightedPairing(
            SchnorrBn254WeightedPairingReceipt {
                weight_eta1: weights.eta1,
                weight_eta1_be_bytes: weights.eta1_be_bytes,
                weight_eta2: weights.eta2,
                weight_eta2_be_bytes: weights.eta2_be_bytes,
                g1_msm_count: BN254_WEIGHTED_TRANSFER_G1_MSM_COUNT,
                pairing_term_count: BN254_WEIGHTED_TRANSFER_PAIRING_TERM_COUNT,
            },
        ))
    }
}
