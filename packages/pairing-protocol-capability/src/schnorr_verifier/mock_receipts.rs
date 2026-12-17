//! Reusable `test-support` `Overrides` and `build_*` builders for decoded proofs and dual-form verification-receipt value structs.

#![allow(clippy::expect_used)]

use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    BN254_G2_EVM_BYTES, EncodeScalarParams, IPairingCapability, PairingCurveIdentifier,
    PairingScalarBuilderOverrides, SCALAR_CANONICAL_BYTES, ScalarInspectPayload,
    build_pairing_scalar,
};
use protocol_products::delivery_statements::{
    BN254_G2_FIRST_MESSAGE_COUNT, DeliveryPurpose, SCHNORR_MINT_SCALAR_COUNT,
    SCHNORR_TRANSFER_SCALAR_COUNT, VerifierForm,
};

use crate::schnorr_prover::{
    SchnorrChallengeTranscriptOutput, SchnorrMintFirstMessages, SchnorrStatementContext,
    SchnorrTransferFirstMessages, SchnorrValidMintFixtureOverrides,
    SchnorrValidTransferFixtureOverrides, build_valid_schnorr_mint_fixture,
    build_valid_schnorr_transfer_fixture,
};

use super::interface::{
    BN254_WEIGHTED_MINT_G1_MSM_COUNT, BN254_WEIGHTED_MINT_PAIRING_TERM_COUNT,
    SHARED_T3_CONTEXT_DIGEST_BYTES, SchnorrVerificationForm,
};
use super::interface_capability::{
    DecodeSchnorrProofProductParams, DecodeSchnorrProofProductPayload, ISchnorrVerifierCapability,
    VerifyMintProductsParams, VerifyMintProductsPayload, VerifyTransferProductsParams,
    VerifyTransferProductsPayload,
};
use super::interface_material::{
    SchnorrBn254WeightedPairingReceipt, SchnorrDecodedMintProof, SchnorrDecodedProof,
    SchnorrDecodedTransferProof, SchnorrMintVerificationReceipt,
    SchnorrTransferVerificationReceipt, SchnorrVerificationModeReceipt, SchnorrVerifierCapability,
};
use super::mock::{SchnorrExpectedContractStateOverrides, build_schnorr_expected_contract_state};

/// Generic optional field overrides for [`build_schnorr_decoded_mint_proof`] without `Default` bounds on `G2` or `S`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrDecodedMintProofOverrides<G2, S> {
    /// Optional replacement `curve`.
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `verifier_form`.
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement `purpose`.
    pub purpose: Option<DeliveryPurpose>,
    /// Optional explicit override for `shared_t3_context_digest`.
    pub shared_t3_context_digest: Option<Option<[u8; SHARED_T3_CONTEXT_DIGEST_BYTES]>>,
    /// Optional replacement `challenge_c`.
    pub challenge_c: Option<S>,
    /// Optional replacement `response_s_alpha`.
    pub response_s_alpha: Option<S>,
    /// Optional replacement `response_s_r`.
    pub response_s_r: Option<S>,
    /// Optional replacement `response_s_rho`.
    pub response_s_rho: Option<S>,
    /// Optional replacement `response_s_sigma`.
    pub response_s_sigma: Option<S>,
    /// Optional replacement `scalars_be_bytes`.
    pub scalars_be_bytes: Option<[[u8; SCALAR_CANONICAL_BYTES]; SCHNORR_MINT_SCALAR_COUNT]>,
    /// Optional explicit override for `bn254_g2_first_messages`.
    pub bn254_g2_first_messages: Option<Option<[G2; BN254_G2_FIRST_MESSAGE_COUNT]>>,
    /// Optional explicit override for `bn254_g2_first_messages_evm_bytes`.
    pub bn254_g2_first_messages_evm_bytes:
        Option<Option<[[u8; BN254_G2_EVM_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT]>>,
}

impl<G2, S> Default for SchnorrDecodedMintProofOverrides<G2, S> {
    fn default() -> Self {
        Self {
            curve: None,
            verifier_form: None,
            purpose: None,
            shared_t3_context_digest: None,
            challenge_c: None,
            response_s_alpha: None,
            response_s_r: None,
            response_s_rho: None,
            response_s_sigma: None,
            scalars_be_bytes: None,
            bn254_g2_first_messages: None,
            bn254_g2_first_messages_evm_bytes: None,
        }
    }
}

/// Builds a cryptographically valid [`SchnorrDecodedMintProof`] over handed `verifier`.
#[must_use]
pub fn build_schnorr_decoded_mint_proof<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    verifier: &SchnorrVerifierCapability<P, H>,
    overrides: SchnorrDecodedMintProofOverrides<P::G2Element, P::Scalar>,
) -> SchnorrDecodedMintProof<P::G2Element, P::Scalar> {
    let fx = build_valid_schnorr_mint_fixture(
        verifier.prover(),
        SchnorrValidMintFixtureOverrides::default(),
    );
    let decoded = verifier
        .decode_proof_product(
            DecodeSchnorrProofProductParams {
                accepted_form: Some(fx.statement_context.expected_proof_form()),
            },
            DecodeSchnorrProofProductPayload {
                proof_product: &fx.proof_product,
                expected_statement: Some(&fx.statement_product),
            },
        )
        .expect("valid mint fixture proof product decodes cleanly");
    let base = match decoded {
        SchnorrDecodedProof::MintRelation(m) => m,
        SchnorrDecodedProof::ChainedTransfer(_) => {
            unreachable!("mint fixture decodes as MintRelation")
        }
    };
    SchnorrDecodedMintProof {
        curve: overrides.curve.unwrap_or(base.curve),
        verifier_form: overrides.verifier_form.unwrap_or(base.verifier_form),
        purpose: overrides.purpose.unwrap_or(base.purpose),
        shared_t3_context_digest: overrides
            .shared_t3_context_digest
            .unwrap_or(base.shared_t3_context_digest),
        challenge_c: overrides.challenge_c.unwrap_or(base.challenge_c),
        response_s_alpha: overrides.response_s_alpha.unwrap_or(base.response_s_alpha),
        response_s_r: overrides.response_s_r.unwrap_or(base.response_s_r),
        response_s_rho: overrides.response_s_rho.unwrap_or(base.response_s_rho),
        response_s_sigma: overrides.response_s_sigma.unwrap_or(base.response_s_sigma),
        scalars_be_bytes: overrides.scalars_be_bytes.unwrap_or(base.scalars_be_bytes),
        bn254_g2_first_messages: overrides
            .bn254_g2_first_messages
            .unwrap_or(base.bn254_g2_first_messages),
        bn254_g2_first_messages_evm_bytes: overrides
            .bn254_g2_first_messages_evm_bytes
            .unwrap_or(base.bn254_g2_first_messages_evm_bytes),
    }
}

/// Generic optional field overrides for [`build_schnorr_decoded_transfer_proof`] without `Default` bounds on `G2` or `S`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrDecodedTransferProofOverrides<G2, S> {
    /// Optional replacement `curve`.
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `verifier_form`.
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement `purpose`.
    pub purpose: Option<DeliveryPurpose>,
    /// Optional explicit override for `shared_t3_context_digest`.
    pub shared_t3_context_digest: Option<Option<[u8; SHARED_T3_CONTEXT_DIGEST_BYTES]>>,
    /// Optional replacement `challenge_c`.
    pub challenge_c: Option<S>,
    /// Optional replacement `response_s_x_s`.
    pub response_s_x_s: Option<S>,
    /// Optional replacement `response_s_y_s`.
    pub response_s_y_s: Option<S>,
    /// Optional replacement `response_s_s`.
    pub response_s_s: Option<S>,
    /// Optional replacement `response_s_rho`.
    pub response_s_rho: Option<S>,
    /// Optional replacement `response_s_sigma`.
    pub response_s_sigma: Option<S>,
    /// Optional replacement `scalars_be_bytes`.
    pub scalars_be_bytes: Option<[[u8; SCALAR_CANONICAL_BYTES]; SCHNORR_TRANSFER_SCALAR_COUNT]>,
    /// Optional explicit override for `bn254_g2_first_messages`.
    pub bn254_g2_first_messages: Option<Option<[G2; BN254_G2_FIRST_MESSAGE_COUNT]>>,
    /// Optional explicit override for `bn254_g2_first_messages_evm_bytes`.
    pub bn254_g2_first_messages_evm_bytes:
        Option<Option<[[u8; BN254_G2_EVM_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT]>>,
}

impl<G2, S> Default for SchnorrDecodedTransferProofOverrides<G2, S> {
    fn default() -> Self {
        Self {
            curve: None,
            verifier_form: None,
            purpose: None,
            shared_t3_context_digest: None,
            challenge_c: None,
            response_s_x_s: None,
            response_s_y_s: None,
            response_s_s: None,
            response_s_rho: None,
            response_s_sigma: None,
            scalars_be_bytes: None,
            bn254_g2_first_messages: None,
            bn254_g2_first_messages_evm_bytes: None,
        }
    }
}

/// Builds a cryptographically valid [`SchnorrDecodedTransferProof`] over handed `verifier`.
#[must_use]
pub fn build_schnorr_decoded_transfer_proof<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    verifier: &SchnorrVerifierCapability<P, H>,
    overrides: SchnorrDecodedTransferProofOverrides<P::G2Element, P::Scalar>,
) -> SchnorrDecodedTransferProof<P::G2Element, P::Scalar> {
    let fx = build_valid_schnorr_transfer_fixture(
        verifier.prover(),
        SchnorrValidTransferFixtureOverrides::default(),
    );
    let decoded = verifier
        .decode_proof_product(
            DecodeSchnorrProofProductParams {
                accepted_form: Some(fx.statement_context.expected_proof_form()),
            },
            DecodeSchnorrProofProductPayload {
                proof_product: &fx.proof_product,
                expected_statement: Some(&fx.statement_product),
            },
        )
        .expect("valid transfer fixture proof product decodes cleanly");
    let base = match decoded {
        SchnorrDecodedProof::ChainedTransfer(t) => t,
        SchnorrDecodedProof::MintRelation(_) => {
            unreachable!("transfer fixture decodes as ChainedTransfer")
        }
    };
    SchnorrDecodedTransferProof {
        curve: overrides.curve.unwrap_or(base.curve),
        verifier_form: overrides.verifier_form.unwrap_or(base.verifier_form),
        purpose: overrides.purpose.unwrap_or(base.purpose),
        shared_t3_context_digest: overrides
            .shared_t3_context_digest
            .unwrap_or(base.shared_t3_context_digest),
        challenge_c: overrides.challenge_c.unwrap_or(base.challenge_c),
        response_s_x_s: overrides.response_s_x_s.unwrap_or(base.response_s_x_s),
        response_s_y_s: overrides.response_s_y_s.unwrap_or(base.response_s_y_s),
        response_s_s: overrides.response_s_s.unwrap_or(base.response_s_s),
        response_s_rho: overrides.response_s_rho.unwrap_or(base.response_s_rho),
        response_s_sigma: overrides.response_s_sigma.unwrap_or(base.response_s_sigma),
        scalars_be_bytes: overrides.scalars_be_bytes.unwrap_or(base.scalars_be_bytes),
        bn254_g2_first_messages: overrides
            .bn254_g2_first_messages
            .unwrap_or(base.bn254_g2_first_messages),
        bn254_g2_first_messages_evm_bytes: overrides
            .bn254_g2_first_messages_evm_bytes
            .unwrap_or(base.bn254_g2_first_messages_evm_bytes),
    }
}

/// Generic optional field overrides for [`build_schnorr_bn254_weighted_pairing_receipt`] without a `Default` bound on `S`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrBn254WeightedPairingReceiptOverrides<S> {
    /// Optional replacement `weight_eta1`.
    pub weight_eta1: Option<S>,
    /// Optional replacement `weight_eta1_be_bytes`.
    pub weight_eta1_be_bytes: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional replacement `weight_eta2`.
    pub weight_eta2: Option<S>,
    /// Optional replacement `weight_eta2_be_bytes`.
    pub weight_eta2_be_bytes: Option<[u8; SCALAR_CANONICAL_BYTES]>,
    /// Optional replacement `g1_msm_count`.
    pub g1_msm_count: Option<usize>,
    /// Optional replacement `pairing_term_count`.
    pub pairing_term_count: Option<usize>,
}

impl<S> Default for SchnorrBn254WeightedPairingReceiptOverrides<S> {
    fn default() -> Self {
        Self {
            weight_eta1: None,
            weight_eta1_be_bytes: None,
            weight_eta2: None,
            weight_eta2_be_bytes: None,
            g1_msm_count: None,
            pairing_term_count: None,
        }
    }
}

/// Builds a [`SchnorrBn254WeightedPairingReceipt`] over handed `pairing`.
#[must_use]
pub fn build_schnorr_bn254_weighted_pairing_receipt<P: IPairingCapability>(
    pairing: &P,
    overrides: SchnorrBn254WeightedPairingReceiptOverrides<P::Scalar>,
) -> SchnorrBn254WeightedPairingReceipt<P::Scalar> {
    let eta1 = overrides.weight_eta1.unwrap_or_else(|| {
        build_pairing_scalar(
            pairing,
            PairingScalarBuilderOverrides { seed: Some(17_u64) },
        )
    });
    let eta2 = overrides.weight_eta2.unwrap_or_else(|| {
        build_pairing_scalar(
            pairing,
            PairingScalarBuilderOverrides { seed: Some(29_u64) },
        )
    });
    let eta1_be = overrides.weight_eta1_be_bytes.unwrap_or_else(|| {
        pairing
            .encode_scalar(EncodeScalarParams, ScalarInspectPayload { scalar: &eta1 })
            .bytes
    });
    let eta2_be = overrides.weight_eta2_be_bytes.unwrap_or_else(|| {
        pairing
            .encode_scalar(EncodeScalarParams, ScalarInspectPayload { scalar: &eta2 })
            .bytes
    });
    SchnorrBn254WeightedPairingReceipt {
        weight_eta1: eta1,
        weight_eta1_be_bytes: eta1_be,
        weight_eta2: eta2,
        weight_eta2_be_bytes: eta2_be,
        g1_msm_count: overrides
            .g1_msm_count
            .unwrap_or(BN254_WEIGHTED_MINT_G1_MSM_COUNT),
        pairing_term_count: overrides
            .pairing_term_count
            .unwrap_or(BN254_WEIGHTED_MINT_PAIRING_TERM_COUNT),
    }
}

/// Generic optional field overrides for [`build_schnorr_mint_verification_receipt`] without `Default` bounds on `G1`, `G2`, or `S`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrMintVerificationReceiptOverrides<G1, G2, S> {
    /// Optional replacement `curve`.
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `verifier_form`.
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement `verification_form`.
    pub verification_form: Option<SchnorrVerificationForm>,
    /// Optional replacement `purpose`.
    pub purpose: Option<DeliveryPurpose>,
    /// Optional replacement `context`.
    pub context: Option<SchnorrStatementContext>,
    /// Optional replacement `reconstructed_first_messages`.
    pub reconstructed_first_messages: Option<SchnorrMintFirstMessages<G1, G2>>,
    /// Optional replacement `challenge_transcript`.
    pub challenge_transcript: Option<SchnorrChallengeTranscriptOutput<S>>,
    /// Optional replacement `mode_receipt`.
    pub mode_receipt: Option<SchnorrVerificationModeReceipt<S>>,
}

impl<G1, G2, S> Default for SchnorrMintVerificationReceiptOverrides<G1, G2, S> {
    fn default() -> Self {
        Self {
            curve: None,
            verifier_form: None,
            verification_form: None,
            purpose: None,
            context: None,
            reconstructed_first_messages: None,
            challenge_transcript: None,
            mode_receipt: None,
        }
    }
}

/// Builds a cryptographically valid [`SchnorrMintVerificationReceipt`] over handed `verifier`.
#[must_use]
pub fn build_schnorr_mint_verification_receipt<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    verifier: &SchnorrVerifierCapability<P, H>,
    overrides: SchnorrMintVerificationReceiptOverrides<P::G1Element, P::G2Element, P::Scalar>,
) -> SchnorrMintVerificationReceipt<P::G1Element, P::G2Element, P::Scalar> {
    let fx = build_valid_schnorr_mint_fixture(
        verifier.prover(),
        SchnorrValidMintFixtureOverrides::default(),
    );
    let base = verifier
        .verify_mint_products(
            VerifyMintProductsParams,
            VerifyMintProductsPayload {
                anchor: &fx.anchor,
                statement_product: &fx.statement_product,
                proof_product: &fx.proof_product,
                expected_contract_state: build_schnorr_expected_contract_state(
                    SchnorrExpectedContractStateOverrides::default(),
                ),
            },
        )
        .expect("valid mint fixture verifies cleanly");
    SchnorrMintVerificationReceipt {
        curve: overrides.curve.unwrap_or(base.curve),
        verifier_form: overrides.verifier_form.unwrap_or(base.verifier_form),
        verification_form: overrides
            .verification_form
            .unwrap_or(base.verification_form),
        purpose: overrides.purpose.unwrap_or(base.purpose),
        context: overrides.context.unwrap_or(base.context),
        reconstructed_first_messages: overrides
            .reconstructed_first_messages
            .unwrap_or(base.reconstructed_first_messages),
        challenge_transcript: overrides
            .challenge_transcript
            .unwrap_or(base.challenge_transcript),
        mode_receipt: overrides.mode_receipt.unwrap_or(base.mode_receipt),
    }
}

/// Generic optional field overrides for [`build_schnorr_transfer_verification_receipt`] without `Default` bounds on `G1`, `G2`, or `S`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrTransferVerificationReceiptOverrides<G1, G2, S> {
    /// Optional replacement `curve`.
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `verifier_form`.
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement `verification_form`.
    pub verification_form: Option<SchnorrVerificationForm>,
    /// Optional replacement `purpose`.
    pub purpose: Option<DeliveryPurpose>,
    /// Optional replacement `context`.
    pub context: Option<SchnorrStatementContext>,
    /// Optional replacement `reconstructed_first_messages`.
    pub reconstructed_first_messages: Option<SchnorrTransferFirstMessages<G1, G2>>,
    /// Optional replacement `challenge_transcript`.
    pub challenge_transcript: Option<SchnorrChallengeTranscriptOutput<S>>,
    /// Optional replacement `mode_receipt`.
    pub mode_receipt: Option<SchnorrVerificationModeReceipt<S>>,
}

impl<G1, G2, S> Default for SchnorrTransferVerificationReceiptOverrides<G1, G2, S> {
    fn default() -> Self {
        Self {
            curve: None,
            verifier_form: None,
            verification_form: None,
            purpose: None,
            context: None,
            reconstructed_first_messages: None,
            challenge_transcript: None,
            mode_receipt: None,
        }
    }
}

/// Builds a cryptographically valid [`SchnorrTransferVerificationReceipt`] over handed `verifier`.
#[must_use]
pub fn build_schnorr_transfer_verification_receipt<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    verifier: &SchnorrVerifierCapability<P, H>,
    overrides: SchnorrTransferVerificationReceiptOverrides<P::G1Element, P::G2Element, P::Scalar>,
) -> SchnorrTransferVerificationReceipt<P::G1Element, P::G2Element, P::Scalar> {
    let fx = build_valid_schnorr_transfer_fixture(
        verifier.prover(),
        SchnorrValidTransferFixtureOverrides::default(),
    );
    let base = verifier
        .verify_transfer_products(
            VerifyTransferProductsParams,
            VerifyTransferProductsPayload {
                anchor: &fx.anchor,
                statement_product: &fx.statement_product,
                proof_product: &fx.proof_product,
                expected_contract_state: build_schnorr_expected_contract_state(
                    SchnorrExpectedContractStateOverrides::default(),
                ),
            },
        )
        .expect("valid transfer fixture verifies cleanly");
    SchnorrTransferVerificationReceipt {
        curve: overrides.curve.unwrap_or(base.curve),
        verifier_form: overrides.verifier_form.unwrap_or(base.verifier_form),
        verification_form: overrides
            .verification_form
            .unwrap_or(base.verification_form),
        purpose: overrides.purpose.unwrap_or(base.purpose),
        context: overrides.context.unwrap_or(base.context),
        reconstructed_first_messages: overrides
            .reconstructed_first_messages
            .unwrap_or(base.reconstructed_first_messages),
        challenge_transcript: overrides
            .challenge_transcript
            .unwrap_or(base.challenge_transcript),
        mode_receipt: overrides.mode_receipt.unwrap_or(base.mode_receipt),
    }
}
