//! Reusable `test-support` `Overrides` and `build_*` builders for witness materials, proof materials, classical outputs, and single-use recovery errors.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceipt, SingleUseCommitReceiptOverrides,
    build_single_use_commit_receipt,
};
use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    DeclarationParams, DeclarationPayload, EncodeScalarParams, IPairingCapability,
    PairingCurveIdentifier, PairingScalarBuilderOverrides, ScalarInspectPayload,
    build_pairing_scalar,
};
use protocol_products::credential_forms::{
    BN254_EIP197_G2_BYTES, CredentialForm, PAIRING_SCALAR_BYTES, ReissueWitnessProduct,
    ReissueWitnessProductConstructorParamsOverrides, build_reissue_witness_product,
};
use protocol_products::delivery_statements::{
    BN254_G2_FIRST_MESSAGE_COUNT, DeliveryProofProduct, DeliveryPurpose, SCHNORR_MINT_SCALAR_COUNT,
    SCHNORR_TRANSFER_SCALAR_COUNT, VerifierForm,
};
use protocol_products::envelope_and_pop_forms::{
    WrapCoinsProduct, WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
};

use super::interface::SchnorrSecretSlot;
use super::interface_error::{
    SchnorrClassicalProveError, SchnorrProverError, SchnorrUnconsumedSingleUseInputs,
};
use super::interface_material::{
    SchnorrClassicalMintOutput, SchnorrClassicalTransferOutput, SchnorrMintFirstMessages,
    SchnorrMintProofMaterial, SchnorrMintWitnessMaterial, SchnorrProverCapability,
    SchnorrTransferFirstMessages, SchnorrTransferProofMaterial, SchnorrTransferWitnessMaterial,
};
use super::mock_fixtures::{
    SchnorrValidMintFixtureOverrides, build_valid_schnorr_mint_fixture, wrap_secret_for_slot,
};
use super::mock_transfer_fixture::{
    SchnorrValidTransferFixtureOverrides, build_valid_schnorr_transfer_fixture,
};

/// Generic optional field overrides for [`build_schnorr_mint_witness_material`] without `Default` bound on `S`.
#[derive(Clone, Debug)]
pub struct SchnorrMintWitnessMaterialOverrides<S> {
    /// Optional replacement `curve`.
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `credential_form`.
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement `master_scalar_alpha`.
    pub master_scalar_alpha: Option<S>,
    /// Optional replacement `issuance_scalar_r`.
    pub issuance_scalar_r: Option<S>,
    /// Optional replacement `coin_rho`.
    pub coin_rho: Option<S>,
    /// Optional replacement `coin_sigma`.
    pub coin_sigma: Option<S>,
    /// Optional replacement `master_scalar_alpha_secret`.
    pub master_scalar_alpha_secret: Option<SecretWrapper>,
    /// Optional replacement `issuance_scalar_r_secret`.
    pub issuance_scalar_r_secret: Option<SecretWrapper>,
    /// Optional replacement `coin_rho_secret`.
    pub coin_rho_secret: Option<SecretWrapper>,
    /// Optional replacement `coin_sigma_secret`.
    pub coin_sigma_secret: Option<SecretWrapper>,
}

impl<S> Default for SchnorrMintWitnessMaterialOverrides<S> {
    fn default() -> Self {
        Self {
            curve: None,
            credential_form: None,
            master_scalar_alpha: None,
            issuance_scalar_r: None,
            coin_rho: None,
            coin_sigma: None,
            master_scalar_alpha_secret: None,
            issuance_scalar_r_secret: None,
            coin_rho_secret: None,
            coin_sigma_secret: None,
        }
    }
}

/// Builds valid [`SchnorrMintWitnessMaterial`] over handed `pairing`.
#[must_use]
pub fn build_schnorr_mint_witness_material<P: IPairingCapability>(
    pairing: &P,
    overrides: SchnorrMintWitnessMaterialOverrides<P::Scalar>,
) -> SchnorrMintWitnessMaterial<P::Scalar> {
    let decl_curve = pairing
        .declaration(DeclarationParams, DeclarationPayload)
        .curve();
    let curve = overrides.curve.unwrap_or(decl_curve);
    let default_cf = match decl_curve {
        PairingCurveIdentifier::Bn254 => CredentialForm::BonehBoyenBn254Asset,
        PairingCurveIdentifier::Bls12_381 => CredentialForm::BonehBoyenBls12_381Asset,
    };
    let alpha = overrides.master_scalar_alpha.unwrap_or_else(|| {
        build_pairing_scalar(pairing, PairingScalarBuilderOverrides { seed: Some(19) })
    });
    let r = overrides.issuance_scalar_r.unwrap_or_else(|| {
        build_pairing_scalar(pairing, PairingScalarBuilderOverrides { seed: Some(23) })
    });
    let rho = overrides.coin_rho.unwrap_or_else(|| {
        build_pairing_scalar(pairing, PairingScalarBuilderOverrides { seed: Some(29) })
    });
    let sigma = overrides.coin_sigma.unwrap_or_else(|| {
        build_pairing_scalar(pairing, PairingScalarBuilderOverrides { seed: Some(31) })
    });
    let enc = |s: &P::Scalar| {
        pairing
            .encode_scalar(EncodeScalarParams, ScalarInspectPayload { scalar: s })
            .bytes
    };
    SchnorrMintWitnessMaterial {
        curve,
        credential_form: overrides.credential_form.unwrap_or(default_cf),
        master_scalar_alpha_secret: overrides.master_scalar_alpha_secret.unwrap_or_else(|| {
            wrap_secret_for_slot(SchnorrSecretSlot::MintMasterAlpha, enc(&alpha))
        }),
        issuance_scalar_r_secret: overrides
            .issuance_scalar_r_secret
            .unwrap_or_else(|| wrap_secret_for_slot(SchnorrSecretSlot::MintIssuanceR, enc(&r))),
        coin_rho_secret: overrides
            .coin_rho_secret
            .unwrap_or_else(|| wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinRho, enc(&rho))),
        coin_sigma_secret: overrides
            .coin_sigma_secret
            .unwrap_or_else(|| wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinSigma, enc(&sigma))),
        master_scalar_alpha: alpha,
        issuance_scalar_r: r,
        coin_rho: rho,
        coin_sigma: sigma,
    }
}

/// Generic optional field overrides for [`build_schnorr_transfer_witness_material`] without `Default` bound on `S`.
#[derive(Clone, Debug)]
pub struct SchnorrTransferWitnessMaterialOverrides<S> {
    /// Optional replacement `curve`.
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `credential_form`.
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement `author_scalar_x`.
    pub author_scalar_x: Option<S>,
    /// Optional replacement `author_scalar_y`.
    pub author_scalar_y: Option<S>,
    /// Optional replacement `rerandomization_scalar_s`.
    pub rerandomization_scalar_s: Option<S>,
    /// Optional replacement `coin_rho`.
    pub coin_rho: Option<S>,
    /// Optional replacement `coin_sigma`.
    pub coin_sigma: Option<S>,
    /// Optional replacement `author_scalar_x_secret`.
    pub author_scalar_x_secret: Option<SecretWrapper>,
    /// Optional replacement `author_scalar_y_secret`.
    pub author_scalar_y_secret: Option<SecretWrapper>,
    /// Optional replacement `rerandomization_scalar_s_secret`.
    pub rerandomization_scalar_s_secret: Option<SecretWrapper>,
    /// Optional replacement `coin_rho_secret`.
    pub coin_rho_secret: Option<SecretWrapper>,
    /// Optional replacement `coin_sigma_secret`.
    pub coin_sigma_secret: Option<SecretWrapper>,
}

impl<S> Default for SchnorrTransferWitnessMaterialOverrides<S> {
    fn default() -> Self {
        Self {
            curve: None,
            credential_form: None,
            author_scalar_x: None,
            author_scalar_y: None,
            rerandomization_scalar_s: None,
            coin_rho: None,
            coin_sigma: None,
            author_scalar_x_secret: None,
            author_scalar_y_secret: None,
            rerandomization_scalar_s_secret: None,
            coin_rho_secret: None,
            coin_sigma_secret: None,
        }
    }
}

/// Builds valid [`SchnorrTransferWitnessMaterial`] over handed `pairing`.
#[must_use]
pub fn build_schnorr_transfer_witness_material<P: IPairingCapability>(
    pairing: &P,
    overrides: SchnorrTransferWitnessMaterialOverrides<P::Scalar>,
) -> SchnorrTransferWitnessMaterial<P::Scalar> {
    let decl_curve = pairing
        .declaration(DeclarationParams, DeclarationPayload)
        .curve();
    let curve = overrides.curve.unwrap_or(decl_curve);
    let default_cf = match decl_curve {
        PairingCurveIdentifier::Bn254 => CredentialForm::BonehBoyenBn254Asset,
        PairingCurveIdentifier::Bls12_381 => CredentialForm::BonehBoyenBls12_381Asset,
    };
    let x_s = overrides.author_scalar_x.unwrap_or_else(|| {
        build_pairing_scalar(pairing, PairingScalarBuilderOverrides { seed: Some(11) })
    });
    let y_s = overrides.author_scalar_y.unwrap_or_else(|| {
        build_pairing_scalar(pairing, PairingScalarBuilderOverrides { seed: Some(13) })
    });
    let s = overrides.rerandomization_scalar_s.unwrap_or_else(|| {
        build_pairing_scalar(pairing, PairingScalarBuilderOverrides { seed: Some(17) })
    });
    let rho = overrides.coin_rho.unwrap_or_else(|| {
        build_pairing_scalar(pairing, PairingScalarBuilderOverrides { seed: Some(29) })
    });
    let sigma = overrides.coin_sigma.unwrap_or_else(|| {
        build_pairing_scalar(pairing, PairingScalarBuilderOverrides { seed: Some(31) })
    });
    let enc = |sc: &P::Scalar| {
        pairing
            .encode_scalar(EncodeScalarParams, ScalarInspectPayload { scalar: sc })
            .bytes
    };
    SchnorrTransferWitnessMaterial {
        curve,
        credential_form: overrides.credential_form.unwrap_or(default_cf),
        author_scalar_x_secret: overrides.author_scalar_x_secret.unwrap_or_else(|| {
            wrap_secret_for_slot(SchnorrSecretSlot::TransferAuthorScalarX, enc(&x_s))
        }),
        author_scalar_y_secret: overrides.author_scalar_y_secret.unwrap_or_else(|| {
            wrap_secret_for_slot(SchnorrSecretSlot::TransferAuthorScalarY, enc(&y_s))
        }),
        rerandomization_scalar_s_secret: overrides.rerandomization_scalar_s_secret.unwrap_or_else(
            || wrap_secret_for_slot(SchnorrSecretSlot::TransferRerandomizationS, enc(&s)),
        ),
        coin_rho_secret: overrides
            .coin_rho_secret
            .unwrap_or_else(|| wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinRho, enc(&rho))),
        coin_sigma_secret: overrides
            .coin_sigma_secret
            .unwrap_or_else(|| wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinSigma, enc(&sigma))),
        author_scalar_x: x_s,
        author_scalar_y: y_s,
        rerandomization_scalar_s: s,
        coin_rho: rho,
        coin_sigma: sigma,
    }
}

/// Generic optional field overrides for [`build_schnorr_mint_proof_material`] without `Default` bounds on `G1`, `G2`, or `S`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrMintProofMaterialOverrides<G1, G2, S> {
    /// Optional replacement `curve`.
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `verifier_form`.
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement `purpose`.
    pub purpose: Option<DeliveryPurpose>,
    /// Optional replacement `first_messages`.
    pub first_messages: Option<SchnorrMintFirstMessages<G1, G2>>,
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
    pub scalars_be_bytes: Option<[[u8; PAIRING_SCALAR_BYTES]; SCHNORR_MINT_SCALAR_COUNT]>,
    /// Optional explicit override for `bn254_g2_first_messages`.
    pub bn254_g2_first_messages:
        Option<Option<[[u8; BN254_EIP197_G2_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT]>>,
}

impl<G1, G2, S> Default for SchnorrMintProofMaterialOverrides<G1, G2, S> {
    fn default() -> Self {
        Self {
            curve: None,
            verifier_form: None,
            purpose: None,
            first_messages: None,
            challenge_c: None,
            response_s_alpha: None,
            response_s_r: None,
            response_s_rho: None,
            response_s_sigma: None,
            scalars_be_bytes: None,
            bn254_g2_first_messages: None,
        }
    }
}

/// Builds cryptographically valid [`SchnorrMintProofMaterial`] over handed `prover`.
#[must_use]
pub fn build_schnorr_mint_proof_material<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    prover: &SchnorrProverCapability<P, H>,
    overrides: SchnorrMintProofMaterialOverrides<P::G1Element, P::G2Element, P::Scalar>,
) -> SchnorrMintProofMaterial<P::G1Element, P::G2Element, P::Scalar> {
    let base = build_valid_schnorr_mint_fixture(
        prover,
        SchnorrValidMintFixtureOverrides {
            verifier_form: overrides.verifier_form,
            purpose: overrides.purpose,
            ..SchnorrValidMintFixtureOverrides::default()
        },
    )
    .proof_material;
    SchnorrMintProofMaterial {
        curve: overrides.curve.unwrap_or(base.curve),
        verifier_form: overrides.verifier_form.unwrap_or(base.verifier_form),
        purpose: overrides.purpose.unwrap_or(base.purpose),
        first_messages: overrides.first_messages.unwrap_or(base.first_messages),
        challenge_c: overrides.challenge_c.unwrap_or(base.challenge_c),
        response_s_alpha: overrides.response_s_alpha.unwrap_or(base.response_s_alpha),
        response_s_r: overrides.response_s_r.unwrap_or(base.response_s_r),
        response_s_rho: overrides.response_s_rho.unwrap_or(base.response_s_rho),
        response_s_sigma: overrides.response_s_sigma.unwrap_or(base.response_s_sigma),
        scalars_be_bytes: overrides.scalars_be_bytes.unwrap_or(base.scalars_be_bytes),
        bn254_g2_first_messages: overrides
            .bn254_g2_first_messages
            .unwrap_or(base.bn254_g2_first_messages),
    }
}

/// Generic optional field overrides for [`build_schnorr_transfer_proof_material`] without `Default` bounds on `G1`, `G2`, or `S`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrTransferProofMaterialOverrides<G1, G2, S> {
    /// Optional replacement `curve`.
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `verifier_form`.
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement `purpose`.
    pub purpose: Option<DeliveryPurpose>,
    /// Optional replacement `first_messages`.
    pub first_messages: Option<SchnorrTransferFirstMessages<G1, G2>>,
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
    pub scalars_be_bytes: Option<[[u8; PAIRING_SCALAR_BYTES]; SCHNORR_TRANSFER_SCALAR_COUNT]>,
    /// Optional explicit override for `bn254_g2_first_messages`.
    pub bn254_g2_first_messages:
        Option<Option<[[u8; BN254_EIP197_G2_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT]>>,
}

impl<G1, G2, S> Default for SchnorrTransferProofMaterialOverrides<G1, G2, S> {
    fn default() -> Self {
        Self {
            curve: None,
            verifier_form: None,
            purpose: None,
            first_messages: None,
            challenge_c: None,
            response_s_x_s: None,
            response_s_y_s: None,
            response_s_s: None,
            response_s_rho: None,
            response_s_sigma: None,
            scalars_be_bytes: None,
            bn254_g2_first_messages: None,
        }
    }
}

/// Builds cryptographically valid [`SchnorrTransferProofMaterial`] over handed `prover`.
#[must_use]
pub fn build_schnorr_transfer_proof_material<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    prover: &SchnorrProverCapability<P, H>,
    overrides: SchnorrTransferProofMaterialOverrides<P::G1Element, P::G2Element, P::Scalar>,
) -> SchnorrTransferProofMaterial<P::G1Element, P::G2Element, P::Scalar> {
    let base = build_valid_schnorr_transfer_fixture(
        prover,
        SchnorrValidTransferFixtureOverrides {
            verifier_form: overrides.verifier_form,
            purpose: overrides.purpose,
            ..SchnorrValidTransferFixtureOverrides::default()
        },
    )
    .proof_material;
    SchnorrTransferProofMaterial {
        curve: overrides.curve.unwrap_or(base.curve),
        verifier_form: overrides.verifier_form.unwrap_or(base.verifier_form),
        purpose: overrides.purpose.unwrap_or(base.purpose),
        first_messages: overrides.first_messages.unwrap_or(base.first_messages),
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
    }
}

/// Generic optional field overrides for [`build_schnorr_classical_mint_output`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrClassicalMintOutputOverrides<G1, G2, S> {
    /// Optional replacement `proof_product`.
    pub proof_product: Option<DeliveryProofProduct>,
    /// Optional replacement `proof_material`.
    pub proof_material: Option<SchnorrMintProofMaterial<G1, G2, S>>,
    /// Optional replacement `reissue_witness_commit_receipt`.
    pub reissue_witness_commit_receipt: Option<SingleUseCommitReceipt>,
    /// Optional replacement `wrap_coins_commit_receipt`.
    pub wrap_coins_commit_receipt: Option<SingleUseCommitReceipt>,
}

impl<G1, G2, S> Default for SchnorrClassicalMintOutputOverrides<G1, G2, S> {
    fn default() -> Self {
        Self {
            proof_product: None,
            proof_material: None,
            reissue_witness_commit_receipt: None,
            wrap_coins_commit_receipt: None,
        }
    }
}

/// Builds valid [`SchnorrClassicalMintOutput`] over handed `prover`.
#[must_use]
pub fn build_schnorr_classical_mint_output<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    prover: &SchnorrProverCapability<P, H>,
    overrides: SchnorrClassicalMintOutputOverrides<P::G1Element, P::G2Element, P::Scalar>,
) -> SchnorrClassicalMintOutput<P::G1Element, P::G2Element, P::Scalar> {
    let fixture =
        build_valid_schnorr_mint_fixture(prover, SchnorrValidMintFixtureOverrides::default());
    let default_receipt = build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
        commit_mode: Some(SingleUseCommitMode::OutputEmission),
        ..SingleUseCommitReceiptOverrides::default()
    });
    SchnorrClassicalMintOutput {
        proof_product: overrides.proof_product.unwrap_or(fixture.proof_product),
        proof_material: overrides.proof_material.unwrap_or(fixture.proof_material),
        reissue_witness_commit_receipt: overrides
            .reissue_witness_commit_receipt
            .unwrap_or(default_receipt),
        wrap_coins_commit_receipt: overrides
            .wrap_coins_commit_receipt
            .unwrap_or(default_receipt),
    }
}

/// Generic optional field overrides for [`build_schnorr_classical_transfer_output`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrClassicalTransferOutputOverrides<G1, G2, S> {
    /// Optional replacement `proof_product`.
    pub proof_product: Option<DeliveryProofProduct>,
    /// Optional replacement `proof_material`.
    pub proof_material: Option<SchnorrTransferProofMaterial<G1, G2, S>>,
    /// Optional replacement `reissue_witness_commit_receipt`.
    pub reissue_witness_commit_receipt: Option<SingleUseCommitReceipt>,
    /// Optional replacement `wrap_coins_commit_receipt`.
    pub wrap_coins_commit_receipt: Option<SingleUseCommitReceipt>,
}

impl<G1, G2, S> Default for SchnorrClassicalTransferOutputOverrides<G1, G2, S> {
    fn default() -> Self {
        Self {
            proof_product: None,
            proof_material: None,
            reissue_witness_commit_receipt: None,
            wrap_coins_commit_receipt: None,
        }
    }
}

/// Builds valid [`SchnorrClassicalTransferOutput`] over handed `prover`.
#[must_use]
pub fn build_schnorr_classical_transfer_output<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    prover: &SchnorrProverCapability<P, H>,
    overrides: SchnorrClassicalTransferOutputOverrides<P::G1Element, P::G2Element, P::Scalar>,
) -> SchnorrClassicalTransferOutput<P::G1Element, P::G2Element, P::Scalar> {
    let fixture = build_valid_schnorr_transfer_fixture(
        prover,
        SchnorrValidTransferFixtureOverrides::default(),
    );
    let default_receipt = build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
        commit_mode: Some(SingleUseCommitMode::OutputEmission),
        ..SingleUseCommitReceiptOverrides::default()
    });
    SchnorrClassicalTransferOutput {
        proof_product: overrides.proof_product.unwrap_or(fixture.proof_product),
        proof_material: overrides.proof_material.unwrap_or(fixture.proof_material),
        reissue_witness_commit_receipt: overrides
            .reissue_witness_commit_receipt
            .unwrap_or(default_receipt),
        wrap_coins_commit_receipt: overrides
            .wrap_coins_commit_receipt
            .unwrap_or(default_receipt),
    }
}

/// Move-only optional field overrides for [`build_schnorr_unconsumed_single_use_inputs`].
#[derive(Default)]
pub struct SchnorrUnconsumedSingleUseInputsOverrides {
    /// Optional explicit override for `unconsumed_reissue_witness`.
    pub unconsumed_reissue_witness: Option<Option<ReissueWitnessProduct>>,
    /// Optional replacement `unconsumed_wrap_coins`.
    pub unconsumed_wrap_coins: Option<WrapCoinsProduct>,
}

/// Builds valid move-only [`SchnorrUnconsumedSingleUseInputs`].
#[must_use]
pub fn build_schnorr_unconsumed_single_use_inputs(
    overrides: SchnorrUnconsumedSingleUseInputsOverrides,
) -> SchnorrUnconsumedSingleUseInputs {
    SchnorrUnconsumedSingleUseInputs {
        unconsumed_reissue_witness: overrides.unconsumed_reissue_witness.unwrap_or_else(|| {
            Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides::default(),
            ))
        }),
        unconsumed_wrap_coins: overrides.unconsumed_wrap_coins.unwrap_or_else(|| {
            build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides::default())
        }),
    }
}

/// Move-only optional field overrides for [`build_schnorr_classical_prove_error`].
#[derive(Default)]
pub struct SchnorrClassicalProveErrorOverrides {
    /// Optional replacement `reason`.
    pub reason: Option<SchnorrProverError>,
    /// Optional replacement `unconsumed`.
    pub unconsumed: Option<SchnorrUnconsumedSingleUseInputs>,
}

/// Builds valid move-only [`SchnorrClassicalProveError`].
#[must_use]
pub fn build_schnorr_classical_prove_error(
    overrides: SchnorrClassicalProveErrorOverrides,
) -> SchnorrClassicalProveError {
    SchnorrClassicalProveError {
        reason: overrides.reason.unwrap_or(
            SchnorrProverError::ClassicalProofOperationRejectsConjunctiveForm {
                verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
            },
        ),
        unconsumed: Box::new(overrides.unconsumed.unwrap_or_else(|| {
            build_schnorr_unconsumed_single_use_inputs(
                SchnorrUnconsumedSingleUseInputsOverrides::default(),
            )
        })),
    }
}
