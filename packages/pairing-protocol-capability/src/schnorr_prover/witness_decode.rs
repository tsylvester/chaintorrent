//! Non-consuming witness boundary-product decoding (`decode_mint_witness_products`, `decode_transfer_witness_products`) for [`SchnorrProverCapability`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    GroupScalarMulParams, GroupScalarMulPayload, IPairingCapability,
};
use protocol_products::credential_forms::{
    ReissueWitnessFormDescriptor, ReissueWitnessProductReceiptParams, ReissueWitnessView,
    WitnessOrigin,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, WrapCoinsFormDescriptor, WrapCoinsProductReceiptParams,
    WrapCoinsView,
};
use subtle::ConstantTimeEq;

use crate::elgamal_envelope::{
    DecodeSecretKeyProductParams, DecodeSecretKeyProductPayload, ElGamalEnvelopeError,
    IElGamalEnvelopeCapability, SecretScalarMaterialInput,
};

use super::interface::{SchnorrMintEquationSlot, SchnorrSecretSlot, SchnorrTransferEquationSlot};
use super::interface_capability::{
    DecodeMintWitnessProductsParams, DecodeMintWitnessProductsPayload,
    DecodeMintWitnessProductsReturn, DecodeTransferWitnessProductsParams,
    DecodeTransferWitnessProductsPayload, DecodeTransferWitnessProductsReturn,
};
use super::interface_error::SchnorrProverError;
use super::interface_material::{
    SchnorrMintWitnessMaterial, SchnorrProverCapability, SchnorrTransferWitnessMaterial,
};

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> SchnorrProverCapability<P, H> {
    pub(super) fn decode_mint_witness_products_impl(
        &self,
        params: DecodeMintWitnessProductsParams,
        payload: DecodeMintWitnessProductsPayload<'_>,
    ) -> DecodeMintWitnessProductsReturn<P::Scalar> {
        let credential_form =
            self.validate_verifier_and_scope(params.verifier_form, params.identity_scope)?;
        let ps = self
            .extract_and_validate_parameter_set(credential_form, payload.parameter_set_product)?;

        let witness_form =
            ReissueWitnessFormDescriptor::resolve(credential_form, WitnessOrigin::MintIssuance);
        let witness_view = payload
            .reissue_witness_product
            .decode_receipt(ReissueWitnessProductReceiptParams {
                accepted_form: witness_form,
            })
            .map_err(SchnorrProverError::CredentialForms)?;
        let (w_digest, alpha_secret, r_secret): (_, SecretWrapper, SecretWrapper) =
            match witness_view {
                ReissueWitnessView::BonehBoyenBls12_381AssetMint(v)
                | ReissueWitnessView::BonehBoyenBls12_381EntitlementMint(v)
                | ReissueWitnessView::BonehBoyenBn254AssetMint(v)
                | ReissueWitnessView::BonehBoyenBn254EntitlementMint(v) => (
                    v.parameter_set_digest,
                    v.master_scalar_alpha,
                    v.issuance_scalar_r,
                ),
                ReissueWitnessView::AlternativeDDualEntitlementMint(v) => (
                    v.parameter_set_digest,
                    v.master_scalar_alpha,
                    v.issuance_scalar_r,
                ),
                ReissueWitnessView::C12MpCat5AssetMint(_)
                | ReissueWitnessView::C12MpCat5AssetTransfer(_)
                | ReissueWitnessView::C12MpCat3AssetMint(_)
                | ReissueWitnessView::C12MpCat3AssetTransfer(_)
                | ReissueWitnessView::BonehBoyenBls12_381AssetTransfer(_)
                | ReissueWitnessView::BonehBoyenBls12_381EntitlementTransfer(_)
                | ReissueWitnessView::BonehBoyenBn254AssetTransfer(_)
                | ReissueWitnessView::BonehBoyenBn254EntitlementTransfer(_)
                | ReissueWitnessView::AlternativeDDualEntitlementTransfer(_) => {
                    return Err(SchnorrProverError::ParameterSetDigestDisagreement);
                }
            };

        let coins_form = WrapCoinsFormDescriptor::from_envelope_form(
            EnvelopeProductFormDescriptor::from_credential_form(credential_form),
        );
        let coins_view = payload
            .wrap_coins_product
            .decode_receipt(WrapCoinsProductReceiptParams {
                accepted_form: coins_form,
            })
            .map_err(SchnorrProverError::EnvelopeForms)?;
        let (c_digest, rho_secret, sigma_secret) = match coins_view {
            WrapCoinsView::BonehBoyenBls12_381AssetElGamal(v)
            | WrapCoinsView::BonehBoyenBls12_381EntitlementElGamal(v)
            | WrapCoinsView::BonehBoyenBn254AssetElGamal(v)
            | WrapCoinsView::BonehBoyenBn254EntitlementElGamal(v) => {
                (v.parameter_set_digest, v.coin_rho, v.coin_sigma)
            }
            WrapCoinsView::AlternativeDDualEntitlement(v) => {
                (v.parameter_set_digest, v.coin_rho, v.coin_sigma)
            }
            WrapCoinsView::C12MpCat5AssetMlwe(_)
            | WrapCoinsView::C12MpCat3AssetMlwe(_)
            | WrapCoinsView::MlKem1024PairwiseSecretSync(_)
            | WrapCoinsView::MlKem1024P384PairwiseSecretSync(_) => {
                return Err(SchnorrProverError::ParameterSetDigestDisagreement);
            }
        };

        let w_digest_bytes = w_digest
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            })
            .map_err(SchnorrProverError::DeploymentIdentity)?
            .bytes;
        let c_digest_bytes = c_digest
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            })
            .map_err(SchnorrProverError::DeploymentIdentity)?
            .bytes;
        if w_digest_bytes != ps.parameter_set_digest_bytes
            || c_digest_bytes != ps.parameter_set_digest_bytes
        {
            return Err(SchnorrProverError::ParameterSetDigestDisagreement);
        }

        let alpha = self.decode_seed_scalar_for_slot(
            SchnorrSecretSlot::MintMasterAlpha,
            SecretScalarMaterialInput::CanonicalSecret(&alpha_secret),
        )?;
        let r = self.decode_seed_scalar_for_slot(
            SchnorrSecretSlot::MintIssuanceR,
            SecretScalarMaterialInput::CanonicalSecret(&r_secret),
        )?;
        let rho = self.decode_seed_scalar_for_slot(
            SchnorrSecretSlot::WrapCoinRho,
            SecretScalarMaterialInput::CanonicalSecret(&rho_secret),
        )?;
        let sigma = self.decode_seed_scalar_for_slot(
            SchnorrSecretSlot::WrapCoinSigma,
            SecretScalarMaterialInput::CanonicalSecret(&sigma_secret),
        )?;
        if bool::from(rho.ct_eq(&*sigma)) {
            return Err(SchnorrProverError::DuplicateWrapCoinScalars);
        }

        let g2_alpha = self.pairing().g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &ps.g2,
                scalar: &*alpha,
            },
        );
        if g2_alpha != ps.hpub {
            return Err(SchnorrProverError::MintWitnessEquationViolation {
                equation: SchnorrMintEquationSlot::MasterPublicKeyHpub,
            });
        }

        Ok(SchnorrMintWitnessMaterial {
            curve: self.declaration.curve(),
            credential_form,
            master_scalar_alpha: (*alpha).clone(),
            issuance_scalar_r: (*r).clone(),
            coin_rho: (*rho).clone(),
            coin_sigma: (*sigma).clone(),
            master_scalar_alpha_secret: alpha_secret,
            issuance_scalar_r_secret: r_secret,
            coin_rho_secret: rho_secret,
            coin_sigma_secret: sigma_secret,
        })
    }

    pub(super) fn decode_transfer_witness_products_impl(
        &self,
        params: DecodeTransferWitnessProductsParams,
        payload: DecodeTransferWitnessProductsPayload<'_, P::G1Element, P::G2Element>,
    ) -> DecodeTransferWitnessProductsReturn<P::Scalar> {
        let credential_form =
            self.validate_verifier_and_scope(params.verifier_form, params.identity_scope)?;
        if !params.purpose.chains_previous_envelope_in_schnorr() {
            return Err(SchnorrProverError::RelationModeDisagreesWithPurpose {
                expected_chained_transfer: true,
                purpose: params.purpose,
            });
        }
        if params.purpose == DeliveryPurpose::Grant
            && !params.identity_scope.admits_holder_assisted_grant()
        {
            return Err(SchnorrProverError::HolderAssistedGrantRefusedForScope {
                identity_scope: params.identity_scope,
            });
        }

        let ps = self
            .extract_and_validate_parameter_set(credential_form, payload.parameter_set_product)?;

        let author_sk = self
            .elgamal
            .decode_secret_key_product(
                DecodeSecretKeyProductParams {
                    expected_algebra: params.verifier_form.envelope_algebra(),
                },
                DecodeSecretKeyProductPayload {
                    secret_key_product: payload.author_secret_key_product,
                    expected_public_key: None,
                },
            )
            .map_err(|err| match err {
                ElGamalEnvelopeError::DuplicateRecipientSecretScalars => {
                    SchnorrProverError::DuplicateAuthorSecretScalars
                }
                ElGamalEnvelopeError::PairingCapability(pc) => {
                    SchnorrProverError::PairingCapability(pc)
                }
                ElGamalEnvelopeError::SecretWrapper(_)
                | ElGamalEnvelopeError::SingleUseWrapper(_)
                | ElGamalEnvelopeError::CredentialForms(_)
                | ElGamalEnvelopeError::EnvelopeForms(_)
                | ElGamalEnvelopeError::ScalarHash(_)
                | ElGamalEnvelopeError::UnknownIdentifierName { .. }
                | ElGamalEnvelopeError::ScalarHashAlgorithmMismatch { .. }
                | ElGamalEnvelopeError::ScalarModulusDisagreesWithCurve { .. }
                | ElGamalEnvelopeError::NonPairingEnvelopeAlgebra { .. }
                | ElGamalEnvelopeError::EnvelopeAlgebraIncompatibleWithCurve { .. }
                | ElGamalEnvelopeError::CurveDisagreement { .. }
                | ElGamalEnvelopeError::EnvelopeAlgebraDisagreement { .. }
                | ElGamalEnvelopeError::NonPairingCredentialForm { .. }
                | ElGamalEnvelopeError::CredentialFormIncompatibleWithAlgebra { .. }
                | ElGamalEnvelopeError::CredentialFormDisagreement { .. }
                | ElGamalEnvelopeError::ClassicalProductOperationRejectsDualAlgebra { .. }
                | ElGamalEnvelopeError::InconsistentMaterialEncoding
                | ElGamalEnvelopeError::PublicSingleUseSeedRejected { .. }
                | ElGamalEnvelopeError::SecretSeedFormMismatch { .. }
                | ElGamalEnvelopeError::DuplicatePopNonceScalars
                | ElGamalEnvelopeError::IdentityPublicKeyElement { .. }
                | ElGamalEnvelopeError::IdentityPopCommitmentElement { .. }
                | ElGamalEnvelopeError::ZeroPopContextComponent { .. }
                | ElGamalEnvelopeError::ZeroPopSignerSchemeId
                | ElGamalEnvelopeError::PopTranscriptLengthOverflow { .. }
                | ElGamalEnvelopeError::SecretKeyPublicKeyMismatch { .. }
                | ElGamalEnvelopeError::SuiteIdDisagreementBetweenPublicKeyAndPop
                | ElGamalEnvelopeError::PublicKeyDigestDisagreementInPop
                | ElGamalEnvelopeError::ZeroSchnorrPopResponse { .. }
                | ElGamalEnvelopeError::SchnorrPopVerificationFailed { .. }
                | ElGamalEnvelopeError::DuplicateWrapCoinScalars
                | ElGamalEnvelopeError::IdentityCredentialElement { .. }
                | ElGamalEnvelopeError::IdentityEnvelopeCiphertextElement { .. }
                | ElGamalEnvelopeError::IdentityRecoveredCredentialElement { .. } => {
                    SchnorrProverError::ElGamalEnvelope(err)
                }
            })?;

        let witness_form =
            ReissueWitnessFormDescriptor::resolve(credential_form, WitnessOrigin::TransferReissue);
        let witness_view = payload
            .reissue_witness_product
            .decode_receipt(ReissueWitnessProductReceiptParams {
                accepted_form: witness_form,
            })
            .map_err(SchnorrProverError::CredentialForms)?;
        let (w_digest, s_secret) = match witness_view {
            ReissueWitnessView::BonehBoyenBls12_381AssetTransfer(v)
            | ReissueWitnessView::BonehBoyenBls12_381EntitlementTransfer(v)
            | ReissueWitnessView::BonehBoyenBn254AssetTransfer(v)
            | ReissueWitnessView::BonehBoyenBn254EntitlementTransfer(v) => {
                (v.parameter_set_digest, v.rerandomization_scalar_s)
            }
            ReissueWitnessView::AlternativeDDualEntitlementTransfer(v) => {
                (v.parameter_set_digest, v.rerandomization_scalar_s)
            }
            ReissueWitnessView::C12MpCat5AssetMint(_)
            | ReissueWitnessView::C12MpCat5AssetTransfer(_)
            | ReissueWitnessView::C12MpCat3AssetMint(_)
            | ReissueWitnessView::C12MpCat3AssetTransfer(_)
            | ReissueWitnessView::BonehBoyenBls12_381AssetMint(_)
            | ReissueWitnessView::BonehBoyenBls12_381EntitlementMint(_)
            | ReissueWitnessView::BonehBoyenBn254AssetMint(_)
            | ReissueWitnessView::BonehBoyenBn254EntitlementMint(_)
            | ReissueWitnessView::AlternativeDDualEntitlementMint(_) => {
                return Err(SchnorrProverError::ParameterSetDigestDisagreement);
            }
        };

        let coins_form = WrapCoinsFormDescriptor::from_envelope_form(
            EnvelopeProductFormDescriptor::from_credential_form(credential_form),
        );
        let coins_view = payload
            .wrap_coins_product
            .decode_receipt(WrapCoinsProductReceiptParams {
                accepted_form: coins_form,
            })
            .map_err(SchnorrProverError::EnvelopeForms)?;
        let (c_digest, rho_secret, sigma_secret) = match coins_view {
            WrapCoinsView::BonehBoyenBls12_381AssetElGamal(v)
            | WrapCoinsView::BonehBoyenBls12_381EntitlementElGamal(v)
            | WrapCoinsView::BonehBoyenBn254AssetElGamal(v)
            | WrapCoinsView::BonehBoyenBn254EntitlementElGamal(v) => {
                (v.parameter_set_digest, v.coin_rho, v.coin_sigma)
            }
            WrapCoinsView::AlternativeDDualEntitlement(v) => {
                (v.parameter_set_digest, v.coin_rho, v.coin_sigma)
            }
            WrapCoinsView::C12MpCat5AssetMlwe(_)
            | WrapCoinsView::C12MpCat3AssetMlwe(_)
            | WrapCoinsView::MlKem1024PairwiseSecretSync(_)
            | WrapCoinsView::MlKem1024P384PairwiseSecretSync(_) => {
                return Err(SchnorrProverError::ParameterSetDigestDisagreement);
            }
        };

        let w_digest_bytes = w_digest
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            })
            .map_err(SchnorrProverError::DeploymentIdentity)?
            .bytes;
        let c_digest_bytes = c_digest
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            })
            .map_err(SchnorrProverError::DeploymentIdentity)?
            .bytes;
        if w_digest_bytes != ps.parameter_set_digest_bytes
            || c_digest_bytes != ps.parameter_set_digest_bytes
        {
            return Err(SchnorrProverError::ParameterSetDigestDisagreement);
        }

        let s = self.decode_seed_scalar_for_slot(
            SchnorrSecretSlot::TransferRerandomizationS,
            SecretScalarMaterialInput::CanonicalSecret(&s_secret),
        )?;
        let rho = self.decode_seed_scalar_for_slot(
            SchnorrSecretSlot::WrapCoinRho,
            SecretScalarMaterialInput::CanonicalSecret(&rho_secret),
        )?;
        let sigma = self.decode_seed_scalar_for_slot(
            SchnorrSecretSlot::WrapCoinSigma,
            SecretScalarMaterialInput::CanonicalSecret(&sigma_secret),
        )?;
        if bool::from(rho.ct_eq(&*sigma)) {
            return Err(SchnorrProverError::DuplicateWrapCoinScalars);
        }

        if let Some(expected_pk) = payload.expected_author_public_key {
            self.validate_public_key_points(expected_pk)?;
            let g1_x = self.pairing().g1_mul(
                GroupScalarMulParams,
                GroupScalarMulPayload {
                    element: &ps.g1,
                    scalar: &author_sk.scalar_x,
                },
            );
            if g1_x != expected_pk.pk1_g1 {
                return Err(SchnorrProverError::TransferWitnessEquationViolation {
                    equation: SchnorrTransferEquationSlot::AuthorPublicKeyG1,
                });
            }
            let g2_y = self.pairing().g2_mul(
                GroupScalarMulParams,
                GroupScalarMulPayload {
                    element: &ps.g2,
                    scalar: &author_sk.scalar_y,
                },
            );
            if g2_y != expected_pk.pk2_g2 {
                return Err(SchnorrProverError::TransferWitnessEquationViolation {
                    equation: SchnorrTransferEquationSlot::AuthorPublicKeyG2,
                });
            }
        }

        Ok(SchnorrTransferWitnessMaterial {
            curve: self.declaration.curve(),
            credential_form,
            author_scalar_x: author_sk.scalar_x.clone(),
            author_scalar_y: author_sk.scalar_y.clone(),
            rerandomization_scalar_s: (*s).clone(),
            coin_rho: (*rho).clone(),
            coin_sigma: (*sigma).clone(),
            author_scalar_x_secret: author_sk.scalar_x_secret.clone(),
            author_scalar_y_secret: author_sk.scalar_y_secret.clone(),
            rerandomization_scalar_s_secret: s_secret,
            coin_rho_secret: rho_secret,
            coin_sigma_secret: sigma_secret,
        })
    }
}
