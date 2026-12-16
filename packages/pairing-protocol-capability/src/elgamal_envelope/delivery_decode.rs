//! Credential, wrap-coins, and envelope boundary-product receipt decoders (`decode_credential_material`, `decode_wrap_coins_product`, and `decode_envelope_product`) for [`super`].

use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    DecodeScalarParams, DecodeSecretScalarPayload, EncodePointParams, GroupInspectPayload,
    IPairingCapability, ScalarZeroPolicy, SourceGroupEncodingFormat,
};
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, CredentialProductReceiptParams,
    CredentialView, SingleUseCredentialProductReceiptParams,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopeProductReceiptParams, EnvelopeView,
    WrapCoinsFormDescriptor, WrapCoinsProductReceiptParams, WrapCoinsView,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use super::interface::{
    ElGamalCredentialSource, ElGamalSecretSlot, ExtractedEnvelopeSlices,
    InternalCredentialViewReturn, InternalSingleUseWrapperReturn,
};
use super::interface_capability::{
    DecodeCredentialMaterialParams, DecodeCredentialMaterialPayload,
    DecodeCredentialMaterialReturn, DecodeEnvelopeProductParams, DecodeEnvelopeProductPayload,
    DecodeEnvelopeProductReturn, DecodeWrapCoinsProductParams, DecodeWrapCoinsProductPayload,
    DecodeWrapCoinsProductReturn,
};
use super::interface_error::ElGamalEnvelopeError;
use super::interface_material::{
    ElGamalCiphertextMaterial, ElGamalCredentialMaterial, ElGamalEnvelopeCapability,
    ElGamalWrapCoinsMaterial,
};

pub(super) fn decode_credential_source_view(
    credential_source: ElGamalCredentialSource<'_>,
    accepted_form: CredentialProductFormDescriptor,
) -> InternalCredentialViewReturn {
    match credential_source {
        ElGamalCredentialSource::Credential(product) => product
            .decode_receipt(CredentialProductReceiptParams { accepted_form })
            .map_err(ElGamalEnvelopeError::CredentialForms),
        ElGamalCredentialSource::SingleUseCredential(product) => product
            .decode_receipt(SingleUseCredentialProductReceiptParams { accepted_form })
            .map_err(ElGamalEnvelopeError::CredentialForms),
    }
}

pub(super) fn wrap_scoped_coin_single_use(
    credential_form: CredentialForm,
    coin_secret: &boundary_wrappers::secret_wrapper::SecretWrapper,
) -> InternalSingleUseWrapperReturn {
    let witness_form = ElGamalSecretSlot::WrapCoinRho.canonical_secret_form();
    let single_use_form = credential_form
        .identity_scope()
        .to_single_use_form_descriptor(witness_form);
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: single_use_form,
        material: SingleUseMaterial::Secret(coin_secret.clone()),
    })
    .map_err(ElGamalEnvelopeError::SingleUseWrapper)
}

impl<P: IPairingCapability, H: IHashToScalarCapability> ElGamalEnvelopeCapability<P, H> {
    pub(super) fn impl_decode_credential_material(
        &self,
        params: DecodeCredentialMaterialParams,
        payload: DecodeCredentialMaterialPayload<'_>,
    ) -> DecodeCredentialMaterialReturn<P::G1Element, P::G2Element> {
        self.validate_algebra_and_credential_form(
            params.envelope_algebra,
            params.expected_credential_form,
        )?;
        let accepted_form =
            CredentialProductFormDescriptor::from_credential_form(params.expected_credential_form);
        let decoded_view = decode_credential_source_view(payload.credential_source, accepted_form)?;

        let (point_a_g1_secret, point_b_g2_secret) = match decoded_view {
            CredentialView::BonehBoyenBls12_381Asset(v)
            | CredentialView::BonehBoyenBls12_381Entitlement(v) => (v.point_a_g1, v.point_b_g2),
            CredentialView::BonehBoyenBn254Asset(v)
            | CredentialView::BonehBoyenBn254Entitlement(v) => (v.point_a_g1, v.point_b_g2),
            CredentialView::AlternativeDDualEntitlement(v) => (v.point_a_g1, v.point_b_g2),
            CredentialView::C12MpCat5Asset(_) | CredentialView::C12MpCat3Asset(_) => {
                return Err(ElGamalEnvelopeError::NonPairingCredentialForm {
                    credential_form: params.expected_credential_form,
                });
            }
        };

        let point_a_g1 = self
            .decode_non_identity_g1(point_a_g1_secret.expose_secret_bytes(), |group| {
                ElGamalEnvelopeError::IdentityCredentialElement { group }
            })?;
        let point_b_g2 = self
            .decode_non_identity_g2(point_b_g2_secret.expose_secret_bytes(), |group| {
                ElGamalEnvelopeError::IdentityCredentialElement { group }
            })?;

        Ok(ElGamalCredentialMaterial {
            curve: self.declaration.curve(),
            credential_form: params.expected_credential_form,
            point_a_g1,
            point_b_g2,
            point_a_g1_secret,
            point_b_g2_secret,
        })
    }

    pub(super) fn impl_decode_wrap_coins_product(
        &self,
        params: DecodeWrapCoinsProductParams,
        payload: DecodeWrapCoinsProductPayload<'_>,
    ) -> DecodeWrapCoinsProductReturn<P::Scalar> {
        self.validate_algebra_and_credential_form(
            params.envelope_algebra,
            params.expected_credential_form,
        )?;
        let envelope_form =
            EnvelopeProductFormDescriptor::from_credential_form(params.expected_credential_form);
        let accepted_form = WrapCoinsFormDescriptor::from_envelope_form(envelope_form);
        let decoded_view = payload
            .wrap_coins_product
            .decode_receipt(WrapCoinsProductReceiptParams { accepted_form })
            .map_err(ElGamalEnvelopeError::EnvelopeForms)?;

        let (coin_rho_secret, coin_sigma_secret) = match decoded_view {
            WrapCoinsView::BonehBoyenBls12_381AssetElGamal(v)
            | WrapCoinsView::BonehBoyenBls12_381EntitlementElGamal(v)
            | WrapCoinsView::BonehBoyenBn254AssetElGamal(v)
            | WrapCoinsView::BonehBoyenBn254EntitlementElGamal(v) => (v.coin_rho, v.coin_sigma),
            WrapCoinsView::AlternativeDDualEntitlement(v) => (v.coin_rho, v.coin_sigma),
            WrapCoinsView::C12MpCat5AssetMlwe(_)
            | WrapCoinsView::C12MpCat3AssetMlwe(_)
            | WrapCoinsView::MlKem1024PairwiseSecretSync(_)
            | WrapCoinsView::MlKem1024P384PairwiseSecretSync(_) => {
                return Err(ElGamalEnvelopeError::NonPairingCredentialForm {
                    credential_form: params.expected_credential_form,
                });
            }
        };

        let mut coin_rho = self
            .pairing
            .decode_secret_scalar(
                DecodeScalarParams {
                    zero_policy: ScalarZeroPolicy::Reject,
                },
                DecodeSecretScalarPayload {
                    secret: &coin_rho_secret,
                },
            )
            .map_err(ElGamalEnvelopeError::PairingCapability)?;
        let mut coin_sigma = match self.pairing.decode_secret_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Reject,
            },
            DecodeSecretScalarPayload {
                secret: &coin_sigma_secret,
            },
        ) {
            Ok(val) => val,
            Err(err) => {
                coin_rho.zeroize();
                return Err(ElGamalEnvelopeError::PairingCapability(err));
            }
        };

        if bool::from(coin_rho.ct_eq(&coin_sigma)) {
            coin_rho.zeroize();
            coin_sigma.zeroize();
            return Err(ElGamalEnvelopeError::DuplicateWrapCoinScalars);
        }

        let coin_rho_single_use =
            match wrap_scoped_coin_single_use(params.expected_credential_form, &coin_rho_secret) {
                Ok(su) => su,
                Err(err) => {
                    coin_rho.zeroize();
                    coin_sigma.zeroize();
                    return Err(err);
                }
            };
        let coin_sigma_single_use = match wrap_scoped_coin_single_use(
            params.expected_credential_form,
            &coin_sigma_secret,
        ) {
            Ok(su) => su,
            Err(err) => {
                coin_rho.zeroize();
                coin_sigma.zeroize();
                return Err(err);
            }
        };

        Ok(ElGamalWrapCoinsMaterial {
            curve: self.declaration.curve(),
            credential_form: params.expected_credential_form,
            identity_scope: params.expected_credential_form.identity_scope(),
            coin_rho,
            coin_sigma,
            coin_rho_secret,
            coin_sigma_secret,
            coin_rho_single_use,
            coin_sigma_single_use,
        })
    }

    pub(super) fn impl_decode_envelope_product(
        &self,
        params: DecodeEnvelopeProductParams,
        payload: DecodeEnvelopeProductPayload<'_>,
    ) -> DecodeEnvelopeProductReturn<P::G1Element, P::G2Element> {
        self.validate_algebra_and_credential_form(
            params.envelope_algebra,
            params.expected_credential_form,
        )?;
        let accepted_form =
            EnvelopeProductFormDescriptor::from_credential_form(params.expected_credential_form);
        let decoded_view = payload
            .envelope_product
            .decode_receipt(EnvelopeProductReceiptParams { accepted_form })
            .map_err(ElGamalEnvelopeError::EnvelopeForms)?;

        let extracted = match &decoded_view {
            EnvelopeView::BonehBoyenBls12_381AssetElGamal(v)
            | EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(v) => ExtractedEnvelopeSlices {
                c1_slice: &v.c1_g1,
                c2_slice: &v.c2_g1,
                d1_slice: &v.d1_g2,
                d2_slice: &v.d2_g2,
            },
            EnvelopeView::BonehBoyenBn254AssetElGamal(v)
            | EnvelopeView::BonehBoyenBn254EntitlementElGamal(v) => ExtractedEnvelopeSlices {
                c1_slice: &v.c1_g1,
                c2_slice: &v.c2_g1,
                d1_slice: &v.d1_g2,
                d2_slice: &v.d2_g2,
            },
            EnvelopeView::AlternativeDDualEntitlement(v) => ExtractedEnvelopeSlices {
                c1_slice: &v.c1_g1,
                c2_slice: &v.c2_g1,
                d1_slice: &v.d1_g2,
                d2_slice: &v.d2_g2,
            },
            EnvelopeView::C12MpCat5AssetMlwe(_)
            | EnvelopeView::C12MpCat3AssetMlwe(_)
            | EnvelopeView::MlKem1024PairwiseSecretSync(_)
            | EnvelopeView::MlKem1024P384PairwiseSecretSync(_) => {
                return Err(ElGamalEnvelopeError::NonPairingCredentialForm {
                    credential_form: params.expected_credential_form,
                });
            }
        };

        let c1_g1 = self.decode_non_identity_g1(extracted.c1_slice, |group| {
            ElGamalEnvelopeError::IdentityEnvelopeCiphertextElement { group }
        })?;
        let c2_g1 = self.decode_non_identity_g1(extracted.c2_slice, |group| {
            ElGamalEnvelopeError::IdentityEnvelopeCiphertextElement { group }
        })?;
        let d1_g2 = self.decode_non_identity_g2(extracted.d1_slice, |group| {
            ElGamalEnvelopeError::IdentityEnvelopeCiphertextElement { group }
        })?;
        let d2_g2 = self.decode_non_identity_g2(extracted.d2_slice, |group| {
            ElGamalEnvelopeError::IdentityEnvelopeCiphertextElement { group }
        })?;

        let fmt = EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        };
        let c1_g1_evm_bytes = self
            .pairing
            .encode_g1(fmt, GroupInspectPayload { element: &c1_g1 })
            .bytes;
        let c2_g1_evm_bytes = self
            .pairing
            .encode_g1(fmt, GroupInspectPayload { element: &c2_g1 })
            .bytes;
        let d1_g2_evm_bytes = self
            .pairing
            .encode_g2(fmt, GroupInspectPayload { element: &d1_g2 })
            .bytes;
        let d2_g2_evm_bytes = self
            .pairing
            .encode_g2(fmt, GroupInspectPayload { element: &d2_g2 })
            .bytes;

        Ok(ElGamalCiphertextMaterial {
            curve: self.declaration.curve(),
            envelope_algebra: params.envelope_algebra,
            credential_form: params.expected_credential_form,
            c1_g1,
            c2_g1,
            d1_g2,
            d2_g2,
            c1_g1_evm_bytes,
            c2_g1_evm_bytes,
            d1_g2_evm_bytes,
            d2_g2_evm_bytes,
        })
    }
}
