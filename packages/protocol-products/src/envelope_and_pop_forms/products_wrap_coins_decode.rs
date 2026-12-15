//! [`WrapCoinsProduct::decode_receipt`] non-consuming borrow-decoding receipt-decoder conformance check across all nine recipient and `Q17g` pairwise forms.

use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};
use zeroize::Zeroize;

use crate::credential_forms::CredentialForm;
use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::{EnvelopeAlgebraIdentifier, InternalUnitReturn, WrapCoinsFormDescriptor};
use super::interface_envelope_and_error::{
    AlternativeDWrapCoinsView, ElGamalWrapCoinsView, MlKem1024P384PairwiseWrapCoinsView,
    MlKem1024PairwiseWrapCoinsView, MlweWrapCoinsView, WrapCoinsProduct,
    WrapCoinsProductDecodeReceiptReturn, WrapCoinsProductReceiptParams, WrapCoinsView,
};
use super::interface_error::EnvelopeFormsError;
use super::products_public_key::{
    ct_bytes_eq, ct_is_non_empty_all_zero, decode_param_digest_product, decode_versioned_evm_frame,
    validate_wire_algebra_tag,
};
use super::products_secret_key::{secret_descriptor_for_kind, wrap_secret_bytes};

fn validate_recipient_wrap_coins_header(
    raw_algebra: u8,
    raw_credential_form: u8,
    expected_algebra: EnvelopeAlgebraIdentifier,
    expected_credential_form: CredentialForm,
) -> InternalUnitReturn {
    validate_wire_algebra_tag(raw_algebra, expected_algebra)?;
    let actual_cf = CredentialForm::try_from_wire_code(raw_credential_form)
        .map_err(EnvelopeFormsError::CredentialForms)?;
    if actual_cf != expected_credential_form {
        return Err(EnvelopeFormsError::CredentialFormMismatch {
            expected_form: expected_credential_form,
            actual_form: actual_cf,
        });
    }
    Ok(())
}

impl WrapCoinsProduct {
    /// Non-consuming borrow-decoding receipt-decoder conformance check returning [`WrapCoinsView`].
    pub fn decode_receipt(
        &self,
        params: WrapCoinsProductReceiptParams,
    ) -> WrapCoinsProductDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(EnvelopeFormsError::WrapCoinsFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let expected_kind = params.accepted_form.secret_material_kind();
        let expected_secret_form = secret_descriptor_for_kind(
            expected_kind,
            self.encoding.form_descriptor().declared_byte_length(),
        );
        let wire_bytes = self
            .encoding
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: params
                    .accepted_form
                    .single_use_form_descriptor(expected_secret_form),
            })
            .map_err(EnvelopeFormsError::SingleUseWrapper)?;

        let frame = decode_versioned_evm_frame(params.accepted_form.schema()?, wire_bytes)?;
        let expected_algebra = params.accepted_form.envelope_algebra();

        match params.accepted_form {
            WrapCoinsFormDescriptor::C12MpCat5AssetMlwe
            | WrapCoinsFormDescriptor::C12MpCat3AssetMlwe => {
                let expected_cf =
                    if params.accepted_form == WrapCoinsFormDescriptor::C12MpCat5AssetMlwe {
                        CredentialForm::C12MpCat5Asset
                    } else {
                        CredentialForm::C12MpCat3Asset
                    };
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Uint8(raw_cf),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(coins_raw),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 4,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                let mut staged = coins_raw.clone();
                if let Err(err) = validate_recipient_wrap_coins_header(
                    *raw_alg,
                    *raw_cf,
                    expected_algebra,
                    expected_cf,
                ) {
                    staged.zeroize();
                    return Err(err);
                }
                let parameter_set_digest = match decode_param_digest_product(*digest_bytes) {
                    Ok(d) => d,
                    Err(err) => {
                        staged.zeroize();
                        return Err(err);
                    }
                };
                if ct_is_non_empty_all_zero(&staged) {
                    staged.zeroize();
                    return Err(EnvelopeFormsError::ZeroWrapCoinsComponent);
                }
                let inner = MlweWrapCoinsView {
                    parameter_set_digest,
                    lattice_wrap_coins: wrap_secret_bytes(expected_kind, staged)?,
                };
                if params.accepted_form == WrapCoinsFormDescriptor::C12MpCat5AssetMlwe {
                    Ok(WrapCoinsView::C12MpCat5AssetMlwe(inner))
                } else {
                    Ok(WrapCoinsView::C12MpCat3AssetMlwe(inner))
                }
            }
            WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal
            | WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal
            | WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal
            | WrapCoinsFormDescriptor::BonehBoyenBn254EntitlementElGamal => {
                let Some(expected_cf) = params.accepted_form.credential_form() else {
                    return Err(EnvelopeFormsError::WrapCoinsFormMismatch {
                        expected_form: params.accepted_form,
                        actual_form: self.form_descriptor,
                    });
                };
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Uint8(raw_cf),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes32(rho_raw),
                    FieldValue::Bytes32(sigma_raw),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 5,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                let mut staged_rho = rho_raw.to_vec();
                let mut staged_sigma = sigma_raw.to_vec();
                if let Err(err) = validate_recipient_wrap_coins_header(
                    *raw_alg,
                    *raw_cf,
                    expected_algebra,
                    expected_cf,
                ) {
                    staged_rho.zeroize();
                    staged_sigma.zeroize();
                    return Err(err);
                }
                let parameter_set_digest = match decode_param_digest_product(*digest_bytes) {
                    Ok(d) => d,
                    Err(err) => {
                        staged_rho.zeroize();
                        staged_sigma.zeroize();
                        return Err(err);
                    }
                };
                if ct_is_non_empty_all_zero(&staged_rho) || ct_is_non_empty_all_zero(&staged_sigma)
                {
                    staged_rho.zeroize();
                    staged_sigma.zeroize();
                    return Err(EnvelopeFormsError::ZeroWrapCoinsComponent);
                }
                if ct_bytes_eq(&staged_rho, &staged_sigma) {
                    staged_rho.zeroize();
                    staged_sigma.zeroize();
                    return Err(EnvelopeFormsError::DuplicateElGamalWrapCoins);
                }
                let inner = ElGamalWrapCoinsView {
                    credential_form: expected_cf,
                    parameter_set_digest,
                    coin_rho: wrap_secret_bytes(expected_kind, staged_rho)?,
                    coin_sigma: wrap_secret_bytes(expected_kind, staged_sigma)?,
                };
                if params.accepted_form == WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal
                {
                    Ok(WrapCoinsView::BonehBoyenBls12_381AssetElGamal(inner))
                } else if params.accepted_form
                    == WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal
                {
                    Ok(WrapCoinsView::BonehBoyenBls12_381EntitlementElGamal(inner))
                } else if params.accepted_form
                    == WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal
                {
                    Ok(WrapCoinsView::BonehBoyenBn254AssetElGamal(inner))
                } else {
                    Ok(WrapCoinsView::BonehBoyenBn254EntitlementElGamal(inner))
                }
            }
            WrapCoinsFormDescriptor::AlternativeDDualEntitlement => {
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Uint8(raw_cf),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(coins_raw),
                    FieldValue::Bytes32(rho_raw),
                    FieldValue::Bytes32(sigma_raw),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 6,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                let mut staged_lat = coins_raw.clone();
                let mut staged_rho = rho_raw.to_vec();
                let mut staged_sigma = sigma_raw.to_vec();
                if let Err(err) = validate_recipient_wrap_coins_header(
                    *raw_alg,
                    *raw_cf,
                    expected_algebra,
                    CredentialForm::AlternativeDDualEntitlement,
                ) {
                    staged_lat.zeroize();
                    staged_rho.zeroize();
                    staged_sigma.zeroize();
                    return Err(err);
                }
                let parameter_set_digest = match decode_param_digest_product(*digest_bytes) {
                    Ok(d) => d,
                    Err(err) => {
                        staged_lat.zeroize();
                        staged_rho.zeroize();
                        staged_sigma.zeroize();
                        return Err(err);
                    }
                };
                if ct_is_non_empty_all_zero(&staged_lat)
                    || ct_is_non_empty_all_zero(&staged_rho)
                    || ct_is_non_empty_all_zero(&staged_sigma)
                {
                    staged_lat.zeroize();
                    staged_rho.zeroize();
                    staged_sigma.zeroize();
                    return Err(EnvelopeFormsError::ZeroWrapCoinsComponent);
                }
                if ct_bytes_eq(&staged_rho, &staged_sigma) {
                    staged_lat.zeroize();
                    staged_rho.zeroize();
                    staged_sigma.zeroize();
                    return Err(EnvelopeFormsError::DuplicateElGamalWrapCoins);
                }
                Ok(WrapCoinsView::AlternativeDDualEntitlement(
                    AlternativeDWrapCoinsView {
                        parameter_set_digest,
                        lattice_wrap_coins: wrap_secret_bytes(expected_kind, staged_lat)?,
                        coin_rho: wrap_secret_bytes(expected_kind, staged_rho)?,
                        coin_sigma: wrap_secret_bytes(expected_kind, staged_sigma)?,
                    },
                ))
            }
            WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync => {
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Bytes64(transcript_digest),
                    FieldValue::Bytes32(coin_m_raw),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 3,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                let mut staged_m = coin_m_raw.to_vec();
                if let Err(err) = validate_wire_algebra_tag(*raw_alg, expected_algebra) {
                    staged_m.zeroize();
                    return Err(err);
                }
                if *transcript_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || ct_is_non_empty_all_zero(&staged_m)
                {
                    staged_m.zeroize();
                    return Err(EnvelopeFormsError::ZeroWrapCoinsComponent);
                }
                Ok(WrapCoinsView::MlKem1024PairwiseSecretSync(
                    MlKem1024PairwiseWrapCoinsView {
                        transcript_digest: *transcript_digest,
                        hedged_mlkem_coin_m: wrap_secret_bytes(expected_kind, staged_m)?,
                    },
                ))
            }
            WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync => {
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Bytes64(transcript_digest),
                    FieldValue::Bytes32(coin_m_raw),
                    FieldValue::Bytes(p384_raw),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 4,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                let mut staged_m = coin_m_raw.to_vec();
                let mut staged_p384 = p384_raw.clone();
                if let Err(err) = validate_wire_algebra_tag(*raw_alg, expected_algebra) {
                    staged_m.zeroize();
                    staged_p384.zeroize();
                    return Err(err);
                }
                if *transcript_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || ct_is_non_empty_all_zero(&staged_m)
                    || ct_is_non_empty_all_zero(&staged_p384)
                {
                    staged_m.zeroize();
                    staged_p384.zeroize();
                    return Err(EnvelopeFormsError::ZeroWrapCoinsComponent);
                }
                Ok(WrapCoinsView::MlKem1024P384PairwiseSecretSync(
                    MlKem1024P384PairwiseWrapCoinsView {
                        transcript_digest: *transcript_digest,
                        hedged_mlkem_coin_m: wrap_secret_bytes(expected_kind, staged_m)?,
                        p384_ephemeral_scalar: wrap_secret_bytes(expected_kind, staged_p384)?,
                    },
                ))
            }
        }
    }
}
