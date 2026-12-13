//! `ReissueWitnessProduct` form encoder, borrow-decoding receipt decoder, `CR-07` memory-only custody refusal, `CD-08` grant-scope gating, `KMAC256` keyed digest, and consuming commit/recovery.

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{ReceiptInspectionParams, SingleUseCommitParams};
use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};
use zeroize::Zeroize;

use super::interface::{
    InternalFieldValueReturn, InternalSecretWrapperReturn, InternalUnitReturn,
    MAX_C12_MP_COSET_PERTURBATION_R_BYTES, MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
    MIN_C12_MP_COSET_PERTURBATION_R_BYTES, MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
    PAIRING_SCALAR_BYTES, ReissueWitnessFormDescriptor, WitnessOrigin,
};
use super::interface_products::{
    CredentialCustodyBytesReturn, CredentialKeyedDigestReturn, CredentialSecretKeyedDigestParams,
};
use super::interface_witness_and_error::{
    AlternativeDMintWitnessMaterialView, AlternativeDTransferWitnessMaterialView,
    BonehBoyenMintWitnessMaterialView, BonehBoyenTransferWitnessMaterialView,
    C12MpMintWitnessMaterialView, C12MpTransferWitnessMaterialView, CredentialFormsError,
    ReissueWitnessCommitError, ReissueWitnessCommitReturn, ReissueWitnessGrantAdmissionReturn,
    ReissueWitnessProduct, ReissueWitnessProductConstructorParams,
    ReissueWitnessProductDecodeReceiptReturn, ReissueWitnessProductReceiptParams,
    ReissueWitnessProductTryNewReturn, ReissueWitnessView,
};
use super::products_issuance_secret::{
    single_use_form_for_scope, wrap_secret_component, wrap_single_use_encoding,
};
use super::products_parameter_set::{
    PRODUCT_TAG_REISSUE_WITNESS, compute_single_use_wrapper_keyed_digest, copy_fixed_array,
    decode_digest_product, decode_evm_frame, encode_evm_frame, extract_digest_bytes,
    is_non_empty_all_zero, validate_two_tag_wire_header,
};

fn validate_witness_component(
    wrapper: &SecretWrapper,
    min_bytes: usize,
    max_bytes: usize,
) -> InternalUnitReturn {
    let actual_kind = wrapper.form_descriptor().material_kind();
    if actual_kind != SecretMaterialKind::ProtocolWitness {
        return Err(CredentialFormsError::ReissueWitnessMaterialMismatch {
            expected_kind: SecretMaterialKind::ProtocolWitness,
            actual_kind,
        });
    }
    let actual_bytes = wrapper.form_descriptor().declared_byte_length();
    if actual_bytes < min_bytes || actual_bytes > max_bytes {
        return Err(CredentialFormsError::ReissueWitnessByteLengthOutOfBounds {
            min_bytes,
            max_bytes,
            actual_bytes,
        });
    }
    if is_non_empty_all_zero(wrapper.expose_secret_bytes()) {
        return Err(CredentialFormsError::ZeroReissueWitnessComponent);
    }
    Ok(())
}

fn encode_witness_scalar_field(
    wrapper: &SecretWrapper,
    field_index: usize,
) -> InternalFieldValueReturn {
    validate_witness_component(wrapper, PAIRING_SCALAR_BYTES, PAIRING_SCALAR_BYTES)?;
    let mut scalar_arr =
        copy_fixed_array::<PAIRING_SCALAR_BYTES>(wrapper.expose_secret_bytes(), field_index)?;
    let field = FieldValue::Bytes32(scalar_arr);
    scalar_arr.zeroize();
    Ok(field)
}

fn decode_protocol_witness_slice(raw_slice: &[u8]) -> InternalSecretWrapperReturn {
    if is_non_empty_all_zero(raw_slice) {
        return Err(CredentialFormsError::ZeroReissueWitnessComponent);
    }
    wrap_secret_component(
        SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: raw_slice.len(),
        },
        raw_slice.to_vec(),
    )
}

fn validate_three_tag_witness_header(
    raw_credential_form: u8,
    raw_identity_scope: u8,
    raw_witness_origin: u8,
    expected_form: ReissueWitnessFormDescriptor,
) -> InternalUnitReturn {
    validate_two_tag_wire_header(
        raw_credential_form,
        raw_identity_scope,
        expected_form.credential_form(),
        expected_form.identity_scope(),
    )?;
    let actual_origin = WitnessOrigin::try_from_wire_code(raw_witness_origin)?;
    let expected_origin = expected_form.witness_origin();
    if actual_origin != expected_origin {
        return Err(CredentialFormsError::WitnessOriginMismatch {
            expected_origin,
            actual_origin,
        });
    }
    Ok(())
}

impl ReissueWitnessProduct {
    /// Validates and canonically ABI-encodes single-use memory-only mint/transfer witness material (`SecretMaterialKind::ProtocolWitness`).
    pub fn try_new(
        params: ReissueWitnessProductConstructorParams,
    ) -> ReissueWitnessProductTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(CredentialFormsError::ReissueWitnessFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        let cf_code = params.form_descriptor.credential_form().wire_code();
        let identity_scope = params.form_descriptor.identity_scope();
        let scope_code = identity_scope.wire_code();
        let origin_code = params.form_descriptor.witness_origin().wire_code();
        let schema = params.form_descriptor.schema()?;

        let fields = match params.view {
            ReissueWitnessView::C12MpAssetMint(m) => {
                validate_witness_component(
                    &m.credential_e_rest,
                    MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                    MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
                )?;
                let digest_bytes = extract_digest_bytes(&m.parameter_set_digest)?;
                vec![
                    FieldValue::Uint8(cf_code),
                    FieldValue::Uint8(scope_code),
                    FieldValue::Uint8(origin_code),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(m.credential_e_rest.expose_secret_bytes().to_vec()),
                ]
            }
            ReissueWitnessView::C12MpAssetTransfer(m) => {
                validate_witness_component(
                    &m.credential_e_rest,
                    MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                    MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
                )?;
                validate_witness_component(
                    &m.coset_perturbation_r,
                    MIN_C12_MP_COSET_PERTURBATION_R_BYTES,
                    MAX_C12_MP_COSET_PERTURBATION_R_BYTES,
                )?;
                let digest_bytes = extract_digest_bytes(&m.parameter_set_digest)?;
                vec![
                    FieldValue::Uint8(cf_code),
                    FieldValue::Uint8(scope_code),
                    FieldValue::Uint8(origin_code),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(m.credential_e_rest.expose_secret_bytes().to_vec()),
                    FieldValue::Bytes(m.coset_perturbation_r.expose_secret_bytes().to_vec()),
                ]
            }
            ReissueWitnessView::BonehBoyenBls12_381AssetMint(m)
            | ReissueWitnessView::BonehBoyenBls12_381EntitlementMint(m)
            | ReissueWitnessView::BonehBoyenBn254AssetMint(m)
            | ReissueWitnessView::BonehBoyenBn254EntitlementMint(m) => {
                let field_alpha = encode_witness_scalar_field(&m.master_scalar_alpha, 4)?;
                let field_r = encode_witness_scalar_field(&m.issuance_scalar_r, 5)?;
                let digest_bytes = extract_digest_bytes(&m.parameter_set_digest)?;
                vec![
                    FieldValue::Uint8(cf_code),
                    FieldValue::Uint8(scope_code),
                    FieldValue::Uint8(origin_code),
                    FieldValue::Bytes64(digest_bytes),
                    field_alpha,
                    field_r,
                ]
            }
            ReissueWitnessView::BonehBoyenBls12_381AssetTransfer(m)
            | ReissueWitnessView::BonehBoyenBls12_381EntitlementTransfer(m)
            | ReissueWitnessView::BonehBoyenBn254AssetTransfer(m)
            | ReissueWitnessView::BonehBoyenBn254EntitlementTransfer(m) => {
                let field_s = encode_witness_scalar_field(&m.rerandomization_scalar_s, 4)?;
                let digest_bytes = extract_digest_bytes(&m.parameter_set_digest)?;
                vec![
                    FieldValue::Uint8(cf_code),
                    FieldValue::Uint8(scope_code),
                    FieldValue::Uint8(origin_code),
                    FieldValue::Bytes64(digest_bytes),
                    field_s,
                ]
            }
            ReissueWitnessView::AlternativeDDualEntitlementMint(m) => {
                validate_witness_component(
                    &m.credential_e_rest,
                    MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                    MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
                )?;
                let field_alpha = encode_witness_scalar_field(&m.master_scalar_alpha, 5)?;
                let field_r = encode_witness_scalar_field(&m.issuance_scalar_r, 6)?;
                let digest_bytes = extract_digest_bytes(&m.parameter_set_digest)?;
                vec![
                    FieldValue::Uint8(cf_code),
                    FieldValue::Uint8(scope_code),
                    FieldValue::Uint8(origin_code),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(m.credential_e_rest.expose_secret_bytes().to_vec()),
                    field_alpha,
                    field_r,
                ]
            }
            ReissueWitnessView::AlternativeDDualEntitlementTransfer(m) => {
                validate_witness_component(
                    &m.credential_e_rest,
                    MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                    MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
                )?;
                validate_witness_component(
                    &m.coset_perturbation_r,
                    MIN_C12_MP_COSET_PERTURBATION_R_BYTES,
                    MAX_C12_MP_COSET_PERTURBATION_R_BYTES,
                )?;
                let field_s = encode_witness_scalar_field(&m.rerandomization_scalar_s, 6)?;
                let digest_bytes = extract_digest_bytes(&m.parameter_set_digest)?;
                vec![
                    FieldValue::Uint8(cf_code),
                    FieldValue::Uint8(scope_code),
                    FieldValue::Uint8(origin_code),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(m.credential_e_rest.expose_secret_bytes().to_vec()),
                    FieldValue::Bytes(m.coset_perturbation_r.expose_secret_bytes().to_vec()),
                    field_s,
                ]
            }
        };

        let encoded_bytes = encode_evm_frame(schema, fields)?;
        let secret_form = SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: encoded_bytes.len(),
        };
        let encoding = wrap_single_use_encoding(identity_scope, secret_form, encoded_bytes)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads this product's closed [`ReissueWitnessFormDescriptor`] without exposing secret bytes or consuming `self`.
    #[must_use]
    pub const fn form_descriptor(&self) -> ReissueWitnessFormDescriptor {
        self.form_descriptor
    }

    /// Non-consuming borrow-decoding receipt-decoder conformance check returning [`ReissueWitnessView`].
    pub fn decode_receipt(
        &self,
        params: ReissueWitnessProductReceiptParams,
    ) -> ReissueWitnessProductDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(CredentialFormsError::ReissueWitnessFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let expected_secret_form = SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: self.encoding.form_descriptor().declared_byte_length(),
        };
        let wire_bytes = self
            .encoding
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: single_use_form_for_scope(
                    params.accepted_form.identity_scope(),
                    expected_secret_form,
                ),
            })
            .map_err(CredentialFormsError::SingleUseWrapper)?;

        let schema = params.accepted_form.schema()?;
        let frame = decode_evm_frame(schema, wire_bytes)?;

        match params.accepted_form {
            ReissueWitnessFormDescriptor::C12MpAssetMint => {
                let [
                    FieldValue::Uint8(raw_cf),
                    FieldValue::Uint8(raw_scope),
                    FieldValue::Uint8(raw_origin),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(e_rest_bytes),
                ] = frame.fields()
                else {
                    return Err(CredentialFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 5,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_three_tag_witness_header(
                    *raw_cf,
                    *raw_scope,
                    *raw_origin,
                    params.accepted_form,
                )?;
                let parameter_set_digest = decode_digest_product(*digest_bytes)?;
                let credential_e_rest = decode_protocol_witness_slice(e_rest_bytes)?;
                Ok(ReissueWitnessView::C12MpAssetMint(
                    C12MpMintWitnessMaterialView {
                        parameter_set_digest,
                        credential_e_rest,
                    },
                ))
            }
            ReissueWitnessFormDescriptor::C12MpAssetTransfer => {
                let [
                    FieldValue::Uint8(raw_cf),
                    FieldValue::Uint8(raw_scope),
                    FieldValue::Uint8(raw_origin),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(e_rest_bytes),
                    FieldValue::Bytes(coset_bytes),
                ] = frame.fields()
                else {
                    return Err(CredentialFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 6,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_three_tag_witness_header(
                    *raw_cf,
                    *raw_scope,
                    *raw_origin,
                    params.accepted_form,
                )?;
                let parameter_set_digest = decode_digest_product(*digest_bytes)?;
                if is_non_empty_all_zero(e_rest_bytes) || is_non_empty_all_zero(coset_bytes) {
                    return Err(CredentialFormsError::ZeroReissueWitnessComponent);
                }
                let credential_e_rest = decode_protocol_witness_slice(e_rest_bytes)?;
                let coset_perturbation_r = decode_protocol_witness_slice(coset_bytes)?;
                Ok(ReissueWitnessView::C12MpAssetTransfer(
                    C12MpTransferWitnessMaterialView {
                        parameter_set_digest,
                        credential_e_rest,
                        coset_perturbation_r,
                    },
                ))
            }
            ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint
            | ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementMint
            | ReissueWitnessFormDescriptor::BonehBoyenBn254AssetMint
            | ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementMint => {
                let [
                    FieldValue::Uint8(raw_cf),
                    FieldValue::Uint8(raw_scope),
                    FieldValue::Uint8(raw_origin),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes32(alpha_bytes),
                    FieldValue::Bytes32(r_bytes),
                ] = frame.fields()
                else {
                    return Err(CredentialFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 6,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_three_tag_witness_header(
                    *raw_cf,
                    *raw_scope,
                    *raw_origin,
                    params.accepted_form,
                )?;
                let parameter_set_digest = decode_digest_product(*digest_bytes)?;
                if is_non_empty_all_zero(alpha_bytes) || is_non_empty_all_zero(r_bytes) {
                    return Err(CredentialFormsError::ZeroReissueWitnessComponent);
                }
                let master_scalar_alpha = decode_protocol_witness_slice(alpha_bytes)?;
                let issuance_scalar_r = decode_protocol_witness_slice(r_bytes)?;
                let material = BonehBoyenMintWitnessMaterialView {
                    parameter_set_digest,
                    master_scalar_alpha,
                    issuance_scalar_r,
                };
                match params.accepted_form {
                    ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint => {
                        Ok(ReissueWitnessView::BonehBoyenBls12_381AssetMint(material))
                    }
                    ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementMint => Ok(
                        ReissueWitnessView::BonehBoyenBls12_381EntitlementMint(material),
                    ),
                    ReissueWitnessFormDescriptor::BonehBoyenBn254AssetMint => {
                        Ok(ReissueWitnessView::BonehBoyenBn254AssetMint(material))
                    }
                    _ => Ok(ReissueWitnessView::BonehBoyenBn254EntitlementMint(material)),
                }
            }
            ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer
            | ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementTransfer
            | ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer
            | ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementTransfer => {
                let [
                    FieldValue::Uint8(raw_cf),
                    FieldValue::Uint8(raw_scope),
                    FieldValue::Uint8(raw_origin),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes32(s_bytes),
                ] = frame.fields()
                else {
                    return Err(CredentialFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 5,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_three_tag_witness_header(
                    *raw_cf,
                    *raw_scope,
                    *raw_origin,
                    params.accepted_form,
                )?;
                let parameter_set_digest = decode_digest_product(*digest_bytes)?;
                let rerandomization_scalar_s = decode_protocol_witness_slice(s_bytes)?;
                let material = BonehBoyenTransferWitnessMaterialView {
                    parameter_set_digest,
                    rerandomization_scalar_s,
                };
                match params.accepted_form {
                    ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer => Ok(
                        ReissueWitnessView::BonehBoyenBls12_381AssetTransfer(material),
                    ),
                    ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementTransfer => Ok(
                        ReissueWitnessView::BonehBoyenBls12_381EntitlementTransfer(material),
                    ),
                    ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer => {
                        Ok(ReissueWitnessView::BonehBoyenBn254AssetTransfer(material))
                    }
                    _ => Ok(ReissueWitnessView::BonehBoyenBn254EntitlementTransfer(
                        material,
                    )),
                }
            }
            ReissueWitnessFormDescriptor::AlternativeDDualEntitlementMint => {
                let [
                    FieldValue::Uint8(raw_cf),
                    FieldValue::Uint8(raw_scope),
                    FieldValue::Uint8(raw_origin),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(e_rest_bytes),
                    FieldValue::Bytes32(alpha_bytes),
                    FieldValue::Bytes32(r_bytes),
                ] = frame.fields()
                else {
                    return Err(CredentialFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 7,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_three_tag_witness_header(
                    *raw_cf,
                    *raw_scope,
                    *raw_origin,
                    params.accepted_form,
                )?;
                let parameter_set_digest = decode_digest_product(*digest_bytes)?;
                if is_non_empty_all_zero(e_rest_bytes)
                    || is_non_empty_all_zero(alpha_bytes)
                    || is_non_empty_all_zero(r_bytes)
                {
                    return Err(CredentialFormsError::ZeroReissueWitnessComponent);
                }
                let credential_e_rest = decode_protocol_witness_slice(e_rest_bytes)?;
                let master_scalar_alpha = decode_protocol_witness_slice(alpha_bytes)?;
                let issuance_scalar_r = decode_protocol_witness_slice(r_bytes)?;
                Ok(ReissueWitnessView::AlternativeDDualEntitlementMint(
                    AlternativeDMintWitnessMaterialView {
                        parameter_set_digest,
                        credential_e_rest,
                        master_scalar_alpha,
                        issuance_scalar_r,
                    },
                ))
            }
            ReissueWitnessFormDescriptor::AlternativeDDualEntitlementTransfer => {
                let [
                    FieldValue::Uint8(raw_cf),
                    FieldValue::Uint8(raw_scope),
                    FieldValue::Uint8(raw_origin),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(e_rest_bytes),
                    FieldValue::Bytes(coset_bytes),
                    FieldValue::Bytes32(s_bytes),
                ] = frame.fields()
                else {
                    return Err(CredentialFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 7,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_three_tag_witness_header(
                    *raw_cf,
                    *raw_scope,
                    *raw_origin,
                    params.accepted_form,
                )?;
                let parameter_set_digest = decode_digest_product(*digest_bytes)?;
                if is_non_empty_all_zero(e_rest_bytes)
                    || is_non_empty_all_zero(coset_bytes)
                    || is_non_empty_all_zero(s_bytes)
                {
                    return Err(CredentialFormsError::ZeroReissueWitnessComponent);
                }
                let credential_e_rest = decode_protocol_witness_slice(e_rest_bytes)?;
                let coset_perturbation_r = decode_protocol_witness_slice(coset_bytes)?;
                let rerandomization_scalar_s = decode_protocol_witness_slice(s_bytes)?;
                Ok(ReissueWitnessView::AlternativeDDualEntitlementTransfer(
                    AlternativeDTransferWitnessMaterialView {
                        parameter_set_digest,
                        credential_e_rest,
                        coset_perturbation_r,
                        rerandomization_scalar_s,
                    },
                ))
            }
        }
    }

    /// Delegates persistent custody exposure to [`boundary_wrappers::single_use_wrapper::SingleUseWrapper::expose_for_custody`], refusing memory-only `ProtocolWitness` persistence (`CR-07`).
    pub fn expose_for_custody(&self) -> CredentialCustodyBytesReturn<'_> {
        self.encoding
            .expose_for_custody()
            .map_err(CredentialFormsError::SingleUseWrapper)
    }

    /// Verifies `CD-08` holder-assisted grant eligibility (`IdentityScope::AssetScope`) without consuming `self`.
    pub fn admit_holder_assisted_grant(&self) -> ReissueWitnessGrantAdmissionReturn {
        self.encoding
            .admit_holder_assisted_grant()
            .map(|_| self.form_descriptor)
            .map_err(CredentialFormsError::SingleUseWrapper)
    }

    /// Computes a domain-separated `64`-byte `KMAC256` fingerprint without exposing secret bytes or consuming `self`.
    pub fn keyed_digest(
        &self,
        params: CredentialSecretKeyedDigestParams<'_>,
    ) -> CredentialKeyedDigestReturn {
        compute_single_use_wrapper_keyed_digest(
            PRODUCT_TAG_REISSUE_WITNESS,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }

    /// Consumes this single-use witness once into a secret-free receipt, returning `self` unconsumed on refusal.
    pub fn commit(self, params: SingleUseCommitParams) -> ReissueWitnessCommitReturn {
        let form_descriptor = self.form_descriptor;
        match self.encoding.commit(params) {
            Ok(receipt) => Ok(receipt),
            Err(commit_err) => {
                let reason = commit_err.reason;
                let unconsumed_wrapper = commit_err.into_unconsumed();
                Err(ReissueWitnessCommitError {
                    reason,
                    unconsumed: Self {
                        form_descriptor,
                        encoding: unconsumed_wrapper,
                    },
                })
            }
        }
    }
}

impl ReissueWitnessCommitError {
    /// Consumes this error by value and extracts the unconsumed [`ReissueWitnessProduct`] by move.
    #[must_use]
    pub fn into_unconsumed(self) -> ReissueWitnessProduct {
        self.unconsumed
    }
}
