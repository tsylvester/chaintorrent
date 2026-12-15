//! `IssuanceSecretProduct` form encoder, borrow-decoding receipt decoder, encrypted custody exposure, `KMAC256` keyed digest, and consuming single-use commit/recovery.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseCommitParams, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use canonical_codec::field_frame::{CanonicalCodecError, FieldFrame, FieldValue};
use zeroize::Zeroize;

use super::interface::{
    CredentialForm, IdentityScope, InternalAdmissionReturn, InternalSecretWrapperReturn,
    InternalSingleUseWrapperReturn, InternalUnitReturn, IssuanceSecretFormDescriptor,
    MAX_C12_MP_TRAPDOOR_T0_BYTES, MIN_C12_MP_TRAPDOOR_T0_BYTES, PAIRING_SCALAR_BYTES,
};
use super::interface_products::{
    AlternativeDIssuanceSecretMaterialView, BonehBoyenIssuanceSecretMaterialView,
    C12MpIssuanceSecretMaterialView, CredentialCustodyBytesReturn, CredentialKeyedDigestReturn,
    CredentialSecretKeyedDigestParams, IssuanceSecretCommitError, IssuanceSecretCommitReturn,
    IssuanceSecretProduct, IssuanceSecretProductConstructorParams,
    IssuanceSecretProductDecodeReceiptReturn, IssuanceSecretProductReceiptParams,
    IssuanceSecretProductTryNewReturn, IssuanceSecretView,
};
use super::interface_witness_and_error::CredentialFormsError;
use super::products_parameter_set::{
    PRODUCT_TAG_ISSUANCE_SECRET, compute_single_use_wrapper_keyed_digest, copy_fixed_array,
    decode_digest_product, decode_versioned_evm_frame, encode_versioned_evm_frame,
    extract_digest_bytes, is_non_empty_all_zero, validate_two_tag_wire_header,
};

pub(super) fn wrap_secret_component(
    form_descriptor: SecretFormDescriptor,
    secret_bytes: Vec<u8>,
) -> InternalSecretWrapperReturn {
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor,
        secret_bytes,
    })
    .map_err(CredentialFormsError::SecretWrapper)
}

pub(super) fn wrap_single_use_encoding(
    identity_scope: IdentityScope,
    secret_form: SecretFormDescriptor,
    encoded_bytes: Vec<u8>,
) -> InternalSingleUseWrapperReturn {
    let secret = wrap_secret_component(secret_form, encoded_bytes)?;
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: identity_scope.to_single_use_form_descriptor(secret_form),
        material: SingleUseMaterial::Secret(secret),
    })
    .map_err(CredentialFormsError::SingleUseWrapper)
}

fn validate_issuance_secret_component(
    wrapper: &SecretWrapper,
    min_bytes: usize,
    max_bytes: usize,
) -> InternalUnitReturn {
    let actual_kind = wrapper.form_descriptor().material_kind();
    if actual_kind != SecretMaterialKind::IssuanceSecret {
        return Err(CredentialFormsError::IssuanceSecretMaterialMismatch {
            expected_kind: SecretMaterialKind::IssuanceSecret,
            actual_kind,
        });
    }
    let actual_bytes = wrapper.form_descriptor().declared_byte_length();
    if actual_bytes < min_bytes || actual_bytes > max_bytes {
        return Err(CredentialFormsError::IssuanceSecretByteLengthOutOfBounds {
            min_bytes,
            max_bytes,
            actual_bytes,
        });
    }
    if is_non_empty_all_zero(wrapper.expose_secret_bytes()) {
        return Err(CredentialFormsError::ZeroIssuanceSecretComponent);
    }
    Ok(())
}

fn decode_c12_mp_issuance_secret_material(
    frame: &FieldFrame,
    expected_cf: CredentialForm,
    expected_scope: IdentityScope,
) -> InternalAdmissionReturn<C12MpIssuanceSecretMaterialView> {
    let [
        FieldValue::Uint8(raw_cf),
        FieldValue::Uint8(raw_scope),
        FieldValue::Bytes64(digest_bytes),
        FieldValue::Bytes(trapdoor_bytes),
    ] = frame.fields()
    else {
        return Err(CredentialFormsError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 4,
                actual_fields: frame.field_count(),
            },
        ));
    };
    let mut staged_trapdoor = trapdoor_bytes.clone();
    if let Err(err) = validate_two_tag_wire_header(*raw_cf, *raw_scope, expected_cf, expected_scope)
    {
        staged_trapdoor.zeroize();
        return Err(err);
    }
    let parameter_set_digest = match decode_digest_product(*digest_bytes) {
        Ok(digest) => digest,
        Err(err) => {
            staged_trapdoor.zeroize();
            return Err(err);
        }
    };
    if is_non_empty_all_zero(&staged_trapdoor) {
        staged_trapdoor.zeroize();
        return Err(CredentialFormsError::ZeroIssuanceSecretComponent);
    }
    let trapdoor_len = staged_trapdoor.len();
    let trapdoor_t0 = wrap_secret_component(
        SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: trapdoor_len,
        },
        staged_trapdoor,
    )?;
    Ok(C12MpIssuanceSecretMaterialView {
        parameter_set_digest,
        trapdoor_t0,
    })
}

fn decode_boneh_boyen_issuance_secret_material(
    frame: &FieldFrame,
    expected_cf: CredentialForm,
    expected_scope: IdentityScope,
) -> InternalAdmissionReturn<BonehBoyenIssuanceSecretMaterialView> {
    let [
        FieldValue::Uint8(raw_cf),
        FieldValue::Uint8(raw_scope),
        FieldValue::Bytes64(digest_bytes),
        FieldValue::Bytes32(alpha_bytes),
    ] = frame.fields()
    else {
        return Err(CredentialFormsError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 4,
                actual_fields: frame.field_count(),
            },
        ));
    };
    let mut staged_alpha = alpha_bytes.to_vec();
    if let Err(err) = validate_two_tag_wire_header(*raw_cf, *raw_scope, expected_cf, expected_scope)
    {
        staged_alpha.zeroize();
        return Err(err);
    }
    let parameter_set_digest = match decode_digest_product(*digest_bytes) {
        Ok(digest) => digest,
        Err(err) => {
            staged_alpha.zeroize();
            return Err(err);
        }
    };
    if is_non_empty_all_zero(&staged_alpha) {
        staged_alpha.zeroize();
        return Err(CredentialFormsError::ZeroIssuanceSecretComponent);
    }
    let master_scalar_alpha = wrap_secret_component(
        SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: PAIRING_SCALAR_BYTES,
        },
        staged_alpha,
    )?;
    Ok(BonehBoyenIssuanceSecretMaterialView {
        parameter_set_digest,
        master_scalar_alpha,
    })
}

impl IssuanceSecretProduct {
    /// Validates and canonically ABI-encodes single-use custody-protected issuance-secret material.
    pub fn try_new(
        params: IssuanceSecretProductConstructorParams,
    ) -> IssuanceSecretProductTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(CredentialFormsError::IssuanceSecretFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        let cf_code = params.form_descriptor.credential_form().wire_code();
        let identity_scope = params.form_descriptor.identity_scope();
        let scope_code = identity_scope.wire_code();
        let schema = params.form_descriptor.schema()?;

        let fields = match params.view {
            IssuanceSecretView::C12MpCat5Asset(m) | IssuanceSecretView::C12MpCat3Asset(m) => {
                validate_issuance_secret_component(
                    &m.trapdoor_t0,
                    MIN_C12_MP_TRAPDOOR_T0_BYTES,
                    MAX_C12_MP_TRAPDOOR_T0_BYTES,
                )?;
                let digest_bytes = extract_digest_bytes(&m.parameter_set_digest)?;
                vec![
                    FieldValue::Uint8(cf_code),
                    FieldValue::Uint8(scope_code),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(m.trapdoor_t0.expose_secret_bytes().to_vec()),
                ]
            }
            IssuanceSecretView::BonehBoyenBls12_381Asset(m)
            | IssuanceSecretView::BonehBoyenBls12_381Entitlement(m)
            | IssuanceSecretView::BonehBoyenBn254Asset(m)
            | IssuanceSecretView::BonehBoyenBn254Entitlement(m) => {
                validate_issuance_secret_component(
                    &m.master_scalar_alpha,
                    PAIRING_SCALAR_BYTES,
                    PAIRING_SCALAR_BYTES,
                )?;
                let digest_bytes = extract_digest_bytes(&m.parameter_set_digest)?;
                let mut alpha_arr = copy_fixed_array::<PAIRING_SCALAR_BYTES>(
                    m.master_scalar_alpha.expose_secret_bytes(),
                    3,
                )?;
                let field_alpha = FieldValue::Bytes32(alpha_arr);
                alpha_arr.zeroize();
                vec![
                    FieldValue::Uint8(cf_code),
                    FieldValue::Uint8(scope_code),
                    FieldValue::Bytes64(digest_bytes),
                    field_alpha,
                ]
            }
            IssuanceSecretView::AlternativeDDualEntitlement(m) => {
                validate_issuance_secret_component(
                    &m.trapdoor_t0,
                    MIN_C12_MP_TRAPDOOR_T0_BYTES,
                    MAX_C12_MP_TRAPDOOR_T0_BYTES,
                )?;
                validate_issuance_secret_component(
                    &m.master_scalar_alpha,
                    PAIRING_SCALAR_BYTES,
                    PAIRING_SCALAR_BYTES,
                )?;
                let digest_bytes = extract_digest_bytes(&m.parameter_set_digest)?;
                let mut alpha_arr = copy_fixed_array::<PAIRING_SCALAR_BYTES>(
                    m.master_scalar_alpha.expose_secret_bytes(),
                    4,
                )?;
                let field_alpha = FieldValue::Bytes32(alpha_arr);
                alpha_arr.zeroize();
                vec![
                    FieldValue::Uint8(cf_code),
                    FieldValue::Uint8(scope_code),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(m.trapdoor_t0.expose_secret_bytes().to_vec()),
                    field_alpha,
                ]
            }
        };

        let encoded_bytes = encode_versioned_evm_frame(schema, fields)?;
        let secret_form = SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: encoded_bytes.len(),
        };
        let encoding = wrap_single_use_encoding(identity_scope, secret_form, encoded_bytes)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads this product's closed [`IssuanceSecretFormDescriptor`] without exposing secret bytes or consuming `self`.
    #[must_use]
    pub const fn form_descriptor(&self) -> IssuanceSecretFormDescriptor {
        self.form_descriptor
    }

    /// Non-consuming borrow-decoding receipt-decoder conformance check returning [`IssuanceSecretView`].
    pub fn decode_receipt(
        &self,
        params: IssuanceSecretProductReceiptParams,
    ) -> IssuanceSecretProductDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(CredentialFormsError::IssuanceSecretFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let expected_scope = params.accepted_form.identity_scope();
        let expected_secret_form = SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: self.encoding.form_descriptor().declared_byte_length(),
        };
        let wire_bytes = self
            .encoding
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: expected_scope.to_single_use_form_descriptor(expected_secret_form),
            })
            .map_err(CredentialFormsError::SingleUseWrapper)?;

        let schema = params.accepted_form.schema()?;
        let frame = decode_versioned_evm_frame(schema, wire_bytes)?;
        let expected_cf = params.accepted_form.credential_form();

        match params.accepted_form {
            IssuanceSecretFormDescriptor::C12MpCat5Asset => Ok(IssuanceSecretView::C12MpCat5Asset(
                decode_c12_mp_issuance_secret_material(&frame, expected_cf, expected_scope)?,
            )),
            IssuanceSecretFormDescriptor::C12MpCat3Asset => Ok(IssuanceSecretView::C12MpCat3Asset(
                decode_c12_mp_issuance_secret_material(&frame, expected_cf, expected_scope)?,
            )),
            IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset => {
                Ok(IssuanceSecretView::BonehBoyenBls12_381Asset(
                    decode_boneh_boyen_issuance_secret_material(
                        &frame,
                        expected_cf,
                        expected_scope,
                    )?,
                ))
            }
            IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement => {
                Ok(IssuanceSecretView::BonehBoyenBls12_381Entitlement(
                    decode_boneh_boyen_issuance_secret_material(
                        &frame,
                        expected_cf,
                        expected_scope,
                    )?,
                ))
            }
            IssuanceSecretFormDescriptor::BonehBoyenBn254Asset => {
                Ok(IssuanceSecretView::BonehBoyenBn254Asset(
                    decode_boneh_boyen_issuance_secret_material(
                        &frame,
                        expected_cf,
                        expected_scope,
                    )?,
                ))
            }
            IssuanceSecretFormDescriptor::BonehBoyenBn254Entitlement => {
                Ok(IssuanceSecretView::BonehBoyenBn254Entitlement(
                    decode_boneh_boyen_issuance_secret_material(
                        &frame,
                        expected_cf,
                        expected_scope,
                    )?,
                ))
            }
            IssuanceSecretFormDescriptor::AlternativeDDualEntitlement => {
                let [
                    FieldValue::Uint8(raw_cf),
                    FieldValue::Uint8(raw_scope),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(trapdoor_bytes),
                    FieldValue::Bytes32(alpha_bytes),
                ] = frame.fields()
                else {
                    return Err(CredentialFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 5,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                let mut staged_trapdoor = trapdoor_bytes.clone();
                let mut staged_alpha = alpha_bytes.to_vec();
                if let Err(err) =
                    validate_two_tag_wire_header(*raw_cf, *raw_scope, expected_cf, expected_scope)
                {
                    staged_trapdoor.zeroize();
                    staged_alpha.zeroize();
                    return Err(err);
                }
                let parameter_set_digest = match decode_digest_product(*digest_bytes) {
                    Ok(digest) => digest,
                    Err(err) => {
                        staged_trapdoor.zeroize();
                        staged_alpha.zeroize();
                        return Err(err);
                    }
                };
                if is_non_empty_all_zero(&staged_trapdoor) || is_non_empty_all_zero(&staged_alpha) {
                    staged_trapdoor.zeroize();
                    staged_alpha.zeroize();
                    return Err(CredentialFormsError::ZeroIssuanceSecretComponent);
                }
                let trapdoor_len = staged_trapdoor.len();
                let trapdoor_t0 = match wrap_secret_component(
                    SecretFormDescriptor::IssuanceSecret {
                        declared_byte_length: trapdoor_len,
                    },
                    staged_trapdoor,
                ) {
                    Ok(wrapper) => wrapper,
                    Err(err) => {
                        staged_alpha.zeroize();
                        return Err(err);
                    }
                };
                let master_scalar_alpha = wrap_secret_component(
                    SecretFormDescriptor::IssuanceSecret {
                        declared_byte_length: PAIRING_SCALAR_BYTES,
                    },
                    staged_alpha,
                )?;
                Ok(IssuanceSecretView::AlternativeDDualEntitlement(
                    AlternativeDIssuanceSecretMaterialView {
                        parameter_set_digest,
                        trapdoor_t0,
                        master_scalar_alpha,
                    },
                ))
            }
        }
    }

    /// Borrows the private canonical encoding for encrypted at-rest custody persistence (`SecretCustodyClass::CustodyProtected`).
    pub fn expose_for_custody(&self) -> CredentialCustodyBytesReturn<'_> {
        self.encoding
            .expose_for_custody()
            .map_err(CredentialFormsError::SingleUseWrapper)
    }

    /// Computes a domain-separated `64`-byte `KMAC256` fingerprint without exposing secret bytes or consuming `self`.
    pub fn keyed_digest(
        &self,
        params: CredentialSecretKeyedDigestParams<'_>,
    ) -> CredentialKeyedDigestReturn {
        compute_single_use_wrapper_keyed_digest(
            PRODUCT_TAG_ISSUANCE_SECRET,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }

    /// Consumes this single-use issuance secret once into a secret-free receipt, returning `self` unconsumed on refusal.
    pub fn commit(self, params: SingleUseCommitParams) -> IssuanceSecretCommitReturn {
        let form_descriptor = self.form_descriptor;
        match self.encoding.commit(params) {
            Ok(receipt) => Ok(receipt),
            Err(commit_err) => {
                let reason = CredentialFormsError::SingleUseWrapper(commit_err.reason);
                let unconsumed_wrapper = commit_err.into_unconsumed();
                Err(IssuanceSecretCommitError {
                    reason,
                    unconsumed: Box::new(Self {
                        form_descriptor,
                        encoding: unconsumed_wrapper,
                    }),
                })
            }
        }
    }
}

impl IssuanceSecretCommitError {
    /// Borrows the secret-free [`CredentialFormsError`] explaining why [`IssuanceSecretProduct::commit`] refused consumption.
    #[must_use]
    pub const fn reason(&self) -> &CredentialFormsError {
        &self.reason
    }

    /// Consumes this error by value and extracts the unconsumed [`IssuanceSecretProduct`] by move.
    #[must_use]
    pub fn into_unconsumed(self) -> IssuanceSecretProduct {
        *self.unconsumed
    }
}
