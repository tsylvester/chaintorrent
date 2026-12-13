//! `CredentialProduct` and `SingleUseCredentialProduct` form encoders, borrow-decoding receipt decoders, single-use custody transition, `CR-07` memory-only custody refusal, `CD-08` grant-scope gating, `KMAC256` keyed digest, and consuming commit/recovery.

use boundary_wrappers::secret_wrapper::{
    MIN_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
    SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseCommitParams, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use super::interface::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, CredentialProductFormDescriptor, InternalSecretWrapperReturn,
    InternalUnitReturn, MAX_C12_MP_CREDENTIAL_E_REST_BYTES, MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
};
use super::interface_products::{
    AlternativeDCredentialMaterialView, BonehBoyenBls12_381CredentialMaterialView,
    BonehBoyenBn254CredentialMaterialView, C12MpCredentialMaterialView,
    CredentialCustodyBytesReturn, CredentialKeyedDigestReturn, CredentialProduct,
    CredentialProductConstructorParams, CredentialProductDecodeReceiptReturn,
    CredentialProductReceiptParams, CredentialProductTryNewReturn,
    CredentialSecretKeyedDigestParams, CredentialView, SingleUseCredentialCommitError,
    SingleUseCredentialCommitReturn, SingleUseCredentialGrantAdmissionReturn,
    SingleUseCredentialProduct, SingleUseCredentialProductConstructorParams,
    SingleUseCredentialProductDecodeReceiptReturn, SingleUseCredentialProductReceiptParams,
    SingleUseCredentialProductTryNewReturn,
};
use super::interface_witness_and_error::CredentialFormsError;
use super::products_issuance_secret::{single_use_form_for_scope, wrap_secret_component};
use super::products_parameter_set::{
    PRODUCT_TAG_CREDENTIAL, PRODUCT_TAG_SINGLE_USE_CREDENTIAL, compute_secret_wrapper_keyed_digest,
    compute_single_use_wrapper_keyed_digest, decode_digest_product, decode_evm_frame,
    encode_evm_frame, extract_digest_bytes, is_non_empty_all_zero,
    validate_eip2537_coordinate_padding, validate_two_tag_wire_header,
};

fn validate_credential_component(
    wrapper: &SecretWrapper,
    min_bytes: usize,
    max_bytes: usize,
    check_eip2537: bool,
) -> InternalUnitReturn {
    let actual_kind = wrapper.form_descriptor().material_kind();
    if actual_kind != SecretMaterialKind::DecryptedCredential {
        return Err(CredentialFormsError::CredentialMaterialMismatch {
            expected_kind: SecretMaterialKind::DecryptedCredential,
            actual_kind,
        });
    }
    let actual_bytes = wrapper.form_descriptor().declared_byte_length();
    if actual_bytes < min_bytes || actual_bytes > max_bytes {
        return Err(CredentialFormsError::CredentialByteLengthOutOfBounds {
            min_bytes,
            max_bytes,
            actual_bytes,
        });
    }
    let secret_bytes = wrapper.expose_secret_bytes();
    if is_non_empty_all_zero(secret_bytes) {
        return Err(CredentialFormsError::ZeroCredentialComponent);
    }
    if check_eip2537 {
        validate_eip2537_coordinate_padding(secret_bytes)?;
    }
    Ok(())
}

fn encode_credential_frame_to_secret_wrapper(
    form_descriptor: CredentialProductFormDescriptor,
    view: CredentialView,
) -> InternalSecretWrapperReturn {
    let actual_form = view.form_descriptor();
    if form_descriptor != actual_form {
        return Err(CredentialFormsError::CredentialProductFormMismatch {
            expected_form: form_descriptor,
            actual_form,
        });
    }
    let cf_code = form_descriptor.credential_form().wire_code();
    let scope_code = form_descriptor.identity_scope().wire_code();
    let schema = form_descriptor.schema()?;

    let fields = match view {
        CredentialView::C12MpAsset(m) => {
            validate_credential_component(
                &m.e_rest,
                MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
                false,
            )?;
            let digest_bytes = extract_digest_bytes(&m.parameter_set_digest)?;
            vec![
                FieldValue::Uint8(cf_code),
                FieldValue::Uint8(scope_code),
                FieldValue::Bytes64(digest_bytes),
                FieldValue::Bytes(m.e_rest.expose_secret_bytes().to_vec()),
            ]
        }
        CredentialView::BonehBoyenBls12_381Asset(m)
        | CredentialView::BonehBoyenBls12_381Entitlement(m) => {
            validate_credential_component(
                &m.point_a_g1,
                BLS12_381_EIP2537_G1_BYTES,
                BLS12_381_EIP2537_G1_BYTES,
                true,
            )?;
            validate_credential_component(
                &m.point_b_g2,
                BLS12_381_EIP2537_G2_BYTES,
                BLS12_381_EIP2537_G2_BYTES,
                true,
            )?;
            let digest_bytes = extract_digest_bytes(&m.parameter_set_digest)?;
            vec![
                FieldValue::Uint8(cf_code),
                FieldValue::Uint8(scope_code),
                FieldValue::Bytes64(digest_bytes),
                FieldValue::Bytes(m.point_a_g1.expose_secret_bytes().to_vec()),
                FieldValue::Bytes(m.point_b_g2.expose_secret_bytes().to_vec()),
            ]
        }
        CredentialView::BonehBoyenBn254Asset(m) | CredentialView::BonehBoyenBn254Entitlement(m) => {
            validate_credential_component(
                &m.point_a_g1,
                BN254_EIP196_G1_BYTES,
                BN254_EIP196_G1_BYTES,
                false,
            )?;
            validate_credential_component(
                &m.point_b_g2,
                BN254_EIP197_G2_BYTES,
                BN254_EIP197_G2_BYTES,
                false,
            )?;
            let digest_bytes = extract_digest_bytes(&m.parameter_set_digest)?;
            vec![
                FieldValue::Uint8(cf_code),
                FieldValue::Uint8(scope_code),
                FieldValue::Bytes64(digest_bytes),
                FieldValue::Bytes(m.point_a_g1.expose_secret_bytes().to_vec()),
                FieldValue::Bytes(m.point_b_g2.expose_secret_bytes().to_vec()),
            ]
        }
        CredentialView::AlternativeDDualEntitlement(m) => {
            validate_credential_component(
                &m.e_rest,
                MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
                false,
            )?;
            validate_credential_component(
                &m.point_a_g1,
                BLS12_381_EIP2537_G1_BYTES,
                BLS12_381_EIP2537_G1_BYTES,
                true,
            )?;
            validate_credential_component(
                &m.point_b_g2,
                BLS12_381_EIP2537_G2_BYTES,
                BLS12_381_EIP2537_G2_BYTES,
                true,
            )?;
            let digest_bytes = extract_digest_bytes(&m.parameter_set_digest)?;
            vec![
                FieldValue::Uint8(cf_code),
                FieldValue::Uint8(scope_code),
                FieldValue::Bytes64(digest_bytes),
                FieldValue::Bytes(m.e_rest.expose_secret_bytes().to_vec()),
                FieldValue::Bytes(m.point_a_g1.expose_secret_bytes().to_vec()),
                FieldValue::Bytes(m.point_b_g2.expose_secret_bytes().to_vec()),
            ]
        }
    };

    let encoded_bytes = encode_evm_frame(schema, fields)?;
    let declared_byte_length = encoded_bytes.len();
    wrap_secret_component(
        SecretFormDescriptor::DecryptedCredential {
            declared_byte_length,
        },
        encoded_bytes,
    )
}

fn decode_decrypted_credential_slice(
    raw_slice: &[u8],
    check_eip2537: bool,
) -> InternalSecretWrapperReturn {
    if is_non_empty_all_zero(raw_slice) {
        return Err(CredentialFormsError::ZeroCredentialComponent);
    }
    if check_eip2537 {
        validate_eip2537_coordinate_padding(raw_slice)?;
    }
    wrap_secret_component(
        SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: raw_slice.len(),
        },
        raw_slice.to_vec(),
    )
}

fn decode_credential_wire_bytes(
    accepted_form: CredentialProductFormDescriptor,
    wire_bytes: &[u8],
) -> CredentialProductDecodeReceiptReturn {
    let schema = accepted_form.schema()?;
    let frame = decode_evm_frame(schema, wire_bytes)?;
    let expected_cf = accepted_form.credential_form();
    let expected_scope = accepted_form.identity_scope();

    match accepted_form {
        CredentialProductFormDescriptor::C12MpAsset => {
            let [
                FieldValue::Uint8(raw_cf),
                FieldValue::Uint8(raw_scope),
                FieldValue::Bytes64(digest_bytes),
                FieldValue::Bytes(e_rest_bytes),
            ] = frame.fields()
            else {
                return Err(CredentialFormsError::CanonicalCodec(
                    CanonicalCodecError::FieldCountMismatch {
                        expected_fields: 4,
                        actual_fields: frame.field_count(),
                    },
                ));
            };
            validate_two_tag_wire_header(*raw_cf, *raw_scope, expected_cf, expected_scope)?;
            let parameter_set_digest = decode_digest_product(*digest_bytes)?;
            let e_rest = decode_decrypted_credential_slice(e_rest_bytes, false)?;
            Ok(CredentialView::C12MpAsset(C12MpCredentialMaterialView {
                parameter_set_digest,
                e_rest,
            }))
        }
        CredentialProductFormDescriptor::BonehBoyenBls12_381Asset
        | CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement
        | CredentialProductFormDescriptor::BonehBoyenBn254Asset
        | CredentialProductFormDescriptor::BonehBoyenBn254Entitlement => {
            let [
                FieldValue::Uint8(raw_cf),
                FieldValue::Uint8(raw_scope),
                FieldValue::Bytes64(digest_bytes),
                FieldValue::Bytes(a_bytes),
                FieldValue::Bytes(b_bytes),
            ] = frame.fields()
            else {
                return Err(CredentialFormsError::CanonicalCodec(
                    CanonicalCodecError::FieldCountMismatch {
                        expected_fields: 5,
                        actual_fields: frame.field_count(),
                    },
                ));
            };
            validate_two_tag_wire_header(*raw_cf, *raw_scope, expected_cf, expected_scope)?;
            let parameter_set_digest = decode_digest_product(*digest_bytes)?;
            let is_bls = matches!(
                accepted_form,
                CredentialProductFormDescriptor::BonehBoyenBls12_381Asset
                    | CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement
            );
            if is_non_empty_all_zero(a_bytes) || is_non_empty_all_zero(b_bytes) {
                return Err(CredentialFormsError::ZeroCredentialComponent);
            }
            let point_a_g1 = decode_decrypted_credential_slice(a_bytes, is_bls)?;
            let point_b_g2 = decode_decrypted_credential_slice(b_bytes, is_bls)?;
            match accepted_form {
                CredentialProductFormDescriptor::BonehBoyenBls12_381Asset => {
                    Ok(CredentialView::BonehBoyenBls12_381Asset(
                        BonehBoyenBls12_381CredentialMaterialView {
                            parameter_set_digest,
                            point_a_g1,
                            point_b_g2,
                        },
                    ))
                }
                CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement => {
                    Ok(CredentialView::BonehBoyenBls12_381Entitlement(
                        BonehBoyenBls12_381CredentialMaterialView {
                            parameter_set_digest,
                            point_a_g1,
                            point_b_g2,
                        },
                    ))
                }
                CredentialProductFormDescriptor::BonehBoyenBn254Asset => Ok(
                    CredentialView::BonehBoyenBn254Asset(BonehBoyenBn254CredentialMaterialView {
                        parameter_set_digest,
                        point_a_g1,
                        point_b_g2,
                    }),
                ),
                _ => Ok(CredentialView::BonehBoyenBn254Entitlement(
                    BonehBoyenBn254CredentialMaterialView {
                        parameter_set_digest,
                        point_a_g1,
                        point_b_g2,
                    },
                )),
            }
        }
        CredentialProductFormDescriptor::AlternativeDDualEntitlement => {
            let [
                FieldValue::Uint8(raw_cf),
                FieldValue::Uint8(raw_scope),
                FieldValue::Bytes64(digest_bytes),
                FieldValue::Bytes(e_rest_bytes),
                FieldValue::Bytes(a_bytes),
                FieldValue::Bytes(b_bytes),
            ] = frame.fields()
            else {
                return Err(CredentialFormsError::CanonicalCodec(
                    CanonicalCodecError::FieldCountMismatch {
                        expected_fields: 6,
                        actual_fields: frame.field_count(),
                    },
                ));
            };
            validate_two_tag_wire_header(*raw_cf, *raw_scope, expected_cf, expected_scope)?;
            let parameter_set_digest = decode_digest_product(*digest_bytes)?;
            if is_non_empty_all_zero(e_rest_bytes)
                || is_non_empty_all_zero(a_bytes)
                || is_non_empty_all_zero(b_bytes)
            {
                return Err(CredentialFormsError::ZeroCredentialComponent);
            }
            validate_eip2537_coordinate_padding(a_bytes)?;
            validate_eip2537_coordinate_padding(b_bytes)?;
            let e_rest = decode_decrypted_credential_slice(e_rest_bytes, false)?;
            let point_a_g1 = decode_decrypted_credential_slice(a_bytes, false)?;
            let point_b_g2 = decode_decrypted_credential_slice(b_bytes, false)?;
            Ok(CredentialView::AlternativeDDualEntitlement(
                AlternativeDCredentialMaterialView {
                    parameter_set_digest,
                    e_rest,
                    point_a_g1,
                    point_b_g2,
                },
            ))
        }
    }
}

impl CredentialProduct {
    /// Validates and canonically ABI-encodes memory-only secret credential material (`SecretMaterialKind::DecryptedCredential`).
    pub fn try_new(params: CredentialProductConstructorParams) -> CredentialProductTryNewReturn {
        let encoding =
            encode_credential_frame_to_secret_wrapper(params.form_descriptor, params.view)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads this product's closed [`CredentialProductFormDescriptor`] without exposing secret bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> CredentialProductFormDescriptor {
        self.form_descriptor
    }

    /// Borrow-decoding receipt-decoder conformance check returning [`CredentialView`].
    pub fn decode_receipt(
        &self,
        params: CredentialProductReceiptParams,
    ) -> CredentialProductDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(CredentialFormsError::CredentialProductFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let actual_kind = self.encoding.form_descriptor().material_kind();
        if actual_kind != SecretMaterialKind::DecryptedCredential {
            return Err(CredentialFormsError::CredentialMaterialMismatch {
                expected_kind: SecretMaterialKind::DecryptedCredential,
                actual_kind,
            });
        }
        decode_credential_wire_bytes(params.accepted_form, self.encoding.expose_secret_bytes())
    }

    /// Delegates persistent custody exposure to [`SecretWrapper::expose_for_custody`], refusing memory-only `DecryptedCredential` persistence (`CR-07`).
    pub fn expose_for_custody(&self) -> CredentialCustodyBytesReturn<'_> {
        self.encoding
            .expose_for_custody()
            .map_err(CredentialFormsError::SecretWrapper)
    }

    /// Computes a domain-separated `64`-byte `KMAC256` fingerprint without exposing secret bytes.
    pub fn keyed_digest(
        &self,
        params: CredentialSecretKeyedDigestParams<'_>,
    ) -> CredentialKeyedDigestReturn {
        compute_secret_wrapper_keyed_digest(
            PRODUCT_TAG_CREDENTIAL,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }

    /// Moves this credential's private [`SecretWrapper`] directly into move-only [`SingleUseCredentialProduct`] custody without copying secret bytes.
    #[must_use]
    pub fn into_single_use(self) -> SingleUseCredentialProduct {
        let form_descriptor = self.form_descriptor;
        let scope = form_descriptor.identity_scope();
        let secret_form = self.encoding.form_descriptor();
        if let Ok(encoding) = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: single_use_form_for_scope(scope, secret_form),
            secret: self.encoding,
        }) {
            return SingleUseCredentialProduct {
                form_descriptor,
                encoding,
            };
        }
        loop {
            let fallback_form = SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: MIN_SECRET_BYTE_LENGTH,
            };
            if let Ok(secret) = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: fallback_form,
                secret_bytes: vec![1_u8; MIN_SECRET_BYTE_LENGTH],
            }) && let Ok(encoding) =
                SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                    form_descriptor: single_use_form_for_scope(scope, fallback_form),
                    secret,
                })
            {
                return SingleUseCredentialProduct {
                    form_descriptor,
                    encoding,
                };
            }
        }
    }
}

impl SingleUseCredentialProduct {
    /// Validates and canonically ABI-encodes move-only single-use memory-only credential material.
    pub fn try_new(
        params: SingleUseCredentialProductConstructorParams,
    ) -> SingleUseCredentialProductTryNewReturn {
        let secret =
            encode_credential_frame_to_secret_wrapper(params.form_descriptor, params.view)?;
        let secret_form = secret.form_descriptor();
        let encoding = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: single_use_form_for_scope(
                params.form_descriptor.identity_scope(),
                secret_form,
            ),
            secret,
        })
        .map_err(CredentialFormsError::SingleUseWrapper)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Moves an owned [`CredentialProduct`] into move-only single-use custody without copying secret bytes.
    #[must_use]
    pub fn from_credential(credential: CredentialProduct) -> Self {
        credential.into_single_use()
    }

    /// Reads this product's closed [`CredentialProductFormDescriptor`] without exposing secret bytes or consuming `self`.
    #[must_use]
    pub const fn form_descriptor(&self) -> CredentialProductFormDescriptor {
        self.form_descriptor
    }

    /// Non-consuming borrow-decoding receipt-decoder conformance check returning [`CredentialView`].
    pub fn decode_receipt(
        &self,
        params: SingleUseCredentialProductReceiptParams,
    ) -> SingleUseCredentialProductDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(CredentialFormsError::CredentialProductFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let expected_secret_form = SecretFormDescriptor::DecryptedCredential {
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
        decode_credential_wire_bytes(params.accepted_form, wire_bytes)
    }

    /// Delegates persistent custody exposure to [`SingleUseWrapper::expose_for_custody`], refusing memory-only `DecryptedCredential` persistence (`CR-07`).
    pub fn expose_for_custody(&self) -> CredentialCustodyBytesReturn<'_> {
        self.encoding
            .expose_for_custody()
            .map_err(CredentialFormsError::SingleUseWrapper)
    }

    /// Verifies `CD-08` holder-assisted grant eligibility (`IdentityScope::AssetScope`) without consuming `self`.
    pub fn admit_holder_assisted_grant(&self) -> SingleUseCredentialGrantAdmissionReturn {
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
            PRODUCT_TAG_SINGLE_USE_CREDENTIAL,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }

    /// Consumes this single-use credential once into a secret-free receipt, returning `self` unconsumed on refusal.
    pub fn commit(self, params: SingleUseCommitParams) -> SingleUseCredentialCommitReturn {
        let form_descriptor = self.form_descriptor;
        match self.encoding.commit(params) {
            Ok(receipt) => Ok(receipt),
            Err(commit_err) => {
                let reason = commit_err.reason;
                let unconsumed_wrapper = commit_err.into_unconsumed();
                Err(SingleUseCredentialCommitError {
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

impl SingleUseCredentialCommitError {
    /// Consumes this error by value and extracts the unconsumed [`SingleUseCredentialProduct`] by move.
    #[must_use]
    pub fn into_unconsumed(self) -> SingleUseCredentialProduct {
        self.unconsumed
    }
}
