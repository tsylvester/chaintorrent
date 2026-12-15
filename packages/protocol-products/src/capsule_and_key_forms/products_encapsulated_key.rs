//! `EncapsulatedKeyProduct`, `SingleUseEncapsulatedKeyProduct`, and `SingleUseEncapsulatedKeyCommitError` form encoders, borrow-decoding receipt decoders, fallible single-use transition, `CR-07@v2` memory-only custody refusal, `KMAC256` keyed digest, and consuming commit/recovery.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseCommitParams, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};
use zeroize::Zeroize;

use crate::credential_forms::IdentityScope;
use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::{
    EncapsulatedKeyFormDescriptor, InternalSecretWrapperReturn, InternalSingleUseWrapperReturn,
};
use super::interface_error::CapsuleAndKeyFormsError;
use super::interface_products::{
    CapsuleCustodyBytesReturn, CapsuleKeyedDigestReturn, CapsuleSecretKeyedDigestParams,
    EncapsulatedKeyProduct, EncapsulatedKeyProductConstructorParams,
    EncapsulatedKeyProductDecodeReceiptReturn, EncapsulatedKeyProductReceiptParams,
    EncapsulatedKeyProductTryNewReturn, EncapsulatedKeyView, SingleUseEncapsulatedKeyCommitError,
    SingleUseEncapsulatedKeyCommitReturn, SingleUseEncapsulatedKeyProduct,
    SingleUseEncapsulatedKeyProductConstructorParams,
    SingleUseEncapsulatedKeyProductDecodeReceiptReturn,
    SingleUseEncapsulatedKeyProductReceiptParams, SingleUseEncapsulatedKeyProductTryNewReturn,
};
use super::keyed_digest::{
    PRODUCT_TAG_ENCAPSULATED_KEY, PRODUCT_TAG_SINGLE_USE_ENCAPSULATED_KEY,
    compute_secret_wrapper_keyed_digest, compute_single_use_wrapper_keyed_digest,
};
use super::products_capsule::{
    copy_fixed_array, decode_digest_product, decode_versioned_evm_frame,
    encode_versioned_evm_frame, extract_digest_bytes, is_non_empty_all_zero,
    validate_two_tag_wire_header,
};

pub(super) fn wrap_secret_component(
    form_descriptor: SecretFormDescriptor,
    secret_bytes: Vec<u8>,
) -> InternalSecretWrapperReturn {
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor,
        secret_bytes,
    })
    .map_err(CapsuleAndKeyFormsError::SecretWrapper)
}

pub(super) fn wrap_scoped_single_use(
    identity_scope: IdentityScope,
    secret: SecretWrapper,
) -> InternalSingleUseWrapperReturn {
    let secret_form = secret.form_descriptor();
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: identity_scope.to_single_use_form_descriptor(secret_form),
        material: SingleUseMaterial::Secret(secret),
    })
    .map_err(CapsuleAndKeyFormsError::SingleUseWrapper)
}

fn encode_encapsulated_key_to_secret_wrapper(
    form_descriptor: EncapsulatedKeyFormDescriptor,
    view: EncapsulatedKeyView,
) -> InternalSecretWrapperReturn {
    if form_descriptor != view.form_descriptor {
        return Err(CapsuleAndKeyFormsError::EncapsulatedKeyFormMismatch {
            expected_form: form_descriptor,
            actual_form: view.form_descriptor,
        });
    }
    let actual_kind = view.key_material.form_descriptor().material_kind();
    if actual_kind != SecretMaterialKind::DerivedKeyMaterial {
        return Err(CapsuleAndKeyFormsError::EncapsulatedKeyMaterialMismatch {
            expected_kind: SecretMaterialKind::DerivedKeyMaterial,
            actual_kind,
        });
    }
    let expected_bytes = form_descriptor.key_byte_length();
    let actual_bytes = view.key_material.form_descriptor().declared_byte_length();
    if actual_bytes != expected_bytes {
        return Err(CapsuleAndKeyFormsError::EncapsulatedKeyByteLengthMismatch {
            expected_bytes,
            actual_bytes,
        });
    }
    let borrowed_key = view.key_material.expose_secret_bytes();
    if is_non_empty_all_zero(borrowed_key) {
        return Err(CapsuleAndKeyFormsError::ZeroEncapsulatedKey);
    }

    let schema = form_descriptor.schema()?;
    let digest_bytes = extract_digest_bytes(&view.parameter_set_digest)?;
    let cf_code = form_descriptor.credential_form().wire_code();
    let scope_code = form_descriptor.identity_scope().wire_code();

    let key_field = match form_descriptor {
        EncapsulatedKeyFormDescriptor::C12MpCat5Asset
        | EncapsulatedKeyFormDescriptor::C12MpCat3Asset
        | EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement => {
            let mut key_arr = copy_fixed_array::<BYTES64_IDENTIFIER_BYTES>(borrowed_key, 3)?;
            let field = FieldValue::Bytes64(key_arr);
            key_arr.zeroize();
            field
        }
        EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset
        | EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement
        | EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset
        | EncapsulatedKeyFormDescriptor::BonehBoyenBn254Entitlement => {
            FieldValue::Bytes(borrowed_key.to_vec())
        }
    };

    let encoded_bytes = encode_versioned_evm_frame(
        schema,
        vec![
            FieldValue::Uint8(cf_code),
            FieldValue::Uint8(scope_code),
            FieldValue::Bytes64(digest_bytes),
            key_field,
        ],
    )?;
    let declared_byte_length = encoded_bytes.len();
    wrap_secret_component(
        SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length,
        },
        encoded_bytes,
    )
}

struct ParsedEncapsulatedKeyFrame {
    raw_cf: u8,
    raw_scope: u8,
    digest_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    staged_key: Vec<u8>,
}

fn decode_encapsulated_key_wire_bytes(
    accepted_form: EncapsulatedKeyFormDescriptor,
    wire_bytes: &[u8],
) -> EncapsulatedKeyProductDecodeReceiptReturn {
    let schema = accepted_form.schema()?;
    let frame = decode_versioned_evm_frame(schema, wire_bytes)?;
    let expected_cf = accepted_form.credential_form();
    let expected_scope = accepted_form.identity_scope();

    let mut parsed = match accepted_form {
        EncapsulatedKeyFormDescriptor::C12MpCat5Asset
        | EncapsulatedKeyFormDescriptor::C12MpCat3Asset
        | EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement => {
            let [
                FieldValue::Uint8(cf),
                FieldValue::Uint8(scope),
                FieldValue::Bytes64(digest),
                FieldValue::Bytes64(key_arr),
            ] = frame.fields()
            else {
                return Err(CapsuleAndKeyFormsError::CanonicalCodec(
                    CanonicalCodecError::FieldCountMismatch {
                        expected_fields: 4,
                        actual_fields: frame.field_count(),
                    },
                ));
            };
            ParsedEncapsulatedKeyFrame {
                raw_cf: *cf,
                raw_scope: *scope,
                digest_bytes: *digest,
                staged_key: key_arr.to_vec(),
            }
        }
        EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset
        | EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement
        | EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset
        | EncapsulatedKeyFormDescriptor::BonehBoyenBn254Entitlement => {
            let [
                FieldValue::Uint8(cf),
                FieldValue::Uint8(scope),
                FieldValue::Bytes64(digest),
                FieldValue::Bytes(key_vec),
            ] = frame.fields()
            else {
                return Err(CapsuleAndKeyFormsError::CanonicalCodec(
                    CanonicalCodecError::FieldCountMismatch {
                        expected_fields: 4,
                        actual_fields: frame.field_count(),
                    },
                ));
            };
            ParsedEncapsulatedKeyFrame {
                raw_cf: *cf,
                raw_scope: *scope,
                digest_bytes: *digest,
                staged_key: key_vec.clone(),
            }
        }
    };

    if let Err(err) =
        validate_two_tag_wire_header(parsed.raw_cf, parsed.raw_scope, expected_cf, expected_scope)
    {
        parsed.staged_key.zeroize();
        return Err(err);
    }
    let parameter_set_digest = match decode_digest_product(parsed.digest_bytes) {
        Ok(digest) => digest,
        Err(err) => {
            parsed.staged_key.zeroize();
            return Err(err);
        }
    };
    if is_non_empty_all_zero(&parsed.staged_key) {
        parsed.staged_key.zeroize();
        return Err(CapsuleAndKeyFormsError::ZeroEncapsulatedKey);
    }
    let declared_byte_length = parsed.staged_key.len();
    let key_material = wrap_secret_component(
        SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length,
        },
        parsed.staged_key,
    )?;
    Ok(EncapsulatedKeyView {
        form_descriptor: accepted_form,
        parameter_set_digest,
        key_material,
    })
}

impl EncapsulatedKeyProduct {
    /// Validates and canonically version-frames and ABI-encodes memory-only secret encapsulated-key material (`SecretMaterialKind::DerivedKeyMaterial`).
    pub fn try_new(
        params: EncapsulatedKeyProductConstructorParams,
    ) -> EncapsulatedKeyProductTryNewReturn {
        let encoding =
            encode_encapsulated_key_to_secret_wrapper(params.form_descriptor, params.view)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads this product's closed [`EncapsulatedKeyFormDescriptor`] without exposing secret bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> EncapsulatedKeyFormDescriptor {
        self.form_descriptor
    }

    /// Borrow-decoding receipt-decoder conformance check returning [`EncapsulatedKeyView`].
    pub fn decode_receipt(
        &self,
        params: EncapsulatedKeyProductReceiptParams,
    ) -> EncapsulatedKeyProductDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(CapsuleAndKeyFormsError::EncapsulatedKeyFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let actual_kind = self.encoding.form_descriptor().material_kind();
        if actual_kind != SecretMaterialKind::DerivedKeyMaterial {
            return Err(CapsuleAndKeyFormsError::EncapsulatedKeyMaterialMismatch {
                expected_kind: SecretMaterialKind::DerivedKeyMaterial,
                actual_kind,
            });
        }
        decode_encapsulated_key_wire_bytes(
            params.accepted_form,
            self.encoding.expose_secret_bytes(),
        )
    }

    /// Delegates persistent custody exposure to [`SecretWrapper::expose_for_custody`], refusing memory-only `DerivedKeyMaterial` persistence (`CR-07@v2`).
    pub fn expose_for_custody(&self) -> CapsuleCustodyBytesReturn<'_> {
        self.encoding
            .expose_for_custody()
            .map_err(CapsuleAndKeyFormsError::SecretWrapper)
    }

    /// Computes a domain-separated `64`-byte `KMAC256` fingerprint without exposing secret bytes.
    pub fn keyed_digest(
        &self,
        params: CapsuleSecretKeyedDigestParams<'_>,
    ) -> CapsuleKeyedDigestReturn {
        compute_secret_wrapper_keyed_digest(
            PRODUCT_TAG_ENCAPSULATED_KEY,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }

    /// Fallibly moves this product's private [`SecretWrapper`] directly into move-only [`SingleUseEncapsulatedKeyProduct`] custody without copying secret bytes (`CR-07@v2`).
    pub fn into_single_use(self) -> SingleUseEncapsulatedKeyProductTryNewReturn {
        let form_descriptor = self.form_descriptor;
        let declared_byte_length = self.encoding.form_descriptor().declared_byte_length();
        let expected_secret_form = SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length,
        };
        let encoding = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: form_descriptor
                .identity_scope()
                .to_single_use_form_descriptor(expected_secret_form),
            material: SingleUseMaterial::Secret(self.encoding),
        })
        .map_err(CapsuleAndKeyFormsError::SingleUseWrapper)?;
        Ok(SingleUseEncapsulatedKeyProduct {
            form_descriptor,
            encoding,
        })
    }
}

impl SingleUseEncapsulatedKeyProduct {
    /// Validates and canonically version-frames and ABI-encodes move-only single-use memory-only encapsulated-key material.
    pub fn try_new(
        params: SingleUseEncapsulatedKeyProductConstructorParams,
    ) -> SingleUseEncapsulatedKeyProductTryNewReturn {
        let secret =
            encode_encapsulated_key_to_secret_wrapper(params.form_descriptor, params.view)?;
        let encoding = wrap_scoped_single_use(params.form_descriptor.identity_scope(), secret)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Fallibly moves an owned [`EncapsulatedKeyProduct`] into move-only single-use custody without copying secret bytes (`CR-07@v2`).
    pub fn from_encapsulated_key(
        encapsulated_key: EncapsulatedKeyProduct,
    ) -> SingleUseEncapsulatedKeyProductTryNewReturn {
        encapsulated_key.into_single_use()
    }

    /// Reads this product's closed [`EncapsulatedKeyFormDescriptor`] without exposing secret bytes or consuming `self`.
    #[must_use]
    pub const fn form_descriptor(&self) -> EncapsulatedKeyFormDescriptor {
        self.form_descriptor
    }

    /// Non-consuming borrow-decoding receipt-decoder conformance check returning [`EncapsulatedKeyView`].
    pub fn decode_receipt(
        &self,
        params: SingleUseEncapsulatedKeyProductReceiptParams,
    ) -> SingleUseEncapsulatedKeyProductDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(CapsuleAndKeyFormsError::EncapsulatedKeyFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let expected_secret_form = SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: self.encoding.form_descriptor().declared_byte_length(),
        };
        let wire_bytes = self
            .encoding
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: params
                    .accepted_form
                    .identity_scope()
                    .to_single_use_form_descriptor(expected_secret_form),
            })
            .map_err(CapsuleAndKeyFormsError::SingleUseWrapper)?;
        decode_encapsulated_key_wire_bytes(params.accepted_form, wire_bytes)
    }

    /// Delegates persistent custody exposure to [`SingleUseWrapper::expose_for_custody`], refusing memory-only `DerivedKeyMaterial` persistence (`CR-07@v2`) without consuming `self`.
    pub fn expose_for_custody(&self) -> CapsuleCustodyBytesReturn<'_> {
        self.encoding
            .expose_for_custody()
            .map_err(CapsuleAndKeyFormsError::SingleUseWrapper)
    }

    /// Computes a domain-separated `64`-byte `KMAC256` fingerprint without exposing secret bytes or consuming `self`.
    pub fn keyed_digest(
        &self,
        params: CapsuleSecretKeyedDigestParams<'_>,
    ) -> CapsuleKeyedDigestReturn {
        compute_single_use_wrapper_keyed_digest(
            PRODUCT_TAG_SINGLE_USE_ENCAPSULATED_KEY,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }

    /// Consumes this single-use encapsulated key once under `params.mode`, or returns `self` unconsumed inside [`SingleUseEncapsulatedKeyCommitError`].
    pub fn commit(self, params: SingleUseCommitParams) -> SingleUseEncapsulatedKeyCommitReturn {
        let form_descriptor = self.form_descriptor;
        match self.encoding.commit(params) {
            Ok(receipt) => Ok(receipt),
            Err(err) => {
                let reason = CapsuleAndKeyFormsError::SingleUseWrapper(err.reason);
                let unconsumed_wrapper = err.into_unconsumed();
                Err(SingleUseEncapsulatedKeyCommitError {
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

impl SingleUseEncapsulatedKeyCommitError {
    /// Borrows the secret-free [`CapsuleAndKeyFormsError`] explaining why [`SingleUseEncapsulatedKeyProduct::commit`] refused consumption.
    #[must_use]
    pub const fn reason(&self) -> &CapsuleAndKeyFormsError {
        &self.reason
    }

    /// Consumes this error by value and returns the unconsumed [`SingleUseEncapsulatedKeyProduct`] by move.
    #[must_use]
    pub fn into_unconsumed(self) -> SingleUseEncapsulatedKeyProduct {
        *self.unconsumed
    }
}
