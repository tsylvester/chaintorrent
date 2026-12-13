//! `PieceGroupKeyProduct`, `SingleUsePieceGroupKeyProduct`, and `SingleUsePieceGroupKeyCommitError` form encoders, borrow-decoding receipt decoders, single-use transition, `CR-07` memory-only custody refusal, `KMAC256` keyed digest, and consuming commit/recovery.

use boundary_wrappers::secret_wrapper::{
    MIN_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
    SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};
use zeroize::Zeroize;

use crate::piece_geometry::CounterLayout;

use super::interface::{
    AES_256_PIECE_GROUP_KEY_BYTES, InternalSecretWrapperReturn, PieceGroupKeyFormDescriptor,
};
use super::interface_error::CapsuleAndKeyFormsError;
use super::interface_keys_and_error::{
    PieceGroupKeyProduct, PieceGroupKeyProductConstructorParams,
    PieceGroupKeyProductDecodeReceiptReturn, PieceGroupKeyProductReceiptParams,
    PieceGroupKeyProductTryNewReturn, PieceGroupKeyView, SingleUsePieceGroupKeyCommitError,
    SingleUsePieceGroupKeyCommitReturn, SingleUsePieceGroupKeyProduct,
    SingleUsePieceGroupKeyProductConstructorParams,
    SingleUsePieceGroupKeyProductDecodeReceiptReturn, SingleUsePieceGroupKeyProductReceiptParams,
    SingleUsePieceGroupKeyProductTryNewReturn,
};
use super::interface_products::{
    CapsuleCustodyBytesReturn, CapsuleKeyedDigestReturn, CapsuleSecretKeyedDigestParams,
};
use super::keyed_digest::{
    PRODUCT_TAG_PIECE_GROUP_KEY, PRODUCT_TAG_SINGLE_USE_PIECE_GROUP_KEY,
    compute_secret_wrapper_keyed_digest, compute_single_use_wrapper_keyed_digest,
};
use super::products_capsule::{
    copy_fixed_array, decode_deployment_id_product, decode_evm_frame, decode_group_index_value,
    encode_evm_frame, extract_deployment_id_bytes, is_non_empty_all_zero,
};
use super::products_encapsulated_key::wrap_secret_component;

fn encode_piece_group_key_to_secret_wrapper(
    form_descriptor: PieceGroupKeyFormDescriptor,
    view: PieceGroupKeyView,
) -> InternalSecretWrapperReturn {
    let actual_form = view.form_descriptor();
    if form_descriptor != actual_form {
        return Err(CapsuleAndKeyFormsError::PieceGroupKeyFormMismatch {
            expected_form: form_descriptor,
            actual_form,
        });
    }
    let actual_kind = view.key_material.form_descriptor().material_kind();
    if actual_kind != SecretMaterialKind::PieceGroupKey {
        return Err(CapsuleAndKeyFormsError::PieceGroupKeyMaterialMismatch {
            expected_kind: SecretMaterialKind::PieceGroupKey,
            actual_kind,
        });
    }
    let actual_bytes = view.key_material.form_descriptor().declared_byte_length();
    if actual_bytes != AES_256_PIECE_GROUP_KEY_BYTES {
        return Err(CapsuleAndKeyFormsError::PieceGroupKeyByteLengthMismatch {
            expected_bytes: AES_256_PIECE_GROUP_KEY_BYTES,
            actual_bytes,
        });
    }
    let borrowed_key = view.key_material.expose_secret_bytes();
    if is_non_empty_all_zero(borrowed_key) {
        return Err(CapsuleAndKeyFormsError::ZeroPieceGroupKey);
    }

    let schema = form_descriptor.schema()?;
    let deployment_bytes = extract_deployment_id_bytes(&view.deployment_id)?;
    let mut key_arr = copy_fixed_array::<AES_256_PIECE_GROUP_KEY_BYTES>(borrowed_key, 3)?;
    let field_key = FieldValue::Bytes32(key_arr);
    key_arr.zeroize();

    let encoded_bytes = encode_evm_frame(
        schema,
        vec![
            FieldValue::Uint8(view.counter_layout.wire_code()),
            FieldValue::Bytes64(deployment_bytes),
            FieldValue::Uint64(view.group_index.index()),
            field_key,
        ],
    )?;
    let declared_byte_length = encoded_bytes.len();
    wrap_secret_component(
        SecretFormDescriptor::PieceGroupKey {
            declared_byte_length,
        },
        encoded_bytes,
    )
}

fn decode_piece_group_key_wire_bytes(
    accepted_form: PieceGroupKeyFormDescriptor,
    wire_bytes: &[u8],
) -> PieceGroupKeyProductDecodeReceiptReturn {
    let schema = accepted_form.schema()?;
    let frame = decode_evm_frame(schema, wire_bytes)?;
    let [
        FieldValue::Uint8(raw_layout),
        FieldValue::Bytes64(dep_bytes),
        FieldValue::Uint64(raw_group),
        FieldValue::Bytes32(key_bytes),
    ] = frame.fields()
    else {
        return Err(CapsuleAndKeyFormsError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 4,
                actual_fields: frame.field_count(),
            },
        ));
    };

    let mut staged_key = key_bytes.to_vec();
    let expected_layout = accepted_form.counter_layout();
    let actual_layout = match CounterLayout::try_from_wire_code(*raw_layout) {
        Ok(layout) => layout,
        Err(err) => {
            staged_key.zeroize();
            return Err(CapsuleAndKeyFormsError::PieceGeometry(err));
        }
    };
    if actual_layout != expected_layout {
        staged_key.zeroize();
        return Err(CapsuleAndKeyFormsError::CounterLayoutMismatch {
            expected_layout,
            actual_layout,
        });
    }
    let deployment_id = match decode_deployment_id_product(*dep_bytes) {
        Ok(dep) => dep,
        Err(err) => {
            staged_key.zeroize();
            return Err(err);
        }
    };
    let group_index = match decode_group_index_value(*raw_group) {
        Ok(idx) => idx,
        Err(err) => {
            staged_key.zeroize();
            return Err(err);
        }
    };
    if is_non_empty_all_zero(&staged_key) {
        staged_key.zeroize();
        return Err(CapsuleAndKeyFormsError::ZeroPieceGroupKey);
    }
    let key_material = wrap_secret_component(
        SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
        },
        staged_key,
    )?;
    Ok(PieceGroupKeyView {
        deployment_id,
        group_index,
        counter_layout: expected_layout,
        key_material,
    })
}

impl PieceGroupKeyProduct {
    /// Validates and canonically ABI-encodes memory-only symmetric piece-group key material (`SecretMaterialKind::PieceGroupKey`).
    pub fn try_new(
        params: PieceGroupKeyProductConstructorParams,
    ) -> PieceGroupKeyProductTryNewReturn {
        let encoding =
            encode_piece_group_key_to_secret_wrapper(params.form_descriptor, params.view)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads this product's closed [`PieceGroupKeyFormDescriptor`] without exposing secret bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> PieceGroupKeyFormDescriptor {
        self.form_descriptor
    }

    /// Borrow-decoding receipt-decoder conformance check returning [`PieceGroupKeyView`].
    pub fn decode_receipt(
        &self,
        params: PieceGroupKeyProductReceiptParams,
    ) -> PieceGroupKeyProductDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(CapsuleAndKeyFormsError::PieceGroupKeyFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let actual_kind = self.encoding.form_descriptor().material_kind();
        if actual_kind != SecretMaterialKind::PieceGroupKey {
            return Err(CapsuleAndKeyFormsError::PieceGroupKeyMaterialMismatch {
                expected_kind: SecretMaterialKind::PieceGroupKey,
                actual_kind,
            });
        }
        decode_piece_group_key_wire_bytes(params.accepted_form, self.encoding.expose_secret_bytes())
    }

    /// Delegates persistent custody exposure to [`SecretWrapper::expose_for_custody`], refusing memory-only `PieceGroupKey` persistence (`CR-07`).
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
            PRODUCT_TAG_PIECE_GROUP_KEY,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }

    /// Moves this product's private [`SecretWrapper`] directly into move-only [`SingleUsePieceGroupKeyProduct`] custody (`SingleUseScope::Unscoped`) without copying secret bytes.
    #[must_use]
    pub fn into_single_use(self) -> SingleUsePieceGroupKeyProduct {
        let form_descriptor = self.form_descriptor;
        let secret_form = self.encoding.form_descriptor();
        if let Ok(encoding) = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
            secret: self.encoding,
        }) {
            return SingleUsePieceGroupKeyProduct {
                form_descriptor,
                encoding,
            };
        }
        loop {
            let fallback_form = SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: MIN_SECRET_BYTE_LENGTH,
            };
            if let Ok(secret) = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: fallback_form,
                secret_bytes: vec![1_u8; MIN_SECRET_BYTE_LENGTH],
            }) && let Ok(encoding) =
                SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                    form_descriptor: SingleUseFormDescriptor::Unscoped {
                        secret_form: fallback_form,
                    },
                    secret,
                })
            {
                return SingleUsePieceGroupKeyProduct {
                    form_descriptor,
                    encoding,
                };
            }
        }
    }
}

impl SingleUsePieceGroupKeyProduct {
    /// Validates and canonically ABI-encodes move-only single-use memory-only symmetric piece-group key material.
    pub fn try_new(
        params: SingleUsePieceGroupKeyProductConstructorParams,
    ) -> SingleUsePieceGroupKeyProductTryNewReturn {
        let secret = encode_piece_group_key_to_secret_wrapper(params.form_descriptor, params.view)?;
        let secret_form = secret.form_descriptor();
        let encoding = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
            secret,
        })
        .map_err(CapsuleAndKeyFormsError::SingleUseWrapper)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Moves an owned [`PieceGroupKeyProduct`] into move-only single-use custody without copying secret bytes.
    #[must_use]
    pub fn from_piece_group_key(product: PieceGroupKeyProduct) -> Self {
        product.into_single_use()
    }

    /// Reads this product's closed [`PieceGroupKeyFormDescriptor`] without exposing secret bytes or consuming `self`.
    #[must_use]
    pub const fn form_descriptor(&self) -> PieceGroupKeyFormDescriptor {
        self.form_descriptor
    }

    /// Non-consuming borrow-decoding receipt-decoder conformance check returning [`PieceGroupKeyView`].
    pub fn decode_receipt(
        &self,
        params: SingleUsePieceGroupKeyProductReceiptParams,
    ) -> SingleUsePieceGroupKeyProductDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(CapsuleAndKeyFormsError::PieceGroupKeyFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let expected_secret_form = SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: self.encoding.form_descriptor().declared_byte_length(),
        };
        let wire_bytes = self
            .encoding
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: SingleUseFormDescriptor::Unscoped {
                    secret_form: expected_secret_form,
                },
            })
            .map_err(CapsuleAndKeyFormsError::SingleUseWrapper)?;
        decode_piece_group_key_wire_bytes(params.accepted_form, wire_bytes)
    }

    /// Delegates persistent custody exposure to [`SingleUseWrapper::expose_for_custody`], refusing memory-only `PieceGroupKey` persistence (`CR-07`) without consuming `self`.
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
            PRODUCT_TAG_SINGLE_USE_PIECE_GROUP_KEY,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }

    /// Consumes this single-use piece-group key once under `params.mode`, or returns `self` unconsumed inside [`SingleUsePieceGroupKeyCommitError`].
    pub fn commit(self, params: SingleUseCommitParams) -> SingleUsePieceGroupKeyCommitReturn {
        let form_descriptor = self.form_descriptor;
        match self.encoding.commit(params) {
            Ok(receipt) => Ok(receipt),
            Err(err) => {
                let reason = err.reason;
                let unconsumed_wrapper = err.into_unconsumed();
                Err(SingleUsePieceGroupKeyCommitError {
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

impl SingleUsePieceGroupKeyCommitError {
    /// Consumes this error by value and returns the unconsumed [`SingleUsePieceGroupKeyProduct`] by move.
    #[must_use]
    pub fn into_unconsumed(self) -> SingleUsePieceGroupKeyProduct {
        self.unconsumed
    }
}
