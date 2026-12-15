//! `WrappedPieceGroupKeyProduct` and `SidecarEntryProduct` form encoders, receipt decoders, `KMAC256` keyed digest, and `SidecarEntryView` standalone capsule and wrapped-key projections.

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::piece_geometry::CounterLayout;

use super::interface::{
    AES_256_PIECE_GROUP_KEY_BYTES, CapsuleFormDescriptor, SidecarEntryFormDescriptor,
    SidecarWrapSuiteIdentifier, WrappedPieceGroupKeyFormDescriptor,
};
use super::interface_error::CapsuleAndKeyFormsError;
use super::interface_keys_and_error::{
    SidecarEntryProduct, SidecarEntryProductConstructorParams,
    SidecarEntryProductDecodeReceiptReturn, SidecarEntryProductReceiptParams,
    SidecarEntryProductTryNewReturn, SidecarEntryView, WrappedPieceGroupKeyProduct,
    WrappedPieceGroupKeyProductConstructorParams, WrappedPieceGroupKeyProductDecodeReceiptReturn,
    WrappedPieceGroupKeyProductReceiptParams, WrappedPieceGroupKeyProductTryNewReturn,
    WrappedPieceGroupKeyView,
};
use super::interface_products::{
    CapsuleKeyedDigestReturn, CapsuleProduct, CapsuleProductConstructorParams,
    CapsuleProductTryNewReturn, CapsulePublicKeyedDigestParams,
};
use super::keyed_digest::{
    PRODUCT_TAG_SIDECAR_ENTRY, PRODUCT_TAG_WRAPPED_PIECE_GROUP_KEY, compute_public_keyed_digest,
};
use super::products_capsule::{
    checked_field_sum, decode_capsule_from_tail, decode_deployment_id_product,
    decode_digest_product, decode_group_index_value, decode_versioned_evm_frame,
    encode_versioned_evm_frame, extract_deployment_id_bytes, extract_digest_bytes,
    validate_and_serialize_capsule_tail, validate_two_tag_wire_header,
};

impl WrappedPieceGroupKeyProduct {
    /// Validates and canonically version-frames and ABI-encodes public XOR-wrapped piece-group key material under `params.form_descriptor`.
    pub fn try_new(
        params: WrappedPieceGroupKeyProductConstructorParams,
    ) -> WrappedPieceGroupKeyProductTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(CapsuleAndKeyFormsError::WrappedPieceGroupKeyFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        if params.view.wrapped_key_bytes == [0_u8; AES_256_PIECE_GROUP_KEY_BYTES] {
            return Err(CapsuleAndKeyFormsError::ZeroWrappedPieceGroupKey);
        }
        let schema = params.form_descriptor.schema()?;
        let deployment_bytes = extract_deployment_id_bytes(&params.view.deployment_id)?;
        let digest_bytes = extract_digest_bytes(&params.view.parameter_set_digest)?;
        let encoding = encode_versioned_evm_frame(
            schema,
            vec![
                FieldValue::Uint8(params.view.wrap_suite.wire_code()),
                FieldValue::Uint8(params.view.counter_layout.wire_code()),
                FieldValue::Bytes64(deployment_bytes),
                FieldValue::Bytes64(digest_bytes),
                FieldValue::Uint64(params.view.group_index.index()),
                FieldValue::Bytes32(params.view.wrapped_key_bytes),
            ],
        )?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads this product's closed [`WrappedPieceGroupKeyFormDescriptor`] without exposing private `encoding` bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> WrappedPieceGroupKeyFormDescriptor {
        self.form_descriptor
    }

    /// Borrow-decoding receipt-decoder conformance check returning [`WrappedPieceGroupKeyView`].
    pub fn decode_receipt(
        &self,
        params: WrappedPieceGroupKeyProductReceiptParams,
    ) -> WrappedPieceGroupKeyProductDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(CapsuleAndKeyFormsError::WrappedPieceGroupKeyFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let schema = params.accepted_form.schema()?;
        let frame = decode_versioned_evm_frame(schema, &self.encoding)?;
        let [
            FieldValue::Uint8(raw_suite),
            FieldValue::Uint8(raw_layout),
            FieldValue::Bytes64(dep_bytes),
            FieldValue::Bytes64(digest_bytes),
            FieldValue::Uint64(raw_group),
            FieldValue::Bytes32(wrapped_key_bytes),
        ] = frame.fields()
        else {
            return Err(CapsuleAndKeyFormsError::CanonicalCodec(
                CanonicalCodecError::FieldCountMismatch {
                    expected_fields: 6,
                    actual_fields: frame.field_count(),
                },
            ));
        };

        let expected_suite = params.accepted_form.wrap_suite();
        let actual_suite = SidecarWrapSuiteIdentifier::try_from_wire_code(*raw_suite)?;
        if actual_suite != expected_suite {
            return Err(CapsuleAndKeyFormsError::WrapSuiteMismatch {
                expected_suite,
                actual_suite,
            });
        }
        let expected_layout = params.accepted_form.counter_layout();
        let actual_layout = CounterLayout::try_from_wire_code(*raw_layout)
            .map_err(CapsuleAndKeyFormsError::PieceGeometry)?;
        if actual_layout != expected_layout {
            return Err(CapsuleAndKeyFormsError::CounterLayoutMismatch {
                expected_layout,
                actual_layout,
            });
        }
        let deployment_id = decode_deployment_id_product(*dep_bytes)?;
        let parameter_set_digest = decode_digest_product(*digest_bytes)?;
        let group_index = decode_group_index_value(*raw_group)?;
        if *wrapped_key_bytes == [0_u8; AES_256_PIECE_GROUP_KEY_BYTES] {
            return Err(CapsuleAndKeyFormsError::ZeroWrappedPieceGroupKey);
        }
        Ok(WrappedPieceGroupKeyView {
            wrap_suite: expected_suite,
            counter_layout: expected_layout,
            deployment_id,
            parameter_set_digest,
            group_index,
            wrapped_key_bytes: *wrapped_key_bytes,
        })
    }

    /// Computes a domain-separated `64`-byte `KMAC256` fingerprint over this public wrapped piece-group key encoding.
    pub fn keyed_digest(
        &self,
        params: CapsulePublicKeyedDigestParams<'_>,
    ) -> CapsuleKeyedDigestReturn {
        compute_public_keyed_digest(
            PRODUCT_TAG_WRAPPED_PIECE_GROUP_KEY,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}

impl SidecarEntryView {
    /// Projects and encodes this sidecar entry's standalone [`CapsuleProduct`].
    pub fn extract_capsule(&self) -> CapsuleProductTryNewReturn {
        CapsuleProduct::try_new(CapsuleProductConstructorParams {
            form_descriptor: CapsuleFormDescriptor::from_credential_form(self.credential_form()),
            view: self.capsule.clone(),
        })
    }

    /// Projects and encodes this sidecar entry's standalone [`WrappedPieceGroupKeyProduct`].
    pub fn extract_wrapped_piece_group_key(&self) -> WrappedPieceGroupKeyProductTryNewReturn {
        let form_descriptor =
            WrappedPieceGroupKeyFormDescriptor::resolve(self.wrap_suite, self.counter_layout);
        WrappedPieceGroupKeyProduct::try_new(WrappedPieceGroupKeyProductConstructorParams {
            form_descriptor,
            view: WrappedPieceGroupKeyView {
                wrap_suite: self.wrap_suite,
                counter_layout: self.counter_layout,
                deployment_id: self.deployment_id.clone(),
                parameter_set_digest: self.parameter_set_digest().clone(),
                group_index: self.group_index,
                wrapped_key_bytes: self.wrapped_key_bytes,
            },
        })
    }
}

impl SidecarEntryProduct {
    /// Validates and canonically ABI-encodes a public per-group header-sidecar entry under `params.form_descriptor`.
    pub fn try_new(
        params: SidecarEntryProductConstructorParams,
    ) -> SidecarEntryProductTryNewReturn {
        let actual_form = params.view.form_descriptor()?;
        if actual_form != params.form_descriptor {
            return Err(CapsuleAndKeyFormsError::SidecarEntryFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        if params.view.wrapped_key_bytes == [0_u8; AES_256_PIECE_GROUP_KEY_BYTES] {
            return Err(CapsuleAndKeyFormsError::ZeroWrappedPieceGroupKey);
        }
        let schema = params.form_descriptor.schema()?;
        let serialized_capsule = validate_and_serialize_capsule_tail(params.view.capsule)?;
        let deployment_bytes = extract_deployment_id_bytes(&params.view.deployment_id)?;

        let mut fields = Vec::with_capacity(checked_field_sum(
            8_usize,
            serialized_capsule.tail_fields.len(),
        )?);
        fields.push(FieldValue::Uint8(
            params.form_descriptor.credential_form().wire_code(),
        ));
        fields.push(FieldValue::Uint8(
            params.form_descriptor.identity_scope().wire_code(),
        ));
        fields.push(FieldValue::Uint8(params.view.wrap_suite.wire_code()));
        fields.push(FieldValue::Uint8(params.view.counter_layout.wire_code()));
        fields.push(FieldValue::Bytes64(deployment_bytes));
        fields.push(FieldValue::Bytes64(serialized_capsule.digest_bytes));
        fields.push(FieldValue::Uint64(params.view.group_index.index()));
        fields.push(FieldValue::Bytes32(params.view.wrapped_key_bytes));
        fields.extend(serialized_capsule.tail_fields);

        let encoding = encode_versioned_evm_frame(schema, fields)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads this product's closed [`SidecarEntryFormDescriptor`] without exposing private `encoding` bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> SidecarEntryFormDescriptor {
        self.form_descriptor
    }

    /// Borrow-decoding receipt-decoder conformance check enforcing sidecar bounds ahead of credential exercise and returning [`SidecarEntryView`].
    pub fn decode_receipt(
        &self,
        params: SidecarEntryProductReceiptParams,
    ) -> SidecarEntryProductDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(CapsuleAndKeyFormsError::SidecarEntryFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let schema = params.accepted_form.schema()?;
        let frame = decode_versioned_evm_frame(schema, &self.encoding)?;
        let [
            FieldValue::Uint8(raw_cf),
            FieldValue::Uint8(raw_scope),
            FieldValue::Uint8(raw_suite),
            FieldValue::Uint8(raw_layout),
            FieldValue::Bytes64(dep_bytes),
            FieldValue::Bytes64(digest_bytes),
            FieldValue::Uint64(raw_group),
            FieldValue::Bytes32(wrapped_key_bytes),
            tail_fields @ ..,
        ] = frame.fields()
        else {
            return Err(CapsuleAndKeyFormsError::CanonicalCodec(
                CanonicalCodecError::FieldCountMismatch {
                    expected_fields: 10,
                    actual_fields: frame.field_count(),
                },
            ));
        };

        validate_two_tag_wire_header(
            *raw_cf,
            *raw_scope,
            params.accepted_form.credential_form(),
            params.accepted_form.identity_scope(),
        )?;
        let expected_suite = params.accepted_form.wrap_suite();
        let actual_suite = SidecarWrapSuiteIdentifier::try_from_wire_code(*raw_suite)?;
        if actual_suite != expected_suite {
            return Err(CapsuleAndKeyFormsError::WrapSuiteMismatch {
                expected_suite,
                actual_suite,
            });
        }
        let counter_layout = CounterLayout::try_from_wire_code(*raw_layout)
            .map_err(CapsuleAndKeyFormsError::PieceGeometry)?;
        let deployment_id = decode_deployment_id_product(*dep_bytes)?;
        let parameter_set_digest = decode_digest_product(*digest_bytes)?;
        let group_index = decode_group_index_value(*raw_group)?;
        if *wrapped_key_bytes == [0_u8; AES_256_PIECE_GROUP_KEY_BYTES] {
            return Err(CapsuleAndKeyFormsError::ZeroWrappedPieceGroupKey);
        }
        let capsule = decode_capsule_from_tail(
            params.accepted_form.capsule_form(),
            parameter_set_digest,
            tail_fields,
            8,
        )?;
        Ok(SidecarEntryView {
            wrap_suite: expected_suite,
            counter_layout,
            deployment_id,
            group_index,
            capsule,
            wrapped_key_bytes: *wrapped_key_bytes,
        })
    }

    /// Computes a domain-separated `64`-byte `KMAC256` fingerprint over this public sidecar-entry encoding.
    pub fn keyed_digest(
        &self,
        params: CapsulePublicKeyedDigestParams<'_>,
    ) -> CapsuleKeyedDigestReturn {
        compute_public_keyed_digest(
            PRODUCT_TAG_SIDECAR_ENTRY,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
