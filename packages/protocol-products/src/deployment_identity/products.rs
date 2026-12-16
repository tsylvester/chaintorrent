//! Form encoders (`try_new`), form-descriptor readers (`form_descriptor`), receipt-decoder conformance checks (`decode_receipt`), and `KMAC256` fingerprinters (`keyed_digest`) for `DeploymentId`, `CompatibilitySuiteId`, `ParameterSetDigest`, `PrincipalId`, and `EntitlementId`.

use boundary_wrappers::secret_wrapper::KeyedDigestParams;
use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    CanonicalCodecError, DecodeFrameParams, DecodeFramePayload, EncodeFrameParams,
    EncodeFramePayload, FieldFrame, FieldFrameConstructorParams, FieldFrameSchema, FieldValue,
    ICanonicalWordCodec,
};

use super::interface::{
    BYTES64_IDENTIFIER_BYTES, CheckedTranscriptDimensions, CompatibilitySuiteId,
    CompatibilitySuiteIdConstructorParams, CompatibilitySuiteIdDecodeReceiptReturn,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    CompatibilitySuiteIdTryNewReturn, CompatibilitySuiteIdView,
    DEPLOYMENT_IDENTITY_KEYED_DIGEST_CUSTOMIZATION, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdDecodeReceiptReturn, DeploymentIdFormDescriptor, DeploymentIdReceiptParams,
    DeploymentIdTryNewReturn, DeploymentIdView, DeploymentIdentityEncodingVersion,
    DeploymentIdentityError, ENCODING_VERSION_TAG_BYTES, EVM_PRINCIPAL_ID_BYTES,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId, EntitlementIdConstructorParams,
    EntitlementIdDecodeReceiptReturn, EntitlementIdFormDescriptor, EntitlementIdReceiptParams,
    EntitlementIdTryNewReturn, EntitlementIdView, EvmBytes20PrincipalView,
    EvmUint256EntitlementView, InternalBytes20Return, InternalBytes32Return, InternalBytes64Return,
    InternalBytesReturn, InternalFrameReturn, InternalTranscriptDimensionsReturn,
    MAX_PRODUCT_DIGEST_CONTEXT_BYTES, PRODUCT_DIGEST_HEADER_BYTES,
    PRODUCT_DIGEST_LENGTH_PREFIX_BYTES, ParameterSetDigest, ParameterSetDigestConstructorParams,
    ParameterSetDigestDecodeReceiptReturn, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams, ParameterSetDigestTryNewReturn, ParameterSetDigestView,
    PrincipalId, PrincipalIdConstructorParams, PrincipalIdDecodeReceiptReturn,
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams, PrincipalIdTryNewReturn, PrincipalIdView,
    ProductKeyedDigestParams, ProductKeyedDigestReturn, ProtocolBytes64EntitlementView,
    ProtocolBytes64PrincipalView,
};

pub(super) const PRODUCT_TAG_DEPLOYMENT_ID: u8 = 1;
pub(super) const PRODUCT_TAG_COMPATIBILITY_SUITE_ID: u8 = 2;
pub(super) const PRODUCT_TAG_PARAMETER_SET_DIGEST: u8 = 3;
pub(super) const PRODUCT_TAG_PRINCIPAL_ID: u8 = 4;
pub(super) const PRODUCT_TAG_ENTITLEMENT_ID: u8 = 5;
pub(super) const PRODUCT_TAG_INTERVAL_INDEX: u8 = 6;
pub(super) const PRODUCT_TAG_PAYMENT_ASSET_ID: u8 = 7;
pub(super) const PRODUCT_TAG_CONTENT_TERMS_PRODUCT: u8 = 8;
pub(super) const PRODUCT_TAG_SINGLE_USE_DEPLOYMENT_ID: u8 = 9;

pub(super) fn encode_versioned_evm_frame(
    schema: FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> InternalBytesReturn {
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .map_err(DeploymentIdentityError::CanonicalCodec)?;
    let codec = EvmAbiCodec::new(EvmAbiCodecConstructorParams);
    let encoded = codec
        .encode_frame(
            EncodeFrameParams { schema },
            EncodeFramePayload { frame: &frame },
        )
        .map_err(DeploymentIdentityError::CanonicalCodec)?;
    let total_len = ENCODING_VERSION_TAG_BYTES
        .checked_add(encoded.bytes.len())
        .ok_or(DeploymentIdentityError::DigestTranscriptLengthOverflow {
            context_bytes: 0,
            encoding_bytes: encoded.bytes.len(),
        })?;
    let mut versioned = Vec::with_capacity(total_len);
    versioned.push(DeploymentIdentityEncodingVersion::V1.wire_code());
    versioned.extend_from_slice(&encoded.bytes);
    Ok(versioned)
}

pub(super) fn decode_versioned_evm_frame(
    schema: FieldFrameSchema,
    bytes: &[u8],
) -> InternalFrameReturn {
    let Some((&leading_byte, abi_bytes)) = bytes.split_first() else {
        return Err(DeploymentIdentityError::EmptyProductEncoding);
    };
    let version =
        DeploymentIdentityEncodingVersion::try_from_wire_code(leading_byte).map_err(|_| {
            DeploymentIdentityError::UnsupportedEncodingVersion {
                wire_code: leading_byte,
            }
        })?;
    match version {
        DeploymentIdentityEncodingVersion::V1 => {
            let codec = EvmAbiCodec::new(EvmAbiCodecConstructorParams);
            codec
                .decode_frame(
                    DecodeFrameParams { schema },
                    DecodeFramePayload { bytes: abi_bytes },
                )
                .map(|decoded| decoded.frame)
                .map_err(DeploymentIdentityError::CanonicalCodec)
        }
    }
}

pub(super) fn checked_transcript_dimensions(
    context_bytes: usize,
    encoding_bytes: usize,
) -> InternalTranscriptDimensionsReturn {
    let overflow = || DeploymentIdentityError::DigestTranscriptLengthOverflow {
        context_bytes,
        encoding_bytes,
    };
    let context_len_u32 = u32::try_from(context_bytes).map_err(|_| overflow())?;
    let encoding_len_u32 = u32::try_from(encoding_bytes).map_err(|_| overflow())?;
    let capacity = PRODUCT_DIGEST_HEADER_BYTES
        .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(context_bytes))
        .and_then(|n| n.checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES))
        .and_then(|n| n.checked_add(encoding_bytes))
        .ok_or_else(overflow)?;
    Ok(CheckedTranscriptDimensions {
        context_len_u32,
        encoding_len_u32,
        capacity,
    })
}

pub(super) fn compute_product_keyed_digest(
    product_kind_tag: u8,
    form_wire_code: u8,
    encoding: &[u8],
    params: ProductKeyedDigestParams<'_>,
) -> ProductKeyedDigestReturn {
    if params.context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
        return Err(DeploymentIdentityError::DigestContextExceedsMaximum {
            actual_bytes: params.context.len(),
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        });
    }
    let dimensions = checked_transcript_dimensions(params.context.len(), encoding.len())?;
    let mut transcript = Vec::with_capacity(dimensions.capacity);
    transcript.push(product_kind_tag);
    transcript.push(form_wire_code);
    transcript.extend_from_slice(&dimensions.context_len_u32.to_le_bytes());
    transcript.extend_from_slice(params.context);
    transcript.extend_from_slice(&dimensions.encoding_len_u32.to_le_bytes());
    transcript.extend_from_slice(encoding);
    params
        .secret
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: DEPLOYMENT_IDENTITY_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(DeploymentIdentityError::SecretWrapper)
}

pub(super) fn encode_non_zero_bytes64(
    schema: FieldFrameSchema,
    bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    zero_error: DeploymentIdentityError,
) -> InternalBytesReturn {
    if bytes == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(zero_error);
    }
    encode_versioned_evm_frame(schema, vec![FieldValue::Bytes64(bytes)])
}

pub(super) fn decode_non_zero_bytes64(
    schema: FieldFrameSchema,
    wire: &[u8],
    zero_error: DeploymentIdentityError,
) -> InternalBytes64Return {
    let frame = decode_versioned_evm_frame(schema, wire)?;
    let [FieldValue::Bytes64(bytes)] = frame.fields() else {
        return Err(DeploymentIdentityError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 1,
                actual_fields: frame.field_count(),
            },
        ));
    };
    if *bytes == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(zero_error);
    }
    Ok(*bytes)
}

fn decode_non_zero_bytes20(
    schema: FieldFrameSchema,
    wire: &[u8],
    zero_error: DeploymentIdentityError,
) -> InternalBytes20Return {
    let frame = decode_versioned_evm_frame(schema, wire)?;
    let [FieldValue::Bytes20(bytes)] = frame.fields() else {
        return Err(DeploymentIdentityError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 1,
                actual_fields: frame.field_count(),
            },
        ));
    };
    if *bytes == [0_u8; EVM_PRINCIPAL_ID_BYTES] {
        return Err(zero_error);
    }
    Ok(*bytes)
}

fn decode_non_zero_bytes32(
    schema: FieldFrameSchema,
    wire: &[u8],
    zero_error: DeploymentIdentityError,
) -> InternalBytes32Return {
    let frame = decode_versioned_evm_frame(schema, wire)?;
    let [FieldValue::Uint256(bytes)] = frame.fields() else {
        return Err(DeploymentIdentityError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 1,
                actual_fields: frame.field_count(),
            },
        ));
    };
    if *bytes == [0_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES] {
        return Err(zero_error);
    }
    Ok(*bytes)
}

impl DeploymentId {
    /// Validates and canonically ABI-encodes a non-zero `64`-byte [`DeploymentIdView`].
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: IC-05@v3, XA-01@v2, BRANCH-BYTES64-PRODUCT-ENCODE-VALID@v2, BRANCH-BYTES64-PRODUCT-DECODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR@v2
    /// // Contract: non-zero 64-byte DeploymentIdView encodes via DeploymentId::try_new, preserves CanonicalBytes64 form_descriptor, and round-trips via decode_receipt.
    /// // Arrange: non-zero 64-byte DeploymentIdConstructorParams under DeploymentIdFormDescriptor::CanonicalBytes64.
    /// // Act: encode DeploymentId via try_new, inspect form_descriptor, and decode via decode_receipt.
    /// // Assert: form_descriptor equals CanonicalBytes64 and decoded DeploymentIdView bytes equal the input bytes.
    /// use protocol_products::deployment_identity::{
    ///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    ///     DeploymentIdFormDescriptor, DeploymentIdReceiptParams, DeploymentIdView,
    ///     DeploymentIdentityError,
    /// };
    ///
    /// // Arrange
    /// let expected_bytes = [0x42_u8; BYTES64_IDENTIFIER_BYTES];
    /// let params = DeploymentIdConstructorParams {
    ///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
    ///     view: DeploymentIdView { bytes: expected_bytes },
    /// };
    ///
    /// // Act
    /// let product = DeploymentId::try_new(params)?;
    /// let descriptor = product.form_descriptor();
    /// let decoded = product.decode_receipt(DeploymentIdReceiptParams {
    ///     accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    /// })?;
    ///
    /// // Assert
    /// assert_eq!(descriptor, DeploymentIdFormDescriptor::CanonicalBytes64);
    /// assert_eq!(decoded, DeploymentIdView { bytes: expected_bytes });
    /// # Ok::<(), DeploymentIdentityError>(())
    /// ```
    pub fn try_new(params: DeploymentIdConstructorParams) -> DeploymentIdTryNewReturn {
        let encoding = encode_non_zero_bytes64(
            params.form_descriptor.schema()?,
            params.view.bytes,
            DeploymentIdentityError::ZeroDeploymentId,
        )?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads the closed [`DeploymentIdFormDescriptor`] without exposing private `encoding` bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> DeploymentIdFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check returning [`DeploymentIdView`].
    pub fn decode_receipt(
        &self,
        params: DeploymentIdReceiptParams,
    ) -> DeploymentIdDecodeReceiptReturn {
        let bytes = decode_non_zero_bytes64(
            params.accepted_form.schema()?,
            &self.encoding,
            DeploymentIdentityError::ZeroDeploymentId,
        )?;
        Ok(DeploymentIdView { bytes })
    }

    /// Computes a domain-separated `64`-byte `KMAC256` fingerprint without exposing raw secret or private encoding bytes.
    pub fn keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> ProductKeyedDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_DEPLOYMENT_ID,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}

impl CompatibilitySuiteId {
    /// Validates and canonically ABI-encodes a non-zero `64`-byte [`CompatibilitySuiteIdView`].
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: IC-09@v2, XA-01@v2, BRANCH-BYTES64-PRODUCT-ENCODE-VALID@v2, BRANCH-BYTES64-PRODUCT-DECODE-VALID@v2
    /// // Contract: non-zero 64-byte CompatibilitySuiteIdView encodes via CompatibilitySuiteId::try_new and round-trips via decode_receipt.
    /// // Arrange: CompatibilitySuiteIdConstructorParams carrying [0x7C; 64].
    /// // Act: encode via CompatibilitySuiteId::try_new and decode via decode_receipt.
    /// // Assert: decoded CompatibilitySuiteIdView equals the arranged 64-byte view.
    /// use protocol_products::deployment_identity::{
    ///     BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    ///     CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    ///     CompatibilitySuiteIdView, DeploymentIdentityError,
    /// };
    ///
    /// // Arrange
    /// let view = CompatibilitySuiteIdView { bytes: [0x7C_u8; BYTES64_IDENTIFIER_BYTES] };
    ///
    /// // Act
    /// let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
    ///     form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
    ///     view,
    /// })?;
    /// let decoded = suite_id.decode_receipt(CompatibilitySuiteIdReceiptParams {
    ///     accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
    /// })?;
    ///
    /// // Assert
    /// assert_eq!(decoded, view);
    /// # Ok::<(), DeploymentIdentityError>(())
    /// ```
    pub fn try_new(
        params: CompatibilitySuiteIdConstructorParams,
    ) -> CompatibilitySuiteIdTryNewReturn {
        let encoding = encode_non_zero_bytes64(
            params.form_descriptor.schema()?,
            params.view.bytes,
            DeploymentIdentityError::ZeroCompatibilitySuiteId,
        )?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    #[must_use]
    pub const fn form_descriptor(&self) -> CompatibilitySuiteIdFormDescriptor {
        self.form_descriptor
    }

    pub fn decode_receipt(
        &self,
        params: CompatibilitySuiteIdReceiptParams,
    ) -> CompatibilitySuiteIdDecodeReceiptReturn {
        let bytes = decode_non_zero_bytes64(
            params.accepted_form.schema()?,
            &self.encoding,
            DeploymentIdentityError::ZeroCompatibilitySuiteId,
        )?;
        Ok(CompatibilitySuiteIdView { bytes })
    }

    pub fn keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> ProductKeyedDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_COMPATIBILITY_SUITE_ID,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}

impl ParameterSetDigest {
    pub fn try_new(params: ParameterSetDigestConstructorParams) -> ParameterSetDigestTryNewReturn {
        let encoding = encode_non_zero_bytes64(
            params.form_descriptor.schema()?,
            params.view.bytes,
            DeploymentIdentityError::ZeroParameterSetDigest,
        )?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    #[must_use]
    pub const fn form_descriptor(&self) -> ParameterSetDigestFormDescriptor {
        self.form_descriptor
    }

    pub fn decode_receipt(
        &self,
        params: ParameterSetDigestReceiptParams,
    ) -> ParameterSetDigestDecodeReceiptReturn {
        let bytes = decode_non_zero_bytes64(
            params.accepted_form.schema()?,
            &self.encoding,
            DeploymentIdentityError::ZeroParameterSetDigest,
        )?;
        Ok(ParameterSetDigestView { bytes })
    }

    pub fn keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> ProductKeyedDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_PARAMETER_SET_DIGEST,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}

impl PrincipalId {
    pub fn try_new(params: PrincipalIdConstructorParams) -> PrincipalIdTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(DeploymentIdentityError::PrincipalIdFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        let schema = params.form_descriptor.schema()?;
        let encoding = match params.view {
            PrincipalIdView::EvmBytes20(evm) => {
                if evm.bytes == [0_u8; EVM_PRINCIPAL_ID_BYTES] {
                    return Err(DeploymentIdentityError::ZeroPrincipalId {
                        form_descriptor: params.form_descriptor,
                    });
                }
                encode_versioned_evm_frame(schema, vec![FieldValue::Bytes20(evm.bytes)])?
            }
            PrincipalIdView::ProtocolBytes64(proto) => encode_non_zero_bytes64(
                schema,
                proto.bytes,
                DeploymentIdentityError::ZeroPrincipalId {
                    form_descriptor: params.form_descriptor,
                },
            )?,
        };
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    #[must_use]
    pub const fn form_descriptor(&self) -> PrincipalIdFormDescriptor {
        self.form_descriptor
    }

    pub fn decode_receipt(
        &self,
        params: PrincipalIdReceiptParams,
    ) -> PrincipalIdDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(DeploymentIdentityError::PrincipalIdFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let schema = params.accepted_form.schema()?;
        match params.accepted_form {
            PrincipalIdFormDescriptor::EvmBytes20 => {
                let bytes = decode_non_zero_bytes20(
                    schema,
                    &self.encoding,
                    DeploymentIdentityError::ZeroPrincipalId {
                        form_descriptor: params.accepted_form,
                    },
                )?;
                Ok(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes,
                }))
            }
            PrincipalIdFormDescriptor::ProtocolBytes64 => {
                let bytes = decode_non_zero_bytes64(
                    schema,
                    &self.encoding,
                    DeploymentIdentityError::ZeroPrincipalId {
                        form_descriptor: params.accepted_form,
                    },
                )?;
                Ok(PrincipalIdView::ProtocolBytes64(
                    ProtocolBytes64PrincipalView { bytes },
                ))
            }
        }
    }

    pub fn keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> ProductKeyedDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_PRINCIPAL_ID,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}

impl EntitlementId {
    pub fn try_new(params: EntitlementIdConstructorParams) -> EntitlementIdTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(DeploymentIdentityError::EntitlementIdFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        let schema = params.form_descriptor.schema()?;
        let encoding = match params.view {
            EntitlementIdView::EvmUint256(evm) => {
                if evm.bytes == [0_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES] {
                    return Err(DeploymentIdentityError::ZeroEntitlementId {
                        form_descriptor: params.form_descriptor,
                    });
                }
                encode_versioned_evm_frame(schema, vec![FieldValue::Uint256(evm.bytes)])?
            }
            EntitlementIdView::ProtocolBytes64(proto) => encode_non_zero_bytes64(
                schema,
                proto.bytes,
                DeploymentIdentityError::ZeroEntitlementId {
                    form_descriptor: params.form_descriptor,
                },
            )?,
        };
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    #[must_use]
    pub const fn form_descriptor(&self) -> EntitlementIdFormDescriptor {
        self.form_descriptor
    }

    pub fn decode_receipt(
        &self,
        params: EntitlementIdReceiptParams,
    ) -> EntitlementIdDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(DeploymentIdentityError::EntitlementIdFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let schema = params.accepted_form.schema()?;
        match params.accepted_form {
            EntitlementIdFormDescriptor::EvmUint256 => {
                let bytes = decode_non_zero_bytes32(
                    schema,
                    &self.encoding,
                    DeploymentIdentityError::ZeroEntitlementId {
                        form_descriptor: params.accepted_form,
                    },
                )?;
                Ok(EntitlementIdView::EvmUint256(EvmUint256EntitlementView {
                    bytes,
                }))
            }
            EntitlementIdFormDescriptor::ProtocolBytes64 => {
                let bytes = decode_non_zero_bytes64(
                    schema,
                    &self.encoding,
                    DeploymentIdentityError::ZeroEntitlementId {
                        form_descriptor: params.accepted_form,
                    },
                )?;
                Ok(EntitlementIdView::ProtocolBytes64(
                    ProtocolBytes64EntitlementView { bytes },
                ))
            }
        }
    }

    pub fn keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> ProductKeyedDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_ENTITLEMENT_ID,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
