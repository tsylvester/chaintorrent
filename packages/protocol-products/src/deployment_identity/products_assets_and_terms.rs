//! Form encoders, receipt-decoder conformance checks, and `KMAC256` fingerprinters for `IntervalIndex`, `PaymentAssetId`, and `ContentTermsProduct`.

use canonical_codec::field_frame::{CanonicalCodecError, FieldFrameSchema, FieldValue};

use super::interface::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetView, ContentTermsFormDescriptor,
    ContentTermsPolicyIdentifier, ContentTermsProduct, ContentTermsProductConstructorParams,
    ContentTermsProductDecodeReceiptReturn, ContentTermsProductReceiptParams,
    ContentTermsProductTryNewReturn, ContentTermsView, DeploymentIdentityError,
    DigestBytes64PaymentAssetView, InternalStringReturn, InternalU64Return, IntervalIndex,
    IntervalIndexConstructorParams, IntervalIndexDecodeReceiptReturn, IntervalIndexFormDescriptor,
    IntervalIndexReceiptParams, IntervalIndexTryNewReturn, IntervalIndexView,
    MAX_CAIP19_ASSET_TYPE_BYTES, MAX_CONTENT_TERMS_TEXT_BYTES, MAX_LICENSE_IDENTIFIER_BYTES,
    MIN_CAIP19_ASSET_TYPE_BYTES, MIN_CONTENT_TERMS_TEXT_BYTES, MIN_LICENSE_IDENTIFIER_BYTES,
    PaymentAssetId, PaymentAssetIdConstructorParams, PaymentAssetIdDecodeReceiptReturn,
    PaymentAssetIdFormDescriptor, PaymentAssetIdReceiptParams, PaymentAssetIdTryNewReturn,
    PaymentAssetIdView, PaymentAssetKindIdentifier, ProductKeyedDigestParams,
    ProductKeyedDigestReturn,
};
use super::products::{
    PRODUCT_TAG_CONTENT_TERMS_PRODUCT, PRODUCT_TAG_INTERVAL_INDEX, PRODUCT_TAG_PAYMENT_ASSET_ID,
    compute_product_keyed_digest, decode_non_zero_bytes64, decode_versioned_evm_frame,
    encode_versioned_evm_frame,
};

fn decode_uint64_word(schema: FieldFrameSchema, wire: &[u8]) -> InternalU64Return {
    let frame = decode_versioned_evm_frame(schema, wire)?;
    let [FieldValue::Uint64(interval)] = frame.fields() else {
        return Err(DeploymentIdentityError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 1,
                actual_fields: frame.field_count(),
            },
        ));
    };
    Ok(*interval)
}

fn validate_interval_for_form(
    form_descriptor: IntervalIndexFormDescriptor,
    interval: u64,
) -> InternalU64Return {
    match form_descriptor {
        IntervalIndexFormDescriptor::GenesisZero if interval != 0 => {
            Err(DeploymentIdentityError::NonZeroGenesisInterval {
                actual_interval: interval,
            })
        }
        IntervalIndexFormDescriptor::PostGenesisPositive if interval == 0 => {
            Err(DeploymentIdentityError::ZeroPostGenesisInterval)
        }
        IntervalIndexFormDescriptor::GenesisZero
        | IntervalIndexFormDescriptor::PostGenesisPositive
        | IntervalIndexFormDescriptor::UnconstrainedU64 => Ok(interval),
    }
}

impl IntervalIndex {
    pub fn try_new(params: IntervalIndexConstructorParams) -> IntervalIndexTryNewReturn {
        let interval = validate_interval_for_form(params.form_descriptor, params.view.interval)?;
        let encoding = encode_versioned_evm_frame(
            params.form_descriptor.schema()?,
            vec![FieldValue::Uint64(interval)],
        )?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    #[must_use]
    pub const fn form_descriptor(&self) -> IntervalIndexFormDescriptor {
        self.form_descriptor
    }

    pub fn decode_receipt(
        &self,
        params: IntervalIndexReceiptParams,
    ) -> IntervalIndexDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(DeploymentIdentityError::IntervalIndexFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let raw_interval = decode_uint64_word(params.accepted_form.schema()?, &self.encoding)?;
        let interval = validate_interval_for_form(params.accepted_form, raw_interval)?;
        Ok(IntervalIndexView { interval })
    }

    pub fn keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> ProductKeyedDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_INTERVAL_INDEX,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}

fn is_caip_namespace(segment: &str) -> bool {
    (3..=8).contains(&segment.len())
        && segment
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_caip_reference(segment: &str) -> bool {
    (1..=32).contains(&segment.len())
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_caip_asset_reference(segment: &str) -> bool {
    (1..=128).contains(&segment.len())
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'%')
}

fn is_valid_caip19_asset_type(candidate: &str) -> bool {
    if !(MIN_CAIP19_ASSET_TYPE_BYTES..=MAX_CAIP19_ASSET_TYPE_BYTES).contains(&candidate.len()) {
        return false;
    }
    let Some((chain_part, asset_part)) = candidate.split_once('/') else {
        return false;
    };
    let Some((namespace, reference)) = chain_part.split_once(':') else {
        return false;
    };
    let Some((asset_namespace, asset_reference)) = asset_part.split_once(':') else {
        return false;
    };
    is_caip_namespace(namespace)
        && is_caip_reference(reference)
        && is_caip_namespace(asset_namespace)
        && is_caip_asset_reference(asset_reference)
}

fn decode_validated_caip19(raw_bytes: &[u8]) -> InternalStringReturn {
    let Ok(parsed) = std::str::from_utf8(raw_bytes) else {
        return Err(DeploymentIdentityError::InvalidCaip19AssetType {
            byte_length: raw_bytes.len(),
        });
    };
    if !is_valid_caip19_asset_type(parsed) {
        return Err(DeploymentIdentityError::InvalidCaip19AssetType {
            byte_length: raw_bytes.len(),
        });
    }
    Ok(parsed.to_owned())
}

fn is_valid_license_identifier(candidate: &str) -> bool {
    let bytes = candidate.as_bytes();
    (MIN_LICENSE_IDENTIFIER_BYTES..=MAX_LICENSE_IDENTIFIER_BYTES).contains(&bytes.len())
        && !bytes.starts_with(b" ")
        && !bytes.ends_with(b" ")
        && bytes.iter().all(|&b| (0x20..=0x7E).contains(&b))
}

fn decode_validated_license_identifier(raw_bytes: &[u8]) -> InternalStringReturn {
    let Ok(parsed) = std::str::from_utf8(raw_bytes) else {
        return Err(DeploymentIdentityError::InvalidLicenseIdentifier {
            byte_length: raw_bytes.len(),
        });
    };
    if !is_valid_license_identifier(parsed) {
        return Err(DeploymentIdentityError::InvalidLicenseIdentifier {
            byte_length: raw_bytes.len(),
        });
    }
    Ok(parsed.to_owned())
}

fn is_valid_content_terms_text(candidate: &str) -> bool {
    (MIN_CONTENT_TERMS_TEXT_BYTES..=MAX_CONTENT_TERMS_TEXT_BYTES).contains(&candidate.len())
        && !candidate.trim().is_empty()
}

fn decode_validated_terms_text(raw_bytes: &[u8]) -> InternalStringReturn {
    let Ok(parsed) = std::str::from_utf8(raw_bytes) else {
        return Err(DeploymentIdentityError::InvalidContentTermsText {
            byte_length: raw_bytes.len(),
        });
    };
    if !is_valid_content_terms_text(parsed) {
        return Err(DeploymentIdentityError::InvalidContentTermsText {
            byte_length: raw_bytes.len(),
        });
    }
    Ok(parsed.to_owned())
}

impl PaymentAssetId {
    /// Validates `CAIP-19` and non-zero `bytes64` payment-asset invariants (`LC-10@v2`) and canonically ABI-encodes [`PaymentAssetId`].
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: LC-10@v2, XA-01@v2, BRANCH-PAYMENT-ASSET-ID-ENCODE-VALID@v2, BRANCH-PAYMENT-ASSET-ID-DECODE-VALID@v2
    /// // Contract: valid CAIP-19 Native PaymentAssetIdView encodes via PaymentAssetId::try_new and round-trips via decode_receipt.
    /// // Arrange: Caip19Native PaymentAssetIdConstructorParams for "eip155:1/slip44:60".
    /// // Act: encode PaymentAssetId via try_new and decode via decode_receipt.
    /// // Assert: decoded PaymentAssetIdView matches the arranged CAIP-19 Native view.
    /// use protocol_products::deployment_identity::{
    ///     BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetView, DeploymentIdentityError,
    ///     PaymentAssetId, PaymentAssetIdConstructorParams, PaymentAssetIdFormDescriptor,
    ///     PaymentAssetIdReceiptParams, PaymentAssetIdView, PaymentAssetKindIdentifier,
    /// };
    ///
    /// // Arrange
    /// let expected = PaymentAssetIdView::Caip19Native(Caip19PaymentAssetView {
    ///     asset_kind: PaymentAssetKindIdentifier::Native,
    ///     asset_id: [0x88_u8; BYTES64_IDENTIFIER_BYTES],
    ///     caip19_asset_type: "eip155:1/slip44:60".to_owned(),
    /// });
    ///
    /// // Act
    /// let asset = PaymentAssetId::try_new(PaymentAssetIdConstructorParams {
    ///     form_descriptor: PaymentAssetIdFormDescriptor::Caip19Native,
    ///     view: expected.clone(),
    /// })?;
    /// let decoded = asset.decode_receipt(PaymentAssetIdReceiptParams {
    ///     accepted_form: PaymentAssetIdFormDescriptor::Caip19Native,
    /// })?;
    ///
    /// // Assert
    /// assert_eq!(decoded, expected);
    /// # Ok::<(), DeploymentIdentityError>(())
    /// ```
    pub fn try_new(params: PaymentAssetIdConstructorParams) -> PaymentAssetIdTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(DeploymentIdentityError::PaymentAssetIdFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        let schema = params.form_descriptor.schema()?;
        let encoding = match params.view {
            PaymentAssetIdView::Digest(digest_view) => {
                if digest_view.asset_id == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(DeploymentIdentityError::ZeroPaymentAssetId);
                }
                encode_versioned_evm_frame(schema, vec![FieldValue::Bytes64(digest_view.asset_id)])?
            }
            PaymentAssetIdView::Caip19Native(caip_view)
            | PaymentAssetIdView::Caip19ContractAsset(caip_view) => {
                if let Some(expected_kind) = params.form_descriptor.asset_kind()
                    && caip_view.asset_kind != expected_kind
                {
                    return Err(DeploymentIdentityError::PaymentAssetKindMismatch {
                        expected_kind,
                        actual_kind: caip_view.asset_kind,
                    });
                }
                if caip_view.asset_id == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(DeploymentIdentityError::ZeroPaymentAssetId);
                }
                if !is_valid_caip19_asset_type(&caip_view.caip19_asset_type) {
                    return Err(DeploymentIdentityError::InvalidCaip19AssetType {
                        byte_length: caip_view.caip19_asset_type.len(),
                    });
                }
                encode_versioned_evm_frame(
                    schema,
                    vec![
                        FieldValue::Uint8(caip_view.asset_kind.wire_code()),
                        FieldValue::Bytes64(caip_view.asset_id),
                        FieldValue::Bytes(caip_view.caip19_asset_type.into_bytes()),
                    ],
                )?
            }
        };
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    #[must_use]
    pub const fn form_descriptor(&self) -> PaymentAssetIdFormDescriptor {
        self.form_descriptor
    }

    pub fn decode_receipt(
        &self,
        params: PaymentAssetIdReceiptParams,
    ) -> PaymentAssetIdDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(DeploymentIdentityError::PaymentAssetIdFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let schema = params.accepted_form.schema()?;
        match params.accepted_form {
            PaymentAssetIdFormDescriptor::Digest => {
                let asset_id = decode_non_zero_bytes64(
                    schema,
                    &self.encoding,
                    DeploymentIdentityError::ZeroPaymentAssetId,
                )?;
                Ok(PaymentAssetIdView::Digest(DigestBytes64PaymentAssetView {
                    asset_id,
                }))
            }
            PaymentAssetIdFormDescriptor::Caip19Native
            | PaymentAssetIdFormDescriptor::Caip19ContractAsset => {
                let frame = decode_versioned_evm_frame(schema, &self.encoding)?;
                let [
                    FieldValue::Uint8(raw_kind_code),
                    FieldValue::Bytes64(asset_id),
                    FieldValue::Bytes(raw_caip_bytes),
                ] = frame.fields()
                else {
                    return Err(DeploymentIdentityError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 3,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                let actual_kind = PaymentAssetKindIdentifier::try_from_wire_code(*raw_kind_code)?;
                if let Some(expected_kind) = params.accepted_form.asset_kind()
                    && actual_kind != expected_kind
                {
                    return Err(DeploymentIdentityError::PaymentAssetKindMismatch {
                        expected_kind,
                        actual_kind,
                    });
                }
                if *asset_id == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(DeploymentIdentityError::ZeroPaymentAssetId);
                }
                let caip19_asset_type = decode_validated_caip19(raw_caip_bytes)?;
                let inner = Caip19PaymentAssetView {
                    asset_kind: actual_kind,
                    asset_id: *asset_id,
                    caip19_asset_type,
                };
                match params.accepted_form {
                    PaymentAssetIdFormDescriptor::Caip19Native => {
                        Ok(PaymentAssetIdView::Caip19Native(inner))
                    }
                    PaymentAssetIdFormDescriptor::Caip19ContractAsset
                    | PaymentAssetIdFormDescriptor::Digest => {
                        Ok(PaymentAssetIdView::Caip19ContractAsset(inner))
                    }
                }
            }
        }
    }

    pub fn keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> ProductKeyedDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_PAYMENT_ASSET_ID,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}

impl ContentTermsProduct {
    /// Validates `LI-01@v2` license, digest, terms-text, and project-package obligation invariants and canonically ABI-encodes [`ContentTermsProduct`].
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: LI-01@v2, XA-01@v2, BRANCH-CONTENT-TERMS-ENCODE-VALID@v2, BRANCH-CONTENT-TERMS-DECODE-VALID@v2
    /// // Contract: ProjectPackage ContentTermsView carrying both mandatory LI-01@v2 obligation flags encodes via try_new and round-trips via decode_receipt.
    /// // Arrange: ProjectPackage ContentTermsView with both obligates_entitlement_for_use and obligates_license_per_distributed_copy set to true.
    /// // Act: encode ContentTermsProduct via try_new and decode via decode_receipt.
    /// // Assert: decoded ContentTermsView equals the arranged view.
    /// use protocol_products::deployment_identity::{
    ///     BYTES64_IDENTIFIER_BYTES, ContentTermsFormDescriptor, ContentTermsPolicyIdentifier,
    ///     ContentTermsProduct, ContentTermsProductConstructorParams,
    ///     ContentTermsProductReceiptParams, ContentTermsView, DeploymentIdentityError,
    /// };
    ///
    /// // Arrange
    /// let expected = ContentTermsView {
    ///     policy: ContentTermsPolicyIdentifier::ProjectPackage,
    ///     spdx_or_license_id: "LicenseRef-ChainTorrent-1.0".to_owned(),
    ///     terms_digest: [0x99_u8; BYTES64_IDENTIFIER_BYTES],
    ///     terms_text: "Entitlement required for use; license required per distributed copy.".to_owned(),
    ///     obligates_entitlement_for_use: true,
    ///     obligates_license_per_distributed_copy: true,
    /// };
    ///
    /// // Act
    /// let terms = ContentTermsProduct::try_new(ContentTermsProductConstructorParams {
    ///     form_descriptor: ContentTermsFormDescriptor::ProjectPackage,
    ///     view: expected.clone(),
    /// })?;
    /// let decoded = terms.decode_receipt(ContentTermsProductReceiptParams {
    ///     accepted_form: ContentTermsFormDescriptor::ProjectPackage,
    /// })?;
    ///
    /// // Assert
    /// assert_eq!(decoded, expected);
    /// # Ok::<(), DeploymentIdentityError>(())
    /// ```
    pub fn try_new(
        params: ContentTermsProductConstructorParams,
    ) -> ContentTermsProductTryNewReturn {
        let expected_policy = params.form_descriptor.policy();
        if expected_policy != params.view.policy {
            return Err(DeploymentIdentityError::ContentTermsPolicyMismatch {
                expected_policy,
                actual_policy: params.view.policy,
            });
        }
        if !is_valid_license_identifier(&params.view.spdx_or_license_id) {
            return Err(DeploymentIdentityError::InvalidLicenseIdentifier {
                byte_length: params.view.spdx_or_license_id.len(),
            });
        }
        if params.view.terms_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(DeploymentIdentityError::ZeroContentTermsDigest);
        }
        if !is_valid_content_terms_text(&params.view.terms_text) {
            return Err(DeploymentIdentityError::InvalidContentTermsText {
                byte_length: params.view.terms_text.len(),
            });
        }
        if params.form_descriptor == ContentTermsFormDescriptor::ProjectPackage
            && (!params.view.obligates_entitlement_for_use
                || !params.view.obligates_license_per_distributed_copy)
        {
            return Err(
                DeploymentIdentityError::ProjectContentTermsMissingObligations {
                    obligates_entitlement_for_use: params.view.obligates_entitlement_for_use,
                    obligates_license_per_distributed_copy: params
                        .view
                        .obligates_license_per_distributed_copy,
                },
            );
        }
        let encoding = encode_versioned_evm_frame(
            params.form_descriptor.schema()?,
            vec![
                FieldValue::Uint8(params.view.policy.wire_code()),
                FieldValue::Bytes(params.view.spdx_or_license_id.into_bytes()),
                FieldValue::Bytes64(params.view.terms_digest),
                FieldValue::Bytes(params.view.terms_text.into_bytes()),
                FieldValue::Bool(params.view.obligates_entitlement_for_use),
                FieldValue::Bool(params.view.obligates_license_per_distributed_copy),
            ],
        )?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    #[must_use]
    pub const fn form_descriptor(&self) -> ContentTermsFormDescriptor {
        self.form_descriptor
    }

    pub fn decode_receipt(
        &self,
        params: ContentTermsProductReceiptParams,
    ) -> ContentTermsProductDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(DeploymentIdentityError::ContentTermsFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let frame = decode_versioned_evm_frame(params.accepted_form.schema()?, &self.encoding)?;
        let [
            FieldValue::Uint8(raw_policy_code),
            FieldValue::Bytes(raw_license_bytes),
            FieldValue::Bytes64(terms_digest),
            FieldValue::Bytes(raw_terms_bytes),
            FieldValue::Bool(obligates_entitlement_for_use),
            FieldValue::Bool(obligates_license_per_distributed_copy),
        ] = frame.fields()
        else {
            return Err(DeploymentIdentityError::CanonicalCodec(
                CanonicalCodecError::FieldCountMismatch {
                    expected_fields: 6,
                    actual_fields: frame.field_count(),
                },
            ));
        };
        let actual_policy = ContentTermsPolicyIdentifier::try_from_wire_code(*raw_policy_code)?;
        let expected_policy = params.accepted_form.policy();
        if actual_policy != expected_policy {
            return Err(DeploymentIdentityError::ContentTermsPolicyMismatch {
                expected_policy,
                actual_policy,
            });
        }
        let spdx_or_license_id = decode_validated_license_identifier(raw_license_bytes)?;
        if *terms_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(DeploymentIdentityError::ZeroContentTermsDigest);
        }
        let terms_text = decode_validated_terms_text(raw_terms_bytes)?;
        if params.accepted_form == ContentTermsFormDescriptor::ProjectPackage
            && (!*obligates_entitlement_for_use || !*obligates_license_per_distributed_copy)
        {
            return Err(
                DeploymentIdentityError::ProjectContentTermsMissingObligations {
                    obligates_entitlement_for_use: *obligates_entitlement_for_use,
                    obligates_license_per_distributed_copy: *obligates_license_per_distributed_copy,
                },
            );
        }
        Ok(ContentTermsView {
            policy: actual_policy,
            spdx_or_license_id,
            terms_digest: *terms_digest,
            terms_text,
            obligates_entitlement_for_use: *obligates_entitlement_for_use,
            obligates_license_per_distributed_copy: *obligates_license_per_distributed_copy,
        })
    }

    pub fn keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> ProductKeyedDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_CONTENT_TERMS_PRODUCT,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
