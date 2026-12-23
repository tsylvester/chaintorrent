//! Implementations of [`VerifyingKeyProduct`], [`SignatureMessageProduct`], [`DigitalSignatureProduct`], and [`SignatureVerificationProduct`] (`CR-03`, `LC08`, `S40`, `X33`).

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ENCODING_VERSION_TAG_BYTES, ProductKeyedDigestParams,
};
use protocol_products::key_commitment::SignatureSchemeId;

use super::codec::{
    PRODUCT_TAG_DIGITAL_SIGNATURE, PRODUCT_TAG_VERIFICATION_RECEIPT, PRODUCT_TAG_VERIFYING_KEY,
    checked_frame_add, checked_frame_u32, components_encoded_len, compute_chunked_message_digest,
    compute_single_block_product_digest, ensure_no_trailing_bytes, is_all_zero, push_components,
    push_replay_binding, read_components, read_fixed_64, read_length_prefixed_slice,
    read_replay_binding, read_u8, read_u16_be, read_version_v1, replay_binding_encoded_len,
    validate_component_commitments,
};
use super::interface::{
    DigitalSignatureFormDescriptor, InternalBytesReturn, SignatureContextPolicy,
    SignatureEncodingVersion, SignatureKeyUsageIsolation, SignatureLayerRole,
    SignatureMessageFormDescriptor, SignatureVerificationFormDescriptor,
    VerifyingKeyFormDescriptor,
};
use super::interface_error::SignatureDeclarationError;
use super::interface_products::{
    DigitalSignatureConstructorParams, DigitalSignatureDecodeReceiptReturn,
    DigitalSignatureProduct, DigitalSignatureProductTryNewReturn, DigitalSignatureReceiptParams,
    DigitalSignatureView, SignatureMessageConstructorParams, SignatureMessageDecodeReceiptReturn,
    SignatureMessageProduct, SignatureMessageProductTryNewReturn, SignatureMessageReceiptParams,
    SignatureMessageView, SignatureProductKeyedDigestReturn,
    SignatureVerificationConstructorParams, SignatureVerificationDecodeReceiptReturn,
    SignatureVerificationProduct, SignatureVerificationProductTryNewReturn,
    SignatureVerificationReceiptParams, SignatureVerificationView, VerifyingKeyConstructorParams,
    VerifyingKeyDecodeReceiptReturn, VerifyingKeyProduct, VerifyingKeyProductTryNewReturn,
    VerifyingKeyReceiptParams, VerifyingKeyView,
};

fn encode_verifying_key_view(
    form_descriptor: VerifyingKeyFormDescriptor,
    view: &VerifyingKeyView,
) -> InternalBytesReturn {
    let expected_scheme = form_descriptor.scheme_id();
    if view.scheme_id != expected_scheme {
        return Err(SignatureDeclarationError::SchemeMismatch {
            expected_scheme,
            actual_scheme: view.scheme_id,
        });
    }
    let expected_isolation = form_descriptor.usage_isolation();
    if view.usage_isolation != expected_isolation {
        return Err(SignatureDeclarationError::KeyUsageIsolationMismatch {
            expected_isolation,
            actual_isolation: view.usage_isolation,
        });
    }
    if !form_descriptor
        .public_key_byte_bounds()
        .contains(view.public_key_bytes.len())
    {
        return Err(SignatureDeclarationError::VerifyingKeyLengthInvalid {
            scheme_id: expected_scheme,
            actual_bytes: view.public_key_bytes.len(),
        });
    }
    let _preimage = expected_scheme
        .frame_commitment_preimage(&view.public_key_bytes)
        .map_err(SignatureDeclarationError::KeyCommitment)?;
    if !form_descriptor.admits_public_key_byte_length(view.public_key_bytes.len()) {
        return Err(SignatureDeclarationError::VerifyingKeyLengthInvalid {
            scheme_id: expected_scheme,
            actual_bytes: view.public_key_bytes.len(),
        });
    }
    if is_all_zero(&view.public_key_bytes) {
        return Err(SignatureDeclarationError::ZeroVerifyingKeyBytes {
            scheme_id: expected_scheme,
        });
    }
    validate_component_commitments(
        expected_scheme,
        expected_isolation,
        view.key_commitment,
        view.composite_component_commitments,
    )?;

    let pk_len_u32 = checked_frame_u32(view.public_key_bytes.len())?;
    let comp_len = components_encoded_len(view.composite_component_commitments);
    let capacity = ENCODING_VERSION_TAG_BYTES
        .checked_add(2)
        .and_then(|n| n.checked_add(1))
        .and_then(|n| n.checked_add(BYTES64_IDENTIFIER_BYTES))
        .and_then(|n| n.checked_add(comp_len))
        .and_then(|n| n.checked_add(4))
        .and_then(|n| n.checked_add(view.public_key_bytes.len()))
        .ok_or(SignatureDeclarationError::ProductFrameLengthOverflow)?;
    let mut out = Vec::with_capacity(capacity);
    out.push(SignatureEncodingVersion::V1.wire_code());
    out.extend_from_slice(&expected_scheme.wire_code().to_be_bytes());
    out.push(expected_isolation.wire_code());
    out.extend_from_slice(&view.key_commitment);
    push_components(&mut out, view.composite_component_commitments);
    out.extend_from_slice(&pk_len_u32.to_be_bytes());
    out.extend_from_slice(&view.public_key_bytes);
    Ok(out)
}

impl VerifyingKeyProduct {
    /// Validates scheme, isolation, discrete public-key and point bounds, non-zero material, and `S40` invariants and encodes [`VerifyingKeyProduct`].
    pub fn try_new(params: VerifyingKeyConstructorParams) -> VerifyingKeyProductTryNewReturn {
        let encoding = encode_verifying_key_view(params.form_descriptor, &params.view)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads the closed [`VerifyingKeyFormDescriptor`] without decoding private canonical bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> VerifyingKeyFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check returning [`VerifyingKeyView`].
    pub fn decode_receipt(
        &self,
        params: VerifyingKeyReceiptParams,
    ) -> VerifyingKeyDecodeReceiptReturn {
        if params.accepted_form != self.form_descriptor {
            return Err(SignatureDeclarationError::VerifyingKeyFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let cursor_after_ver = read_version_v1(&self.encoding)?;
        let scheme_field = read_u16_be(&self.encoding, cursor_after_ver)?;
        let scheme_id = SignatureSchemeId::try_from_wire_code(scheme_field.value)
            .map_err(SignatureDeclarationError::KeyCommitment)?;
        let isolation_field = read_u8(&self.encoding, scheme_field.next_cursor)?;
        let usage_isolation =
            SignatureKeyUsageIsolation::try_from_wire_code(isolation_field.value)?;
        let commitment_field = read_fixed_64(&self.encoding, isolation_field.next_cursor)?;
        let components_field = read_components(&self.encoding, commitment_field.next_cursor)?;
        let pk_field = read_length_prefixed_slice(&self.encoding, components_field.next_cursor)?;
        ensure_no_trailing_bytes(&self.encoding, pk_field.next_cursor)?;

        let view = VerifyingKeyView {
            scheme_id,
            usage_isolation,
            key_commitment: commitment_field.bytes,
            composite_component_commitments: components_field.components,
            public_key_bytes: pk_field.slice.to_vec(),
        };
        let reencoded = encode_verifying_key_view(self.form_descriptor, &view)?;
        if reencoded != self.encoding {
            return Err(SignatureDeclarationError::NonCanonicalProductEncoding);
        }
        Ok(view)
    }

    /// Computes a domain-separated `64`-byte `NIST SP 800-185` `KMAC256` digest using per-product tag `3_u8`.
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> SignatureProductKeyedDigestReturn {
        compute_single_block_product_digest(
            PRODUCT_TAG_VERIFYING_KEY,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}

fn encode_signature_message_view(
    form_descriptor: SignatureMessageFormDescriptor,
    view: &SignatureMessageView,
) -> InternalBytesReturn {
    let expected_role = form_descriptor.layer_role();
    if view.layer_role != expected_role {
        return Err(SignatureDeclarationError::LayerRoleMismatch {
            expected_role,
            actual_role: view.layer_role,
        });
    }
    let expected_policy = form_descriptor.context_policy();
    if view.context_policy != expected_policy {
        return Err(SignatureDeclarationError::ContextPolicyMismatch {
            expected_policy,
            actual_policy: view.context_policy,
        });
    }
    let ctx_bounds = form_descriptor.context_byte_bounds();
    if !ctx_bounds.contains(view.domain_context.len()) {
        return Err(SignatureDeclarationError::DomainContextLengthOutOfBounds {
            context_policy: expected_policy,
            min_bytes: ctx_bounds.min_bytes(),
            max_bytes: ctx_bounds.max_bytes(),
            actual_bytes: view.domain_context.len(),
        });
    }
    let _validated_replay = view.replay_binding.validate_for_layer(expected_role)?;
    let msg_bounds = form_descriptor.message_byte_bounds();
    if !msg_bounds.contains(view.message_bytes.len()) {
        return Err(SignatureDeclarationError::MessageLengthOutOfBounds {
            min_bytes: msg_bounds.min_bytes(),
            max_bytes: msg_bounds.max_bytes(),
            actual_bytes: view.message_bytes.len(),
        });
    }

    let ctx_len_u32 = checked_frame_u32(view.domain_context.len())?;
    let msg_len_u32 = checked_frame_u32(view.message_bytes.len())?;
    let replay_len = replay_binding_encoded_len(view.replay_binding);
    let capacity = checked_frame_add(ENCODING_VERSION_TAG_BYTES, 2)
        .and_then(|n| checked_frame_add(n, 4))
        .and_then(|n| checked_frame_add(n, view.domain_context.len()))
        .and_then(|n| checked_frame_add(n, replay_len))
        .and_then(|n| checked_frame_add(n, 4))
        .and_then(|n| checked_frame_add(n, view.message_bytes.len()))?;
    let mut out = Vec::with_capacity(capacity);
    out.push(SignatureEncodingVersion::V1.wire_code());
    out.push(expected_role.wire_code());
    out.push(expected_policy.wire_code());
    out.extend_from_slice(&ctx_len_u32.to_be_bytes());
    out.extend_from_slice(&view.domain_context);
    push_replay_binding(&mut out, view.replay_binding);
    out.extend_from_slice(&msg_len_u32.to_be_bytes());
    out.extend_from_slice(&view.message_bytes);
    Ok(out)
}

impl SignatureMessageProduct {
    /// Validates layer role, `0..=255`-byte domain-context bounds, `X33@v2` replay binding, and `form_descriptor.message_byte_bounds()` and encodes [`SignatureMessageProduct`].
    pub fn try_new(
        params: SignatureMessageConstructorParams,
    ) -> SignatureMessageProductTryNewReturn {
        let encoding = encode_signature_message_view(params.form_descriptor, &params.view)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads the closed [`SignatureMessageFormDescriptor`] without decoding private canonical bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> SignatureMessageFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check returning [`SignatureMessageView`].
    pub fn decode_receipt(
        &self,
        params: SignatureMessageReceiptParams,
    ) -> SignatureMessageDecodeReceiptReturn {
        if params.accepted_form != self.form_descriptor {
            return Err(SignatureDeclarationError::SignatureMessageFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let cursor_after_ver = read_version_v1(&self.encoding)?;
        let role_field = read_u8(&self.encoding, cursor_after_ver)?;
        let layer_role = SignatureLayerRole::try_from_wire_code(role_field.value)?;
        let policy_field = read_u8(&self.encoding, role_field.next_cursor)?;
        let context_policy = SignatureContextPolicy::try_from_wire_code(policy_field.value)?;
        let ctx_field = read_length_prefixed_slice(&self.encoding, policy_field.next_cursor)?;
        let replay_field = read_replay_binding(&self.encoding, ctx_field.next_cursor)?;
        let msg_field = read_length_prefixed_slice(&self.encoding, replay_field.next_cursor)?;
        ensure_no_trailing_bytes(&self.encoding, msg_field.next_cursor)?;

        if layer_role != self.form_descriptor.layer_role() {
            return Err(SignatureDeclarationError::LayerRoleMismatch {
                expected_role: self.form_descriptor.layer_role(),
                actual_role: layer_role,
            });
        }
        if context_policy != self.form_descriptor.context_policy() {
            return Err(SignatureDeclarationError::ContextPolicyMismatch {
                expected_policy: self.form_descriptor.context_policy(),
                actual_policy: context_policy,
            });
        }
        let ctx_bounds = self.form_descriptor.context_byte_bounds();
        if !ctx_bounds.contains(ctx_field.slice.len()) {
            return Err(SignatureDeclarationError::DomainContextLengthOutOfBounds {
                context_policy,
                min_bytes: ctx_bounds.min_bytes(),
                max_bytes: ctx_bounds.max_bytes(),
                actual_bytes: ctx_field.slice.len(),
            });
        }
        let _validated_replay = replay_field.binding.validate_for_layer(layer_role)?;
        let msg_bounds = self.form_descriptor.message_byte_bounds();
        if !msg_bounds.contains(msg_field.slice.len()) {
            return Err(SignatureDeclarationError::MessageLengthOutOfBounds {
                min_bytes: msg_bounds.min_bytes(),
                max_bytes: msg_bounds.max_bytes(),
                actual_bytes: msg_field.slice.len(),
            });
        }

        let view = SignatureMessageView {
            layer_role,
            context_policy,
            domain_context: ctx_field.slice.to_vec(),
            replay_binding: replay_field.binding,
            message_bytes: msg_field.slice.to_vec(),
        };
        let reencoded = encode_signature_message_view(self.form_descriptor, &view)?;
        if reencoded != self.encoding {
            return Err(SignatureDeclarationError::NonCanonicalProductEncoding);
        }
        Ok(view)
    }

    /// Computes a `MESSAGE_DIGEST_CHUNK_BYTES`-chunked domain-separated `64`-byte `NIST SP 800-185` `KMAC256` digest using per-product tag `4_u8`.
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> SignatureProductKeyedDigestReturn {
        compute_chunked_message_digest(self.form_descriptor.wire_code(), &self.encoding, params)
    }
}

fn encode_digital_signature_view(
    form_descriptor: DigitalSignatureFormDescriptor,
    view: &DigitalSignatureView,
) -> InternalBytesReturn {
    let expected_scheme = form_descriptor.scheme_id();
    if view.scheme_id != expected_scheme {
        return Err(SignatureDeclarationError::SchemeMismatch {
            expected_scheme,
            actual_scheme: view.scheme_id,
        });
    }
    let expected_isolation = form_descriptor.usage_isolation();
    if view.usage_isolation != expected_isolation {
        return Err(SignatureDeclarationError::KeyUsageIsolationMismatch {
            expected_isolation,
            actual_isolation: view.usage_isolation,
        });
    }
    if !view.layer_role.admits_scheme(expected_scheme) {
        return Err(SignatureDeclarationError::SchemeDisallowedForLayerRole {
            scheme_id: expected_scheme,
            layer_role: view.layer_role,
        });
    }
    if !view
        .layer_role
        .admits_context_policy(expected_scheme, view.context_policy)
    {
        return Err(
            SignatureDeclarationError::ContextPolicyDisallowedForLayerAndScheme {
                scheme_id: expected_scheme,
                layer_role: view.layer_role,
                context_policy: view.context_policy,
            },
        );
    }
    if view.signer_key_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(SignatureDeclarationError::ZeroPublicKeyCommitment);
    }
    let sig_bounds = form_descriptor.signature_byte_bounds();
    if !sig_bounds.contains(view.signature_bytes.len()) {
        return Err(SignatureDeclarationError::SignatureLengthOutOfBounds {
            scheme_id: expected_scheme,
            min_bytes: sig_bounds.min_bytes(),
            max_bytes: sig_bounds.max_bytes(),
            actual_bytes: view.signature_bytes.len(),
        });
    }
    if is_all_zero(&view.signature_bytes) {
        return Err(SignatureDeclarationError::ZeroSignatureBytes {
            scheme_id: expected_scheme,
        });
    }

    let sig_len_u32 = checked_frame_u32(view.signature_bytes.len())?;
    let capacity = checked_frame_add(ENCODING_VERSION_TAG_BYTES, 5)
        .and_then(|n| checked_frame_add(n, BYTES64_IDENTIFIER_BYTES))
        .and_then(|n| checked_frame_add(n, 4))
        .and_then(|n| checked_frame_add(n, view.signature_bytes.len()))?;
    let mut out = Vec::with_capacity(capacity);
    out.push(SignatureEncodingVersion::V1.wire_code());
    out.extend_from_slice(&expected_scheme.wire_code().to_be_bytes());
    out.push(expected_isolation.wire_code());
    out.push(view.layer_role.wire_code());
    out.push(view.context_policy.wire_code());
    out.extend_from_slice(&view.signer_key_commitment);
    out.extend_from_slice(&sig_len_u32.to_be_bytes());
    out.extend_from_slice(&view.signature_bytes);
    Ok(out)
}

impl DigitalSignatureProduct {
    /// Validates scheme, isolation, `(layer_role, context_policy)` admission, non-zero commitment and signature bytes, and per-scheme signature byte bounds and encodes [`DigitalSignatureProduct`].
    pub fn try_new(
        params: DigitalSignatureConstructorParams,
    ) -> DigitalSignatureProductTryNewReturn {
        let encoding = encode_digital_signature_view(params.form_descriptor, &params.view)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads the closed [`DigitalSignatureFormDescriptor`] without decoding private canonical bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> DigitalSignatureFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check returning [`DigitalSignatureView`].
    pub fn decode_receipt(
        &self,
        params: DigitalSignatureReceiptParams,
    ) -> DigitalSignatureDecodeReceiptReturn {
        if params.accepted_form != self.form_descriptor {
            return Err(SignatureDeclarationError::DigitalSignatureFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let cursor_after_ver = read_version_v1(&self.encoding)?;
        let scheme_field = read_u16_be(&self.encoding, cursor_after_ver)?;
        let scheme_id = SignatureSchemeId::try_from_wire_code(scheme_field.value)
            .map_err(SignatureDeclarationError::KeyCommitment)?;
        let isolation_field = read_u8(&self.encoding, scheme_field.next_cursor)?;
        let usage_isolation =
            SignatureKeyUsageIsolation::try_from_wire_code(isolation_field.value)?;
        let role_field = read_u8(&self.encoding, isolation_field.next_cursor)?;
        let layer_role = SignatureLayerRole::try_from_wire_code(role_field.value)?;
        let policy_field = read_u8(&self.encoding, role_field.next_cursor)?;
        let context_policy = SignatureContextPolicy::try_from_wire_code(policy_field.value)?;
        let commitment_field = read_fixed_64(&self.encoding, policy_field.next_cursor)?;
        let sig_field = read_length_prefixed_slice(&self.encoding, commitment_field.next_cursor)?;
        ensure_no_trailing_bytes(&self.encoding, sig_field.next_cursor)?;

        let view = DigitalSignatureView {
            scheme_id,
            usage_isolation,
            layer_role,
            context_policy,
            signer_key_commitment: commitment_field.bytes,
            signature_bytes: sig_field.slice.to_vec(),
        };
        let reencoded = encode_digital_signature_view(self.form_descriptor, &view)?;
        if reencoded != self.encoding {
            return Err(SignatureDeclarationError::NonCanonicalProductEncoding);
        }
        Ok(view)
    }

    /// Computes a domain-separated `64`-byte `NIST SP 800-185` `KMAC256` digest using per-product tag `5_u8`.
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> SignatureProductKeyedDigestReturn {
        compute_single_block_product_digest(
            PRODUCT_TAG_DIGITAL_SIGNATURE,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}

fn encode_signature_verification_view(
    form_descriptor: SignatureVerificationFormDescriptor,
    view: SignatureVerificationView,
) -> InternalBytesReturn {
    let expected_scheme = form_descriptor.scheme_id();
    if view.scheme_id != expected_scheme {
        return Err(SignatureDeclarationError::SchemeMismatch {
            expected_scheme,
            actual_scheme: view.scheme_id,
        });
    }
    if !view.layer_role.admits_scheme(expected_scheme) {
        return Err(SignatureDeclarationError::SchemeDisallowedForLayerRole {
            scheme_id: expected_scheme,
            layer_role: view.layer_role,
        });
    }
    if !view
        .layer_role
        .admits_context_policy(expected_scheme, view.context_policy)
    {
        return Err(
            SignatureDeclarationError::ContextPolicyDisallowedForLayerAndScheme {
                scheme_id: expected_scheme,
                layer_role: view.layer_role,
                context_policy: view.context_policy,
            },
        );
    }
    if view.verified_key_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(SignatureDeclarationError::ZeroPublicKeyCommitment);
    }
    let _validated_replay = view.replay_binding.validate_for_layer(view.layer_role)?;

    let replay_len = replay_binding_encoded_len(view.replay_binding);
    let capacity = checked_frame_add(ENCODING_VERSION_TAG_BYTES, 4)
        .and_then(|n| checked_frame_add(n, BYTES64_IDENTIFIER_BYTES))
        .and_then(|n| checked_frame_add(n, replay_len))?;
    let mut out = Vec::with_capacity(capacity);
    out.push(SignatureEncodingVersion::V1.wire_code());
    out.extend_from_slice(&expected_scheme.wire_code().to_be_bytes());
    out.push(view.layer_role.wire_code());
    out.push(view.context_policy.wire_code());
    out.extend_from_slice(&view.verified_key_commitment);
    push_replay_binding(&mut out, view.replay_binding);
    Ok(out)
}

impl SignatureVerificationProduct {
    /// Validates scheme, `(layer_role, context_policy)` admission, non-zero verified commitment, and `X33` replay binding without carrying raw signature bytes (`X33`).
    pub fn try_new(
        params: SignatureVerificationConstructorParams,
    ) -> SignatureVerificationProductTryNewReturn {
        let encoding = encode_signature_verification_view(params.form_descriptor, params.view)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads the closed [`SignatureVerificationFormDescriptor`] without decoding private canonical bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> SignatureVerificationFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check returning [`SignatureVerificationView`].
    pub fn decode_receipt(
        &self,
        params: SignatureVerificationReceiptParams,
    ) -> SignatureVerificationDecodeReceiptReturn {
        if params.accepted_form != self.form_descriptor {
            return Err(
                SignatureDeclarationError::SignatureVerificationFormMismatch {
                    expected_form: params.accepted_form,
                    actual_form: self.form_descriptor,
                },
            );
        }
        let cursor_after_ver = read_version_v1(&self.encoding)?;
        let scheme_field = read_u16_be(&self.encoding, cursor_after_ver)?;
        let scheme_id = SignatureSchemeId::try_from_wire_code(scheme_field.value)
            .map_err(SignatureDeclarationError::KeyCommitment)?;
        let role_field = read_u8(&self.encoding, scheme_field.next_cursor)?;
        let layer_role = SignatureLayerRole::try_from_wire_code(role_field.value)?;
        let policy_field = read_u8(&self.encoding, role_field.next_cursor)?;
        let context_policy = SignatureContextPolicy::try_from_wire_code(policy_field.value)?;
        let commitment_field = read_fixed_64(&self.encoding, policy_field.next_cursor)?;
        let replay_field = read_replay_binding(&self.encoding, commitment_field.next_cursor)?;
        ensure_no_trailing_bytes(&self.encoding, replay_field.next_cursor)?;

        let view = SignatureVerificationView {
            scheme_id,
            layer_role,
            context_policy,
            verified_key_commitment: commitment_field.bytes,
            replay_binding: replay_field.binding,
        };
        let reencoded = encode_signature_verification_view(self.form_descriptor, view)?;
        if reencoded != self.encoding {
            return Err(SignatureDeclarationError::NonCanonicalProductEncoding);
        }
        Ok(view)
    }

    /// Computes a domain-separated `64`-byte `NIST SP 800-185` `KMAC256` digest using per-product tag `6_u8`.
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> SignatureProductKeyedDigestReturn {
        compute_single_block_product_digest(
            PRODUCT_TAG_VERIFICATION_RECEIPT,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
