//! Form encoder, receipt decoder, descriptor accessor, and keyed-digest implementation for [`PublisherAuthorityBindingProduct`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ProductKeyedDigestParams};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use super::codec::{
    PRODUCT_TAG_PUBLISHER_AUTHORITY_BINDING, compute_product_keyed_digest, ensure_exact_eof,
    read_fixed_64, read_u8, read_version_and_check_ceiling,
};
use super::codec_upstream::{
    decode_did_anchor_le, decode_handshake_le, decode_pq_commitment_le, decode_principal_le,
    encode_did_anchor_le, encode_handshake_le, encode_pq_commitment_le, encode_principal_le,
};
use super::interface::{
    IdentityCapabilityLayer, IdentityEncodingVersion, InternalUnitReturn,
    MAX_PUBLISHER_AUTHORITY_BINDING_ENCODED_BYTES, PublisherAuthorityBindingFormDescriptor,
};
use super::interface_error::IdentityDeclarationError;
use super::interface_products::{
    IdentityDeclarationKeyedDigestReturn, PublisherAuthorityBindingConstructorParams,
    PublisherAuthorityBindingDecodeReceiptReturn, PublisherAuthorityBindingProduct,
    PublisherAuthorityBindingReceiptParams, PublisherAuthorityBindingTryNewReturn,
    PublisherAuthorityBindingView,
};

fn validate_publisher_binding_view(
    form_descriptor: PublisherAuthorityBindingFormDescriptor,
    view: &PublisherAuthorityBindingView,
) -> InternalUnitReturn {
    if view.authority_posture != DeploymentAuthorityPosture::ExplicitPublisher {
        return Err(IdentityDeclarationError::AuthorityPostureMismatch {
            expected_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            actual_posture: view.authority_posture,
        });
    }
    let expected_chain = form_descriptor.chain_forms();
    if view.chain_forms != expected_chain {
        return Err(IdentityDeclarationError::ChainFormsMismatch {
            expected_chain,
            actual_chain: view.chain_forms,
        });
    }
    let expected_principal_form = form_descriptor.principal_form();
    let actual_principal_form = view.principal_id.form_descriptor();
    if actual_principal_form != expected_principal_form {
        return Err(IdentityDeclarationError::PrincipalFormMismatch {
            expected_form: expected_principal_form,
            actual_form: actual_principal_form,
        });
    }
    let handshake_form = view.handshake_key_commitment.form_descriptor();
    match handshake_form {
        HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner => {
            return Err(IdentityDeclarationError::DisallowedHandshakeFormForChain {
                chain_forms: view.chain_forms,
                handshake_form,
            });
        }
        HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake
            if form_descriptor.requires_post_quantum_or_hybrid_handshake() =>
        {
            return Err(IdentityDeclarationError::DisallowedHandshakeFormForChain {
                chain_forms: view.chain_forms,
                handshake_form,
            });
        }
        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
        | HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake => {}
    }
    let env_algebra = view.envelope_public_key_form.envelope_algebra();
    if !env_algebra.is_recipient_delivery_algebra() {
        return Err(
            IdentityDeclarationError::EnvelopeAlgebraNotRecipientDelivery {
                actual_algebra: env_algebra,
            },
        );
    }
    let pop_algebra = view.pop_statement_form.envelope_algebra();
    if env_algebra != pop_algebra {
        return Err(IdentityDeclarationError::EnvelopeAndPopAlgebraMismatch {
            envelope_algebra: env_algebra,
            pop_algebra,
        });
    }
    if view.envelope_public_key_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(IdentityDeclarationError::ZeroEnvelopePublicKeyDigest);
    }
    if view.capability_layers.is_empty() {
        return Err(IdentityDeclarationError::EmptyCapabilityLayerSet);
    }
    Ok(())
}

impl PublisherAuthorityBindingProduct {
    /// Form encoder validating all publisher-authority invariants and serializing a deterministic `V1` LE binary frame.
    pub fn try_new(
        params: PublisherAuthorityBindingConstructorParams,
    ) -> PublisherAuthorityBindingTryNewReturn {
        let form_descriptor = params.form_descriptor;
        let view = params.view;
        validate_publisher_binding_view(form_descriptor, &view)?;

        let mut encoding = vec![
            IdentityEncodingVersion::V1.wire_code(),
            form_descriptor.wire_code(),
            view.authority_posture.wire_code(),
            view.chain_forms.wire_code(),
        ];
        encode_principal_le(&mut encoding, &view.principal_id)?;
        encode_handshake_le(&mut encoding, &view.handshake_key_commitment)?;
        encode_pq_commitment_le(&mut encoding, &view.pq_key_commitment)?;
        let _ = encode_did_anchor_le(&mut encoding, &view.did_document_anchor)?;
        encoding.push(view.envelope_public_key_form.wire_code());
        encoding.push(view.pop_statement_form.wire_code());
        encoding.extend_from_slice(&view.envelope_public_key_digest);
        let layer_count = u8::try_from(view.capability_layers.len()).map_err(|_| {
            IdentityDeclarationError::EncodingLengthOverflow {
                left_bytes: view.capability_layers.len(),
                right_bytes: 0,
            }
        })?;
        encoding.push(layer_count);
        for &layer in &view.capability_layers {
            encoding.push(layer.wire_code());
        }
        encoding.push(view.replay_keying_mode.wire_code());

        if encoding.len() > MAX_PUBLISHER_AUTHORITY_BINDING_ENCODED_BYTES {
            return Err(IdentityDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: encoding.len(),
                max_bytes: MAX_PUBLISHER_AUTHORITY_BINDING_ENCODED_BYTES,
            });
        }
        Ok(Self {
            form_descriptor,
            encoding,
        })
    }

    /// Reads the product's closed [`PublisherAuthorityBindingFormDescriptor`] without decoding payload bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> PublisherAuthorityBindingFormDescriptor {
        self.form_descriptor
    }

    /// Receipt decoder verifying form descriptor, version, byte ceiling, framing, upstream products, and all invariants fail-closed.
    pub fn decode_receipt(
        &self,
        params: PublisherAuthorityBindingReceiptParams,
    ) -> PublisherAuthorityBindingDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(
                IdentityDeclarationError::PublisherAuthorityBindingFormMismatch {
                    expected_form: params.accepted_form,
                    actual_form: self.form_descriptor,
                },
            );
        }
        let cursor = read_version_and_check_ceiling(
            &self.encoding,
            MAX_PUBLISHER_AUTHORITY_BINDING_ENCODED_BYTES,
        )?;
        let form_f = read_u8(&self.encoding, cursor)?;
        let encoded_form =
            PublisherAuthorityBindingFormDescriptor::try_from_wire_code(form_f.value)?;
        if encoded_form != self.form_descriptor {
            return Err(
                IdentityDeclarationError::PublisherAuthorityBindingFormMismatch {
                    expected_form: self.form_descriptor,
                    actual_form: encoded_form,
                },
            );
        }
        let posture_f = read_u8(&self.encoding, form_f.next_cursor)?;
        let authority_posture = DeploymentAuthorityPosture::try_from_wire_code(posture_f.value)
            .map_err(IdentityDeclarationError::CompatibilitySuite)?;
        let chain_f = read_u8(&self.encoding, posture_f.next_cursor)?;
        let chain_forms = SuiteChainFormsIdentifier::try_from_wire_code(chain_f.value)
            .map_err(IdentityDeclarationError::CompatibilitySuite)?;
        let principal_f = decode_principal_le(&self.encoding, chain_f.next_cursor)?;
        let handshake_f = decode_handshake_le(&self.encoding, principal_f.next_cursor)?;
        let pq_f = decode_pq_commitment_le(&self.encoding, handshake_f.next_cursor)?;
        let did_f = decode_did_anchor_le(&self.encoding, pq_f.next_cursor)?;
        let env_pk_f = read_u8(&self.encoding, did_f.next_cursor)?;
        let envelope_public_key_form =
            EnvelopePublicKeyFormDescriptor::try_from_wire_code(env_pk_f.value)
                .map_err(IdentityDeclarationError::EnvelopeForms)?;
        let pop_f = read_u8(&self.encoding, env_pk_f.next_cursor)?;
        let pop_statement_form = PopStatementFormDescriptor::try_from_wire_code(pop_f.value)
            .map_err(IdentityDeclarationError::EnvelopeForms)?;
        let digest_f = read_fixed_64(&self.encoding, pop_f.next_cursor)?;
        let count_f = read_u8(&self.encoding, digest_f.next_cursor)?;
        if count_f.value == 0_u8 {
            return Err(IdentityDeclarationError::EmptyCapabilityLayerSet);
        }
        let mut cursor = count_f.next_cursor;
        let mut capability_layers = BTreeSet::new();
        let mut previous_layer: Option<IdentityCapabilityLayer> = None;
        for _ in 0..usize::from(count_f.value) {
            let layer_f = read_u8(&self.encoding, cursor)?;
            let layer = IdentityCapabilityLayer::try_from_wire_code(layer_f.value)?;
            if let Some(prev) = previous_layer
                && layer <= prev
            {
                return Err(IdentityDeclarationError::DuplicateOrUnsortedCapabilityLayers);
            }
            previous_layer = Some(layer);
            capability_layers.insert(layer);
            cursor = layer_f.next_cursor;
        }
        let replay_f = read_u8(&self.encoding, cursor)?;
        let replay_keying_mode = ReplayKeyingModeIdentifier::try_from_wire_code(replay_f.value)
            .map_err(IdentityDeclarationError::KeyCommitment)?;
        ensure_exact_eof(&self.encoding, replay_f.next_cursor)?;

        let view = PublisherAuthorityBindingView {
            authority_posture,
            chain_forms,
            principal_id: principal_f.value,
            handshake_key_commitment: handshake_f.value,
            pq_key_commitment: pq_f.value,
            did_document_anchor: did_f.anchor,
            envelope_public_key_form,
            pop_statement_form,
            envelope_public_key_digest: digest_f.bytes,
            capability_layers,
            replay_keying_mode,
        };
        validate_publisher_binding_view(self.form_descriptor, &view)?;
        Ok(view)
    }

    /// Computes a domain-separated `NIST SP 800-185` `KMAC256` fingerprint over this product without exposing raw secrets or private encodings.
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> IdentityDeclarationKeyedDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_PUBLISHER_AUTHORITY_BINDING,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
