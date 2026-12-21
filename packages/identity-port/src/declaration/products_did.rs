//! Form encoder, receipt decoder, descriptor accessor, and keyed-digest implementation for [`DidAnchorRecordProduct`].

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ProductKeyedDigestParams};
use protocol_products::envelope_and_pop_forms::EnvelopePublicKeyFormDescriptor;

use super::codec::{
    PRODUCT_TAG_DID_ANCHOR_RECORD, compute_product_keyed_digest, ensure_exact_eof, read_fixed_64,
    read_u8, read_version_and_check_ceiling,
};
use super::codec_upstream::{
    decode_did_anchor_le, decode_pq_commitment_le, decode_principal_le, encode_did_anchor_le,
    encode_pq_commitment_le, encode_principal_le,
};
use super::interface::{
    DidAnchorRecordFormDescriptor, IdentityEncodingVersion, InternalUnitReturn,
    MAX_DID_ANCHOR_RECORD_ENCODED_BYTES,
};
use super::interface_error::IdentityDeclarationError;
use super::interface_products::{
    DidAnchorRecordConstructorParams, DidAnchorRecordDecodeReceiptReturn, DidAnchorRecordProduct,
    DidAnchorRecordReceiptParams, DidAnchorRecordTryNewReturn, DidAnchorRecordView,
    IdentityDeclarationKeyedDigestReturn,
};

fn validate_did_anchor_record_view(
    form_descriptor: DidAnchorRecordFormDescriptor,
    view: &DidAnchorRecordView,
) -> InternalUnitReturn {
    let expected_chain = form_descriptor.chain_forms();
    if view.chain_forms != expected_chain {
        return Err(IdentityDeclarationError::ChainFormsMismatch {
            expected_chain,
            actual_chain: view.chain_forms,
        });
    }
    let expected_principal = form_descriptor.principal_form();
    let actual_principal = view.principal_id.form_descriptor();
    if actual_principal != expected_principal {
        return Err(IdentityDeclarationError::PrincipalFormMismatch {
            expected_form: expected_principal,
            actual_form: actual_principal,
        });
    }
    let expected_did_form = form_descriptor.did_document_anchor_form();
    let actual_did_form = view.did_document_anchor.form_descriptor();
    if actual_did_form != expected_did_form {
        return Err(IdentityDeclarationError::DidDocumentAnchorFormMismatch {
            expected_form: expected_did_form,
            actual_form: actual_did_form,
        });
    }
    if view.on_chain_jcs_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(IdentityDeclarationError::ZeroOnChainJcsDigest);
    }
    let env_algebra = view.envelope_public_key_form.envelope_algebra();
    if !env_algebra.is_recipient_delivery_algebra() {
        return Err(
            IdentityDeclarationError::EnvelopeAlgebraNotRecipientDelivery {
                actual_algebra: env_algebra,
            },
        );
    }
    Ok(())
}

impl DidAnchorRecordProduct {
    /// Form encoder validating chain/principal/DID/digest/envelope invariants and serializing a deterministic `V1` LE binary frame.
    pub fn try_new(params: DidAnchorRecordConstructorParams) -> DidAnchorRecordTryNewReturn {
        let form_descriptor = params.form_descriptor;
        let view = params.view;
        validate_did_anchor_record_view(form_descriptor, &view)?;

        let mut encoding = vec![
            IdentityEncodingVersion::V1.wire_code(),
            form_descriptor.wire_code(),
            view.chain_forms.wire_code(),
        ];
        encode_principal_le(&mut encoding, &view.principal_id)?;
        let decoded_jcs_digest = encode_did_anchor_le(&mut encoding, &view.did_document_anchor)?;
        if decoded_jcs_digest != view.on_chain_jcs_digest {
            return Err(IdentityDeclarationError::DidAnchorDigestMismatch);
        }
        encoding.extend_from_slice(&view.on_chain_jcs_digest);
        encode_pq_commitment_le(&mut encoding, &view.pq_anchor_commitment)?;
        encoding.push(view.envelope_public_key_form.wire_code());

        if encoding.len() > MAX_DID_ANCHOR_RECORD_ENCODED_BYTES {
            return Err(IdentityDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: encoding.len(),
                max_bytes: MAX_DID_ANCHOR_RECORD_ENCODED_BYTES,
            });
        }
        Ok(Self {
            form_descriptor,
            encoding,
        })
    }

    /// Reads the product's closed [`DidAnchorRecordFormDescriptor`] without decoding payload bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> DidAnchorRecordFormDescriptor {
        self.form_descriptor
    }

    /// Receipt decoder verifying form descriptor, version, byte ceiling, framing, upstream products, and exact `on_chain_jcs_digest` binding fail-closed.
    pub fn decode_receipt(
        &self,
        params: DidAnchorRecordReceiptParams,
    ) -> DidAnchorRecordDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(IdentityDeclarationError::DidAnchorRecordFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let cursor =
            read_version_and_check_ceiling(&self.encoding, MAX_DID_ANCHOR_RECORD_ENCODED_BYTES)?;
        let form_f = read_u8(&self.encoding, cursor)?;
        let encoded_form = DidAnchorRecordFormDescriptor::try_from_wire_code(form_f.value)?;
        if encoded_form != self.form_descriptor {
            return Err(IdentityDeclarationError::DidAnchorRecordFormMismatch {
                expected_form: self.form_descriptor,
                actual_form: encoded_form,
            });
        }
        let chain_f = read_u8(&self.encoding, form_f.next_cursor)?;
        let chain_forms = SuiteChainFormsIdentifier::try_from_wire_code(chain_f.value)
            .map_err(IdentityDeclarationError::CompatibilitySuite)?;
        let principal_f = decode_principal_le(&self.encoding, chain_f.next_cursor)?;
        let did_f = decode_did_anchor_le(&self.encoding, principal_f.next_cursor)?;
        let digest_f = read_fixed_64(&self.encoding, did_f.next_cursor)?;
        let pq_f = decode_pq_commitment_le(&self.encoding, digest_f.next_cursor)?;
        let env_f = read_u8(&self.encoding, pq_f.next_cursor)?;
        let envelope_public_key_form =
            EnvelopePublicKeyFormDescriptor::try_from_wire_code(env_f.value)
                .map_err(IdentityDeclarationError::EnvelopeForms)?;
        ensure_exact_eof(&self.encoding, env_f.next_cursor)?;

        let view = DidAnchorRecordView {
            chain_forms,
            principal_id: principal_f.value,
            did_document_anchor: did_f.anchor,
            on_chain_jcs_digest: digest_f.bytes,
            pq_anchor_commitment: pq_f.value,
            envelope_public_key_form,
        };
        validate_did_anchor_record_view(self.form_descriptor, &view)?;
        if did_f.jcs_anchor_digest != view.on_chain_jcs_digest {
            return Err(IdentityDeclarationError::DidAnchorDigestMismatch);
        }
        Ok(view)
    }

    /// Computes a domain-separated `NIST SP 800-185` `KMAC256` fingerprint over this product without exposing raw secrets or private encodings.
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> IdentityDeclarationKeyedDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_DID_ANCHOR_RECORD,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
