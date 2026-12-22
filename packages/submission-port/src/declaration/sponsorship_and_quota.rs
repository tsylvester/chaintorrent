//! Form encoder (`try_new`), receipt decoder (`decode_receipt`), unsigned sponsorship preimage framing, and `KMAC256` fingerprinting for [`SponsorshipEnvelope`] (`LC07`, `RO-01`, `X33`).

use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ProductKeyedDigestParams};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, IntentNonce,
    IntentNonceConstructorParams, signature_byte_bounds_for_scheme,
};
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use super::codec::{
    BinaryCursor, PRODUCT_TAG_SPONSORSHIP_ENVELOPE, compute_product_keyed_digest, read_principal,
    write_principal,
};
use super::interface::{
    BASE_UNSIGNED_SPONSORSHIP_ENVELOPE_FRAME_BYTES, MAX_BASE_SPONSORSHIP_ENVELOPE_ENCODED_BYTES,
    MAX_SPONSOR_UNITS, MIN_BASE_SPONSORSHIP_ENVELOPE_ENCODED_BYTES, MIN_SPONSOR_UNITS,
    PQ_SPONSORSHIP_ENVELOPE_ENCODED_BYTES, PQ_UNSIGNED_SPONSORSHIP_ENVELOPE_FRAME_BYTES,
    SPONSORSHIP_ENVELOPE_DOMAIN_TAG, SponsorshipEnvelope, SponsorshipEnvelopeConstructorParams,
    SponsorshipEnvelopeDecodeReceiptReturn, SponsorshipEnvelopeFormDescriptor,
    SponsorshipEnvelopeReceiptParams, SponsorshipEnvelopeTryNewReturn, SponsorshipEnvelopeView,
    SubmissionDeclarationError, SubmissionEncodingVersion, SubmissionKeyedDigestReturn,
    UnsignedSponsorshipFrameReturn,
};

fn validate_sponsorship_unsigned_fields(
    form_descriptor: SponsorshipEnvelopeFormDescriptor,
    view: &SponsorshipEnvelopeView,
) -> Result<(), SubmissionDeclarationError> {
    let expected_namespace = form_descriptor.caip2_namespace();
    let actual_namespace = view.chain_id.namespace();
    if actual_namespace != expected_namespace {
        return Err(SubmissionDeclarationError::SponsorshipNamespaceMismatch {
            expected_namespace,
            actual_namespace,
        });
    }
    let expected_form = form_descriptor.principal_form();
    let sponsor_form = view.sponsor_principal.form_descriptor();
    if sponsor_form != expected_form {
        return Err(SubmissionDeclarationError::PrincipalFormNamespaceMismatch {
            expected_form,
            actual_form: sponsor_form,
        });
    }
    let beneficiary_form = view.beneficiary_principal.form_descriptor();
    if beneficiary_form != expected_form {
        return Err(SubmissionDeclarationError::PrincipalFormNamespaceMismatch {
            expected_form,
            actual_form: beneficiary_form,
        });
    }
    if view.sponsor_principal == view.beneficiary_principal {
        return Err(SubmissionDeclarationError::SponsorMatchesBeneficiary);
    }
    let actual_mode = view.intent_nonce.replay_mode();
    if actual_mode != ReplayKeyingModeIdentifier::IntentCounter {
        return Err(SubmissionDeclarationError::InvalidReplayKeyingMode { actual_mode });
    }
    if view.unsigned_intent_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(SubmissionDeclarationError::ZeroUnsignedIntentCommitment);
    }
    if !(MIN_SPONSOR_UNITS..=MAX_SPONSOR_UNITS).contains(&view.max_sponsor_units) {
        return Err(SubmissionDeclarationError::SponsorUnitsOutOfBounds {
            actual_units: view.max_sponsor_units,
            min_units: MIN_SPONSOR_UNITS,
            max_units: MAX_SPONSOR_UNITS,
        });
    }
    if view.valid_until_unix_seconds == 0 {
        return Err(SubmissionDeclarationError::ZeroExpiryTimestamp);
    }
    Ok(())
}

impl SponsorshipEnvelopeView {
    /// Frames `SPONSORSHIP_ENVELOPE_DOMAIN_TAG` plus unsigned fields while excluding signer scheme, key commitment, and signature (`X33`).
    pub fn encode_unsigned_envelope_frame(
        &self,
        form_descriptor: SponsorshipEnvelopeFormDescriptor,
    ) -> UnsignedSponsorshipFrameReturn {
        validate_sponsorship_unsigned_fields(form_descriptor, self)?;
        let expected_len = match form_descriptor {
            SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster => {
                BASE_UNSIGNED_SPONSORSHIP_ENVELOPE_FRAME_BYTES
            }
            SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87 => {
                PQ_UNSIGNED_SPONSORSHIP_ENVELOPE_FRAME_BYTES
            }
        };
        let expected_form = form_descriptor.principal_form();
        let mut out = Vec::with_capacity(expected_len);
        out.extend_from_slice(SPONSORSHIP_ENVELOPE_DOMAIN_TAG);
        out.push(form_descriptor.wire_code());
        out.push(self.chain_id.namespace().wire_code());
        out.extend_from_slice(&self.chain_id.chain_id().to_be_bytes());
        write_principal(&mut out, &self.sponsor_principal, expected_form)?;
        write_principal(&mut out, &self.beneficiary_principal, expected_form)?;
        out.extend_from_slice(&self.intent_nonce.counter().to_be_bytes());
        out.extend_from_slice(&self.unsigned_intent_digest);
        out.extend_from_slice(&self.max_sponsor_units.to_be_bytes());
        out.extend_from_slice(&self.valid_until_unix_seconds.to_be_bytes());
        if out.len() != expected_len {
            return Err(SubmissionDeclarationError::NonCanonicalReencoding);
        }
        Ok(out)
    }
}

impl SponsorshipEnvelope {
    /// Validates and canonically encodes a [`SponsorshipEnvelopeView`] into a [`SponsorshipEnvelope`].
    pub fn try_new(
        params: SponsorshipEnvelopeConstructorParams,
    ) -> SponsorshipEnvelopeTryNewReturn {
        let form = params.form_descriptor;
        let view = &params.view;
        validate_sponsorship_unsigned_fields(form, view)?;
        if !form.admits_sponsor_scheme(view.sponsor_scheme) {
            return Err(SubmissionDeclarationError::SponsorSchemeDisallowed {
                form_descriptor: form,
                scheme_id: view.sponsor_scheme,
            });
        }
        if view.sponsor_key_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(SubmissionDeclarationError::ZeroSponsorKeyCommitment);
        }
        let bounds = signature_byte_bounds_for_scheme(view.sponsor_scheme);
        let sig_len = view.sponsor_signature.len();
        if !(bounds.min_bytes..=bounds.max_bytes).contains(&sig_len) {
            return Err(
                SubmissionDeclarationError::SponsorSignatureLengthOutOfBounds {
                    scheme_id: view.sponsor_scheme,
                    min_bytes: bounds.min_bytes,
                    max_bytes: bounds.max_bytes,
                    actual_bytes: sig_len,
                },
            );
        }
        if view.sponsor_signature.iter().all(|b| *b == 0) {
            return Err(SubmissionDeclarationError::ZeroSponsorSignatureBytes {
                scheme_id: view.sponsor_scheme,
            });
        }
        let sig_len_u32 = u32::try_from(sig_len)
            .map_err(|_| SubmissionDeclarationError::NonCanonicalReencoding)?;
        let expected_form = form.principal_form();
        let fixed_overhead = match form {
            SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster => 211_usize,
            SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87 => 299_usize,
        };
        let capacity = fixed_overhead
            .checked_add(sig_len)
            .ok_or(SubmissionDeclarationError::NonCanonicalReencoding)?;
        let mut out = Vec::with_capacity(capacity);
        out.push(SubmissionEncodingVersion::V1.wire_code());
        out.push(form.wire_code());
        out.push(view.chain_id.namespace().wire_code());
        out.extend_from_slice(&view.chain_id.chain_id().to_be_bytes());
        write_principal(&mut out, &view.sponsor_principal, expected_form)?;
        write_principal(&mut out, &view.beneficiary_principal, expected_form)?;
        out.extend_from_slice(&view.intent_nonce.counter().to_be_bytes());
        out.extend_from_slice(&view.unsigned_intent_digest);
        out.extend_from_slice(&view.max_sponsor_units.to_be_bytes());
        out.extend_from_slice(&view.valid_until_unix_seconds.to_be_bytes());
        out.extend_from_slice(&view.sponsor_scheme.wire_code().to_be_bytes());
        out.extend_from_slice(&view.sponsor_key_commitment);
        out.extend_from_slice(&sig_len_u32.to_be_bytes());
        out.extend_from_slice(&view.sponsor_signature);
        let valid_len = match form {
            SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster => {
                (MIN_BASE_SPONSORSHIP_ENVELOPE_ENCODED_BYTES
                    ..=MAX_BASE_SPONSORSHIP_ENVELOPE_ENCODED_BYTES)
                    .contains(&out.len())
            }
            SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87 => {
                out.len() == PQ_SPONSORSHIP_ENVELOPE_ENCODED_BYTES
            }
        };
        if !valid_len || out.len() != capacity {
            return Err(SubmissionDeclarationError::NonCanonicalReencoding);
        }
        Ok(Self {
            form_descriptor: form,
            encoding: out,
        })
    }

    /// Returns the closed [`SponsorshipEnvelopeFormDescriptor`] governing this envelope.
    #[must_use]
    pub const fn form_descriptor(&self) -> SponsorshipEnvelopeFormDescriptor {
        self.form_descriptor
    }

    /// Verifies form conformance, canonical wire framing, domain invariants, and re-encoding equality.
    pub fn decode_receipt(
        &self,
        params: SponsorshipEnvelopeReceiptParams,
    ) -> SponsorshipEnvelopeDecodeReceiptReturn {
        if params.accepted_form != self.form_descriptor {
            return Err(SubmissionDeclarationError::SponsorshipFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let mut cursor = BinaryCursor::new(&self.encoding)?;
        let _version = cursor.read_version()?;
        let wire_form = SponsorshipEnvelopeFormDescriptor::try_from_wire_code(cursor.read_u8()?)?;
        if wire_form != params.accepted_form {
            return Err(SubmissionDeclarationError::SponsorshipFormMismatch {
                expected_form: params.accepted_form,
                actual_form: wire_form,
            });
        }
        let namespace = Caip2ChainNamespace::try_from_wire_code(cursor.read_u8()?)
            .map_err(SubmissionDeclarationError::IntentAndVoucherForms)?;
        if namespace != wire_form.caip2_namespace() {
            return Err(SubmissionDeclarationError::SponsorshipNamespaceMismatch {
                expected_namespace: wire_form.caip2_namespace(),
                actual_namespace: namespace,
            });
        }
        let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
            namespace,
            chain_id: cursor.read_u64_be()?,
        })
        .map_err(SubmissionDeclarationError::IntentAndVoucherForms)?;
        let expected_principal_form = wire_form.principal_form();
        let sponsor_principal = read_principal(&mut cursor, expected_principal_form)?;
        let beneficiary_principal = read_principal(&mut cursor, expected_principal_form)?;
        let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
            replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
            counter: cursor.read_u64_be()?,
        })
        .map_err(SubmissionDeclarationError::IntentAndVoucherForms)?;
        let unsigned_intent_digest = cursor.read_bytes64()?;
        let max_sponsor_units = cursor.read_u64_be()?;
        let valid_until_unix_seconds = cursor.read_u64_be()?;
        let sponsor_scheme = SignatureSchemeId::try_from_wire_code(cursor.read_u16_be()?)
            .map_err(SubmissionDeclarationError::KeyCommitment)?;
        let sponsor_key_commitment = cursor.read_bytes64()?;
        let sig_len_u32 = cursor.read_u32_be()?;
        let sig_len = usize::try_from(sig_len_u32)
            .map_err(|_| SubmissionDeclarationError::NonCanonicalReencoding)?;
        let sponsor_signature = cursor.read_slice(sig_len)?.to_vec();
        cursor.ensure_eof()?;

        let view = SponsorshipEnvelopeView {
            chain_id,
            sponsor_principal,
            beneficiary_principal,
            intent_nonce,
            unsigned_intent_digest,
            max_sponsor_units,
            valid_until_unix_seconds,
            sponsor_scheme,
            sponsor_key_commitment,
            sponsor_signature,
        };
        let reencoded = Self::try_new(SponsorshipEnvelopeConstructorParams {
            form_descriptor: wire_form,
            view: view.clone(),
        })?;
        if reencoded.encoding != self.encoding {
            return Err(SubmissionDeclarationError::NonCanonicalReencoding);
        }
        Ok(view)
    }

    /// Computes a domain-separated `64`-byte `KMAC256` digest over this sponsorship envelope (`PRODUCT_TAG_SPONSORSHIP_ENVELOPE = 1`).
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> SubmissionKeyedDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_SPONSORSHIP_ENVELOPE,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
