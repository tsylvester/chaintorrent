//! [`super::AtRestAssociatedDataContext`] form encoder (`try_new`), form-descriptor reader, receipt-decoder conformance check (`decode_receipt`), `AAD` transcript framer (`encode_aad_transcript`), and `KMAC256` fingerprinter (`keyed_digest`).

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, InputFingerprintConstructorParams, MAX_SETTLED_OUTPUT_SLOTS,
    OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ProductKeyedDigestParams};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::key_commitment::{PqKeyCommitmentView, SignatureSchemeId};

use super::interface::{
    AT_REST_AAD_DOMAIN_TAG, AtRestAadTranscriptReturn, AtRestAssociatedDataContext,
    AtRestCipherDeclarationError, AtRestCipherEncodingVersion, AtRestContextConstructorParams,
    AtRestContextDecodeReceiptReturn, AtRestContextFormDescriptor, AtRestContextReceiptParams,
    AtRestContextTryNewReturn, AtRestContextView, AtRestCustodyPurpose, AtRestKeyedDigestReturn,
    DeviceCustodyRole, HolderKeyringContextView, InFlightLeaseContextView,
    PairwiseReaderSyncContextView, SettledOutcomeSlotContextView,
};
use super::products_ciphertext_and_erasure::compute_product_keyed_digest;
use super::products_context::{
    ByteCursor, push_handshake_commitment, push_idempotency_key_and_fence, push_pq_commitment,
    push_principal_bytes, read_fencing_token, read_handshake_commitment, read_idempotency_key,
    read_pq_commitment, read_principal,
};

const PRODUCT_TAG_CONTEXT: u8 = 1_u8;

fn view_purpose(view: &AtRestContextView) -> AtRestCustodyPurpose {
    match view {
        AtRestContextView::HolderKeyring(_) => AtRestCustodyPurpose::HolderKeyring,
        AtRestContextView::InFlightLease(_) => AtRestCustodyPurpose::InFlightLease,
        AtRestContextView::SettledOutcomeSlot(_) => AtRestCustodyPurpose::SettledOutcomeSlot,
        AtRestContextView::PairwiseReaderSync(_) => AtRestCustodyPurpose::PairwiseReaderSync,
    }
}

fn pq_conflicts_with_reader_commitment(
    pq_view: &PqKeyCommitmentView,
    reader_commitment: &[u8; BYTES64_IDENTIFIER_BYTES],
) -> bool {
    match pq_view {
        PqKeyCommitmentView::InitialAnchor(init) => init.commitment == *reader_commitment,
        PqKeyCommitmentView::RotationGuarded(rot) => {
            rot.new_commitment == *reader_commitment
                || rot.previous_commitment == *reader_commitment
        }
    }
}

impl AtRestAssociatedDataContext {
    /// Validates all embedded upstream receipts and domain invariants and encodes a `V1` deterministic big-endian context frame.
    pub fn try_new(params: AtRestContextConstructorParams) -> AtRestContextTryNewReturn {
        if view_purpose(&params.view) != params.form_descriptor.purpose() {
            return Err(AtRestCipherDeclarationError::ContextFormMismatch {
                expected_form: params.form_descriptor,
                actual_form: params.view.form_descriptor(),
            });
        }
        let bounds = params.form_descriptor.encoded_byte_bounds();
        let mut encoding = Vec::with_capacity(bounds.min_bytes);
        encoding.push(AtRestCipherEncodingVersion::V1.wire_code());
        encoding.push(params.form_descriptor.wire_code());

        match &params.view {
            AtRestContextView::HolderKeyring(v) => {
                push_principal_bytes(
                    &mut encoding,
                    &v.holder_principal,
                    params.form_descriptor.principal_form(),
                )?;
                let _ = push_pq_commitment(&mut encoding, &v.pq_anchor_commitment)?;
                let signer_view =
                    push_handshake_commitment(&mut encoding, &v.device_signer_commitment)?;
                if Some(v.device_role) != params.form_descriptor.device_role() {
                    return Err(AtRestCipherDeclarationError::DeviceRoleMismatch {
                        expected_role: params.form_descriptor.device_role(),
                        actual_role: Some(v.device_role),
                    });
                }
                if v.device_role == DeviceCustodyRole::Reader
                    && signer_view.scheme_id != SignatureSchemeId::MlDsa87
                {
                    return Err(AtRestCipherDeclarationError::NonMlDsa87ReaderDeviceSigner {
                        actual_scheme: signer_view.scheme_id,
                    });
                }
                if v.wrapping_key_slot_id == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(AtRestCipherDeclarationError::ZeroWrappingKeySlotId);
                }
                if v.keyring_blob_version == 0 {
                    return Err(AtRestCipherDeclarationError::ZeroKeyringBlobVersion);
                }
                // Rewrite cleanly in exact declared field order:
                encoding.truncate(2);
                push_principal_bytes(
                    &mut encoding,
                    &v.holder_principal,
                    params.form_descriptor.principal_form(),
                )?;
                encoding.push(v.device_role.wire_code());
                let _ = push_pq_commitment(&mut encoding, &v.pq_anchor_commitment)?;
                let _ = push_handshake_commitment(&mut encoding, &v.device_signer_commitment)?;
                encoding.extend_from_slice(&v.wrapping_key_slot_id);
                encoding.extend_from_slice(&v.keyring_blob_version.to_be_bytes());
            }
            AtRestContextView::InFlightLease(v) => {
                push_principal_bytes(
                    &mut encoding,
                    &v.holder_principal,
                    params.form_descriptor.principal_form(),
                )?;
                push_idempotency_key_and_fence(&mut encoding, &v.idempotency_key, v.fencing_token)?;
                let _ = InputFingerprint::try_new(InputFingerprintConstructorParams {
                    digest: v.input_fingerprint.keyed_digest(),
                })
                .map_err(AtRestCipherDeclarationError::IdempotencyPrimitive)?;
                encoding.extend_from_slice(v.input_fingerprint.as_bytes());
                encoding.extend_from_slice(&v.custody_slot_index.to_be_bytes());
            }
            AtRestContextView::SettledOutcomeSlot(v) => {
                push_principal_bytes(
                    &mut encoding,
                    &v.holder_principal,
                    params.form_descriptor.principal_form(),
                )?;
                if !v.custody_mode.is_encrypted_at_rest() {
                    return Err(
                        AtRestCipherDeclarationError::NonEncryptedOutcomeCustodyMode {
                            custody_mode: v.custody_mode,
                        },
                    );
                }
                if Some(v.custody_mode) != params.form_descriptor.outcome_custody_mode() {
                    return Err(AtRestCipherDeclarationError::ContextFormMismatch {
                        expected_form: params.form_descriptor,
                        actual_form: params.view.form_descriptor(),
                    });
                }
                if usize::from(v.slot_index) >= MAX_SETTLED_OUTPUT_SLOTS {
                    return Err(AtRestCipherDeclarationError::OutcomeSlotIndexOutOfBounds {
                        slot_index: v.slot_index,
                        max_slots: MAX_SETTLED_OUTPUT_SLOTS,
                    });
                }
                push_idempotency_key_and_fence(&mut encoding, &v.idempotency_key, v.fencing_token)?;
                encoding.push(v.record_version.tag());
                encoding.push(v.custody_mode.tag());
                encoding.extend_from_slice(&v.slot_index.to_be_bytes());
            }
            AtRestContextView::PairwiseReaderSync(v) => {
                encoding.push(v.pairwise_algebra.wire_code());
                push_principal_bytes(
                    &mut encoding,
                    &v.holder_principal,
                    params.form_descriptor.principal_form(),
                )?;
                let pq_view = push_pq_commitment(&mut encoding, &v.root_pq_commitment)?;
                let reader_view =
                    push_handshake_commitment(&mut encoding, &v.reader_device_commitment)?;
                if !v.pairwise_algebra.is_pairwise_device_pairing_algebra() {
                    return Err(AtRestCipherDeclarationError::NonPairwiseEnvelopeAlgebra {
                        algebra: v.pairwise_algebra,
                    });
                }
                if Some(v.pairwise_algebra) != params.form_descriptor.pairwise_algebra() {
                    return Err(AtRestCipherDeclarationError::ContextFormMismatch {
                        expected_form: params.form_descriptor,
                        actual_form: params.view.form_descriptor(),
                    });
                }
                if v.target_role != DeviceCustodyRole::Reader {
                    return Err(AtRestCipherDeclarationError::DeviceRoleMismatch {
                        expected_role: Some(DeviceCustodyRole::Reader),
                        actual_role: Some(v.target_role),
                    });
                }
                if reader_view.scheme_id != SignatureSchemeId::MlDsa87 {
                    return Err(AtRestCipherDeclarationError::NonMlDsa87ReaderDeviceSigner {
                        actual_scheme: reader_view.scheme_id,
                    });
                }
                if pq_conflicts_with_reader_commitment(&pq_view, &reader_view.commitment) {
                    return Err(AtRestCipherDeclarationError::SelfPairingReaderDeviceCommitment);
                }
                if v.pairing_transcript_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(AtRestCipherDeclarationError::ZeroPairingTranscriptDigest);
                }
                if v.admission_transaction_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(AtRestCipherDeclarationError::ZeroAdmissionTransactionDigest);
                }
                encoding.extend_from_slice(&v.pairing_transcript_digest);
                encoding.extend_from_slice(&v.admission_transaction_digest);
            }
        }

        if encoding.len() < bounds.min_bytes || encoding.len() > bounds.max_bytes {
            return Err(AtRestCipherDeclarationError::ArithmeticOverflow);
        }
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads the closed [`AtRestContextFormDescriptor`] without exposing private `encoding` bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> AtRestContextFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check returning the validated [`AtRestContextView`].
    pub fn decode_receipt(
        &self,
        params: AtRestContextReceiptParams,
    ) -> AtRestContextDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(AtRestCipherDeclarationError::ContextFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        if self.encoding.is_empty() {
            return Err(AtRestCipherDeclarationError::EmptyProductEncoding);
        }
        let mut cursor = ByteCursor::new(&self.encoding);
        let version_byte = cursor.read_u8()?;
        let version =
            AtRestCipherEncodingVersion::try_from_wire_code(version_byte).map_err(|_| {
                AtRestCipherDeclarationError::UnsupportedEncodingVersion {
                    wire_code: version_byte,
                }
            })?;
        match version {
            AtRestCipherEncodingVersion::V1 => {
                let wire_form = AtRestContextFormDescriptor::try_from_wire_code(cursor.read_u8()?)?;
                if wire_form != params.accepted_form {
                    return Err(AtRestCipherDeclarationError::ContextFormMismatch {
                        expected_form: params.accepted_form,
                        actual_form: wire_form,
                    });
                }
                let view = match params.accepted_form.purpose() {
                    AtRestCustodyPurpose::HolderKeyring => {
                        let holder_principal =
                            read_principal(&mut cursor, params.accepted_form.principal_form())?;
                        let device_role = DeviceCustodyRole::try_from_wire_code(cursor.read_u8()?)?;
                        let pq_anchor_commitment = read_pq_commitment(&mut cursor)?;
                        let device_signer_commitment = read_handshake_commitment(&mut cursor)?;
                        let wrapping_key_slot_id =
                            cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
                        let keyring_blob_version = cursor.read_u32_be()?;
                        cursor.finish_empty()?;
                        AtRestContextView::HolderKeyring(HolderKeyringContextView {
                            holder_principal,
                            device_role,
                            pq_anchor_commitment,
                            device_signer_commitment,
                            wrapping_key_slot_id,
                            keyring_blob_version,
                        })
                    }
                    AtRestCustodyPurpose::InFlightLease => {
                        let holder_principal =
                            read_principal(&mut cursor, params.accepted_form.principal_form())?;
                        let idempotency_key = read_idempotency_key(&mut cursor)?;
                        let fencing_token = read_fencing_token(&mut cursor)?;
                        let fp_bytes = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
                        let input_fingerprint =
                            InputFingerprint::try_new(InputFingerprintConstructorParams {
                                digest: KeyedDigest { bytes: fp_bytes },
                            })
                            .map_err(AtRestCipherDeclarationError::IdempotencyPrimitive)?;
                        let custody_slot_index = cursor.read_u16_be()?;
                        cursor.finish_empty()?;
                        AtRestContextView::InFlightLease(InFlightLeaseContextView {
                            holder_principal,
                            idempotency_key,
                            fencing_token,
                            input_fingerprint,
                            custody_slot_index,
                        })
                    }
                    AtRestCustodyPurpose::SettledOutcomeSlot => {
                        let holder_principal =
                            read_principal(&mut cursor, params.accepted_form.principal_form())?;
                        let idempotency_key = read_idempotency_key(&mut cursor)?;
                        let fencing_token = read_fencing_token(&mut cursor)?;
                        let record_version =
                            SettlementOutcomeRecordVersion::from_tag(cursor.read_u8()?)
                                .map_err(AtRestCipherDeclarationError::IdempotencyPrimitive)?;
                        let custody_mode = OutputSlotCustodyMode::from_tag(cursor.read_u8()?)
                            .map_err(AtRestCipherDeclarationError::IdempotencyPrimitive)?;
                        let slot_index = cursor.read_u16_be()?;
                        cursor.finish_empty()?;
                        AtRestContextView::SettledOutcomeSlot(SettledOutcomeSlotContextView {
                            holder_principal,
                            idempotency_key,
                            fencing_token,
                            record_version,
                            custody_mode,
                            slot_index,
                        })
                    }
                    AtRestCustodyPurpose::PairwiseReaderSync => {
                        let pairwise_algebra =
                            EnvelopeAlgebraIdentifier::try_from_wire_code(cursor.read_u8()?)
                                .map_err(AtRestCipherDeclarationError::EnvelopeForms)?;
                        let holder_principal =
                            read_principal(&mut cursor, params.accepted_form.principal_form())?;
                        let root_pq_commitment = read_pq_commitment(&mut cursor)?;
                        let reader_device_commitment = read_handshake_commitment(&mut cursor)?;
                        let pairing_transcript_digest =
                            cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
                        let admission_transaction_digest =
                            cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
                        cursor.finish_empty()?;
                        AtRestContextView::PairwiseReaderSync(PairwiseReaderSyncContextView {
                            pairwise_algebra,
                            holder_principal,
                            target_role: DeviceCustodyRole::Reader,
                            root_pq_commitment,
                            reader_device_commitment,
                            pairing_transcript_digest,
                            admission_transaction_digest,
                        })
                    }
                };
                let reencoded = Self::try_new(AtRestContextConstructorParams {
                    form_descriptor: params.accepted_form,
                    view: view.clone(),
                })?;
                if reencoded.encoding != self.encoding {
                    return Err(AtRestCipherDeclarationError::TrailingEncodingBytes {
                        expected_bytes: reencoded.encoding.len(),
                        actual_bytes: self.encoding.len(),
                    });
                }
                Ok(view)
            }
        }
    }

    /// Validates this context product and prepends [`AT_REST_AAD_DOMAIN_TAG`] ahead of its canonical frame bytes.
    pub fn encode_aad_transcript(&self) -> AtRestAadTranscriptReturn {
        let _ = self.decode_receipt(AtRestContextReceiptParams {
            accepted_form: self.form_descriptor,
        })?;
        let total_len = AT_REST_AAD_DOMAIN_TAG
            .len()
            .checked_add(self.encoding.len())
            .ok_or(AtRestCipherDeclarationError::ArithmeticOverflow)?;
        let mut transcript = Vec::with_capacity(total_len);
        transcript.extend_from_slice(AT_REST_AAD_DOMAIN_TAG);
        transcript.extend_from_slice(&self.encoding);
        Ok(transcript)
    }

    /// Computes a domain-separated `64`-byte `KMAC256` fingerprint without exposing raw secret or private encoding bytes.
    pub fn keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> AtRestKeyedDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_CONTEXT,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }

    /// Borrows the stored `V1` canonical or malformed context frame bytes behind `test-support` while keeping `encoding` private in production builds (`CR-07@v2`, `IW-05@v2`).
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn raw_encoding_bytes(&self) -> &[u8] {
        &self.encoding
    }
}
