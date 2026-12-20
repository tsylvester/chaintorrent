//! Owned [`super::IpcPresenceReceiptProduct`] form encoder, receipt decoder, raw wire decoder, keyed fingerprinter, and form-descriptor-only `Debug`.

use std::fmt::{Debug, Formatter};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, MIN_ISSUED_AT_UNIX_MILLIS,
};
use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, KeyedDigestParams};

use super::interface::{
    IPC_DECLARATION_KEYED_DIGEST_CUSTOMIZATION, IpcDeclarationDomain, IpcDeclarationError,
    IpcEncodingVersion, IpcKeyedDigestReturn, IpcOperationIdentifier,
    IpcPresenceConfirmationSurface, IpcPresenceReceiptConstructorParams,
    IpcPresenceReceiptDecodeReceiptReturn, IpcPresenceReceiptFormDescriptor,
    IpcPresenceReceiptParams, IpcPresenceReceiptProduct, IpcPresenceReceiptTryNewReturn,
    IpcPresenceReceiptView, IpcProductKeyedDigestParams, MAX_IPC_DIGEST_CONTEXT_BYTES,
    RawIpcPresenceReceiptDecodeParams,
};
use super::wire_helpers::{
    PRODUCT_TAG_PRESENCE_RECEIPT, checked_digest_dimensions, decode_principal_canonical,
    encode_principal_canonical, parse_bool_flag, read_byte_at, read_fixed_array, read_u64_le_at,
};

impl IpcPresenceReceiptProduct {
    /// Validates every `XA-02` presence receipt invariant and serializes canonical `V1` bytes into private storage.
    pub fn try_new(params: IpcPresenceReceiptConstructorParams) -> IpcPresenceReceiptTryNewReturn {
        let form = params.form_descriptor;
        if !params.view.operation.requires_local_presence() {
            return Err(IpcDeclarationError::OperationDoesNotRequireLocalPresence {
                operation: params.view.operation,
            });
        }
        if params.view.confirmation_surface != form.confirmation_surface() {
            return Err(IpcDeclarationError::PresenceSurfaceMismatch {
                expected: form.confirmation_surface(),
                actual: params.view.confirmation_surface,
            });
        }
        if params.view.correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH] {
            return Err(IpcDeclarationError::ZeroCorrelationId);
        }
        let principal_encoded =
            encode_principal_canonical(&params.view.principal, form.principal_form())?;
        if params.view.nonce_digest.bytes == [0_u8; KEYED_DIGEST_BYTE_LENGTH] {
            return Err(IpcDeclarationError::ZeroNonceDigest);
        }
        if params.view.confirmed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(IpcDeclarationError::ZeroTimestamp);
        }
        if !params.view.consent_trace_recorded {
            return Err(IpcDeclarationError::ConsentTraceNotRecorded);
        }

        let encoded_len = form.encoded_byte_length()?;
        let mut encoding = Vec::with_capacity(encoded_len);
        encoding.push(IpcEncodingVersion::V1.wire_code());
        encoding.push(params.view.confirmation_surface.wire_code());
        encoding.push(params.view.operation.wire_code());
        encoding.extend_from_slice(&params.view.correlation_id);
        encoding.extend_from_slice(&principal_encoded);
        encoding.extend_from_slice(&params.view.nonce_digest.bytes);
        encoding.extend_from_slice(&params.view.confirmed_at_unix_millis.to_le_bytes());
        encoding.push(1_u8);
        Ok(Self {
            form_descriptor: form,
            encoding,
        })
    }

    /// Returns the closed [`IpcPresenceReceiptFormDescriptor`] without exposing private encoding bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> IpcPresenceReceiptFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check verifying `self.form_descriptor == params.accepted_form` strictly before decoding bytes.
    pub fn decode_receipt(
        &self,
        params: IpcPresenceReceiptParams,
    ) -> IpcPresenceReceiptDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(IpcDeclarationError::ReceiptFormMismatch {
                domain: IpcDeclarationDomain::PresenceReceiptForm,
            });
        }
        Self::decode_raw_bytes(RawIpcPresenceReceiptDecodeParams {
            accepted_form: params.accepted_form,
            raw_bytes: &self.encoding,
        })
    }

    /// Untrusted wire-intake decoder enforcing exact `V1` framing width and every semantic invariant fail-closed without panics.
    pub fn decode_raw_bytes(
        params: RawIpcPresenceReceiptDecodeParams<'_>,
    ) -> IpcPresenceReceiptDecodeReceiptReturn {
        let form = params.accepted_form;
        let expected_len = form.encoded_byte_length()?;
        let Some(&version_tag) = params.raw_bytes.first() else {
            return Err(IpcDeclarationError::EmptyEncodedBytes);
        };
        let version = IpcEncodingVersion::try_from_wire_code(version_tag)
            .map_err(|_| IpcDeclarationError::UnsupportedEncodingVersion { version_tag })?;
        match version {
            IpcEncodingVersion::V1 => {}
        }
        if params.raw_bytes.len() < expected_len {
            return Err(IpcDeclarationError::TruncatedEncoding {
                expected_min_bytes: expected_len,
                actual_bytes: params.raw_bytes.len(),
            });
        }
        if params.raw_bytes.len() > expected_len {
            return Err(IpcDeclarationError::TrailingBytes {
                expected_bytes: expected_len,
                actual_bytes: params.raw_bytes.len(),
            });
        }

        let surface_code = read_byte_at(params.raw_bytes, 1)?;
        let confirmation_surface =
            IpcPresenceConfirmationSurface::try_from_wire_code(surface_code)?;
        if confirmation_surface != form.confirmation_surface() {
            return Err(IpcDeclarationError::PresenceSurfaceMismatch {
                expected: form.confirmation_surface(),
                actual: confirmation_surface,
            });
        }
        let op_code = read_byte_at(params.raw_bytes, 2)?;
        let operation = IpcOperationIdentifier::try_from_wire_code(op_code)?;
        if !operation.requires_local_presence() {
            return Err(IpcDeclarationError::OperationDoesNotRequireLocalPresence { operation });
        }
        let decoded_corr = read_fixed_array::<CORRELATION_ID_BYTE_LENGTH>(params.raw_bytes, 3)?;
        let correlation_id = decoded_corr.bytes;
        if correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH] {
            return Err(IpcDeclarationError::ZeroCorrelationId);
        }
        let decoded_principal = decode_principal_canonical(
            params.raw_bytes,
            decoded_corr.next_offset,
            form.principal_form(),
        )?;
        let decoded_digest = read_fixed_array::<KEYED_DIGEST_BYTE_LENGTH>(
            params.raw_bytes,
            decoded_principal.next_offset,
        )?;
        if decoded_digest.bytes == [0_u8; KEYED_DIGEST_BYTE_LENGTH] {
            return Err(IpcDeclarationError::ZeroNonceDigest);
        }
        let decoded_ts = read_u64_le_at(params.raw_bytes, decoded_digest.next_offset)?;
        if decoded_ts.value < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(IpcDeclarationError::ZeroTimestamp);
        }
        let consent_flag = read_byte_at(params.raw_bytes, decoded_ts.next_offset)?;
        let consent_trace_recorded = parse_bool_flag(consent_flag)?;
        if !consent_trace_recorded {
            return Err(IpcDeclarationError::ConsentTraceNotRecorded);
        }

        Ok(IpcPresenceReceiptView {
            operation,
            correlation_id,
            principal: decoded_principal.principal,
            confirmation_surface,
            nonce_digest: KeyedDigest {
                bytes: decoded_digest.bytes,
            },
            confirmed_at_unix_millis: decoded_ts.value,
            consent_trace_recorded,
        })
    }

    /// Computes a domain-separated `64`-byte `KMAC256` digest (product tag `2_u8`) over framed context and canonical encoding.
    pub fn keyed_digest(&self, params: IpcProductKeyedDigestParams<'_>) -> IpcKeyedDigestReturn {
        if params.context.len() > MAX_IPC_DIGEST_CONTEXT_BYTES {
            return Err(IpcDeclarationError::DigestContextExceedsMaximum {
                actual_bytes: params.context.len(),
                max_bytes: MAX_IPC_DIGEST_CONTEXT_BYTES,
            });
        }
        let dims = checked_digest_dimensions(params.context.len(), self.encoding.len(), 0)?;
        let mut transcript = Vec::with_capacity(dims.capacity);
        transcript.push(PRODUCT_TAG_PRESENCE_RECEIPT);
        transcript.push(self.form_descriptor.wire_code());
        transcript.extend_from_slice(&dims.context_len_u32.to_le_bytes());
        transcript.extend_from_slice(params.context);
        transcript.extend_from_slice(&dims.encoding_len_u32.to_le_bytes());
        transcript.extend_from_slice(&self.encoding);
        params
            .secret
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: IPC_DECLARATION_KEYED_DIGEST_CUSTOMIZATION,
                context: &transcript,
            })
            .map_err(IpcDeclarationError::SecretWrapper)
    }
}

impl Debug for IpcPresenceReceiptProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcPresenceReceiptProduct")
            .field("form_descriptor", &self.form_descriptor)
            .finish()
    }
}
