//! Move-only [`super::SingleUsePresenceNonce`], [`super::SingleUsePresenceNonceCommitError`], and shared canonical wire/digest helpers for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, MIN_ISSUED_AT_UNIX_MILLIS,
};
use boundary_wrappers::secret_wrapper::KeyedDigestParams;
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor,
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};

use super::interface::{
    IPC_DECLARATION_KEYED_DIGEST_CUSTOMIZATION, IPC_DIGEST_HEADER_BYTES,
    IPC_DIGEST_LENGTH_PREFIX_BYTES, IpcDeclarationDomain, IpcDeclarationError, IpcEncodingVersion,
    IpcEncodingVersionAdmissionReturn, IpcKeyedDigestReturn, IpcOperationIdentifier,
    IpcPresenceConfirmationSurface, IpcPresenceNonceFormDescriptor, MAX_IPC_DIGEST_CONTEXT_BYTES,
    PresenceNonceDecodeReceiptReturn, PresenceNonceKeyedDigestParams, PresenceNonceReceiptParams,
    PresenceNonceView, RawPresenceNonceDecodeParams, SingleUsePresenceNonce,
    SingleUsePresenceNonceCommitError, SingleUsePresenceNonceCommitOutcome,
    SingleUsePresenceNonceCommitReturn, SingleUsePresenceNonceConstructorParams,
    SingleUsePresenceNonceTryNewReturn,
};
use super::interface_products::{InternalUnitReturn, InternalUsizeReturn};
use super::wire_helpers::{
    PRODUCT_TAG_PRESENCE_NONCE, decode_principal_canonical, encode_principal_canonical,
    read_byte_at, read_fixed_array, read_slice_at, read_u64_le_at,
};

fn checked_version_v1(bytes: &[u8]) -> IpcEncodingVersionAdmissionReturn {
    let Some(&version_tag) = bytes.first() else {
        return Err(IpcDeclarationError::EmptyEncodedBytes);
    };
    IpcEncodingVersion::try_from_wire_code(version_tag)
        .map_err(|_| IpcDeclarationError::UnsupportedEncodingVersion { version_tag })
}

fn validate_presence_timestamps(
    issued_at_unix_millis: u64,
    expires_at_unix_millis: u64,
    max_ttl_millis: u64,
) -> InternalUnitReturn {
    if issued_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(IpcDeclarationError::ZeroTimestamp);
    }
    if expires_at_unix_millis <= issued_at_unix_millis {
        return Err(IpcDeclarationError::PresenceExpiryNotAfterIssue {
            issued_at_unix_millis,
            expires_at_unix_millis,
        });
    }
    let Some(actual_ttl_millis) = expires_at_unix_millis.checked_sub(issued_at_unix_millis) else {
        return Err(IpcDeclarationError::PresenceExpiryNotAfterIssue {
            issued_at_unix_millis,
            expires_at_unix_millis,
        });
    };
    if actual_ttl_millis > max_ttl_millis {
        return Err(IpcDeclarationError::PresenceLifetimeExceedsFormTtl {
            actual_ttl_millis,
            max_ttl_millis,
        });
    }
    Ok(())
}

fn checked_exact_length(bytes: &[u8], expected_bytes: usize) -> InternalUsizeReturn {
    if bytes.len() < expected_bytes {
        return Err(IpcDeclarationError::TruncatedEncoding {
            expected_min_bytes: expected_bytes,
            actual_bytes: bytes.len(),
        });
    }
    if bytes.len() > expected_bytes {
        return Err(IpcDeclarationError::TrailingBytes {
            expected_bytes,
            actual_bytes: bytes.len(),
        });
    }
    Ok(expected_bytes)
}

impl SingleUsePresenceNonce {
    /// Validates form and view invariants and seals a single-use `XA-02` presence confirmation nonce inside move-only [`SingleUseWrapper`] custody.
    pub fn try_new(
        params: SingleUsePresenceNonceConstructorParams,
    ) -> SingleUsePresenceNonceTryNewReturn {
        let validated_form = params.form_descriptor.validate()?;
        let IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
            nonce_byte_length,
            max_ttl_millis,
            principal_form,
            allowed_surface,
        } = validated_form;

        if !params.view.operation.requires_local_presence() {
            return Err(IpcDeclarationError::OperationDoesNotRequireLocalPresence {
                operation: params.view.operation,
            });
        }
        if params.view.allowed_surface != allowed_surface {
            return Err(IpcDeclarationError::PresenceSurfaceMismatch {
                expected: allowed_surface,
                actual: params.view.allowed_surface,
            });
        }
        if params.view.correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH] {
            return Err(IpcDeclarationError::ZeroCorrelationId);
        }
        let principal_encoded = encode_principal_canonical(&params.view.principal, principal_form)?;
        validate_presence_timestamps(
            params.view.issued_at_unix_millis,
            params.view.expires_at_unix_millis,
            max_ttl_millis,
        )?;
        if params.view.nonce_bytes.len() != nonce_byte_length {
            return Err(IpcDeclarationError::PresenceNonceLengthOutOfRange {
                declared_bytes: params.view.nonce_bytes.len(),
                min_bytes: nonce_byte_length,
                max_bytes: nonce_byte_length,
            });
        }
        if params.view.nonce_bytes.iter().all(|&b| b == 0_u8) {
            return Err(IpcDeclarationError::ZeroPresenceNonce);
        }
        let nonce_len_u8 = u8::try_from(params.view.nonce_bytes.len())
            .map_err(|_| IpcDeclarationError::ArithmeticOverflow)?;
        let encoded_len = validated_form.encoded_byte_length()?;
        let mut encoding = Vec::with_capacity(encoded_len);
        encoding.push(IpcEncodingVersion::V1.wire_code());
        encoding.push(params.view.allowed_surface.wire_code());
        encoding.push(params.view.operation.wire_code());
        encoding.extend_from_slice(&params.view.correlation_id);
        encoding.extend_from_slice(&principal_encoded);
        encoding.extend_from_slice(&params.view.issued_at_unix_millis.to_le_bytes());
        encoding.extend_from_slice(&params.view.expires_at_unix_millis.to_le_bytes());
        encoding.push(nonce_len_u8);
        encoding.extend_from_slice(&params.view.nonce_bytes);

        let single_use_form = validated_form.single_use_form_descriptor()?;
        let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: single_use_form,
            material: SingleUseMaterial::Public(encoding),
        })
        .map_err(IpcDeclarationError::SingleUseWrapper)?;
        Ok(Self {
            form_descriptor: validated_form,
            wrapper,
        })
    }

    /// Reads the closed [`IpcPresenceNonceFormDescriptor`] without consuming `self` or reading wrapped bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> IpcPresenceNonceFormDescriptor {
        self.form_descriptor
    }

    /// Reads the underlying [`SingleUseFormDescriptor`] without consuming `self` or reading wrapped bytes.
    #[must_use]
    pub const fn single_use_form_descriptor(&self) -> SingleUseFormDescriptor {
        self.wrapper.form_descriptor()
    }

    /// Borrow-only receipt-decoder conformance check returning [`PresenceNonceView`] without consuming `self`.
    pub fn decode_receipt(
        &self,
        params: PresenceNonceReceiptParams,
    ) -> PresenceNonceDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(IpcDeclarationError::ReceiptFormMismatch {
                domain: IpcDeclarationDomain::PresenceNonceForm,
            });
        }
        let expected_single_use = params.accepted_form.single_use_form_descriptor()?;
        let inspected = self
            .wrapper
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: expected_single_use,
            })
            .map_err(IpcDeclarationError::SingleUseWrapper)?;
        Self::decode_raw_bytes(RawPresenceNonceDecodeParams {
            accepted_form: params.accepted_form,
            raw_bytes: inspected,
        })
    }

    /// Untrusted wire-intake receipt decoder enforcing exact framing width and every semantic invariant fail-closed without panics.
    pub fn decode_raw_bytes(
        params: RawPresenceNonceDecodeParams<'_>,
    ) -> PresenceNonceDecodeReceiptReturn {
        let validated_form = params.accepted_form.validate()?;
        let expected_len = validated_form.encoded_byte_length()?;
        let IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
            nonce_byte_length,
            max_ttl_millis,
            principal_form,
            allowed_surface,
        } = validated_form;

        let version = checked_version_v1(params.raw_bytes)?;
        match version {
            IpcEncodingVersion::V1 => {}
        }
        let _ = checked_exact_length(params.raw_bytes, expected_len)?;

        let surface_code = read_byte_at(params.raw_bytes, 1)?;
        let decoded_surface = IpcPresenceConfirmationSurface::try_from_wire_code(surface_code)?;
        if decoded_surface != allowed_surface {
            return Err(IpcDeclarationError::PresenceSurfaceMismatch {
                expected: allowed_surface,
                actual: decoded_surface,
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
        let decoded_principal =
            decode_principal_canonical(params.raw_bytes, decoded_corr.next_offset, principal_form)?;
        let decoded_issued = read_u64_le_at(params.raw_bytes, decoded_principal.next_offset)?;
        let decoded_expires = read_u64_le_at(params.raw_bytes, decoded_issued.next_offset)?;
        validate_presence_timestamps(decoded_issued.value, decoded_expires.value, max_ttl_millis)?;
        let nonce_len_byte = read_byte_at(params.raw_bytes, decoded_expires.next_offset)?;
        let declared_nonce_len = usize::from(nonce_len_byte);
        if declared_nonce_len != nonce_byte_length {
            return Err(IpcDeclarationError::PresenceNonceLengthOutOfRange {
                declared_bytes: declared_nonce_len,
                min_bytes: nonce_byte_length,
                max_bytes: nonce_byte_length,
            });
        }
        let nonce_offset = decoded_expires
            .next_offset
            .checked_add(1)
            .ok_or(IpcDeclarationError::ArithmeticOverflow)?;
        let decoded_nonce = read_slice_at(params.raw_bytes, nonce_offset, nonce_byte_length)?;
        if decoded_nonce.slice.iter().all(|&b| b == 0_u8) {
            return Err(IpcDeclarationError::ZeroPresenceNonce);
        }
        Ok(PresenceNonceView {
            operation,
            correlation_id,
            principal: decoded_principal.principal,
            allowed_surface: decoded_surface,
            issued_at_unix_millis: decoded_issued.value,
            expires_at_unix_millis: decoded_expires.value,
            nonce_bytes: decoded_nonce.slice.to_vec(),
        })
    }

    /// Borrow-only domain-separated `64`-byte `KMAC256` fingerprinter (product tag `1_u8`) delegating to [`SingleUseWrapper::keyed_digest`].
    pub fn keyed_digest(&self, params: PresenceNonceKeyedDigestParams<'_>) -> IpcKeyedDigestReturn {
        if params.context.len() > MAX_IPC_DIGEST_CONTEXT_BYTES {
            return Err(IpcDeclarationError::DigestContextExceedsMaximum {
                actual_bytes: params.context.len(),
                max_bytes: MAX_IPC_DIGEST_CONTEXT_BYTES,
            });
        }
        let ctx_len_u32 = u32::try_from(params.context.len())
            .map_err(|_| IpcDeclarationError::ArithmeticOverflow)?;
        let cap = IPC_DIGEST_HEADER_BYTES
            .checked_add(IPC_DIGEST_LENGTH_PREFIX_BYTES)
            .and_then(|n| n.checked_add(params.context.len()))
            .ok_or(IpcDeclarationError::ArithmeticOverflow)?;
        let mut framed_context = Vec::with_capacity(cap);
        framed_context.push(PRODUCT_TAG_PRESENCE_NONCE);
        framed_context.push(self.form_descriptor.wire_code());
        framed_context.extend_from_slice(&ctx_len_u32.to_le_bytes());
        framed_context.extend_from_slice(params.context);
        self.wrapper
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: IPC_DECLARATION_KEYED_DIGEST_CUSTOMIZATION,
                context: &framed_context,
            })
            .map_err(IpcDeclarationError::SingleUseWrapper)
    }

    /// Consumes `self` once under `DurableStoreCustody` or `OutputEmission`, refusing `HolderAssistedGrantEmission` while preserving `self` intact by move.
    pub fn commit(self, params: SingleUseCommitParams) -> SingleUsePresenceNonceCommitReturn {
        match params.mode {
            SingleUseCommitMode::HolderAssistedGrantEmission => {
                return Err(SingleUsePresenceNonceCommitError {
                    reason: Box::new(IpcDeclarationError::PresenceNonceCommitModeRefused {
                        mode: params.mode,
                    }),
                    unconsumed: Box::new(self),
                });
            }
            SingleUseCommitMode::DurableStoreCustody | SingleUseCommitMode::OutputEmission => {}
        }
        let view = match self.decode_receipt(PresenceNonceReceiptParams {
            accepted_form: self.form_descriptor,
        }) {
            Ok(view) => view,
            Err(reason) => {
                return Err(SingleUsePresenceNonceCommitError {
                    reason: Box::new(reason),
                    unconsumed: Box::new(self),
                });
            }
        };
        let Self {
            form_descriptor,
            wrapper,
        } = self;
        match wrapper.commit(params) {
            Ok(commit_receipt) => Ok(SingleUsePresenceNonceCommitOutcome {
                commit_receipt,
                view,
            }),
            Err(commit_err) => {
                let reason = IpcDeclarationError::SingleUseWrapper(commit_err.reason);
                let unconsumed_wrapper = commit_err.into_unconsumed();
                Err(SingleUsePresenceNonceCommitError {
                    reason: Box::new(reason),
                    unconsumed: Box::new(Self {
                        form_descriptor,
                        wrapper: unconsumed_wrapper,
                    }),
                })
            }
        }
    }
}

impl Debug for SingleUsePresenceNonce {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUsePresenceNonce")
            .field("form_descriptor", &self.form_descriptor)
            .finish()
    }
}

impl Display for SingleUsePresenceNonce {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SingleUsePresenceNonce(form={})",
            self.form_descriptor.name()
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for SingleUsePresenceNonce {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        let same_form = u8::from(self.form_descriptor == other.form_descriptor);
        same_form.ct_eq(&1_u8) & self.wrapper.ct_eq(&other.wrapper)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SingleUsePresenceNonce {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SingleUsePresenceNonce {}

impl SingleUsePresenceNonceCommitError {
    /// Borrows the secret-free [`IpcDeclarationError`] explaining why [`SingleUsePresenceNonce::commit`] refused consumption.
    #[must_use]
    pub fn reason(&self) -> &IpcDeclarationError {
        self.reason.as_ref()
    }

    /// Recovers the intact unconsumed move-only [`SingleUsePresenceNonce`] by move.
    #[must_use]
    pub fn into_unconsumed(self) -> SingleUsePresenceNonce {
        *self.unconsumed
    }
}

impl Debug for SingleUsePresenceNonceCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUsePresenceNonceCommitError")
            .field("form_descriptor", &self.unconsumed.form_descriptor)
            .field("reason", &self.reason)
            .finish()
    }
}

impl Display for SingleUsePresenceNonceCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "single-use presence nonce commit refused (form={}): {}",
            self.unconsumed.form_descriptor.name(),
            self.reason
        )
    }
}

impl Error for SingleUsePresenceNonceCommitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.reason.as_ref())
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SingleUsePresenceNonceCommitError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed == other.unconsumed
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SingleUsePresenceNonceCommitError {}
