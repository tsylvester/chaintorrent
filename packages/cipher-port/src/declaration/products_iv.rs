//! `CipherIvView`, `CipherIvProduct`, move-only `SingleUseCipherIvProduct`, and `SingleUseCipherIvCommitError` encoders, receipt decoders, commit transitions, and diagnostics (`CR-01`).

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::compatibility_suite::{PayloadCipherIv, PayloadCipherIvConstructorParams};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, DeploymentIdView,
};
use protocol_products::piece_geometry::CounterLayout;

use super::interface::{
    CipherDeclarationError, CipherEncodingVersion, CipherIvDecodeReceiptReturn,
    CipherIvFormDescriptor, CipherIvProduct, CipherIvProductConstructorParams,
    CipherIvProductTryNewReturn, CipherIvReceiptParams, CipherIvView, CipherKeyedDigestReturn,
    CipherPublicKeyedDigestParams, CipherSingleUseKeyedDigestParams, ENCODING_VERSION_TAG_BYTES,
    SingleUseCipherIvCommitError, SingleUseCipherIvCommitOutcome, SingleUseCipherIvCommitReturn,
    SingleUseCipherIvProduct, SingleUseCipherIvProductConstructorParams,
    SingleUseCipherIvProductTryNewReturn,
};
use super::interface_products::InternalBytesReturn;
use super::keyed_digest_and_error::{
    PRODUCT_TAG_CIPHER_IV, PRODUCT_TAG_SINGLE_USE_CIPHER_IV, compute_cipher_public_keyed_digest,
    compute_cipher_single_use_keyed_digest,
};

impl CipherIvView {
    /// Projects the closed [`CipherIvFormDescriptor`] matching `self.initialization_vector.counter_layout()`.
    #[must_use]
    pub const fn form_descriptor(&self) -> CipherIvFormDescriptor {
        CipherIvFormDescriptor::from_counter_layout(self.initialization_vector.counter_layout())
    }
}

fn encode_cipher_iv_v1_bytes(
    form_descriptor: CipherIvFormDescriptor,
    view: &CipherIvView,
) -> InternalBytesReturn {
    let actual_form = view.form_descriptor();
    if form_descriptor != actual_form {
        return Err(CipherDeclarationError::IvFormMismatch {
            expected_form: form_descriptor,
            actual_form,
        });
    }
    let deployment_view = view
        .deployment_id
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        })
        .map_err(CipherDeclarationError::DeploymentIdentity)?;
    let iv_bytes = view.initialization_vector.as_bytes();
    let total_len = ENCODING_VERSION_TAG_BYTES
        .checked_add(2)
        .and_then(|n| n.checked_add(deployment_view.bytes.len()))
        .and_then(|n| n.checked_add(iv_bytes.len()))
        .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
    if total_len != form_descriptor.encoded_byte_length() {
        return Err(CipherDeclarationError::InvalidProductEncodingLength {
            expected_bytes: form_descriptor.encoded_byte_length(),
            actual_bytes: total_len,
        });
    }
    let mut encoding = Vec::with_capacity(total_len);
    encoding.push(CipherEncodingVersion::V1.wire_code());
    encoding.push(form_descriptor.wire_code());
    encoding.push(form_descriptor.counter_layout().wire_code());
    encoding.extend_from_slice(&deployment_view.bytes);
    encoding.extend_from_slice(iv_bytes);
    Ok(encoding)
}

fn decode_cipher_iv_v1_bytes(
    bytes: &[u8],
    accepted_form: CipherIvFormDescriptor,
) -> CipherIvDecodeReceiptReturn {
    let Some(&version_byte) = bytes.first() else {
        return Err(CipherDeclarationError::EmptyProductEncoding);
    };
    let version = CipherEncodingVersion::try_from_wire_code(version_byte).map_err(|_| {
        CipherDeclarationError::UnsupportedEncodingVersion {
            wire_code: version_byte,
        }
    })?;
    match version {
        CipherEncodingVersion::V1 => {
            let expected_bytes = accepted_form.encoded_byte_length();
            if bytes.len() != expected_bytes {
                return Err(CipherDeclarationError::InvalidProductEncodingLength {
                    expected_bytes,
                    actual_bytes: bytes.len(),
                });
            }
            let wire_form = CipherIvFormDescriptor::try_from_wire_code(bytes[1])?;
            if wire_form != accepted_form {
                return Err(CipherDeclarationError::IvFormMismatch {
                    expected_form: accepted_form,
                    actual_form: wire_form,
                });
            }
            let wire_layout = CounterLayout::try_from_wire_code(bytes[2])
                .map_err(CipherDeclarationError::PieceGeometry)?;
            if wire_layout != accepted_form.counter_layout() {
                return Err(CipherDeclarationError::CounterLayoutMismatch {
                    expected_layout: accepted_form.counter_layout(),
                    actual_layout: wire_layout,
                });
            }
            let mut deployment_id_bytes = [0_u8; BYTES64_IDENTIFIER_BYTES];
            deployment_id_bytes.copy_from_slice(&bytes[3..67]);
            let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
                form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
                view: DeploymentIdView {
                    bytes: deployment_id_bytes,
                },
            })
            .map_err(CipherDeclarationError::DeploymentIdentity)?;
            let initialization_vector =
                PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
                    counter_layout: accepted_form.counter_layout(),
                    bytes: &bytes[67..],
                })
                .map_err(CipherDeclarationError::CompatibilitySuite)?;
            Ok(CipherIvView {
                deployment_id,
                initialization_vector,
            })
        }
    }
}

impl CipherIvProduct {
    /// Validates and canonically encodes a [`CipherIvView`] into a `75`-byte or `79`-byte `V1`-prefixed [`CipherIvProduct`].
    pub fn try_new(params: CipherIvProductConstructorParams) -> CipherIvProductTryNewReturn {
        let encoding = encode_cipher_iv_v1_bytes(params.form_descriptor, &params.view)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Returns the closed [`CipherIvFormDescriptor`] without reading encoded bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> CipherIvFormDescriptor {
        self.form_descriptor
    }

    /// Validates `params.accepted_form` and decodes the `V1` canonical frame into [`CipherIvView`].
    pub fn decode_receipt(&self, params: CipherIvReceiptParams) -> CipherIvDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(CipherDeclarationError::IvFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        decode_cipher_iv_v1_bytes(&self.encoding, params.accepted_form)
    }

    /// Computes a domain-separated `64`-byte `NIST SP 800-185` `KMAC256` digest with product tag `1_u8`.
    pub fn keyed_digest(
        &self,
        params: CipherPublicKeyedDigestParams<'_>,
    ) -> CipherKeyedDigestReturn {
        compute_cipher_public_keyed_digest(
            PRODUCT_TAG_CIPHER_IV,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}

impl SingleUseCipherIvProduct {
    /// Validates and canonically encodes a [`CipherIvView`] into move-only [`SingleUseWrapper`] custody (`PublicSingleUseMaterialKind::PayloadCipherIv`).
    pub fn try_new(
        params: SingleUseCipherIvProductConstructorParams,
    ) -> SingleUseCipherIvProductTryNewReturn {
        let encoding = encode_cipher_iv_v1_bytes(params.form_descriptor, &params.view)?;
        let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: params.form_descriptor.single_use_form_descriptor(),
            material: SingleUseMaterial::Public(encoding),
        })
        .map_err(CipherDeclarationError::SingleUseWrapper)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            wrapper,
        })
    }

    /// Returns the closed [`CipherIvFormDescriptor`] without consuming `self` or reading wrapped bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> CipherIvFormDescriptor {
        self.form_descriptor
    }

    /// Returns the underlying [`SingleUseFormDescriptor`] without consuming `self` or reading wrapped bytes.
    #[must_use]
    pub const fn single_use_form_descriptor(&self) -> SingleUseFormDescriptor {
        self.wrapper.form_descriptor()
    }

    /// Borrow-only receipt-decoder conformance check returning [`CipherIvView`] without consuming `self`.
    pub fn decode_receipt(&self, params: CipherIvReceiptParams) -> CipherIvDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(CipherDeclarationError::IvFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let inspected = self
            .wrapper
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: params.accepted_form.single_use_form_descriptor(),
            })
            .map_err(CipherDeclarationError::SingleUseWrapper)?;
        decode_cipher_iv_v1_bytes(inspected, params.accepted_form)
    }

    /// Borrow-only domain-separated `64`-byte `KMAC256` fingerprinter using product tag `3_u8`.
    pub fn keyed_digest(
        &self,
        params: CipherSingleUseKeyedDigestParams<'_>,
    ) -> CipherKeyedDigestReturn {
        compute_cipher_single_use_keyed_digest(
            PRODUCT_TAG_SINGLE_USE_CIPHER_IV,
            self.form_descriptor.wire_code(),
            &self.wrapper,
            params,
        )
    }

    /// Consumes `self` once under `params.mode`, emitting [`SingleUseCipherIvCommitOutcome`] or preserving unconsumed `self` on pre-effect refusal.
    pub fn commit(self, params: SingleUseCommitParams) -> SingleUseCipherIvCommitReturn {
        let view = match self.decode_receipt(CipherIvReceiptParams {
            accepted_form: self.form_descriptor,
        }) {
            Ok(view) => view,
            Err(reason) => {
                return Err(SingleUseCipherIvCommitError {
                    reason: Box::new(reason),
                    unconsumed: Box::new(self),
                });
            }
        };
        let cipher_iv = match CipherIvProduct::try_new(CipherIvProductConstructorParams {
            form_descriptor: self.form_descriptor,
            view,
        }) {
            Ok(cipher_iv) => cipher_iv,
            Err(reason) => {
                return Err(SingleUseCipherIvCommitError {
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
            Ok(commit_receipt) => Ok(SingleUseCipherIvCommitOutcome {
                commit_receipt,
                cipher_iv,
            }),
            Err(commit_err) => {
                let reason = CipherDeclarationError::SingleUseWrapper(commit_err.reason);
                let unconsumed_wrapper = commit_err.into_unconsumed();
                Err(SingleUseCipherIvCommitError {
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

impl Debug for SingleUseCipherIvProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUseCipherIvProduct")
            .field("form_descriptor", &self.form_descriptor)
            .field("wrapper", &self.wrapper)
            .finish()
    }
}

impl Display for SingleUseCipherIvProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SingleUseCipherIvProduct(form={}, wrapper={})",
            self.form_descriptor.name(),
            self.wrapper
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for SingleUseCipherIvProduct {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.form_descriptor
            .wire_code()
            .ct_eq(&other.form_descriptor.wire_code())
            & self.wrapper.ct_eq(&other.wrapper)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SingleUseCipherIvProduct {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SingleUseCipherIvProduct {}

impl SingleUseCipherIvCommitError {
    /// Borrows the secret-free [`CipherDeclarationError`] explaining why [`SingleUseCipherIvProduct::commit`] refused consumption.
    #[must_use]
    pub fn reason(&self) -> &CipherDeclarationError {
        &self.reason
    }

    /// Recovers the intact unconsumed move-only [`SingleUseCipherIvProduct`] by move.
    #[must_use]
    pub fn into_unconsumed(self) -> SingleUseCipherIvProduct {
        *self.unconsumed
    }
}

impl Debug for SingleUseCipherIvCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUseCipherIvCommitError")
            .field("reason", &*self.reason)
            .field("unconsumed", &*self.unconsumed)
            .finish()
    }
}

impl Display for SingleUseCipherIvCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "single-use cipher iv commit refused ({}): {}",
            self.unconsumed, self.reason
        )
    }
}

impl Error for SingleUseCipherIvCommitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SingleUseCipherIvCommitError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed == other.unconsumed
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SingleUseCipherIvCommitError {}
