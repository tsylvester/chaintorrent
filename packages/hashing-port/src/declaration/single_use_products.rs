//! Move-only [`HashingSingleUseInputProduct`] and [`HashingSingleUseEncodeError`] custody, borrow-only receipt
//! decoding, keyed fingerprinting, output-emission commit, pre-effect recovery, secret-free `Debug`/`Display`, and
//! test-configuration constant-time equality.

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::KeyedDigestParams;
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseCommitMode, SingleUseCommitParams, SingleUseCommitReturn,
    SingleUseFormDescriptor, SingleUseWrapper,
};

use super::interface::{
    DecodeHashingSingleUseInputParams, DecodeHashingSingleUseInputReturn,
    DecodeHashingSingleUseInputSuccessReturn, HASHING_SINGLE_USE_HEADER_BYTES, HashingBoundedField,
    HashingDeclarationError, HashingEncodingVersion, HashingKeyedDigestReturn,
    HashingSingleUseBorrowedView, HashingSingleUseEncodeError, HashingSingleUseInputForm,
    HashingSingleUseInputProduct, HashingSingleUseInputProductConstructorParams,
    HashingSingleUseInputProductTryNewReturn, MAX_HASHING_SINGLE_USE_HEADER_ENCODED_BYTES,
    MAX_HASHING_SINGLE_USE_INPUT_BYTES,
};

const fn single_use_material_tag(form: SingleUseFormDescriptor) -> u8 {
    match form {
        SingleUseFormDescriptor::Unscoped { secret_form }
        | SingleUseFormDescriptor::AssetScoped { secret_form }
        | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
            secret_form.material_kind().tag()
        }
        SingleUseFormDescriptor::PublicUnscoped { material_kind, .. } => material_kind.tag(),
    }
}

fn canonical_v1_single_use_header(
    form: SingleUseFormDescriptor,
    declared_u32: u32,
) -> [u8; HASHING_SINGLE_USE_HEADER_BYTES] {
    let len_bytes = declared_u32.to_le_bytes();
    [
        HashingEncodingVersion::V1.wire_tag(),
        form.scope().tag(),
        form.payload_kind().tag(),
        single_use_material_tag(form),
        len_bytes[0],
        len_bytes[1],
        len_bytes[2],
        len_bytes[3],
    ]
}

impl HashingSingleUseEncodeError {
    /// Borrows the secret-free [`HashingDeclarationError`] refusal reason without consuming the preserved
    /// [`SingleUseWrapper`].
    #[must_use]
    pub const fn reason(&self) -> &HashingDeclarationError {
        &self.reason
    }

    /// Consumes this refusal error and returns the intact unconsumed [`SingleUseWrapper`] by move.
    #[must_use]
    pub fn into_unconsumed_input(self) -> SingleUseWrapper {
        self.unconsumed_input
    }
}

impl Debug for HashingSingleUseEncodeError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HashingSingleUseEncodeError")
            .field("reason", &self.reason)
            .field("unconsumed_input", &self.unconsumed_input)
            .finish()
    }
}

impl Display for HashingSingleUseEncodeError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "single-use hashing product encode refused for {}: {}",
            self.unconsumed_input.form_descriptor(),
            self.reason
        )
    }
}

impl Error for HashingSingleUseEncodeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for HashingSingleUseEncodeError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed_input == other.unconsumed_input
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for HashingSingleUseEncodeError {}

impl HashingSingleUseInputProduct {
    /// Validates `params.form` (`1..=MAX_HASHING_SINGLE_USE_INPUT_BYTES`) and non-consuming receipt inspection on
    /// `params.view.single_use_input`, pairing the `8`-byte `V1` canonical header beside the untouched
    /// [`SingleUseWrapper`] or returning the unconsumed wrapper inside [`HashingSingleUseEncodeError`].
    pub fn try_new(
        params: HashingSingleUseInputProductConstructorParams,
    ) -> HashingSingleUseInputProductTryNewReturn {
        let declared = params.form.single_use_form.declared_byte_length();
        if declared == 0 || declared > MAX_HASHING_SINGLE_USE_INPUT_BYTES {
            return Err(HashingSingleUseEncodeError {
                reason: HashingDeclarationError::FormBoundOutOfRange {
                    field: HashingBoundedField::SingleUseDeclaredBytes,
                    min_bytes: 1,
                    max_bytes: MAX_HASHING_SINGLE_USE_INPUT_BYTES,
                    actual_bytes: declared,
                },
                unconsumed_input: params.view.single_use_input,
            });
        }
        let Ok(declared_u32) = u32::try_from(declared) else {
            return Err(HashingSingleUseEncodeError {
                reason: HashingDeclarationError::FormBoundOutOfRange {
                    field: HashingBoundedField::SingleUseDeclaredBytes,
                    min_bytes: 1,
                    max_bytes: MAX_HASHING_SINGLE_USE_INPUT_BYTES,
                    actual_bytes: declared,
                },
                unconsumed_input: params.view.single_use_input,
            });
        };
        if params.view.single_use_input.form_descriptor() != params.form.single_use_form {
            return Err(HashingSingleUseEncodeError {
                reason: HashingDeclarationError::ViewDoesNotMatchForm,
                unconsumed_input: params.view.single_use_input,
            });
        }
        if let Err(err) =
            params
                .view
                .single_use_input
                .inspect_for_receipt(ReceiptInspectionParams {
                    accepted_form: params.form.single_use_form,
                })
        {
            return Err(HashingSingleUseEncodeError {
                reason: HashingDeclarationError::SingleUseWrapper(err),
                unconsumed_input: params.view.single_use_input,
            });
        }

        let header_bytes =
            canonical_v1_single_use_header(params.form.single_use_form, declared_u32).to_vec();
        Ok(Self {
            form: params.form,
            header_bytes,
            custodied_wrapper: params.view.single_use_input,
        })
    }

    /// Returns this product's closed [`HashingSingleUseInputForm`] without reading or consuming single-use custody.
    #[must_use]
    pub const fn form(&self) -> HashingSingleUseInputForm {
        self.form
    }

    /// Validates `self.form == params.accepted_form`, `self.header_bytes`, and non-consuming `inspect_for_receipt`,
    /// borrowing `single_use_input: &SingleUseWrapper` without exposing raw bytes or consuming single-use custody.
    pub fn decode_receipt(
        &self,
        params: DecodeHashingSingleUseInputParams,
    ) -> DecodeHashingSingleUseInputReturn<'_> {
        if self.form != params.accepted_form {
            return Err(HashingDeclarationError::FormDescriptorMismatch);
        }
        let version_tag = self
            .header_bytes
            .first()
            .copied()
            .ok_or(HashingDeclarationError::EmptyCanonicalEncoding)?;
        let header_len = self.header_bytes.len();
        if header_len > MAX_HASHING_SINGLE_USE_HEADER_ENCODED_BYTES {
            return Err(HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_SINGLE_USE_HEADER_ENCODED_BYTES,
                actual_encoded_bytes: header_len,
            });
        }
        match HashingEncodingVersion::try_from_wire_tag(version_tag)? {
            HashingEncodingVersion::V1 => {
                let declared = params.accepted_form.single_use_form.declared_byte_length();
                if declared == 0 || declared > MAX_HASHING_SINGLE_USE_INPUT_BYTES {
                    return Err(HashingDeclarationError::FormBoundOutOfRange {
                        field: HashingBoundedField::SingleUseDeclaredBytes,
                        min_bytes: 1,
                        max_bytes: MAX_HASHING_SINGLE_USE_INPUT_BYTES,
                        actual_bytes: declared,
                    });
                }
                let declared_u32 = u32::try_from(declared).map_err(|_| {
                    HashingDeclarationError::FormBoundOutOfRange {
                        field: HashingBoundedField::SingleUseDeclaredBytes,
                        min_bytes: 1,
                        max_bytes: MAX_HASHING_SINGLE_USE_INPUT_BYTES,
                        actual_bytes: declared,
                    }
                })?;
                if header_len < HASHING_SINGLE_USE_HEADER_BYTES {
                    return Err(HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: HASHING_SINGLE_USE_HEADER_BYTES,
                        actual_bytes: header_len,
                    });
                }
                if header_len != HASHING_SINGLE_USE_HEADER_BYTES {
                    return Err(HashingDeclarationError::PayloadByteLengthMismatch {
                        expected_bytes: HASHING_SINGLE_USE_HEADER_BYTES,
                        actual_bytes: header_len,
                    });
                }
                let expected = canonical_v1_single_use_header(
                    params.accepted_form.single_use_form,
                    declared_u32,
                );
                if self.header_bytes.get(1..HASHING_SINGLE_USE_HEADER_BYTES)
                    != expected.get(1..HASHING_SINGLE_USE_HEADER_BYTES)
                {
                    return Err(HashingDeclarationError::EncodedHeaderTagMismatch);
                }
                self.custodied_wrapper
                    .inspect_for_receipt(ReceiptInspectionParams {
                        accepted_form: params.accepted_form.single_use_form,
                    })
                    .map_err(HashingDeclarationError::SingleUseWrapper)?;

                Ok(DecodeHashingSingleUseInputSuccessReturn {
                    view: HashingSingleUseBorrowedView {
                        single_use_form: params.accepted_form.single_use_form,
                        single_use_input: &self.custodied_wrapper,
                    },
                })
            }
        }
    }

    /// Computes a `64`-byte domain-separated `KMAC256` digest by delegating directly to the private
    /// [`SingleUseWrapper`].
    pub fn keyed_digest(&self, params: KeyedDigestParams<'_>) -> HashingKeyedDigestReturn {
        self.custodied_wrapper
            .keyed_digest(params)
            .map_err(HashingDeclarationError::SingleUseWrapper)
    }

    /// Consumes single-use custody once upon valid stage output emission (`SingleUseCommitMode::OutputEmission`).
    pub fn commit_for_output_emission(self) -> SingleUseCommitReturn {
        self.custodied_wrapper.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
    }

    /// Extracts the unconsumed [`SingleUseWrapper`] unchanged by move upon pre-effect refusal.
    #[must_use]
    pub fn into_unconsumed_single_use_wrapper(self) -> SingleUseWrapper {
        self.custodied_wrapper
    }
}

impl Debug for HashingSingleUseInputProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HashingSingleUseInputProduct")
            .field("form", &self.form)
            .field("custodied_wrapper", &self.custodied_wrapper)
            .finish()
    }
}

impl Display for HashingSingleUseInputProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "HashingSingleUseInputProduct(form={}, wrapper={})",
            self.form.single_use_form, self.custodied_wrapper
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for HashingSingleUseInputProduct {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.header_bytes
            .as_slice()
            .ct_eq(other.header_bytes.as_slice())
            & self.custodied_wrapper.ct_eq(&other.custodied_wrapper)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for HashingSingleUseInputProduct {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for HashingSingleUseInputProduct {}
