//! Custody inspection, single-commit consumption with pre-effect move recovery, domain-separated `KMAC256` `keyed_digest`, secret-free `Debug`/`Display`, `ZeroizeOnDrop`, and `test-support` constant-time equality for [`SignedIntentProduct`] and [`ClaimVoucherProduct`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::KeyedDigestParams;
use boundary_wrappers::single_use_wrapper::SingleUseCommitParams;
use zeroize::ZeroizeOnDrop;

use crate::deployment_identity::{
    MAX_PRODUCT_DIGEST_CONTEXT_BYTES, PRODUCT_DIGEST_HEADER_BYTES,
    PRODUCT_DIGEST_LENGTH_PREFIX_BYTES,
};

use super::interface::{
    ClaimVoucherFormDescriptor, DigestContextDimensions,
    INTENT_AND_VOUCHER_KEYED_DIGEST_CUSTOMIZATION, InternalDigestContextDimensionsReturn,
    SignedIntentFormDescriptor,
};
use super::interface_error::IntentAndVoucherFormsError;
use super::interface_products::{
    ClaimVoucherCommitError, ClaimVoucherCommitReturn, ClaimVoucherProduct,
    IntentVoucherCustodyBytesReturn, IntentVoucherKeyedDigestParams,
    IntentVoucherKeyedDigestReturn, SignedIntentCommitError, SignedIntentCommitReturn,
    SignedIntentProduct,
};

const SIGNED_INTENT_PRODUCT_DIGEST_TAG: u8 = 1;
const CLAIM_VOUCHER_PRODUCT_DIGEST_TAG: u8 = 2;

pub(super) fn checked_digest_context_dimensions(
    context_bytes: usize,
) -> InternalDigestContextDimensionsReturn {
    let overflow = || IntentAndVoucherFormsError::DigestTranscriptLengthOverflow { context_bytes };
    let context_len_u32 = u32::try_from(context_bytes).map_err(|_| overflow())?;
    let framed_capacity = PRODUCT_DIGEST_HEADER_BYTES
        .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(context_bytes))
        .ok_or_else(overflow)?;
    Ok(DigestContextDimensions {
        context_len_u32,
        framed_capacity,
    })
}

fn compute_product_keyed_digest(
    product_tag: u8,
    form_wire_code: u8,
    custody: &boundary_wrappers::single_use_wrapper::SingleUseWrapper,
    params: IntentVoucherKeyedDigestParams<'_>,
) -> IntentVoucherKeyedDigestReturn {
    if params.context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
        return Err(IntentAndVoucherFormsError::DigestContextExceedsMaximum {
            actual_bytes: params.context.len(),
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        });
    }
    let dims = checked_digest_context_dimensions(params.context.len())?;
    let mut framed_context = Vec::with_capacity(dims.framed_capacity);
    framed_context.push(product_tag);
    framed_context.push(form_wire_code);
    framed_context.extend_from_slice(&dims.context_len_u32.to_le_bytes());
    framed_context.extend_from_slice(params.context);
    custody
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: INTENT_AND_VOUCHER_KEYED_DIGEST_CUSTOMIZATION,
            context: &framed_context,
        })
        .map_err(IntentAndVoucherFormsError::SingleUseWrapper)
}

impl SignedIntentProduct {
    /// Returns this signed intent's closed [`SignedIntentFormDescriptor`] without exposing private canonical bytes or consuming `self`.
    #[must_use]
    pub const fn form_descriptor(&self) -> SignedIntentFormDescriptor {
        self.form_descriptor
    }

    /// Borrows the private canonical encoding for encrypted at-rest `idempotency-store-port` persistence prior to commit without consuming `self`.
    pub fn expose_for_custody(&self) -> IntentVoucherCustodyBytesReturn<'_> {
        self.custody
            .expose_for_custody()
            .map_err(IntentAndVoucherFormsError::SingleUseWrapper)
    }

    /// Consumes `self` once under `params.mode`, zeroizing private canonical bytes on admission or returning `self` unconsumed inside [`SignedIntentCommitError`] on pre-effect refusal.
    pub fn commit(self, params: SingleUseCommitParams) -> SignedIntentCommitReturn {
        let Self {
            form_descriptor,
            custody,
        } = self;
        match custody.commit(params) {
            Ok(receipt) => Ok(receipt),
            Err(commit_error) => {
                let reason = IntentAndVoucherFormsError::SingleUseWrapper(commit_error.reason);
                let unconsumed_custody = commit_error.into_unconsumed();
                Err(SignedIntentCommitError {
                    reason,
                    unconsumed: Box::new(Self {
                        form_descriptor,
                        custody: unconsumed_custody,
                    }),
                })
            }
        }
    }

    /// Computes a domain-separated `64`-byte `NIST SP 800-185` `KMAC256` [`boundary_wrappers::secret_wrapper::KeyedDigest`] without copying canonical bytes or consuming `self`.
    pub fn keyed_digest(
        &self,
        params: IntentVoucherKeyedDigestParams<'_>,
    ) -> IntentVoucherKeyedDigestReturn {
        compute_product_keyed_digest(
            SIGNED_INTENT_PRODUCT_DIGEST_TAG,
            self.form_descriptor.wire_code(),
            &self.custody,
            params,
        )
    }
}

impl Debug for SignedIntentProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedIntentProduct")
            .field("form_descriptor", &self.form_descriptor)
            .field("custody", &self.custody)
            .finish()
    }
}

impl Display for SignedIntentProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SignedIntentProduct(form={}, custody={})",
            self.form_descriptor.name(),
            self.custody
        )
    }
}

impl ZeroizeOnDrop for SignedIntentProduct {}

impl ClaimVoucherProduct {
    /// Returns this claim voucher's closed [`ClaimVoucherFormDescriptor`] without exposing private canonical bytes or consuming `self`.
    #[must_use]
    pub const fn form_descriptor(&self) -> ClaimVoucherFormDescriptor {
        self.form_descriptor
    }

    /// Borrows the private canonical encoding for encrypted at-rest `idempotency-store-port` persistence prior to commit without consuming `self`.
    pub fn expose_for_custody(&self) -> IntentVoucherCustodyBytesReturn<'_> {
        self.custody
            .expose_for_custody()
            .map_err(IntentAndVoucherFormsError::SingleUseWrapper)
    }

    /// Consumes `self` once under `params.mode`, zeroizing private canonical bytes on admission or returning `self` unconsumed inside [`ClaimVoucherCommitError`] on pre-effect refusal.
    pub fn commit(self, params: SingleUseCommitParams) -> ClaimVoucherCommitReturn {
        let Self {
            form_descriptor,
            custody,
        } = self;
        match custody.commit(params) {
            Ok(receipt) => Ok(receipt),
            Err(commit_error) => {
                let reason = IntentAndVoucherFormsError::SingleUseWrapper(commit_error.reason);
                let unconsumed_custody = commit_error.into_unconsumed();
                Err(ClaimVoucherCommitError {
                    reason,
                    unconsumed: Box::new(Self {
                        form_descriptor,
                        custody: unconsumed_custody,
                    }),
                })
            }
        }
    }

    /// Computes a domain-separated `64`-byte `NIST SP 800-185` `KMAC256` [`boundary_wrappers::secret_wrapper::KeyedDigest`] without copying canonical bytes or consuming `self`.
    pub fn keyed_digest(
        &self,
        params: IntentVoucherKeyedDigestParams<'_>,
    ) -> IntentVoucherKeyedDigestReturn {
        compute_product_keyed_digest(
            CLAIM_VOUCHER_PRODUCT_DIGEST_TAG,
            self.form_descriptor.wire_code(),
            &self.custody,
            params,
        )
    }
}

impl Debug for ClaimVoucherProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaimVoucherProduct")
            .field("form_descriptor", &self.form_descriptor)
            .field("custody", &self.custody)
            .finish()
    }
}

impl Display for ClaimVoucherProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ClaimVoucherProduct(form={}, custody={})",
            self.form_descriptor.name(),
            self.custody
        )
    }
}

impl ZeroizeOnDrop for ClaimVoucherProduct {}

impl SignedIntentCommitError {
    /// Borrows the secret-free [`IntentAndVoucherFormsError`] reason explaining why [`SignedIntentProduct::commit`] refused consumption.
    #[must_use]
    pub const fn reason(&self) -> &IntentAndVoucherFormsError {
        &self.reason
    }

    /// Consumes this pre-effect refusal error and returns the intact unconsumed [`SignedIntentProduct`] by move.
    #[must_use]
    pub fn into_unconsumed(self) -> SignedIntentProduct {
        *self.unconsumed
    }
}

impl Debug for SignedIntentCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedIntentCommitError")
            .field("reason", &self.reason)
            .field("unconsumed", &self.unconsumed)
            .finish()
    }
}

impl Display for SignedIntentCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "signed-intent commit refused for {}: {}",
            self.unconsumed.form_descriptor().name(),
            self.reason
        )
    }
}

impl Error for SignedIntentCommitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

impl ClaimVoucherCommitError {
    /// Borrows the secret-free [`IntentAndVoucherFormsError`] reason explaining why [`ClaimVoucherProduct::commit`] refused consumption.
    #[must_use]
    pub const fn reason(&self) -> &IntentAndVoucherFormsError {
        &self.reason
    }

    /// Consumes this pre-effect refusal error and returns the intact unconsumed [`ClaimVoucherProduct`] by move.
    #[must_use]
    pub fn into_unconsumed(self) -> ClaimVoucherProduct {
        *self.unconsumed
    }
}

impl Debug for ClaimVoucherCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaimVoucherCommitError")
            .field("reason", &self.reason)
            .field("unconsumed", &self.unconsumed)
            .finish()
    }
}

impl Display for ClaimVoucherCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "claim-voucher commit refused for {}: {}",
            self.unconsumed.form_descriptor().name(),
            self.reason
        )
    }
}

impl Error for ClaimVoucherCommitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for SignedIntentProduct {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        let form_match = self
            .form_descriptor
            .wire_code()
            .ct_eq(&other.form_descriptor.wire_code());
        let custody_match = self.custody.ct_eq(&other.custody);
        form_match & custody_match
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SignedIntentProduct {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SignedIntentProduct {}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for ClaimVoucherProduct {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        let form_match = self
            .form_descriptor
            .wire_code()
            .ct_eq(&other.form_descriptor.wire_code());
        let custody_match = self.custody.ct_eq(&other.custody);
        form_match & custody_match
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ClaimVoucherProduct {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ClaimVoucherProduct {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SignedIntentCommitError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed == other.unconsumed
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SignedIntentCommitError {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ClaimVoucherCommitError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed == other.unconsumed
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ClaimVoucherCommitError {}
