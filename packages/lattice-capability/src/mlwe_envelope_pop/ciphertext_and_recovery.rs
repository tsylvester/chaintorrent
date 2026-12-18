//! Validated [`super::MlweEnvelopeCiphertext`] construction/getters and move-only pre-effect recovery error
//! [`super::MlweSingleUseMaskError`] infallible constructor, accessors, redaction, and `ConstantTimeEq`.

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
#[cfg(any(test, feature = "test-support"))]
use subtle::{Choice, ConstantTimeEq};

use crate::ntt_ring::RingPolynomial;

use super::descriptors::{is_all_zero_bytes, is_all_zero_ring_polys};
use super::interface::{
    MlweEnvelopeCiphertext, MlweEnvelopeCiphertextConstructorParams,
    MlweEnvelopeCiphertextTryNewReturn, MlweEnvelopeParameterSet, MlweEnvelopePopError,
    MlwePackedComponent, MlweSingleUseMaskError, MlweSingleUseMaskErrorConstructorParams,
};

impl MlweEnvelopeCiphertext {
    /// Validates `u_{kem}`, `v_{kem}`, `ct_{pay}`, exact bit-packed byte widths, and non-zero ciphertext hygiene.
    pub fn try_new(
        params: MlweEnvelopeCiphertextConstructorParams,
    ) -> MlweEnvelopeCiphertextTryNewReturn {
        let nu_env = params.parameters.nu_env();
        let e_rest_len = params.parameters.e_rest_len();
        if params.u_kem.len() != nu_env {
            return Err(MlweEnvelopePopError::VectorLengthMismatch {
                expected_length: nu_env,
                actual_length: params.u_kem.len(),
            });
        }
        if params.ct_pay_polynomials.len() != e_rest_len {
            return Err(MlweEnvelopePopError::VectorLengthMismatch {
                expected_length: e_rest_len,
                actual_length: params.ct_pay_polynomials.len(),
            });
        }
        let expected_ring = params.parameters.payload_ring();
        for poly in params
            .u_kem
            .iter()
            .chain(std::iter::once(&params.v_kem))
            .chain(&params.ct_pay_polynomials)
        {
            if poly.ring() != expected_ring {
                return Err(MlweEnvelopePopError::ParameterSetMismatch);
            }
        }
        let expected_kem_bytes = params.parameters.ct_kem_packed_bytes();
        if params.kem_ciphertext_ct_kem.len() != expected_kem_bytes {
            return Err(MlweEnvelopePopError::PackedByteLengthMismatch {
                component: MlwePackedComponent::KemCiphertextCtKem,
                expected_bytes: expected_kem_bytes,
                actual_bytes: params.kem_ciphertext_ct_kem.len(),
            });
        }
        let expected_pay_bytes = params.parameters.ct_pay_packed_bytes();
        if params.payload_stream_ct_pay.len() != expected_pay_bytes {
            return Err(MlweEnvelopePopError::PackedByteLengthMismatch {
                component: MlwePackedComponent::PayloadStreamCtPay,
                expected_bytes: expected_pay_bytes,
                actual_bytes: params.payload_stream_ct_pay.len(),
            });
        }

        let kem_zero = is_all_zero_ring_polys(&params.u_kem)
            && is_all_zero_ring_polys(std::slice::from_ref(&params.v_kem));
        let pay_zero = is_all_zero_ring_polys(&params.ct_pay_polynomials);
        if kem_zero
            || pay_zero
            || is_all_zero_bytes(&params.kem_ciphertext_ct_kem)
            || is_all_zero_bytes(&params.payload_stream_ct_pay)
        {
            return Err(MlweEnvelopePopError::DegenerateZeroCiphertext);
        }

        Ok(Self {
            parameters: params.parameters,
            u_kem: params.u_kem,
            v_kem: params.v_kem,
            ct_pay_polynomials: params.ct_pay_polynomials,
            kem_ciphertext_ct_kem: params.kem_ciphertext_ct_kem,
            payload_stream_ct_pay: params.payload_stream_ct_pay,
        })
    }

    /// Returns the governing validated [`MlweEnvelopeParameterSet`].
    #[must_use]
    pub const fn parameters(&self) -> &MlweEnvelopeParameterSet {
        &self.parameters
    }

    /// Borrows `u_{kem} ∈ R_p^{ν_{env}}`.
    #[must_use]
    pub fn u_kem(&self) -> &[RingPolynomial] {
        &self.u_kem
    }

    /// Borrows `v_{kem} ∈ R_p`.
    #[must_use]
    pub const fn v_kem(&self) -> &RingPolynomial {
        &self.v_kem
    }

    /// Borrows `ct_{pay} ∈ R_p^{e\_rest\_len}`.
    #[must_use]
    pub fn ct_pay_polynomials(&self) -> &[RingPolynomial] {
        &self.ct_pay_polynomials
    }

    /// Borrows bit-packed `ct_{kem}` wire bytes.
    #[must_use]
    pub fn kem_ciphertext_ct_kem(&self) -> &[u8] {
        &self.kem_ciphertext_ct_kem
    }

    /// Borrows bit-packed `ct_{pay}` wire bytes.
    #[must_use]
    pub fn payload_stream_ct_pay(&self) -> &[u8] {
        &self.payload_stream_ct_pay
    }
}

impl Debug for MlweSingleUseMaskErrorConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlweSingleUseMaskErrorConstructorParams")
            .field("reason", &self.reason)
            .field("unconsumed_form", &self.unconsumed.form_descriptor())
            .finish()
    }
}

use super::interface_containers::MlweSingleUseMaskErrorData;

impl MlweSingleUseMaskError {
    /// Infallibly constructs a move-only [`MlweSingleUseMaskError`] over `params` with zero runtime checks.
    #[must_use]
    pub fn new(params: MlweSingleUseMaskErrorConstructorParams) -> Self {
        Self {
            inner: Box::new(MlweSingleUseMaskErrorData {
                reason: params.reason,
                unconsumed: params.unconsumed,
            }),
        }
    }

    /// Borrows the secret-free [`MlweEnvelopePopError`] refusal reason without consuming `self`.
    #[must_use]
    pub fn reason(&self) -> &MlweEnvelopePopError {
        &self.inner.reason
    }

    /// Returns the closed [`SingleUseFormDescriptor`] of the preserved unconsumed wrapper without consuming `self`.
    #[must_use]
    pub fn unconsumed_form_descriptor(&self) -> SingleUseFormDescriptor {
        self.inner.unconsumed.form_descriptor()
    }

    /// Consumes this error by move to recover the intact unconsumed [`SingleUseWrapper`].
    #[must_use]
    pub fn into_unconsumed(self) -> SingleUseWrapper {
        self.inner.unconsumed
    }
}

impl Debug for MlweSingleUseMaskError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlweSingleUseMaskError")
            .field("reason", &self.inner.reason)
            .field("unconsumed_form", &self.inner.unconsumed.form_descriptor())
            .finish()
    }
}

impl Display for MlweSingleUseMaskError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "MlweSingleUseMaskError(reason={}, unconsumed={})",
            self.inner.reason,
            self.inner.unconsumed.form_descriptor()
        )
    }
}

impl Error for MlweSingleUseMaskError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.inner.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for MlweSingleUseMaskError {
    fn ct_eq(&self, other: &Self) -> Choice {
        Choice::from(u8::from(self.inner.reason == other.inner.reason))
            & self.inner.unconsumed.ct_eq(&other.inner.unconsumed)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for MlweSingleUseMaskError {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for MlweSingleUseMaskError {}
