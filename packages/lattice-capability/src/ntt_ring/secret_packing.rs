//! Constant-time zeroizing [`SecretWrapper`] vector packing and unpacking for [`super::LatticeRingEngine`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
};
use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroize;

use super::interface::{
    LatticeRingError, MAX_MODULE_DIMENSION, MAX_SECRET_PACKED_BOUND, SignedPolynomial,
    SignedPolynomialConstructorParams,
};
use super::interface_ops::LatticeRingEngine;
use super::interface_packing::{
    PackSecretPolynomialsParams, PackSecretPolynomialsPayload, PackSecretPolynomialsReturn,
    PackSecretPolynomialsSuccessReturn, UnpackSecretPolynomialsParams,
    UnpackSecretPolynomialsPayload, UnpackSecretPolynomialsReturn,
    UnpackSecretPolynomialsSuccessReturn,
};
use super::norms_packing::{
    exact_packed_byte_len, pack_bitfields_into, required_signed_bit_width, unpack_bitfields,
};
use super::ring_ops::check_degree_match;

const fn secret_form_descriptor_for_kind(
    material_kind: SecretMaterialKind,
    declared_byte_length: usize,
) -> SecretFormDescriptor {
    match material_kind {
        SecretMaterialKind::IdentitySigningKey => SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length,
        },
        SecretMaterialKind::PostQuantumAnchorKey => SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length,
        },
        SecretMaterialKind::RecipientEnvelopeSecret => {
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length,
            }
        }
        SecretMaterialKind::IssuanceSecret => SecretFormDescriptor::IssuanceSecret {
            declared_byte_length,
        },
        SecretMaterialKind::HolderSeed => SecretFormDescriptor::HolderSeed {
            declared_byte_length,
        },
        SecretMaterialKind::PublisherDerivationSeed => {
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length,
            }
        }
        SecretMaterialKind::WrappingKey => SecretFormDescriptor::WrappingKey {
            declared_byte_length,
        },
        SecretMaterialKind::DecryptedCredential => SecretFormDescriptor::DecryptedCredential {
            declared_byte_length,
        },
        SecretMaterialKind::PieceGroupKey => SecretFormDescriptor::PieceGroupKey {
            declared_byte_length,
        },
        SecretMaterialKind::VerificationSecret => SecretFormDescriptor::VerificationSecret {
            declared_byte_length,
        },
        SecretMaterialKind::CipherState => SecretFormDescriptor::CipherState {
            declared_byte_length,
        },
        SecretMaterialKind::EphemeralPairingSecret => {
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length,
            }
        }
        SecretMaterialKind::TrapdoorSetupIntermediate => {
            SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length,
            }
        }
        SecretMaterialKind::ProtocolWitness => SecretFormDescriptor::ProtocolWitness {
            declared_byte_length,
        },
        SecretMaterialKind::DerivedKeyMaterial => SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length,
        },
        SecretMaterialKind::EntropyDraw => SecretFormDescriptor::EntropyDraw {
            declared_byte_length,
        },
    }
}

impl LatticeRingEngine {
    pub(super) fn pack_secret_polynomials_impl(
        params: PackSecretPolynomialsParams,
        payload: PackSecretPolynomialsPayload<'_>,
    ) -> PackSecretPolynomialsReturn {
        let actual_dimension = payload.polynomials.len();
        if actual_dimension == 0 || actual_dimension > MAX_MODULE_DIMENSION {
            return Err(LatticeRingError::ModuleDimensionOutOfBounds {
                min_dimension: 1,
                max_dimension: MAX_MODULE_DIMENSION,
                actual_dimension,
            });
        }
        if params.coefficient_bound == 0 || params.coefficient_bound > MAX_SECRET_PACKED_BOUND {
            return Err(LatticeRingError::SecretBoundOutOfBounds {
                min_bound: 1,
                max_bound: MAX_SECRET_PACKED_BOUND,
                actual_bound: params.coefficient_bound,
            });
        }
        for poly in payload.polynomials {
            check_degree_match(params.degree, poly.degree())?;
        }

        let required_bits = required_signed_bit_width(params.coefficient_bound);
        let per_poly_bytes = exact_packed_byte_len(params.degree, required_bits);
        let declared_byte_length = actual_dimension.saturating_mul(per_poly_bytes);
        let bound_i128 = i128::from(params.coefficient_bound);

        let mut found_violation = Choice::from(0_u8);
        let mut first_poly_idx: u64 = 0;
        let mut first_coeff_idx: u64 = 0;
        let mut secret_bytes = Vec::with_capacity(declared_byte_length);
        let mut poly_biased = Vec::with_capacity(params.degree.degree());

        for (poly_idx, poly) in payload.polynomials.iter().enumerate() {
            poly_biased.clear();
            let poly_idx_u64 = u64::try_from(poly_idx).unwrap_or(0);
            for (coeff_idx, &coeff) in poly.coefficients().iter().enumerate() {
                let coeff_idx_u64 = u64::try_from(coeff_idx).unwrap_or(0);
                let abs_val = coeff.unsigned_abs();
                let (_, borrow) = params.coefficient_bound.overflowing_sub(abs_val);
                let exceeds = Choice::from(u8::from(borrow));
                let is_first = exceeds & (!found_violation);
                first_poly_idx = u64::conditional_select(&first_poly_idx, &poly_idx_u64, is_first);
                first_coeff_idx =
                    u64::conditional_select(&first_coeff_idx, &coeff_idx_u64, is_first);
                found_violation |= exceeds;

                let safe_coeff = i64::conditional_select(&coeff, &0_i64, exceeds);
                let u_val =
                    u64::try_from(i128::from(safe_coeff).wrapping_add(bound_i128)).unwrap_or(0);
                poly_biased.push(u_val);
            }
            pack_bitfields_into(&poly_biased, required_bits, &mut secret_bytes);
        }
        poly_biased.as_mut_slice().zeroize();
        poly_biased.zeroize();

        if bool::from(found_violation) {
            secret_bytes.as_mut_slice().zeroize();
            secret_bytes.zeroize();
            return Err(LatticeRingError::SecretCoefficientOutOfBounds {
                polynomial_index: usize::try_from(first_poly_idx).unwrap_or(0),
                coefficient_index: usize::try_from(first_coeff_idx).unwrap_or(0),
                max_abs_bound: params.coefficient_bound,
            });
        }

        let form_descriptor =
            secret_form_descriptor_for_kind(params.material_kind, declared_byte_length);
        let secret_wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor,
            secret_bytes,
        })
        .map_err(LatticeRingError::SecretWrapper)?;
        Ok(PackSecretPolynomialsSuccessReturn { secret_wrapper })
    }

    pub(super) fn unpack_secret_polynomials_impl(
        params: UnpackSecretPolynomialsParams,
        payload: UnpackSecretPolynomialsPayload<'_>,
    ) -> UnpackSecretPolynomialsReturn {
        if params.polynomial_count == 0 || params.polynomial_count > MAX_MODULE_DIMENSION {
            return Err(LatticeRingError::ModuleDimensionOutOfBounds {
                min_dimension: 1,
                max_dimension: MAX_MODULE_DIMENSION,
                actual_dimension: params.polynomial_count,
            });
        }
        if params.coefficient_bound == 0 || params.coefficient_bound > MAX_SECRET_PACKED_BOUND {
            return Err(LatticeRingError::SecretBoundOutOfBounds {
                min_bound: 1,
                max_bound: MAX_SECRET_PACKED_BOUND,
                actual_bound: params.coefficient_bound,
            });
        }
        let actual_kind = payload.secret_wrapper.form_descriptor().material_kind();
        if actual_kind != params.expected_material_kind {
            return Err(LatticeRingError::SecretMaterialKindMismatch {
                expected_kind: params.expected_material_kind,
                actual_kind,
            });
        }
        let required_bits = required_signed_bit_width(params.coefficient_bound);
        let per_poly_bytes = exact_packed_byte_len(params.degree, required_bits);
        let expected_bytes = params.polynomial_count.saturating_mul(per_poly_bytes);
        let actual_bytes = payload
            .secret_wrapper
            .form_descriptor()
            .declared_byte_length();
        if actual_bytes != expected_bytes {
            return Err(LatticeRingError::PackedByteLengthMismatch {
                expected_bytes,
                actual_bytes,
            });
        }

        let raw = payload.secret_wrapper.expose_secret_bytes();
        let two_bound = params.coefficient_bound.saturating_mul(2);
        let bound_i128 = i128::from(params.coefficient_bound);
        let d = params.degree.degree();

        let mut found_violation = Choice::from(0_u8);
        let mut first_poly_idx: u64 = 0;
        let mut first_coeff_idx: u64 = 0;
        let mut polynomials = Vec::with_capacity(params.polynomial_count);

        let mut poly_idx: usize = 0;
        while poly_idx < params.polynomial_count {
            let poly_idx_u64 = u64::try_from(poly_idx).unwrap_or(0);
            let start = poly_idx.saturating_mul(per_poly_bytes);
            let end = start.saturating_add(per_poly_bytes);
            let slice = raw.get(start..end).unwrap_or(&[]);
            let mut unpacked = unpack_bitfields(slice, d, required_bits);
            let mut coefficients = Vec::with_capacity(d);

            for (coeff_idx, &u_val) in unpacked.iter().enumerate() {
                let coeff_idx_u64 = u64::try_from(coeff_idx).unwrap_or(0);
                let (_, borrow) = two_bound.overflowing_sub(u_val);
                let exceeds = Choice::from(u8::from(borrow));
                let is_first = exceeds & (!found_violation);
                first_poly_idx = u64::conditional_select(&first_poly_idx, &poly_idx_u64, is_first);
                first_coeff_idx =
                    u64::conditional_select(&first_coeff_idx, &coeff_idx_u64, is_first);
                found_violation |= exceeds;

                let safe_u = u64::conditional_select(&u_val, &params.coefficient_bound, exceeds);
                let signed_val =
                    i64::try_from(i128::from(safe_u).wrapping_sub(bound_i128)).unwrap_or(0);
                coefficients.push(signed_val);
            }
            unpacked.as_mut_slice().zeroize();
            unpacked.zeroize();

            let poly = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
                degree: params.degree,
                coefficients,
            })?;
            polynomials.push(poly);
            poly_idx = poly_idx.saturating_add(1);
        }

        if bool::from(found_violation) {
            drop(polynomials);
            return Err(LatticeRingError::SecretCoefficientOutOfBounds {
                polynomial_index: usize::try_from(first_poly_idx).unwrap_or(0),
                coefficient_index: usize::try_from(first_coeff_idx).unwrap_or(0),
                max_abs_bound: params.coefficient_bound,
            });
        }

        Ok(UnpackSecretPolynomialsSuccessReturn { polynomials })
    }
}
