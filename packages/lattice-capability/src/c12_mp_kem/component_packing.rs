//! Canonical boundary-component serialization and deserialization for `C12-MP` public parameters (`PACKED_MATRIX_A_MAGIC`,
//! `u64le` syndrome `u`, and `PACKED_HINT_ZPUB_MAGIC` with `verify_hint_kernel_relation`).

use protocol_products::credential_forms::{
    MAX_C12_MP_HINT_Z_PUB_BYTES, MAX_C12_MP_MATRIX_A_BYTES, MAX_C12_MP_SYNDROME_U_BYTES,
    MIN_C12_MP_HINT_Z_PUB_BYTES, MIN_C12_MP_MATRIX_A_BYTES, MIN_C12_MP_SYNDROME_U_BYTES,
};

use crate::discrete_gaussian::IDiscreteGaussianCapability;
use crate::mp12_trapdoor::{
    ExpandABarPrimeParams, ExpandABarPrimePayload, HINT_COLUMN_COUNT, IMp12TrapdoorCapability,
    Mp12ErasedRzHintBundle, Mp12ErasedRzHintBundleConstructorParams, Mp12HintColumnKind,
    Mp12PlantedBezoutHintBundle, Mp12PlantedBezoutHintBundleConstructorParams,
    Mp12PublicParityMatrix, Mp12PublicParityMatrixConstructorParams,
    VerifyHintKernelRelationParams, VerifyHintKernelRelationPayload,
};
use crate::ntt_ring::{
    CyclotomicDegree, ILatticeRingCapability, MAX_SECRET_PACKED_BOUND,
    PackBitPackedPolynomialParams, PackBitPackedPolynomialPayload,
    PackSignedBitPackedPolynomialParams, PackSignedBitPackedPolynomialPayload,
    PackU64LeCoeffsParams, PackU64LeCoeffsPayload, RingPolynomial, UnpackBitPackedPolynomialParams,
    UnpackBitPackedPolynomialPayload, UnpackSignedBitPackedPolynomialParams,
    UnpackSignedBitPackedPolynomialPayload, UnpackU64LeCoeffsParams, UnpackU64LeCoeffsPayload,
};

use super::component_headers::{
    PACKED_HINT_ZPUB_HEADER_BYTES, parse_hint_z_pub_header, parse_matrix_a_header,
};
use super::descriptors::{
    BYTES_PER_BIT_D256, PACKED_MATRIX_A_HEADER_BYTES, required_signed_bit_width_d256,
};
use super::interface::{
    C12MpComponentKind, C12MpKemError, C12MpParameterDescriptor, C12MpPublicHint,
    C12MpPublicParameters, C12MpPublicParametersConstructorParams, InternalBytesReturn,
    InternalPublicHintReturn, InternalRingPolysReturn, PACKED_HINT_ZPUB_MAGIC,
    PACKED_MATRIX_A_MAGIC, PackedC12MpPublicParameters,
};
use super::interface_ops::{
    C12MpKemEngine, PackPublicParametersParams, PackPublicParametersPayload,
    PackPublicParametersReturn, PackPublicParametersSuccessReturn, UnpackPublicParametersParams,
    UnpackPublicParametersPayload, UnpackPublicParametersReturn,
    UnpackPublicParametersSuccessReturn,
};
use super::public_bundles::validate_non_zero_bounded_slice;

const MIN_PUBLIC_HINT_PACK_BOUND: u64 = 128;

impl<R, G, T> C12MpKemEngine<R, G, T>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
    T: IMp12TrapdoorCapability,
{
    pub(super) fn encode_matrix_a_bytes(
        &self,
        descriptor: &C12MpParameterDescriptor,
        parity_matrix: &Mp12PublicParityMatrix,
        public_hint: &C12MpPublicHint,
    ) -> InternalBytesReturn {
        let gad = descriptor.gadget_descriptor();
        let ring = gad.ring().clone();
        let bit_width = ring.modulus_bits();
        let mut out = Vec::with_capacity(descriptor.packed_matrix_a_byte_length());
        out.extend_from_slice(&PACKED_MATRIX_A_MAGIC);
        out.extend_from_slice(
            &u64::try_from(gad.degree().degree())
                .unwrap_or(0)
                .to_le_bytes(),
        );
        out.extend_from_slice(&ring.modulus().to_le_bytes());
        out.extend_from_slice(&u64::try_from(gad.module_rank()).unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&gad.gadget_base().to_le_bytes());
        out.push(descriptor.hint_kind().tag());
        out.push(descriptor.credential_form().wire_code());
        out.extend_from_slice(parity_matrix.seed_a_bar());

        for row in parity_matrix.a_gadget_rows() {
            for poly in row {
                let packed = self
                    .ring_capability
                    .pack_bit_packed_polynomial(
                        PackBitPackedPolynomialParams {
                            ring: ring.clone(),
                            bit_width,
                        },
                        PackBitPackedPolynomialPayload { polynomial: poly },
                    )
                    .map_err(C12MpKemError::LatticeRing)?
                    .bytes;
                out.extend_from_slice(&packed);
            }
        }
        for col in public_hint.a1_columns() {
            for poly in col {
                let packed = self
                    .ring_capability
                    .pack_bit_packed_polynomial(
                        PackBitPackedPolynomialParams {
                            ring: ring.clone(),
                            bit_width,
                        },
                        PackBitPackedPolynomialPayload { polynomial: poly },
                    )
                    .map_err(C12MpKemError::LatticeRing)?
                    .bytes;
                out.extend_from_slice(&packed);
            }
        }
        Ok(out)
    }

    pub(super) fn encode_syndrome_u_bytes(
        &self,
        descriptor: &C12MpParameterDescriptor,
        target_syndrome_u: &[RingPolynomial],
    ) -> InternalBytesReturn {
        let ring = descriptor.gadget_descriptor().ring().clone();
        let mut out = Vec::with_capacity(descriptor.packed_syndrome_u_byte_length());
        for poly in target_syndrome_u {
            let packed = self
                .ring_capability
                .pack_u64le_coeffs(
                    PackU64LeCoeffsParams { ring: ring.clone() },
                    PackU64LeCoeffsPayload { polynomial: poly },
                )
                .map_err(C12MpKemError::LatticeRing)?
                .packed;
            out.extend_from_slice(packed.le_bytes());
        }
        Ok(out)
    }

    pub(super) fn encode_public_hint_bytes(
        &self,
        descriptor: &C12MpParameterDescriptor,
        public_hint: &C12MpPublicHint,
    ) -> InternalBytesReturn {
        let gad = descriptor.gadget_descriptor();
        let mut max_abs: u64 = MIN_PUBLIC_HINT_PACK_BOUND;
        let polys: Vec<&crate::ntt_ring::SignedPolynomial> = match public_hint {
            C12MpPublicHint::ErasedRz(bundle) => {
                let mut list: Vec<&crate::ntt_ring::SignedPolynomial> =
                    bundle.z_top().iter().collect();
                list.push(bundle.m2());
                list
            }
            C12MpPublicHint::PlantedBezout(bundle) => {
                let mut list: Vec<&crate::ntt_ring::SignedPolynomial> =
                    bundle.d_tilde().iter().collect();
                list.push(bundle.bezout_one_plus_fg());
                list.push(bundle.bezout_f());
                list.push(bundle.gram_polynomial());
                list
            }
        };
        for poly in &polys {
            for &c in poly.coefficients() {
                let abs_val = c.unsigned_abs();
                if abs_val > max_abs {
                    max_abs = abs_val;
                }
            }
        }
        let coeff_bound = max_abs.min(MAX_SECRET_PACKED_BOUND);
        let bit_width = required_signed_bit_width_d256(coeff_bound);
        let bits_usize = usize::try_from(bit_width).unwrap_or(0);
        let total_capacity = PACKED_HINT_ZPUB_HEADER_BYTES.saturating_add(
            polys
                .len()
                .saturating_mul(BYTES_PER_BIT_D256.saturating_mul(bits_usize)),
        );
        let mut out = Vec::with_capacity(total_capacity);
        out.extend_from_slice(&PACKED_HINT_ZPUB_MAGIC);
        out.extend_from_slice(
            &u64::try_from(gad.degree().degree())
                .unwrap_or(0)
                .to_le_bytes(),
        );
        out.extend_from_slice(&gad.ring().modulus().to_le_bytes());
        out.extend_from_slice(&u64::try_from(gad.module_rank()).unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&gad.gadget_base().to_le_bytes());
        out.push(public_hint.kind().tag());
        out.extend_from_slice(&coeff_bound.to_le_bytes());
        out.extend_from_slice(&bit_width.to_le_bytes());

        for poly in polys {
            let bytes = self
                .ring_capability
                .pack_signed_bit_packed_polynomial(
                    PackSignedBitPackedPolynomialParams {
                        degree: CyclotomicDegree::Primary256,
                        coefficient_bound: coeff_bound,
                        bit_width,
                    },
                    PackSignedBitPackedPolynomialPayload { polynomial: poly },
                )
                .map_err(C12MpKemError::LatticeRing)?
                .bytes;
            out.extend_from_slice(&bytes);
        }
        if !(MIN_C12_MP_HINT_Z_PUB_BYTES..=MAX_C12_MP_HINT_Z_PUB_BYTES).contains(&out.len()) {
            return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                component: C12MpComponentKind::PublicHintZPub,
                min_bytes: MIN_C12_MP_HINT_Z_PUB_BYTES,
                max_bytes: MAX_C12_MP_HINT_Z_PUB_BYTES,
                actual_bytes: out.len(),
            });
        }
        Ok(out)
    }

    pub(super) fn pack_public_parameters_impl(
        &self,
        _params: PackPublicParametersParams,
        payload: PackPublicParametersPayload<'_>,
    ) -> PackPublicParametersReturn {
        let pp = payload.public_parameters;
        let desc = pp.descriptor();
        let matrix_a_bytes =
            self.encode_matrix_a_bytes(desc, pp.parity_matrix(), pp.public_hint())?;
        let target_syndrome_u_bytes = self.encode_syndrome_u_bytes(desc, pp.target_syndrome_u())?;
        let public_hint_z_pub_bytes = self.encode_public_hint_bytes(desc, pp.public_hint())?;
        Ok(PackPublicParametersSuccessReturn {
            packed: PackedC12MpPublicParameters {
                matrix_a_bytes,
                target_syndrome_u_bytes,
                public_hint_z_pub_bytes,
            },
        })
    }

    fn decode_public_hint_from_bytes(
        &self,
        descriptor: &C12MpParameterDescriptor,
        a1_columns: Vec<Vec<RingPolynomial>>,
        hint_bytes: &[u8],
    ) -> InternalPublicHintReturn {
        let header = parse_hint_z_pub_header(hint_bytes, descriptor)?;
        let mut polys = Vec::with_capacity(header.poly_count);
        for idx in 0..header.poly_count {
            let start = PACKED_HINT_ZPUB_HEADER_BYTES
                .saturating_add(idx.saturating_mul(header.per_poly_bytes));
            let end = start.saturating_add(header.per_poly_bytes);
            let slice = hint_bytes
                .get(start..end)
                .ok_or(C12MpKemError::PackedHeaderInvalid {
                    component: C12MpComponentKind::PublicHintZPub,
                })?;
            let poly = self
                .ring_capability
                .unpack_signed_bit_packed_polynomial(
                    UnpackSignedBitPackedPolynomialParams {
                        degree: CyclotomicDegree::Primary256,
                        coefficient_bound: header.coeff_bound,
                        bit_width: header.bit_width,
                    },
                    UnpackSignedBitPackedPolynomialPayload { bytes: slice },
                )
                .map_err(C12MpKemError::LatticeRing)?
                .polynomial;
            polys.push(poly);
        }

        let gad = descriptor.gadget_descriptor().clone();
        match header.hint_kind {
            Mp12HintColumnKind::ErasedRzLinearHint => {
                let Some(m2) = polys.pop() else {
                    return Err(C12MpKemError::PackedHeaderInvalid {
                        component: C12MpComponentKind::PublicHintZPub,
                    });
                };
                let bundle =
                    Mp12ErasedRzHintBundle::try_new(Mp12ErasedRzHintBundleConstructorParams {
                        descriptor: gad,
                        a1_columns,
                        z_top: polys,
                        m2,
                    })
                    .map_err(C12MpKemError::Mp12Trapdoor)?;
                Ok(C12MpPublicHint::ErasedRz(bundle))
            }
            Mp12HintColumnKind::PlantedBezoutHint => {
                let Some(gram_polynomial) = polys.pop() else {
                    return Err(C12MpKemError::PackedHeaderInvalid {
                        component: C12MpComponentKind::PublicHintZPub,
                    });
                };
                let Some(bezout_f) = polys.pop() else {
                    return Err(C12MpKemError::PackedHeaderInvalid {
                        component: C12MpComponentKind::PublicHintZPub,
                    });
                };
                let Some(bezout_one_plus_fg) = polys.pop() else {
                    return Err(C12MpKemError::PackedHeaderInvalid {
                        component: C12MpComponentKind::PublicHintZPub,
                    });
                };
                let bundle = Mp12PlantedBezoutHintBundle::try_new(
                    Mp12PlantedBezoutHintBundleConstructorParams {
                        descriptor: gad,
                        a1_columns,
                        d_tilde: polys,
                        bezout_one_plus_fg,
                        bezout_f,
                        gram_polynomial,
                    },
                )
                .map_err(C12MpKemError::Mp12Trapdoor)?;
                Ok(C12MpPublicHint::PlantedBezout(bundle))
            }
        }
    }

    fn decode_syndrome_u_from_bytes(
        &self,
        descriptor: &C12MpParameterDescriptor,
        u_bytes: &[u8],
    ) -> InternalRingPolysReturn {
        let gad = descriptor.gadget_descriptor();
        let ring = gad.ring().clone();
        let nu = gad.module_rank();
        let per_u = ring.u64le_byte_length();
        let expected_u_bytes = descriptor.packed_syndrome_u_byte_length();
        if u_bytes.len() != expected_u_bytes {
            return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                component: C12MpComponentKind::TargetSyndromeU,
                min_bytes: expected_u_bytes,
                max_bytes: expected_u_bytes,
                actual_bytes: u_bytes.len(),
            });
        }
        let mut target_syndrome_u = Vec::with_capacity(nu);
        for row in 0..nu {
            let start = row.saturating_mul(per_u);
            let end = start.saturating_add(per_u);
            let slice = u_bytes.get(start..end).unwrap_or(&[]);
            let poly = self
                .ring_capability
                .unpack_u64le_coeffs(
                    UnpackU64LeCoeffsParams { ring: ring.clone() },
                    UnpackU64LeCoeffsPayload { bytes: slice },
                )
                .map_err(C12MpKemError::LatticeRing)?
                .polynomial;
            target_syndrome_u.push(poly);
        }
        Ok(target_syndrome_u)
    }

    pub(super) fn unpack_public_parameters_impl(
        &self,
        params: UnpackPublicParametersParams,
        payload: UnpackPublicParametersPayload<'_>,
    ) -> UnpackPublicParametersReturn {
        validate_non_zero_bounded_slice(
            payload.matrix_a_bytes,
            C12MpComponentKind::MatrixA,
            MIN_C12_MP_MATRIX_A_BYTES,
            MAX_C12_MP_MATRIX_A_BYTES,
        )?;
        validate_non_zero_bounded_slice(
            payload.target_syndrome_u_bytes,
            C12MpComponentKind::TargetSyndromeU,
            MIN_C12_MP_SYNDROME_U_BYTES,
            MAX_C12_MP_SYNDROME_U_BYTES,
        )?;
        validate_non_zero_bounded_slice(
            payload.public_hint_z_pub_bytes,
            C12MpComponentKind::PublicHintZPub,
            MIN_C12_MP_HINT_Z_PUB_BYTES,
            MAX_C12_MP_HINT_Z_PUB_BYTES,
        )?;

        let desc = &params.expected_descriptor;
        let mat_header = parse_matrix_a_header(payload.matrix_a_bytes, desc)?;
        let gad = desc.gadget_descriptor();
        let ring = gad.ring().clone();
        let bit_width = ring.modulus_bits();
        let nu = gad.module_rank();
        let w = gad.gadget_columns();

        let a_bar_prime_rows = self
            .trapdoor_capability
            .expand_a_bar_prime(
                ExpandABarPrimeParams {
                    descriptor: gad.clone(),
                },
                ExpandABarPrimePayload {
                    seed_a_bar: &mat_header.seed_a_bar,
                    transcript_context: b"",
                },
            )
            .map_err(C12MpKemError::Mp12Trapdoor)?
            .a_bar_prime_rows;

        let mut offset = PACKED_MATRIX_A_HEADER_BYTES;
        let mut a_gadget_rows = Vec::with_capacity(nu);
        for _ in 0..nu {
            let mut row = Vec::with_capacity(w);
            for _ in 0..w {
                let end = offset.saturating_add(mat_header.per_poly_bytes);
                let slice = payload.matrix_a_bytes.get(offset..end).ok_or(
                    C12MpKemError::PackedHeaderInvalid {
                        component: C12MpComponentKind::MatrixA,
                    },
                )?;
                let poly = self
                    .ring_capability
                    .unpack_bit_packed_polynomial(
                        UnpackBitPackedPolynomialParams {
                            ring: ring.clone(),
                            bit_width,
                        },
                        UnpackBitPackedPolynomialPayload { bytes: slice },
                    )
                    .map_err(C12MpKemError::LatticeRing)?
                    .polynomial;
                row.push(poly);
                offset = end;
            }
            a_gadget_rows.push(row);
        }

        let mut a1_columns = Vec::with_capacity(HINT_COLUMN_COUNT);
        for _ in 0..HINT_COLUMN_COUNT {
            let mut col = Vec::with_capacity(nu);
            for _ in 0..nu {
                let end = offset.saturating_add(mat_header.per_poly_bytes);
                let slice = payload.matrix_a_bytes.get(offset..end).ok_or(
                    C12MpKemError::PackedHeaderInvalid {
                        component: C12MpComponentKind::MatrixA,
                    },
                )?;
                let poly = self
                    .ring_capability
                    .unpack_bit_packed_polynomial(
                        UnpackBitPackedPolynomialParams {
                            ring: ring.clone(),
                            bit_width,
                        },
                        UnpackBitPackedPolynomialPayload { bytes: slice },
                    )
                    .map_err(C12MpKemError::LatticeRing)?
                    .polynomial;
                col.push(poly);
                offset = end;
            }
            a1_columns.push(col);
        }

        let parity_matrix =
            Mp12PublicParityMatrix::try_new(Mp12PublicParityMatrixConstructorParams {
                descriptor: gad.clone(),
                seed_a_bar: mat_header.seed_a_bar,
                a_bar_prime_rows,
                a_gadget_rows,
            })
            .map_err(C12MpKemError::Mp12Trapdoor)?;
        let public_hint =
            self.decode_public_hint_from_bytes(desc, a1_columns, payload.public_hint_z_pub_bytes)?;
        self.trapdoor_capability
            .verify_hint_kernel_relation(
                VerifyHintKernelRelationParams,
                VerifyHintKernelRelationPayload {
                    parity_matrix: &parity_matrix,
                    hint_bundle: public_hint.as_hint_bundle_ref(),
                },
            )
            .map_err(C12MpKemError::Mp12Trapdoor)?;
        let target_syndrome_u =
            self.decode_syndrome_u_from_bytes(desc, payload.target_syndrome_u_bytes)?;

        let public_parameters =
            C12MpPublicParameters::try_new(C12MpPublicParametersConstructorParams {
                descriptor: params.expected_descriptor,
                parity_matrix,
                public_hint,
                target_syndrome_u,
                packed_components: PackedC12MpPublicParameters {
                    matrix_a_bytes: payload.matrix_a_bytes.to_vec(),
                    target_syndrome_u_bytes: payload.target_syndrome_u_bytes.to_vec(),
                    public_hint_z_pub_bytes: payload.public_hint_z_pub_bytes.to_vec(),
                },
            })?;
        Ok(UnpackPublicParametersSuccessReturn { public_parameters })
    }
}
