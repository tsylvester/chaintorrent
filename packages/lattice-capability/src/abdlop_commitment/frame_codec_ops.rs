//! Canonical `BS33` `LittleEndianU64Coeffs` `FieldFrame` serialization and deserialization for
//! [`super::AbdlopCommitment`] on [`super::AbdlopCommitmentEngine`].

use canonical_codec::field_frame::{
    ByteLengthBounds, DecodeFrameParams, DecodeFramePayload, EncodeFrameParams, EncodeFramePayload,
    FieldDescriptor, FieldFrame, FieldFrameCodec, FieldFrameCodecConstructorParams,
    FieldFrameConstructorParams, FieldFrameSchema, FieldFrameSchemaConstructorParams, FieldValue,
    ICanonicalWordCodec, LittleEndianU64Coeffs, LittleEndianU64CoeffsConstructorParams,
    MAX_FIELD_FRAME_BYTES,
};

use crate::discrete_gaussian::IDiscreteGaussianCapability;
use crate::ntt_ring::{
    CrtRingPolynomial, CrtRingPolynomialConstructorParams, ILatticeRingCapability,
    PrimeRingDescriptor, RingPolynomial, RingPolynomialConstructorParams,
};

use super::interface::{
    AbdlopCommitment, AbdlopCommitmentEngine, AbdlopCommitmentError, AbdlopModulusRingSource,
    AbdlopPolynomialRepresentation, AbdlopRingElement, AbdlopRingElementConstructorParams,
};
use super::interface_ops::{
    DecodeCommitmentFrameParams, DecodeCommitmentFramePayload, DecodeCommitmentFrameReturn,
    DecodeCommitmentFrameSuccessReturn, EncodeCommitmentFrameParams, EncodeCommitmentFramePayload,
    EncodeCommitmentFrameReturn, EncodeCommitmentFrameSuccessReturn,
};

fn commitment_field_frame_schema() -> Result<FieldFrameSchema, AbdlopCommitmentError> {
    let bounds = ByteLengthBounds {
        min_bytes: 0,
        max_bytes: MAX_FIELD_FRAME_BYTES,
    };
    FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors: vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint16,
            FieldDescriptor::Bool,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint32,
            FieldDescriptor::Uint32,
            FieldDescriptor::Uint32,
            FieldDescriptor::Bytes(bounds),
            FieldDescriptor::Bytes(bounds),
            FieldDescriptor::Bytes(bounds),
            FieldDescriptor::Bytes(bounds),
        ],
        max_encoded_bytes: MAX_FIELD_FRAME_BYTES,
    })
    .map_err(AbdlopCommitmentError::CanonicalCodec)
}

fn pack_u64le_slot(modulus: u64, elements: &[&[u64]]) -> Result<Vec<u8>, AbdlopCommitmentError> {
    if elements.is_empty() {
        return Ok(Vec::new());
    }
    let total_coeffs: usize = elements
        .iter()
        .fold(0_usize, |acc, s| acc.saturating_add(s.len()));
    let mut raw = Vec::with_capacity(total_coeffs.saturating_mul(8));
    for slice in elements {
        for &c in *slice {
            raw.extend_from_slice(&c.to_le_bytes());
        }
    }
    let validated = LittleEndianU64Coeffs::try_new(LittleEndianU64CoeffsConstructorParams {
        modulus,
        little_endian_bytes: raw,
    })
    .map_err(AbdlopCommitmentError::EndianBoundary)?;
    Ok(validated.le_bytes().to_vec())
}

fn unpack_u64le_slot(
    ring: &PrimeRingDescriptor,
    expected_poly_count: usize,
    raw_bytes: &[u8],
) -> Result<Vec<RingPolynomial>, AbdlopCommitmentError> {
    if expected_poly_count == 0 {
        if !raw_bytes.is_empty() {
            return Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding);
        }
        return Ok(Vec::new());
    }
    let validated = LittleEndianU64Coeffs::try_new(LittleEndianU64CoeffsConstructorParams {
        modulus: ring.modulus(),
        little_endian_bytes: raw_bytes.to_vec(),
    })
    .map_err(AbdlopCommitmentError::EndianBoundary)?;
    let d = ring.degree().degree();
    let expected_total = expected_poly_count.saturating_mul(d);
    if validated.coefficients().len() != expected_total {
        return Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding);
    }
    let mut polys = Vec::with_capacity(expected_poly_count);
    for chunk in validated.coefficients().chunks_exact(d) {
        polys.push(
            RingPolynomial::try_new(RingPolynomialConstructorParams {
                ring: ring.clone(),
                coefficients: chunk.to_vec(),
            })
            .map_err(AbdlopCommitmentError::LatticeRing)?,
        );
    }
    Ok(polys)
}

impl<R: ILatticeRingCapability, G: IDiscreteGaussianCapability> AbdlopCommitmentEngine<R, G> {
    /// Serializes `payload.commitment` deterministically into a canonical `12`-field `BS33` `FieldFrame`.
    pub(super) fn encode_commitment_frame_impl(
        &self,
        params: EncodeCommitmentFrameParams,
        payload: EncodeCommitmentFramePayload<'_>,
    ) -> EncodeCommitmentFrameReturn {
        let abdlop = &params.abdlop;
        let ring = abdlop.modulus_ring();
        let n = abdlop.ajtai_rows_n();
        let ell = abdlop.bdlop_rows_ell();

        if payload.commitment.t_a_high.len() != n {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: n,
                actual_length: payload.commitment.t_a_high.len(),
            });
        }
        if payload.commitment.t_b.len() != ell {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: ell,
                actual_length: payload.commitment.t_b.len(),
            });
        }
        for el in payload
            .commitment
            .t_a_high
            .iter()
            .chain(&payload.commitment.t_b)
        {
            if el.modulus_ring() != ring {
                return Err(AbdlopCommitmentError::ModulusRingMismatch {
                    expected_degree: ring.degree(),
                    expected_modulus: ring.modulus(),
                    actual_degree: el.degree(),
                    actual_modulus: el.modulus_ring().modulus(),
                });
            }
        }

        let (p_mod, aux_mod_or_zero, ta_prim, ta_aux, tb_prim, tb_aux) = match ring.source() {
            AbdlopModulusRingSource::SinglePrime(r) => {
                let ta_slices: Vec<&[u64]> = payload
                    .commitment
                    .t_a_high
                    .iter()
                    .map(AbdlopRingElement::primary_coefficients)
                    .collect();
                let tb_slices: Vec<&[u64]> = payload
                    .commitment
                    .t_b
                    .iter()
                    .map(AbdlopRingElement::primary_coefficients)
                    .collect();
                (
                    r.modulus(),
                    0_u64,
                    pack_u64le_slot(r.modulus(), &ta_slices)?,
                    Vec::new(),
                    pack_u64le_slot(r.modulus(), &tb_slices)?,
                    Vec::new(),
                )
            }
            AbdlopModulusRingSource::CompositeCrt(crt) => {
                let p = crt.primary_ring().modulus();
                let q2 = crt.auxiliary_ring().modulus();
                let ta_p: Vec<&[u64]> = payload
                    .commitment
                    .t_a_high
                    .iter()
                    .map(AbdlopRingElement::primary_coefficients)
                    .collect();
                let ta_q: Vec<&[u64]> = payload
                    .commitment
                    .t_a_high
                    .iter()
                    .filter_map(AbdlopRingElement::auxiliary_coefficients)
                    .collect();
                let tb_p: Vec<&[u64]> = payload
                    .commitment
                    .t_b
                    .iter()
                    .map(AbdlopRingElement::primary_coefficients)
                    .collect();
                let tb_q: Vec<&[u64]> = payload
                    .commitment
                    .t_b
                    .iter()
                    .filter_map(AbdlopRingElement::auxiliary_coefficients)
                    .collect();
                (
                    p,
                    q2,
                    pack_u64le_slot(p, &ta_p)?,
                    pack_u64le_slot(q2, &ta_q)?,
                    pack_u64le_slot(p, &tb_p)?,
                    pack_u64le_slot(q2, &tb_q)?,
                )
            }
        };

        let schema = commitment_field_frame_schema()?;
        let d_u16 = u16::try_from(ring.degree().degree()).unwrap_or(256);
        let n_u32 = u32::try_from(n).unwrap_or(0);
        let ell_u32 = u32::try_from(ell).unwrap_or(0);
        let frame = FieldFrame::try_new(FieldFrameConstructorParams {
            fields: vec![
                FieldValue::Uint8(abdlop.regime().tag()),
                FieldValue::Uint16(d_u16),
                FieldValue::Bool(ring.is_composite_crt()),
                FieldValue::Uint64(p_mod),
                FieldValue::Uint64(aux_mod_or_zero),
                FieldValue::Uint32(n_u32),
                FieldValue::Uint32(ell_u32),
                FieldValue::Uint32(abdlop.d_cut_bits()),
                FieldValue::Bytes(ta_prim),
                FieldValue::Bytes(ta_aux),
                FieldValue::Bytes(tb_prim),
                FieldValue::Bytes(tb_aux),
            ],
        })
        .map_err(AbdlopCommitmentError::CanonicalCodec)?;

        let codec = FieldFrameCodec::new(FieldFrameCodecConstructorParams);
        let encoded_bytes = codec
            .encode_frame(
                EncodeFrameParams { schema },
                EncodeFramePayload { frame: &frame },
            )
            .map_err(AbdlopCommitmentError::CanonicalCodec)?
            .bytes;

        Ok(EncodeCommitmentFrameSuccessReturn { encoded_bytes })
    }

    /// Decodes and validates `payload.encoded_bytes` into a canonical [`AbdlopCommitment`] matching `params.abdlop`.
    pub(super) fn decode_commitment_frame_impl(
        &self,
        params: DecodeCommitmentFrameParams,
        payload: DecodeCommitmentFramePayload<'_>,
    ) -> DecodeCommitmentFrameReturn {
        let schema = commitment_field_frame_schema()?;
        let codec = FieldFrameCodec::new(FieldFrameCodecConstructorParams);
        let frame = codec
            .decode_frame(
                DecodeFrameParams { schema },
                DecodeFramePayload {
                    bytes: payload.encoded_bytes,
                },
            )
            .map_err(AbdlopCommitmentError::CanonicalCodec)?
            .frame;

        let abdlop = &params.abdlop;
        let ring = abdlop.modulus_ring();
        let n = abdlop.ajtai_rows_n();
        let ell = abdlop.bdlop_rows_ell();
        let d_u16 = u16::try_from(ring.degree().degree()).unwrap_or(256);
        let n_u32 = u32::try_from(n).unwrap_or(0);
        let ell_u32 = u32::try_from(ell).unwrap_or(0);
        let (expected_p, expected_q2) = match ring.source() {
            AbdlopModulusRingSource::SinglePrime(r) => (r.modulus(), 0_u64),
            AbdlopModulusRingSource::CompositeCrt(crt) => {
                (crt.primary_ring().modulus(), crt.auxiliary_ring().modulus())
            }
        };

        let fields = frame.fields();
        let [
            FieldValue::Uint8(regime_tag),
            FieldValue::Uint16(deg_val),
            FieldValue::Bool(is_crt),
            FieldValue::Uint64(p_mod),
            FieldValue::Uint64(q2_mod),
            FieldValue::Uint32(n_val),
            FieldValue::Uint32(ell_val),
            FieldValue::Uint32(d_cut_val),
            FieldValue::Bytes(ta_prim),
            FieldValue::Bytes(ta_aux),
            FieldValue::Bytes(tb_prim),
            FieldValue::Bytes(tb_aux),
        ] = fields
        else {
            return Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding);
        };

        if *regime_tag != abdlop.regime().tag()
            || *deg_val != d_u16
            || *is_crt != ring.is_composite_crt()
            || *p_mod != expected_p
            || *q2_mod != expected_q2
            || *n_val != n_u32
            || *ell_val != ell_u32
            || *d_cut_val != abdlop.d_cut_bits()
        {
            return Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding);
        }

        let (t_a_high, t_b) = match ring.source() {
            AbdlopModulusRingSource::SinglePrime(r) => {
                if !ta_aux.is_empty() || !tb_aux.is_empty() {
                    return Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding);
                }
                let ta_polys = unpack_u64le_slot(r, n, ta_prim)?;
                let tb_polys = unpack_u64le_slot(r, ell, tb_prim)?;
                let mut ta_out = Vec::with_capacity(n);
                for poly in ta_polys {
                    ta_out.push(AbdlopRingElement::try_new(
                        AbdlopRingElementConstructorParams {
                            modulus_ring: ring.clone(),
                            polynomial: AbdlopPolynomialRepresentation::SinglePrime(poly),
                        },
                    )?);
                }
                let mut tb_out = Vec::with_capacity(ell);
                for poly in tb_polys {
                    tb_out.push(AbdlopRingElement::try_new(
                        AbdlopRingElementConstructorParams {
                            modulus_ring: ring.clone(),
                            polynomial: AbdlopPolynomialRepresentation::SinglePrime(poly),
                        },
                    )?);
                }
                (ta_out, tb_out)
            }
            AbdlopModulusRingSource::CompositeCrt(crt) => {
                let ta_p = unpack_u64le_slot(crt.primary_ring(), n, ta_prim)?;
                let ta_q = unpack_u64le_slot(crt.auxiliary_ring(), n, ta_aux)?;
                let tb_p = unpack_u64le_slot(crt.primary_ring(), ell, tb_prim)?;
                let tb_q = unpack_u64le_slot(crt.auxiliary_ring(), ell, tb_aux)?;
                let mut ta_out = Vec::with_capacity(n);
                for (primary, auxiliary) in ta_p.into_iter().zip(ta_q) {
                    let crt_poly = CrtRingPolynomial::try_new(CrtRingPolynomialConstructorParams {
                        crt_ring: crt.clone(),
                        primary,
                        auxiliary,
                    })
                    .map_err(AbdlopCommitmentError::LatticeRing)?;
                    ta_out.push(AbdlopRingElement::try_new(
                        AbdlopRingElementConstructorParams {
                            modulus_ring: ring.clone(),
                            polynomial: AbdlopPolynomialRepresentation::CompositeCrt(Box::new(
                                crt_poly,
                            )),
                        },
                    )?);
                }
                let mut tb_out = Vec::with_capacity(ell);
                for (primary, auxiliary) in tb_p.into_iter().zip(tb_q) {
                    let crt_poly = CrtRingPolynomial::try_new(CrtRingPolynomialConstructorParams {
                        crt_ring: crt.clone(),
                        primary,
                        auxiliary,
                    })
                    .map_err(AbdlopCommitmentError::LatticeRing)?;
                    tb_out.push(AbdlopRingElement::try_new(
                        AbdlopRingElementConstructorParams {
                            modulus_ring: ring.clone(),
                            polynomial: AbdlopPolynomialRepresentation::CompositeCrt(Box::new(
                                crt_poly,
                            )),
                        },
                    )?);
                }
                (ta_out, tb_out)
            }
        };

        Ok(DecodeCommitmentFrameSuccessReturn {
            commitment: AbdlopCommitment { t_a_high, t_b },
        })
    }
}
