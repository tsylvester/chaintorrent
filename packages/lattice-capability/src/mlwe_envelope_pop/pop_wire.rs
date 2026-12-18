//! Canonical `1_024..=262_144`-byte wire framing and decoding for `0x09` `ctMlwePopVerify` `T1` short-key
//! proof-of-possession transcripts.

use protocol_products::envelope_and_pop_forms::{
    MAX_MLWE_T1_POP_PROOF_BYTES, MIN_MLWE_T1_POP_PROOF_BYTES,
};

use crate::abdlop_commitment::{
    AbdlopCommitment, AbdlopModulusRing, AbdlopOpeningResponse, AbdlopRingElement,
    DecodeCommitmentFrameParams, DecodeCommitmentFramePayload, EncodeCommitmentFrameParams,
    EncodeCommitmentFramePayload, IAbdlopCommitmentCapability,
};
use crate::ntt_ring::{
    CyclotomicDegree, ILatticeRingCapability, PackBitPackedPolynomialParams,
    PackBitPackedPolynomialPayload, PrimeRingDescriptor, RING_DEGREE_PRIMARY, RingPolynomial,
    SignedPolynomial, SignedPolynomialConstructorParams, UnpackBitPackedPolynomialParams,
    UnpackBitPackedPolynomialPayload,
};

use super::interface::{MlweEnvelopeParameterSet, MlweEnvelopePopError};
use super::parameter_set::poly_packed_bytes_d256;
use super::pop_algebra::{extract_crt_pair, extract_pop_crt_ring, make_crt_element};

const T1_POP_WIRE_VERSION: u8 = 1;

/// Borrowed `0x09` `T1` PoP components serialized into canonical wire bytes.
pub(super) struct T1PopWireComponents<'a> {
    pub(super) parameters: &'a MlweEnvelopeParameterSet,
    pub(super) commitment: &'a AbdlopCommitment,
    pub(super) projected_response: &'a [SignedPolynomial],
    pub(super) packed_evaluations: &'a [AbdlopRingElement],
    pub(super) w_high_or_full: &'a [AbdlopRingElement],
    pub(super) d1_element: &'a AbdlopRingElement,
    pub(super) v_quad_element: &'a AbdlopRingElement,
    pub(super) u_mask_polynomials: &'a [RingPolynomial],
    pub(super) challenge_polynomial: &'a SignedPolynomial,
    pub(super) opening_response: &'a AbdlopOpeningResponse,
}

/// Decoded `0x09` `T1` PoP transcript components and verbatim `E84` stage message byte slices.
pub(super) struct DecodedT1PopWire {
    pub(super) commitment: AbdlopCommitment,
    pub(super) projected_response: Vec<SignedPolynomial>,
    pub(super) packed_evaluations: Vec<AbdlopRingElement>,
    pub(super) w_high_or_full: Vec<AbdlopRingElement>,
    pub(super) d1_element: AbdlopRingElement,
    pub(super) v_quad_element: AbdlopRingElement,
    pub(super) u_mask_polynomials: Vec<RingPolynomial>,
    pub(super) challenge_polynomial: SignedPolynomial,
    pub(super) opening_response: AbdlopOpeningResponse,
    pub(super) stage1_msg: Vec<u8>,
    pub(super) stage2_msg: Vec<u8>,
    pub(super) stage3_msg: Vec<u8>,
    pub(super) stage4_msg: Vec<u8>,
}

pub(super) fn encode_signed_poly_vec_i64le(polys: &[SignedPolynomial], out: &mut Vec<u8>) {
    for poly in polys {
        for &coeff in poly.coefficients() {
            out.extend_from_slice(&coeff.to_le_bytes());
        }
    }
}

fn decode_signed_poly_vec_i64le(
    bytes: &[u8],
    cursor: &mut usize,
    poly_count: usize,
) -> Result<Vec<SignedPolynomial>, MlweEnvelopePopError> {
    let poly_bytes = RING_DEGREE_PRIMARY.saturating_mul(8);
    let total_bytes = poly_count.saturating_mul(poly_bytes);
    let end = cursor
        .checked_add(total_bytes)
        .ok_or(MlweEnvelopePopError::InvalidPopProofEncoding)?;
    let slice = bytes
        .get(*cursor..end)
        .ok_or(MlweEnvelopePopError::InvalidPopProofEncoding)?;
    *cursor = end;

    let mut out = Vec::with_capacity(poly_count);
    for poly_chunk in slice.chunks_exact(poly_bytes) {
        let mut coefficients = Vec::with_capacity(RING_DEGREE_PRIMARY);
        let (words, _) = poly_chunk.as_chunks::<8>();
        for &word in words {
            coefficients.push(i64::from_le_bytes(word));
        }
        out.push(
            SignedPolynomial::try_new(SignedPolynomialConstructorParams {
                degree: CyclotomicDegree::Primary256,
                coefficients,
            })
            .map_err(MlweEnvelopePopError::LatticeRing)?,
        );
    }
    Ok(out)
}

pub(super) fn pack_rp_polynomials_slice<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &PrimeRingDescriptor,
    polys: &[RingPolynomial],
    out: &mut Vec<u8>,
) -> Result<(), MlweEnvelopePopError> {
    let bit_width = ring.modulus_bits();
    for poly in polys {
        let bytes = ring_cap
            .pack_bit_packed_polynomial(
                PackBitPackedPolynomialParams {
                    ring: ring.clone(),
                    bit_width,
                },
                PackBitPackedPolynomialPayload { polynomial: poly },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .bytes;
        out.extend_from_slice(&bytes);
    }
    Ok(())
}

pub(super) fn pack_crt_elements_slice<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    elements: &[AbdlopRingElement],
    out: &mut Vec<u8>,
) -> Result<(), MlweEnvelopePopError> {
    let crt = extract_pop_crt_ring(modulus_ring)?;
    let p_ring = crt.primary_ring();
    let q2_ring = crt.auxiliary_ring();
    let p_bits = p_ring.modulus_bits();
    let q2_bits = q2_ring.modulus_bits();

    for el in elements {
        let pair = extract_crt_pair(crt, el)?;
        let p_bytes = ring_cap
            .pack_bit_packed_polynomial(
                PackBitPackedPolynomialParams {
                    ring: p_ring.clone(),
                    bit_width: p_bits,
                },
                PackBitPackedPolynomialPayload {
                    polynomial: &pair.primary,
                },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .bytes;
        let q2_bytes = ring_cap
            .pack_bit_packed_polynomial(
                PackBitPackedPolynomialParams {
                    ring: q2_ring.clone(),
                    bit_width: q2_bits,
                },
                PackBitPackedPolynomialPayload {
                    polynomial: &pair.auxiliary,
                },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .bytes;
        out.extend_from_slice(&p_bytes);
        out.extend_from_slice(&q2_bytes);
    }
    Ok(())
}

fn unpack_crt_elements_slice<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    bytes: &[u8],
    cursor: &mut usize,
    count: usize,
) -> Result<Vec<AbdlopRingElement>, MlweEnvelopePopError> {
    let crt = extract_pop_crt_ring(modulus_ring)?;
    let p_ring = crt.primary_ring();
    let q2_ring = crt.auxiliary_ring();
    let p_bits = p_ring.modulus_bits();
    let q2_bits = q2_ring.modulus_bits();
    let p_len =
        poly_packed_bytes_d256(p_bits).ok_or(MlweEnvelopePopError::InvalidPopProofEncoding)?;
    let q2_len =
        poly_packed_bytes_d256(q2_bits).ok_or(MlweEnvelopePopError::InvalidPopProofEncoding)?;
    let per_el = p_len.saturating_add(q2_len);
    let total = count.saturating_mul(per_el);
    let end = cursor
        .checked_add(total)
        .ok_or(MlweEnvelopePopError::InvalidPopProofEncoding)?;
    let slice = bytes
        .get(*cursor..end)
        .ok_or(MlweEnvelopePopError::InvalidPopProofEncoding)?;
    *cursor = end;

    let mut out = Vec::with_capacity(count);
    for chunk in slice.chunks_exact(per_el) {
        let (p_slice, q2_slice) = chunk.split_at(p_len);
        let primary = ring_cap
            .unpack_bit_packed_polynomial(
                UnpackBitPackedPolynomialParams {
                    ring: p_ring.clone(),
                    bit_width: p_bits,
                },
                UnpackBitPackedPolynomialPayload { bytes: p_slice },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .polynomial;
        let auxiliary = ring_cap
            .unpack_bit_packed_polynomial(
                UnpackBitPackedPolynomialParams {
                    ring: q2_ring.clone(),
                    bit_width: q2_bits,
                },
                UnpackBitPackedPolynomialPayload { bytes: q2_slice },
            )
            .map_err(MlweEnvelopePopError::LatticeRing)?
            .polynomial;
        out.push(make_crt_element(modulus_ring, crt, primary, auxiliary)?);
    }
    Ok(out)
}

pub(super) fn encode_t1_pop_proof_wire<
    R: ILatticeRingCapability,
    A: IAbdlopCommitmentCapability,
>(
    ring_cap: &R,
    abdlop_cap: &A,
    components: &T1PopWireComponents<'_>,
) -> Result<Vec<u8>, MlweEnvelopePopError> {
    let pop_abdlop = components.parameters.pop_abdlop();
    let modulus_ring = pop_abdlop.modulus_ring();
    let frame_bytes = abdlop_cap
        .encode_commitment_frame(
            EncodeCommitmentFrameParams {
                abdlop: pop_abdlop.clone(),
            },
            EncodeCommitmentFramePayload {
                commitment: components.commitment,
            },
        )
        .map_err(MlweEnvelopePopError::AbdlopCommitment)?
        .encoded_bytes;
    let frame_len_u32 = u32::try_from(frame_bytes.len())
        .map_err(|_| MlweEnvelopePopError::InvalidPopProofEncoding)?;

    let mut out = Vec::with_capacity(frame_bytes.len().saturating_add(49_152));
    out.push(T1_POP_WIRE_VERSION);
    out.extend_from_slice(&frame_len_u32.to_le_bytes());
    out.extend_from_slice(&frame_bytes);

    encode_signed_poly_vec_i64le(components.projected_response, &mut out);
    pack_crt_elements_slice(
        ring_cap,
        modulus_ring,
        components.packed_evaluations,
        &mut out,
    )?;
    pack_crt_elements_slice(ring_cap, modulus_ring, components.w_high_or_full, &mut out)?;
    pack_crt_elements_slice(
        ring_cap,
        modulus_ring,
        std::slice::from_ref(components.d1_element),
        &mut out,
    )?;
    pack_crt_elements_slice(
        ring_cap,
        modulus_ring,
        std::slice::from_ref(components.v_quad_element),
        &mut out,
    )?;
    pack_rp_polynomials_slice(
        ring_cap,
        components.parameters.payload_ring(),
        components.u_mask_polynomials,
        &mut out,
    )?;
    encode_signed_poly_vec_i64le(
        std::slice::from_ref(components.challenge_polynomial),
        &mut out,
    );
    encode_signed_poly_vec_i64le(&components.opening_response.z1, &mut out);
    encode_signed_poly_vec_i64le(&components.opening_response.z2_response, &mut out);
    match &components.opening_response.compression_hints {
        None => out.push(0_u8),
        Some(hints) => {
            out.push(1_u8);
            encode_signed_poly_vec_i64le(hints, &mut out);
        }
    }

    if !(MIN_MLWE_T1_POP_PROOF_BYTES..=MAX_MLWE_T1_POP_PROOF_BYTES).contains(&out.len()) {
        return Err(MlweEnvelopePopError::InvalidPopProofEncoding);
    }
    Ok(out)
}

pub(super) fn decode_t1_pop_proof_wire<
    R: ILatticeRingCapability,
    A: IAbdlopCommitmentCapability,
>(
    ring_cap: &R,
    abdlop_cap: &A,
    parameters: &MlweEnvelopeParameterSet,
    wire_bytes: &[u8],
) -> Result<DecodedT1PopWire, MlweEnvelopePopError> {
    if !(MIN_MLWE_T1_POP_PROOF_BYTES..=MAX_MLWE_T1_POP_PROOF_BYTES).contains(&wire_bytes.len()) {
        return Err(MlweEnvelopePopError::InvalidPopProofEncoding);
    }
    if wire_bytes.first().copied() != Some(T1_POP_WIRE_VERSION) {
        return Err(MlweEnvelopePopError::InvalidPopProofEncoding);
    }
    let len_slice = wire_bytes
        .get(1..5)
        .ok_or(MlweEnvelopePopError::InvalidPopProofEncoding)?;
    let mut len_arr = [0_u8; 4];
    len_arr.copy_from_slice(len_slice);
    let frame_len = usize::try_from(u32::from_le_bytes(len_arr))
        .map_err(|_| MlweEnvelopePopError::InvalidPopProofEncoding)?;
    let frame_end = 5_usize
        .checked_add(frame_len)
        .ok_or(MlweEnvelopePopError::InvalidPopProofEncoding)?;
    let frame_slice = wire_bytes
        .get(5..frame_end)
        .ok_or(MlweEnvelopePopError::InvalidPopProofEncoding)?;

    let pop_abdlop = parameters.pop_abdlop();
    let modulus_ring = pop_abdlop.modulus_ring();
    let commitment = abdlop_cap
        .decode_commitment_frame(
            DecodeCommitmentFrameParams {
                abdlop: pop_abdlop.clone(),
            },
            DecodeCommitmentFramePayload {
                encoded_bytes: frame_slice,
            },
        )
        .map_err(MlweEnvelopePopError::AbdlopCommitment)?
        .commitment;
    let stage1_msg = frame_slice.to_vec();

    let mut cursor = frame_end;
    let proj_len = pop_abdlop.projection_rows().checked_div(256).unwrap_or(1);
    let s2_start = cursor;
    let projected_response = decode_signed_poly_vec_i64le(wire_bytes, &mut cursor, proj_len)?;
    let stage2_msg = wire_bytes
        .get(s2_start..cursor)
        .ok_or(MlweEnvelopePopError::InvalidPopProofEncoding)?
        .to_vec();

    let half_lambda = pop_abdlop
        .garbage_boost_lambda()
        .checked_div(2)
        .unwrap_or(1);
    let s3_start = cursor;
    let packed_evaluations =
        unpack_crt_elements_slice(ring_cap, modulus_ring, wire_bytes, &mut cursor, half_lambda)?;
    let stage3_msg = wire_bytes
        .get(s3_start..cursor)
        .ok_or(MlweEnvelopePopError::InvalidPopProofEncoding)?
        .to_vec();

    let n = pop_abdlop.ajtai_rows_n();
    let s4_start = cursor;
    let w_high_or_full =
        unpack_crt_elements_slice(ring_cap, modulus_ring, wire_bytes, &mut cursor, n)?;
    let mut d1_vec = unpack_crt_elements_slice(ring_cap, modulus_ring, wire_bytes, &mut cursor, 1)?;
    let d1_element = d1_vec
        .pop()
        .ok_or(MlweEnvelopePopError::InvalidPopProofEncoding)?;
    let mut vq_vec = unpack_crt_elements_slice(ring_cap, modulus_ring, wire_bytes, &mut cursor, 1)?;
    let v_quad_element = vq_vec
        .pop()
        .ok_or(MlweEnvelopePopError::InvalidPopProofEncoding)?;

    let payload_ring = parameters.payload_ring();
    let p_bits = payload_ring.modulus_bits();
    let p_len =
        poly_packed_bytes_d256(p_bits).ok_or(MlweEnvelopePopError::InvalidPopProofEncoding)?;
    let u_total = parameters.nu_env().saturating_mul(p_len);
    let u_end = cursor
        .checked_add(u_total)
        .ok_or(MlweEnvelopePopError::InvalidPopProofEncoding)?;
    let u_slice = wire_bytes
        .get(cursor..u_end)
        .ok_or(MlweEnvelopePopError::InvalidPopProofEncoding)?;
    cursor = u_end;
    let mut u_mask_polynomials = Vec::with_capacity(parameters.nu_env());
    for chunk in u_slice.chunks_exact(p_len) {
        u_mask_polynomials.push(
            ring_cap
                .unpack_bit_packed_polynomial(
                    UnpackBitPackedPolynomialParams {
                        ring: payload_ring.clone(),
                        bit_width: p_bits,
                    },
                    UnpackBitPackedPolynomialPayload { bytes: chunk },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .polynomial,
        );
    }
    let stage4_msg = wire_bytes
        .get(s4_start..cursor)
        .ok_or(MlweEnvelopePopError::InvalidPopProofEncoding)?
        .to_vec();

    let mut c_vec = decode_signed_poly_vec_i64le(wire_bytes, &mut cursor, 1)?;
    let challenge_polynomial = c_vec
        .pop()
        .ok_or(MlweEnvelopePopError::InvalidPopProofEncoding)?;

    let m1 = pop_abdlop.ajtai_cols_m1();
    let m2 = pop_abdlop.randomness_cols_m2();
    let expected_z2_len = if pop_abdlop.gamma_cut() > 0 {
        m2.saturating_sub(n)
    } else {
        m2
    };
    let z1 = decode_signed_poly_vec_i64le(wire_bytes, &mut cursor, m1)?;
    let z2_response = decode_signed_poly_vec_i64le(wire_bytes, &mut cursor, expected_z2_len)?;

    let hint_flag = wire_bytes
        .get(cursor)
        .copied()
        .ok_or(MlweEnvelopePopError::InvalidPopProofEncoding)?;
    cursor = cursor.saturating_add(1);
    let compression_hints = match (pop_abdlop.gamma_cut() > 0, hint_flag) {
        (false, 0) => None,
        (true, 1) => Some(decode_signed_poly_vec_i64le(wire_bytes, &mut cursor, n)?),
        _ => return Err(MlweEnvelopePopError::InvalidPopProofEncoding),
    };

    if cursor != wire_bytes.len() {
        return Err(MlweEnvelopePopError::InvalidPopProofEncoding);
    }

    Ok(DecodedT1PopWire {
        commitment,
        projected_response,
        packed_evaluations,
        w_high_or_full,
        d1_element,
        v_quad_element,
        u_mask_polynomials,
        challenge_polynomial,
        opening_response: AbdlopOpeningResponse {
            z1,
            z2_response,
            compression_hints,
        },
        stage1_msg,
        stage2_msg,
        stage3_msg,
        stage4_msg,
    })
}
