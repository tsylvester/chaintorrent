//! Fixed-width `Lnp22VeProofTranscript` wire serialization (`encode_proof_transcript`) and fail-closed wire
//! deserialization (`decode_proof_transcript`) for [`super`].

use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};

use crate::abdlop_commitment::{
    AbdlopBindingRegime, AbdlopCommitment, AbdlopOpeningResponse, AbdlopRingElement,
    AbdlopSymmetricChallenge, DecodeCommitmentFrameParams, DecodeCommitmentFramePayload,
    EncodeCommitmentFrameParams, EncodeCommitmentFramePayload, IAbdlopCommitmentCapability,
    ValidateSymmetricChallengeParams, ValidateSymmetricChallengePayload,
};
use crate::ntt_ring::{
    CyclotomicDegree, ILatticeRingCapability, PackSignedBitPackedPolynomialParams,
    PackSignedBitPackedPolynomialPayload, RING_DEGREE_PRIMARY, SignedPolynomial,
    UnpackSignedBitPackedPolynomialParams, UnpackSignedBitPackedPolynomialPayload,
};

use super::interface::{
    Lnp22VeParameterSet, Lnp22VeProverError, Lnp22VeWireSection, PROOF_TRANSCRIPT_HEADER_MAGIC,
};
use super::interface_containers::{
    Lnp22VeProofTranscript, Lnp22VeProofTranscriptConstructorParams,
    Lnp22VeProofTranscriptTryNewReturn,
};
use super::interface_ops::{
    DecodeProofTranscriptDeps, DecodeProofTranscriptParams, DecodeProofTranscriptPayload,
    DecodeProofTranscriptReturn, DecodeProofTranscriptSuccessReturn, EncodeProofTranscriptParams,
    EncodeProofTranscriptPayload, EncodeProofTranscriptReturn, EncodeProofTranscriptSuccessReturn,
};
use super::parameter_set::{CRT_ELEMENT_U64LE_BYTES, PROOF_TRANSCRIPT_HEADER_BYTES};
use super::transcript_container::{
    pack_crt_elements_u64le, unpack_crt_elements_u64le, validate_round_challenge_digests,
};

/// Fixed wire format version byte (`1`) inside the `32`-byte `PROOF_TRANSCRIPT_HEADER_MAGIC` header.
const WIRE_FORMAT_VERSION: u8 = 1;

/// Encodes the `32`-byte fixed-width `Lnp22VeProofTranscript` header.
fn encode_transcript_header(
    parameter_set: &Lnp22VeParameterSet,
    commitment_frame_len: usize,
) -> Result<[u8; PROOF_TRANSCRIPT_HEADER_BYTES], Lnp22VeProverError> {
    let ab = parameter_set.abdlop();
    let n_u16 = u16::try_from(ab.ajtai_rows_n()).map_err(|_| {
        Lnp22VeProverError::InvalidProofTranscriptEncoding {
            section: Lnp22VeWireSection::CommitmentFrame,
        }
    })?;
    let m1_u16 = u16::try_from(ab.ajtai_cols_m1()).map_err(|_| {
        Lnp22VeProverError::InvalidProofTranscriptEncoding {
            section: Lnp22VeWireSection::CommitmentFrame,
        }
    })?;
    let ell_u16 = u16::try_from(ab.bdlop_rows_ell()).map_err(|_| {
        Lnp22VeProverError::InvalidProofTranscriptEncoding {
            section: Lnp22VeWireSection::CommitmentFrame,
        }
    })?;
    let m2_u16 = u16::try_from(ab.randomness_cols_m2()).map_err(|_| {
        Lnp22VeProverError::InvalidProofTranscriptEncoding {
            section: Lnp22VeWireSection::CommitmentFrame,
        }
    })?;
    let proj_u16 = u16::try_from(ab.projection_rows()).map_err(|_| {
        Lnp22VeProverError::InvalidProofTranscriptEncoding {
            section: Lnp22VeWireSection::CommitmentFrame,
        }
    })?;
    let cf_len_u32 = u32::try_from(commitment_frame_len).map_err(|_| {
        Lnp22VeProverError::InvalidProofTranscriptEncoding {
            section: Lnp22VeWireSection::CommitmentFrame,
        }
    })?;
    let total_len_u32 = u32::try_from(parameter_set.encoded_proof_byte_length()).map_err(|_| {
        Lnp22VeProverError::InvalidProofTranscriptEncoding {
            section: Lnp22VeWireSection::CommitmentFrame,
        }
    })?;
    let lambda_u8 = u8::try_from(ab.garbage_boost_lambda()).map_err(|_| {
        Lnp22VeProverError::InvalidProofTranscriptEncoding {
            section: Lnp22VeWireSection::CommitmentFrame,
        }
    })?;
    let has_w1_flag: u8 = match parameter_set.binding_regime() {
        AbdlopBindingRegime::CompressingRegimeB => 1,
        AbdlopBindingRegime::StatisticallyBindingRegimeA => 0,
    };
    let has_hints_flag: u8 = u8::from(ab.gamma_cut() > 0);

    let mut hdr = [0_u8; PROOF_TRANSCRIPT_HEADER_BYTES];
    hdr[0..8].copy_from_slice(&PROOF_TRANSCRIPT_HEADER_MAGIC);
    hdr[8] = WIRE_FORMAT_VERSION;
    hdr[9] = parameter_set.binding_regime().tag();
    hdr[10] = parameter_set.hint_invariant_kind().tag();
    hdr[11] = parameter_set.capability_choice().wire_code();
    hdr[12] = lambda_u8;
    hdr[13] = has_w1_flag | has_hints_flag.wrapping_shl(1);
    hdr[14..16].copy_from_slice(&n_u16.to_le_bytes());
    hdr[16..18].copy_from_slice(&m1_u16.to_le_bytes());
    hdr[18..20].copy_from_slice(&ell_u16.to_le_bytes());
    hdr[20..22].copy_from_slice(&m2_u16.to_le_bytes());
    hdr[22..24].copy_from_slice(&proj_u16.to_le_bytes());
    hdr[24..28].copy_from_slice(&cf_len_u32.to_le_bytes());
    hdr[28..32].copy_from_slice(&total_len_u32.to_le_bytes());
    Ok(hdr)
}

/// Validates the `32`-byte fixed-width `Lnp22VeProofTranscript` header and returns `commitment_frame_len`.
fn decode_and_verify_transcript_header(
    parameter_set: &Lnp22VeParameterSet,
    header_bytes: &[u8],
) -> Result<usize, Lnp22VeProverError> {
    let bad = || Lnp22VeProverError::InvalidProofTranscriptEncoding {
        section: Lnp22VeWireSection::CommitmentFrame,
    };
    if header_bytes.len() != PROOF_TRANSCRIPT_HEADER_BYTES
        || header_bytes.get(0..8) != Some(&PROOF_TRANSCRIPT_HEADER_MAGIC)
    {
        return Err(bad());
    }
    let cf_len_raw: [u8; 4] = header_bytes
        .get(24..28)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .ok_or_else(bad)?;
    let cf_len = usize::try_from(u32::from_le_bytes(cf_len_raw)).map_err(|_| bad())?;
    let expected_hdr = encode_transcript_header(parameter_set, cf_len)?;
    if header_bytes != expected_hdr {
        return Err(bad());
    }
    Ok(cf_len)
}

/// Packs a slice of signed polynomials into `out` under `(bit_width, max_abs_bound)`.
fn pack_signed_poly_section<R: ILatticeRingCapability>(
    ring_cap: &R,
    polys: &[SignedPolynomial],
    bit_width: u32,
    max_abs_bound: u64,
    out: &mut Vec<u8>,
) -> Result<(), Lnp22VeProverError> {
    for poly in polys {
        let packed = ring_cap
            .pack_signed_bit_packed_polynomial(
                PackSignedBitPackedPolynomialParams {
                    degree: CyclotomicDegree::Primary256,
                    coefficient_bound: max_abs_bound,
                    bit_width,
                },
                PackSignedBitPackedPolynomialPayload { polynomial: poly },
            )
            .map_err(Lnp22VeProverError::LatticeRing)?
            .bytes;
        out.extend_from_slice(&packed);
    }
    Ok(())
}

/// Unpacks `count` signed polynomials from `bytes[cursor..]` under `(bit_width, max_abs_bound)`.
fn unpack_signed_poly_section<R: ILatticeRingCapability>(
    ring_cap: &R,
    bytes: &[u8],
    cursor: &mut usize,
    count: usize,
    bit_width: u32,
    max_abs_bound: u64,
    section: Lnp22VeWireSection,
) -> Result<Vec<SignedPolynomial>, Lnp22VeProverError> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let per_poly_bytes = usize::try_from(bit_width)
        .ok()
        .and_then(|b| (RING_DEGREE_PRIMARY.wrapping_shr(3)).checked_mul(b))
        .ok_or(Lnp22VeProverError::InvalidProofTranscriptEncoding { section })?;
    let section_len = per_poly_bytes
        .checked_mul(count)
        .ok_or(Lnp22VeProverError::InvalidProofTranscriptEncoding { section })?;
    let end = cursor
        .checked_add(section_len)
        .ok_or(Lnp22VeProverError::InvalidProofTranscriptEncoding { section })?;
    let slice = bytes
        .get(*cursor..end)
        .ok_or(Lnp22VeProverError::InvalidProofTranscriptEncoding { section })?;
    *cursor = end;

    let mut out = Vec::with_capacity(count);
    for chunk in slice.chunks_exact(per_poly_bytes) {
        let poly = ring_cap
            .unpack_signed_bit_packed_polynomial(
                UnpackSignedBitPackedPolynomialParams {
                    degree: CyclotomicDegree::Primary256,
                    coefficient_bound: max_abs_bound,
                    bit_width,
                },
                UnpackSignedBitPackedPolynomialPayload { bytes: chunk },
            )
            .map_err(Lnp22VeProverError::LatticeRing)?
            .polynomial;
        out.push(poly);
    }
    Ok(out)
}

/// Public crate-internal entry point used by `prove_unchained_delivery` to build `commitment_and_opening_bytes`.
pub(super) struct UnpackedTranscriptComponents<'a> {
    pub(super) commitment: &'a AbdlopCommitment,
    pub(super) projected_response: &'a [SignedPolynomial],
    pub(super) trace_garbage_evaluations: &'a [AbdlopRingElement],
    pub(super) quadratic_mask_difference: &'a AbdlopRingElement,
    pub(super) w_high_in_regime_b: Option<&'a [AbdlopRingElement]>,
    pub(super) opening_response: &'a AbdlopOpeningResponse,
    pub(super) challenge: &'a AbdlopSymmetricChallenge,
}

/// Encodes `UnpackedTranscriptComponents` into fixed-width `commitment_and_opening_bytes`.
pub(super) fn serialize_unpacked_transcript<R, A>(
    ring_cap: &R,
    abdlop_cap: &A,
    parameter_set: &Lnp22VeParameterSet,
    parts: UnpackedTranscriptComponents<'_>,
) -> Result<Vec<u8>, Lnp22VeProverError>
where
    R: ILatticeRingCapability,
    A: IAbdlopCommitmentCapability,
{
    let ab = parameter_set.abdlop();
    let mod_ring = ab.modulus_ring();
    let bounds = parameter_set.wire_section_abs_bounds()?;
    let cf_bytes = abdlop_cap
        .encode_commitment_frame(
            EncodeCommitmentFrameParams { abdlop: ab.clone() },
            EncodeCommitmentFramePayload {
                commitment: parts.commitment,
            },
        )
        .map_err(Lnp22VeProverError::AbdlopCommitment)?
        .encoded_bytes;
    let hdr = encode_transcript_header(parameter_set, cf_bytes.len())?;

    let mut out = Vec::with_capacity(parameter_set.encoded_proof_byte_length());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&cf_bytes);
    pack_signed_poly_section(
        ring_cap,
        parts.projected_response,
        parameter_set.projection_signed_pack_bits(),
        bounds.proj_abs,
        &mut out,
    )?;
    pack_crt_elements_u64le(
        ring_cap,
        mod_ring,
        parts.trace_garbage_evaluations,
        &mut out,
    )?;
    pack_crt_elements_u64le(
        ring_cap,
        mod_ring,
        std::slice::from_ref(parts.quadratic_mask_difference),
        &mut out,
    )?;
    if let Some(w1) = parts.w_high_in_regime_b {
        pack_crt_elements_u64le(ring_cap, mod_ring, w1, &mut out)?;
    }
    pack_signed_poly_section(
        ring_cap,
        &parts.opening_response.z1,
        parameter_set.z1_signed_pack_bits(),
        bounds.z1_abs,
        &mut out,
    )?;
    pack_signed_poly_section(
        ring_cap,
        &parts.opening_response.z2_response,
        parameter_set.z2_signed_pack_bits(),
        bounds.z2_abs,
        &mut out,
    )?;
    if let Some(hints) = &parts.opening_response.compression_hints {
        pack_signed_poly_section(
            ring_cap,
            hints,
            parameter_set.hint_signed_pack_bits(),
            bounds.hint_abs,
            &mut out,
        )?;
    }
    pack_signed_poly_section(
        ring_cap,
        std::slice::from_ref(parts.challenge.polynomial()),
        parameter_set.challenge_signed_pack_bits(),
        ab.challenge_kappa(),
        &mut out,
    )?;
    if out.len() != parameter_set.encoded_proof_byte_length() {
        return Err(Lnp22VeProverError::InvalidProofTranscriptEncoding {
            section: Lnp22VeWireSection::CommitmentFrame,
        });
    }
    Ok(out)
}

/// Validates and re-serializes `payload.transcript` against `params.parameters`.
pub(super) fn encode_proof_transcript_impl<R, A>(
    ring_cap: &R,
    abdlop_cap: &A,
    params: EncodeProofTranscriptParams,
    payload: EncodeProofTranscriptPayload<'_>,
) -> EncodeProofTranscriptReturn
where
    R: ILatticeRingCapability,
    A: IAbdlopCommitmentCapability,
{
    if payload.transcript.parameter_set() != &params.parameters
        || payload.transcript.binding_regime() != params.parameters.binding_regime()
    {
        return Err(Lnp22VeProverError::ParameterSetMismatch);
    }
    validate_round_challenge_digests(payload.transcript.round_challenge_digests())?;
    let bytes = serialize_unpacked_transcript(
        ring_cap,
        abdlop_cap,
        &params.parameters,
        UnpackedTranscriptComponents {
            commitment: payload.transcript.commitment(),
            projected_response: payload.transcript.projected_response(),
            trace_garbage_evaluations: payload.transcript.trace_garbage_evaluations(),
            quadratic_mask_difference: payload.transcript.quadratic_mask_difference(),
            w_high_in_regime_b: payload.transcript.w_high_in_regime_b(),
            opening_response: payload.transcript.opening_response(),
            challenge: payload.transcript.challenge(),
        },
    )?;
    Ok(EncodeProofTranscriptSuccessReturn {
        commitment_and_opening_bytes: bytes,
    })
}

/// Deserializes and validates a fixed-width [`Lnp22VeProofTranscript`].
pub(super) fn decode_proof_transcript_with_deps<R, A>(
    parameter_set: &Lnp22VeParameterSet,
    deps: DecodeProofTranscriptDeps<'_, R, A>,
    verifier_form: VerifierForm,
    purpose: DeliveryPurpose,
    payload: DecodeProofTranscriptPayload<'_>,
) -> Lnp22VeProofTranscriptTryNewReturn
where
    R: ILatticeRingCapability,
    A: IAbdlopCommitmentCapability,
{
    if !parameter_set.admits_verifier_form(verifier_form) {
        return Err(Lnp22VeProverError::UnsupportedVerifierForm { verifier_form });
    }
    if purpose == DeliveryPurpose::Grant && verifier_form.is_conjunctive_hybrid() {
        return Err(Lnp22VeProverError::HolderAssistedGrantRefusedForEntitlement { purpose });
    }
    validate_round_challenge_digests(&payload.round_challenge_digests)?;

    let wire = payload.commitment_and_opening_bytes;
    if wire.len() != parameter_set.encoded_proof_byte_length() || wire.iter().all(|&b| b == 0) {
        return Err(Lnp22VeProverError::InvalidProofTranscriptEncoding {
            section: Lnp22VeWireSection::CommitmentFrame,
        });
    }
    let hdr_slice = wire.get(..PROOF_TRANSCRIPT_HEADER_BYTES).ok_or(
        Lnp22VeProverError::InvalidProofTranscriptEncoding {
            section: Lnp22VeWireSection::CommitmentFrame,
        },
    )?;
    let cf_len = decode_and_verify_transcript_header(parameter_set, hdr_slice)?;
    let mut cursor = PROOF_TRANSCRIPT_HEADER_BYTES;

    let cf_end =
        cursor
            .checked_add(cf_len)
            .ok_or(Lnp22VeProverError::InvalidProofTranscriptEncoding {
                section: Lnp22VeWireSection::CommitmentFrame,
            })?;
    let cf_slice =
        wire.get(cursor..cf_end)
            .ok_or(Lnp22VeProverError::InvalidProofTranscriptEncoding {
                section: Lnp22VeWireSection::CommitmentFrame,
            })?;
    cursor = cf_end;

    let ab = parameter_set.abdlop();
    let mod_ring = ab.modulus_ring();
    let commitment = deps
        .abdlop_commitment
        .decode_commitment_frame(
            DecodeCommitmentFrameParams { abdlop: ab.clone() },
            DecodeCommitmentFramePayload {
                encoded_bytes: cf_slice,
            },
        )
        .map_err(Lnp22VeProverError::AbdlopCommitment)?
        .commitment;

    let bounds = parameter_set.wire_section_abs_bounds()?;
    let proj_len = ab
        .projection_rows()
        .checked_div(RING_DEGREE_PRIMARY)
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    let projected_response = unpack_signed_poly_section(
        deps.lattice_ring,
        wire,
        &mut cursor,
        proj_len,
        parameter_set.projection_signed_pack_bits(),
        bounds.proj_abs,
        Lnp22VeWireSection::ProjectedRangeResponse,
    )?;

    let half_lambda = ab
        .garbage_boost_lambda()
        .checked_div(2)
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    let garbage_bytes_len = half_lambda.saturating_mul(CRT_ELEMENT_U64LE_BYTES);
    let garbage_end = cursor.saturating_add(garbage_bytes_len);
    let garbage_slice = wire.get(cursor..garbage_end).ok_or(
        Lnp22VeProverError::InvalidProofTranscriptEncoding {
            section: Lnp22VeWireSection::TraceGarbageEvaluations,
        },
    )?;
    cursor = garbage_end;
    let trace_garbage_evaluations = unpack_crt_elements_u64le(
        deps.lattice_ring,
        mod_ring,
        garbage_slice,
        half_lambda,
        Lnp22VeWireSection::TraceGarbageEvaluations,
    )?;

    let qd_end = cursor.saturating_add(CRT_ELEMENT_U64LE_BYTES);
    let qd_slice =
        wire.get(cursor..qd_end)
            .ok_or(Lnp22VeProverError::InvalidProofTranscriptEncoding {
                section: Lnp22VeWireSection::QuadraticMaskDifference,
            })?;
    cursor = qd_end;
    let quadratic_mask_difference = unpack_crt_elements_u64le(
        deps.lattice_ring,
        mod_ring,
        qd_slice,
        1,
        Lnp22VeWireSection::QuadraticMaskDifference,
    )?
    .pop()
    .ok_or(Lnp22VeProverError::InvalidProofTranscriptEncoding {
        section: Lnp22VeWireSection::QuadraticMaskDifference,
    })?;

    let n = ab.ajtai_rows_n();
    let w_high_in_regime_b = match parameter_set.binding_regime() {
        AbdlopBindingRegime::CompressingRegimeB => {
            let w1_bytes_len = n.saturating_mul(CRT_ELEMENT_U64LE_BYTES);
            let w1_end = cursor.saturating_add(w1_bytes_len);
            let w1_slice = wire.get(cursor..w1_end).ok_or(
                Lnp22VeProverError::InvalidProofTranscriptEncoding {
                    section: Lnp22VeWireSection::HighBitsMaskedRound,
                },
            )?;
            cursor = w1_end;
            Some(unpack_crt_elements_u64le(
                deps.lattice_ring,
                mod_ring,
                w1_slice,
                n,
                Lnp22VeWireSection::HighBitsMaskedRound,
            )?)
        }
        AbdlopBindingRegime::StatisticallyBindingRegimeA => None,
    };

    let z1 = unpack_signed_poly_section(
        deps.lattice_ring,
        wire,
        &mut cursor,
        ab.ajtai_cols_m1(),
        parameter_set.z1_signed_pack_bits(),
        bounds.z1_abs,
        Lnp22VeWireSection::OpeningVectorZ1,
    )?;
    let z2_len = if ab.gamma_cut() > 0 {
        ab.randomness_cols_m2().saturating_sub(n)
    } else {
        ab.randomness_cols_m2()
    };
    let z2_response = unpack_signed_poly_section(
        deps.lattice_ring,
        wire,
        &mut cursor,
        z2_len,
        parameter_set.z2_signed_pack_bits(),
        bounds.z2_abs,
        Lnp22VeWireSection::OpeningVectorZ2,
    )?;
    let compression_hints = if ab.gamma_cut() > 0 {
        Some(unpack_signed_poly_section(
            deps.lattice_ring,
            wire,
            &mut cursor,
            n,
            parameter_set.hint_signed_pack_bits(),
            bounds.hint_abs,
            Lnp22VeWireSection::CompressionHints,
        )?)
    } else {
        None
    };
    let chal_poly = unpack_signed_poly_section(
        deps.lattice_ring,
        wire,
        &mut cursor,
        1,
        parameter_set.challenge_signed_pack_bits(),
        ab.challenge_kappa(),
        Lnp22VeWireSection::SymmetricChallenge,
    )?
    .pop()
    .ok_or(Lnp22VeProverError::InvalidProofTranscriptEncoding {
        section: Lnp22VeWireSection::SymmetricChallenge,
    })?;
    if cursor != wire.len() {
        return Err(Lnp22VeProverError::InvalidProofTranscriptEncoding {
            section: Lnp22VeWireSection::SymmetricChallenge,
        });
    }

    let challenge = deps
        .abdlop_commitment
        .validate_symmetric_challenge(
            ValidateSymmetricChallengeParams {
                modulus_ring: mod_ring.clone(),
                challenge_kappa: ab.challenge_kappa(),
                challenge_eta: ab.challenge_eta(),
            },
            ValidateSymmetricChallengePayload {
                candidate: &chal_poly,
            },
        )
        .map_err(Lnp22VeProverError::AbdlopCommitment)?
        .challenge;

    Lnp22VeProofTranscript::try_new(Lnp22VeProofTranscriptConstructorParams {
        parameter_set: parameter_set.clone(),
        verifier_form,
        purpose,
        round_challenge_digests: payload.round_challenge_digests,
        commitment,
        projected_response,
        trace_garbage_evaluations,
        quadratic_mask_difference,
        w_high_in_regime_b,
        opening_response: AbdlopOpeningResponse {
            z1,
            z2_response,
            compression_hints,
        },
        challenge,
        commitment_and_opening_bytes: wire.to_vec(),
    })
}

impl Lnp22VeParameterSet {
    /// Associated four-slot entry point deserializing a fixed-width [`Lnp22VeProofTranscript`] over
    /// `(&ILatticeRingCapability, &IAbdlopCommitmentCapability)`.
    pub fn decode_proof_transcript<R, A>(
        deps: &DecodeProofTranscriptDeps<'_, R, A>,
        params: DecodeProofTranscriptParams,
        payload: DecodeProofTranscriptPayload<'_>,
    ) -> DecodeProofTranscriptReturn
    where
        R: ILatticeRingCapability,
        A: IAbdlopCommitmentCapability,
    {
        let transcript = decode_proof_transcript_with_deps(
            &params.parameters,
            DecodeProofTranscriptDeps {
                lattice_ring: deps.lattice_ring,
                abdlop_commitment: deps.abdlop_commitment,
            },
            params.verifier_form,
            params.purpose,
            payload,
        )?;
        Ok(DecodeProofTranscriptSuccessReturn { transcript })
    }
}
