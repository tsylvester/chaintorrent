//! Canonical fixed-width transcript wire re-serialization check for non-malleability verification (`CD-03`, `CR-09`).

use crate::abdlop_commitment::{
    AbdlopBindingRegime, EncodeCommitmentFrameParams, EncodeCommitmentFramePayload,
    IAbdlopCommitmentCapability,
};
use crate::lnp22_ve_prover::{
    Lnp22VeParameterSet, Lnp22VeProofTranscript, PROOF_TRANSCRIPT_HEADER_MAGIC,
};
use crate::ntt_ring::{
    CyclotomicDegree, ILatticeRingCapability, MAX_SECRET_PACKED_BOUND,
    PackSignedBitPackedPolynomialParams, PackSignedBitPackedPolynomialPayload, RING_DEGREE_PRIMARY,
    SignedPolynomial,
};

use super::crt_algebra::pack_crt_elements_u64le;
use super::interface::{Lnp22VeVerificationStage, Lnp22VeVerifierError};

/// Fixed byte length of the canonical `Lnp22VeProofTranscript` wire header (`32`).
const PROOF_TRANSCRIPT_HEADER_BYTES: usize = 32;
/// Fixed wire format version byte (`1`) matching `lnp22_ve_prover`.
const WIRE_FORMAT_VERSION: u8 = 1;
/// Gaussian tailcut multiplier (`20`) matching `lnp22_ve_prover` signed bit-packing bounds.
const PACK_TAILCUT_MULTIPLIER: u64 = 20;

struct VerifierWireAbsBounds {
    z1_abs: u64,
    z2_abs: u64,
    proj_abs: u64,
    hint_abs: u64,
}

fn ceil_div_u128_to_u64(numerator: u64, denominator: u64) -> Option<u64> {
    let num = u128::from(numerator);
    let den = u128::from(denominator);
    let adj = num.checked_add(den.saturating_sub(1))?;
    u64::try_from(adj.checked_div(den)?).ok()
}

const fn floor_sqrt_u128(n: u128) -> u64 {
    let mut lo: u128 = 0;
    let mut hi: u128 = 1_u128 << 64;
    while lo < hi {
        let diff = hi.saturating_sub(lo);
        let mid = lo.saturating_add(diff.saturating_add(1).wrapping_shr(1));
        if let Some(sq) = mid.checked_mul(mid) {
            if sq <= n {
                lo = mid;
            } else {
                hi = mid.saturating_sub(1);
            }
        } else {
            hi = mid.saturating_sub(1);
        }
    }
    let b = lo.to_le_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn compute_verifier_wire_abs_bounds(
    ps: &Lnp22VeParameterSet,
) -> Result<VerifierWireAbsBounds, Lnp22VeVerifierError> {
    let ab = ps.abdlop();
    let nb = ps.norm_bounds();
    let d_u64 = u64::try_from(RING_DEGREE_PRIMARY)
        .map_err(|_| Lnp22VeVerifierError::ParameterSetMismatch)?;
    let s1_ceil = ceil_div_u128_to_u64(ab.stdev_s1().numerator(), ab.stdev_s1().denominator())
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
    let s2_ceil = ceil_div_u128_to_u64(ab.stdev_s2().numerator(), ab.stdev_s2().denominator())
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;

    let y1_tail = s1_ceil
        .checked_mul(PACK_TAILCUT_MULTIPLIER)
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
    let cs1_tail = d_u64
        .checked_mul(ab.challenge_kappa())
        .and_then(|dk| dk.checked_mul(nb.max_credential_linf()))
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
    let z1_abs = y1_tail
        .checked_add(cs1_tail)
        .filter(|&b| (1..=MAX_SECRET_PACKED_BOUND).contains(&b))
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;

    let y2_tail = s2_ceil
        .checked_mul(PACK_TAILCUT_MULTIPLIER)
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
    let cs2_tail = d_u64
        .checked_mul(ab.challenge_kappa())
        .and_then(|dk| dk.checked_mul(ab.randomness_bound_nu()))
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
    let z2_abs = y2_tail
        .checked_add(cs2_tail)
        .filter(|&b| (1..=MAX_SECRET_PACKED_BOUND).contains(&b))
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;

    let proj_abs = floor_sqrt_u128(ab.max_projection_l2_squared());
    if !(1..=MAX_SECRET_PACKED_BOUND).contains(&proj_abs) {
        return Err(Lnp22VeVerifierError::ParameterSetMismatch);
    }

    let hint_abs = if ab.gamma_cut() > 0 {
        let q = ab.modulus_ring().modulus();
        let m = q
            .checked_sub(1)
            .and_then(|qm1| qm1.checked_div(u128::from(ab.gamma_cut())))
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
        u64::try_from(m.wrapping_shr(1))
            .ok()
            .filter(|&b| (1..=MAX_SECRET_PACKED_BOUND).contains(&b))
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?
    } else {
        0
    };

    Ok(VerifierWireAbsBounds {
        z1_abs,
        z2_abs,
        proj_abs,
        hint_abs,
    })
}

fn encode_header(
    ps: &Lnp22VeParameterSet,
    commitment_frame_len: usize,
) -> Result<[u8; PROOF_TRANSCRIPT_HEADER_BYTES], Lnp22VeVerifierError> {
    let ab = ps.abdlop();
    let n_u16 =
        u16::try_from(ab.ajtai_rows_n()).map_err(|_| Lnp22VeVerifierError::ParameterSetMismatch)?;
    let m1_u16 = u16::try_from(ab.ajtai_cols_m1())
        .map_err(|_| Lnp22VeVerifierError::ParameterSetMismatch)?;
    let ell_u16 = u16::try_from(ab.bdlop_rows_ell())
        .map_err(|_| Lnp22VeVerifierError::ParameterSetMismatch)?;
    let m2_u16 = u16::try_from(ab.randomness_cols_m2())
        .map_err(|_| Lnp22VeVerifierError::ParameterSetMismatch)?;
    let proj_u16 = u16::try_from(ab.projection_rows())
        .map_err(|_| Lnp22VeVerifierError::ParameterSetMismatch)?;
    let cf_len_u32 = u32::try_from(commitment_frame_len)
        .map_err(|_| Lnp22VeVerifierError::ParameterSetMismatch)?;
    let total_len_u32 = u32::try_from(ps.encoded_proof_byte_length())
        .map_err(|_| Lnp22VeVerifierError::ParameterSetMismatch)?;
    let lambda_u8 = u8::try_from(ab.garbage_boost_lambda())
        .map_err(|_| Lnp22VeVerifierError::ParameterSetMismatch)?;
    let has_w1_flag: u8 = match ps.binding_regime() {
        AbdlopBindingRegime::CompressingRegimeB => 1,
        AbdlopBindingRegime::StatisticallyBindingRegimeA => 0,
    };
    let has_hints_flag: u8 = u8::from(ab.gamma_cut() > 0);

    let mut hdr = [0_u8; PROOF_TRANSCRIPT_HEADER_BYTES];
    hdr[0..8].copy_from_slice(&PROOF_TRANSCRIPT_HEADER_MAGIC);
    hdr[8] = WIRE_FORMAT_VERSION;
    hdr[9] = ps.binding_regime().tag();
    hdr[10] = ps.hint_invariant_kind().tag();
    hdr[11] = ps.capability_choice().wire_code();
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

fn pack_signed_section<R: ILatticeRingCapability>(
    ring_cap: &R,
    polys: &[SignedPolynomial],
    bit_width: u32,
    max_abs_bound: u64,
    out: &mut Vec<u8>,
) -> Result<(), Lnp22VeVerifierError> {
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
            .map_err(Lnp22VeVerifierError::LatticeRing)?
            .bytes;
        out.extend_from_slice(&packed);
    }
    Ok(())
}

/// Re-serializes `transcript`'s unpacked sections canonically and verifies byte-for-byte equality with
/// `transcript.commitment_and_opening_bytes()`, returning `stage1_commitment_frame_bytes` for reuse in `RO1`.
pub(super) fn verify_canonical_transcript_wire_bytes<R, A>(
    ring_cap: &R,
    abdlop_cap: &A,
    ps: &Lnp22VeParameterSet,
    transcript: &Lnp22VeProofTranscript,
) -> Result<Vec<u8>, Lnp22VeVerifierError>
where
    R: ILatticeRingCapability,
    A: IAbdlopCommitmentCapability,
{
    let ab = ps.abdlop();
    let mod_ring = ab.modulus_ring();
    let bounds = compute_verifier_wire_abs_bounds(ps)?;
    let cf_bytes = abdlop_cap
        .encode_commitment_frame(
            EncodeCommitmentFrameParams { abdlop: ab.clone() },
            EncodeCommitmentFramePayload {
                commitment: transcript.commitment(),
            },
        )
        .map_err(Lnp22VeVerifierError::AbdlopCommitment)?
        .encoded_bytes;
    let hdr = encode_header(ps, cf_bytes.len())?;

    let mut reserialized = Vec::with_capacity(ps.encoded_proof_byte_length());
    reserialized.extend_from_slice(&hdr);
    reserialized.extend_from_slice(&cf_bytes);
    pack_signed_section(
        ring_cap,
        transcript.projected_response(),
        ps.projection_signed_pack_bits(),
        bounds.proj_abs,
        &mut reserialized,
    )?;
    pack_crt_elements_u64le(
        ring_cap,
        mod_ring,
        transcript.trace_garbage_evaluations(),
        &mut reserialized,
    )?;
    pack_crt_elements_u64le(
        ring_cap,
        mod_ring,
        std::slice::from_ref(transcript.quadratic_mask_difference()),
        &mut reserialized,
    )?;
    if let Some(w1) = transcript.w_high_in_regime_b() {
        pack_crt_elements_u64le(ring_cap, mod_ring, w1, &mut reserialized)?;
    }
    pack_signed_section(
        ring_cap,
        &transcript.opening_response().z1,
        ps.z1_signed_pack_bits(),
        bounds.z1_abs,
        &mut reserialized,
    )?;
    pack_signed_section(
        ring_cap,
        &transcript.opening_response().z2_response,
        ps.z2_signed_pack_bits(),
        bounds.z2_abs,
        &mut reserialized,
    )?;
    if let Some(hints) = &transcript.opening_response().compression_hints {
        pack_signed_section(
            ring_cap,
            hints,
            ps.hint_signed_pack_bits(),
            bounds.hint_abs,
            &mut reserialized,
        )?;
    }
    pack_signed_section(
        ring_cap,
        std::slice::from_ref(transcript.challenge().polynomial()),
        ps.challenge_signed_pack_bits(),
        ab.challenge_kappa(),
        &mut reserialized,
    )?;

    if reserialized.as_slice() != transcript.commitment_and_opening_bytes() {
        return Err(Lnp22VeVerifierError::NonCanonicalTranscriptWireBytes {
            stage: Lnp22VeVerificationStage::TranscriptWireAndChallenge,
        });
    }
    Ok(cf_bytes)
}
