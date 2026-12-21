//! Deterministic `1`-step unchained and `Alternative D` delivery statement preparation
//! (`prepare_delivery_statement_with_ring`) for [`super`].

use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementCommonContext, DeliveryStatementProduct,
    DeliveryStatementReceiptParams, DeliveryStatementView, DeliveryStatementsError,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    EntitlementIdReceiptParams, EntitlementIdView, IntervalIndexReceiptParams,
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams, PrincipalIdReceiptParams,
    PrincipalIdView,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductReceiptParams, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductReceiptParams, EnvelopePublicKeyView, EnvelopeView,
    MLWE_MATRIX_SEED_B_BYTES,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentReceiptParams, PqKeyCommitmentView,
};
use tiny_keccak::{Hasher, Shake, Xof};
use zeroize::Zeroize;

use crate::abdlop_commitment::CSHAKE256_512_DIGEST_BYTES;
use crate::mlwe_envelope_pop::{MLWE_A_STR_DOMAIN_TAG, MLWE_B0_DOMAIN_TAG, MlweSecurityCategory};
use crate::ntt_ring::{
    ILatticeRingCapability, PrimeRingDescriptor, RING_DEGREE_PRIMARY, RingPolynomial,
    RingPolynomialConstructorParams, UnpackBitPackedPolynomialParams,
    UnpackBitPackedPolynomialPayload,
};

use super::interface::{LNP22_VE_STATEMENT_FRAME_TAG, Lnp22VeParameterSet, Lnp22VeProverError};
use super::interface_containers::{
    Lnp22VePreparedStatement, Lnp22VePreparedStatementConstructorParams, Lnp22VePublicParameters,
};

/// Unbiased `modulus_bits`-masked rejection sampling of one canonical `R_p` polynomial from `shake`
/// matching `MlweEnvelopePopEngine`.
fn sample_rp_poly_from_shake(
    shake: &mut Shake,
    ring: &PrimeRingDescriptor,
) -> Result<RingPolynomial, Lnp22VeProverError> {
    let modulus = ring.modulus();
    let degree_len = ring.degree().degree();
    let bits = ring.modulus_bits();
    let mask = if bits >= u64::BITS {
        u64::MAX
    } else {
        1_u64.wrapping_shl(bits).saturating_sub(1)
    };
    let mut coefficients = Vec::with_capacity(degree_len);
    let mut word_bytes = [0_u8; 8];
    while coefficients.len() < degree_len {
        shake.squeeze(&mut word_bytes);
        let candidate = u64::from_le_bytes(word_bytes) & mask;
        if candidate < modulus {
            coefficients.push(candidate);
        }
    }
    word_bytes.zeroize();
    RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: ring.clone(),
        coefficients,
    })
    .map_err(Lnp22VeProverError::LatticeRing)
}

/// Maps `parameter_set.capability_choice()` onto the `MlweSecurityCategory` tag used by `B_0` and `A_{str}` expansion.
fn mlwe_category_tag(parameter_set: &Lnp22VeParameterSet) -> Result<u8, Lnp22VeProverError> {
    match parameter_set.capability_choice() {
        AlgebraicCapabilityChoice::ModuleLweCat3 => Ok(MlweSecurityCategory::Cat3.tag()),
        AlgebraicCapabilityChoice::ModuleLweCat5 => Ok(MlweSecurityCategory::Cat5.tag()),
        AlgebraicCapabilityChoice::Bls12_381
        | AlgebraicCapabilityChoice::Bn254
        | AlgebraicCapabilityChoice::DualModuleLweBls12_381 => {
            Err(Lnp22VeProverError::ParameterSetMismatch)
        }
    }
}

/// Expanded statement `Module-LWE` matrices `(B_0, B_0^T, A_{str})`.
struct ExpandedStatementMatrices {
    b0_rows: Vec<Vec<RingPolynomial>>,
    b0_t_rows: Vec<Vec<RingPolynomial>>,
    astr_rows: Vec<Vec<RingPolynomial>>,
}

/// Deterministically expands `(B_0, B_0^T)` and `A_{str}` matching `MlweEnvelopePopEngine` bit-for-bit.
fn expand_statement_mlwe_matrices(
    parameter_set: &Lnp22VeParameterSet,
    parameter_set_digest: &[u8; CSHAKE256_512_DIGEST_BYTES],
    matrix_seed_b: &[u8; MLWE_MATRIX_SEED_B_BYTES],
) -> Result<ExpandedStatementMatrices, Lnp22VeProverError> {
    let nu_env = parameter_set.nu_env();
    let e_rest_len = parameter_set.e_rest_len();
    let ring = parameter_set.payload_ring();
    let p_bytes = ring.modulus().to_le_bytes();
    let nu_bytes = u32::try_from(nu_env)
        .map_err(|_| Lnp22VeProverError::ParameterSetMismatch)?
        .to_le_bytes();
    let erest_bytes = u32::try_from(e_rest_len)
        .map_err(|_| Lnp22VeProverError::ParameterSetMismatch)?
        .to_le_bytes();
    let cat_tag = mlwe_category_tag(parameter_set)?;

    let mut b0_rows = Vec::with_capacity(nu_env);
    for row_idx in 0..nu_env {
        let row_u16 = u16::try_from(row_idx)
            .map_err(|_| Lnp22VeProverError::ParameterSetMismatch)?
            .to_le_bytes();
        let mut row_polys = Vec::with_capacity(nu_env);
        for col_idx in 0..nu_env {
            let col_u16 = u16::try_from(col_idx)
                .map_err(|_| Lnp22VeProverError::ParameterSetMismatch)?
                .to_le_bytes();
            let mut shake = Shake::v256();
            shake.update(MLWE_B0_DOMAIN_TAG);
            shake.update(&[cat_tag]);
            shake.update(&p_bytes);
            shake.update(&nu_bytes);
            shake.update(matrix_seed_b);
            shake.update(&row_u16);
            shake.update(&col_u16);
            row_polys.push(sample_rp_poly_from_shake(&mut shake, ring)?);
        }
        b0_rows.push(row_polys);
    }

    let mut b0_t_rows = Vec::with_capacity(nu_env);
    for col_idx in 0..nu_env {
        let mut t_row = Vec::with_capacity(nu_env);
        for row in &b0_rows {
            let poly = row
                .get(col_idx)
                .cloned()
                .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
            t_row.push(poly);
        }
        b0_t_rows.push(t_row);
    }

    let mut astr_rows = Vec::with_capacity(e_rest_len);
    for row_idx in 0..e_rest_len {
        let row_u16 = u16::try_from(row_idx)
            .map_err(|_| Lnp22VeProverError::ParameterSetMismatch)?
            .to_le_bytes();
        let mut row_polys = Vec::with_capacity(nu_env);
        for col_idx in 0..nu_env {
            let col_u16 = u16::try_from(col_idx)
                .map_err(|_| Lnp22VeProverError::ParameterSetMismatch)?
                .to_le_bytes();
            let mut shake = Shake::v256();
            shake.update(MLWE_A_STR_DOMAIN_TAG);
            shake.update(&[cat_tag]);
            shake.update(&p_bytes);
            shake.update(&erest_bytes);
            shake.update(&nu_bytes);
            shake.update(parameter_set_digest);
            shake.update(matrix_seed_b);
            shake.update(&row_u16);
            shake.update(&col_u16);
            row_polys.push(sample_rp_poly_from_shake(&mut shake, ring)?);
        }
        astr_rows.push(row_polys);
    }

    Ok(ExpandedStatementMatrices {
        b0_rows,
        b0_t_rows,
        astr_rows,
    })
}

/// Unpacks `poly_count` consecutive `modulus_bits`-packed `R_p` polynomials from `packed_bytes`.
fn unpack_rp_poly_vector<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &PrimeRingDescriptor,
    packed_bytes: &[u8],
    poly_count: usize,
) -> Result<Vec<RingPolynomial>, Lnp22VeProverError> {
    let bit_width = ring.modulus_bits();
    let per_poly_bytes = usize::try_from(bit_width)
        .ok()
        .and_then(|b| (RING_DEGREE_PRIMARY.wrapping_shr(3)).checked_mul(b))
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    let expected_total = per_poly_bytes
        .checked_mul(poly_count)
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    if packed_bytes.len() != expected_total {
        return Err(Lnp22VeProverError::VectorLengthMismatch {
            expected_length: expected_total,
            actual_length: packed_bytes.len(),
        });
    }
    let mut out = Vec::with_capacity(poly_count);
    for chunk in packed_bytes.chunks_exact(per_poly_bytes) {
        let poly = ring_cap
            .unpack_bit_packed_polynomial(
                UnpackBitPackedPolynomialParams {
                    ring: ring.clone(),
                    bit_width,
                },
                UnpackBitPackedPolynomialPayload { bytes: chunk },
            )
            .map_err(Lnp22VeProverError::LatticeRing)?
            .polynomial;
        out.push(poly);
    }
    Ok(out)
}

/// Appends a `u32be` length-prefixed byte slice to `buf`.
fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Lnp22VeProverError> {
    let len_u32 =
        u32::try_from(bytes.len()).map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    buf.extend_from_slice(&len_u32.to_be_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

/// Validated statement parameter-set digest and injective transcript framing bytes.
struct InjectiveStatementFraming {
    parameter_set_digest: [u8; CSHAKE256_512_DIGEST_BYTES],
    transcript_statement_bytes: Vec<u8>,
}

/// Extracts and validates canonical public statement fields and builds injective `transcript_statement_bytes`.
fn build_injective_statement_bytes(
    statement_product: &DeliveryStatementProduct,
    common: &DeliveryStatementCommonContext,
    shared_t3_context_digest: Option<[u8; CSHAKE256_512_DIGEST_BYTES]>,
    matrix_seed_b: &[u8; MLWE_MATRIX_SEED_B_BYTES],
    t_b_bytes: &[u8],
    ct_kem_bytes: &[u8],
    ct_pay_bytes: &[u8],
) -> Result<InjectiveStatementFraming, Lnp22VeProverError> {
    let map_di =
        |e| Lnp22VeProverError::DeliveryStatements(DeliveryStatementsError::DeploymentIdentity(e));
    let suite_bytes = common
        .suite_id
        .decode_receipt(CompatibilitySuiteIdReceiptParams {
            accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        })
        .map_err(map_di)?
        .bytes;
    let param_digest_bytes = common
        .parameter_set_digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .map_err(map_di)?
        .bytes;
    let p_form = common.entitlement_contract.form_descriptor();
    let extract_p = |p: &protocol_products::deployment_identity::PrincipalId| {
        p.decode_receipt(PrincipalIdReceiptParams {
            accepted_form: p_form,
        })
        .map(|v| match v {
            PrincipalIdView::EvmBytes20(evm) => evm.bytes.to_vec(),
            PrincipalIdView::ProtocolBytes64(proto) => proto.bytes.to_vec(),
        })
        .map_err(map_di)
    };
    let e_form = common.source_entitlement.form_descriptor();
    let extract_e = |e: &protocol_products::deployment_identity::EntitlementId| {
        e.decode_receipt(EntitlementIdReceiptParams {
            accepted_form: e_form,
        })
        .map(|v| match v {
            EntitlementIdView::EvmUint256(evm) => evm.bytes.to_vec(),
            EntitlementIdView::ProtocolBytes64(proto) => proto.bytes.to_vec(),
        })
        .map_err(map_di)
    };
    let contract_bytes = extract_p(&common.entitlement_contract)?;
    let author_bytes = extract_p(&common.author_principal)?;
    let recipient_bytes = extract_p(&common.recipient_principal)?;
    let source_ent_bytes = extract_e(&common.source_entitlement)?;
    let target_ent_bytes = extract_e(&common.target_entitlement)?;
    let old_iv = common
        .old_interval
        .decode_receipt(IntervalIndexReceiptParams {
            accepted_form: common.old_interval.form_descriptor(),
        })
        .map_err(map_di)?
        .interval;
    let new_iv = common
        .new_interval
        .decode_receipt(IntervalIndexReceiptParams {
            accepted_form: common.new_interval.form_descriptor(),
        })
        .map_err(map_di)?
        .interval;
    let pq_anchor = match common
        .recipient_pq_key_commitment
        .decode_receipt(PqKeyCommitmentReceiptParams {
            accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        })
        .map_err(|e| {
            Lnp22VeProverError::DeliveryStatements(DeliveryStatementsError::KeyCommitment(e))
        })? {
        PqKeyCommitmentView::InitialAnchor(a) => a.commitment,
        PqKeyCommitmentView::RotationGuarded(_) => {
            return Err(Lnp22VeProverError::ParameterSetMismatch);
        }
    };

    let form = statement_product.form_descriptor();
    let mut out = Vec::with_capacity(
        512_usize
            .saturating_add(t_b_bytes.len())
            .saturating_add(ct_kem_bytes.len())
            .saturating_add(ct_pay_bytes.len()),
    );
    push_len_prefixed(&mut out, LNP22_VE_STATEMENT_FRAME_TAG)?;
    out.push(form.wire_code());
    out.extend_from_slice(&form.statement_version().wire_code().to_be_bytes());
    out.push(form.verifier_form().wire_code());
    out.push(form.credential_form().wire_code());
    out.push(form.identity_scope().wire_code());
    out.extend_from_slice(&common.purpose.wire_code().to_be_bytes());
    out.extend_from_slice(&suite_bytes);
    out.extend_from_slice(&common.chain_id.to_be_bytes());
    push_len_prefixed(&mut out, &contract_bytes)?;
    out.extend_from_slice(&common.asset_root.scheme_id().wire_code().to_be_bytes());
    out.extend_from_slice(&common.asset_root.to_bytes());
    out.extend_from_slice(&param_digest_bytes);
    push_len_prefixed(&mut out, &source_ent_bytes)?;
    push_len_prefixed(&mut out, &target_ent_bytes)?;
    out.extend_from_slice(&old_iv.to_be_bytes());
    out.extend_from_slice(&new_iv.to_be_bytes());
    push_len_prefixed(&mut out, &author_bytes)?;
    push_len_prefixed(&mut out, &recipient_bytes)?;
    out.extend_from_slice(&pq_anchor);
    out.extend_from_slice(&common.expiry_unix_seconds.to_be_bytes());
    match shared_t3_context_digest {
        Some(t3) => {
            out.push(1_u8);
            out.extend_from_slice(&t3);
        }
        None => out.push(0_u8),
    }
    out.extend_from_slice(matrix_seed_b);
    push_len_prefixed(&mut out, t_b_bytes)?;
    push_len_prefixed(&mut out, ct_kem_bytes)?;
    push_len_prefixed(&mut out, ct_pay_bytes)?;

    Ok(InjectiveStatementFraming {
        parameter_set_digest: param_digest_bytes,
        transcript_statement_bytes: out,
    })
}

/// Shared statement preparation over `&ILatticeRingCapability` and `&Lnp22VePublicParameters`.
pub(super) fn prepare_delivery_statement_with_ring<R: ILatticeRingCapability>(
    ring_cap: &R,
    public_parameters: &Lnp22VePublicParameters,
    statement_product: &DeliveryStatementProduct,
) -> Result<Lnp22VePreparedStatement, Lnp22VeProverError> {
    let parameter_set = public_parameters.parameter_set();
    let form = statement_product.form_descriptor();
    let verifier_form = form.verifier_form();
    if !parameter_set.admits_verifier_form(verifier_form) {
        return Err(Lnp22VeProverError::UnsupportedVerifierForm { verifier_form });
    }
    let view = statement_product
        .decode_receipt(DeliveryStatementReceiptParams {
            accepted_form: form,
        })
        .map_err(Lnp22VeProverError::DeliveryStatements)?;

    let (common, shared_t3, pk_prod, env_prod): (
        &DeliveryStatementCommonContext,
        Option<[u8; CSHAKE256_512_DIGEST_BYTES]>,
        &EnvelopePublicKeyProduct,
        &EnvelopeProduct,
    ) = match &view {
        DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(v)
        | DeliveryStatementView::UnchainedLnp22Cat5RegimeAAsset(v)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeBAsset(v)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeAAsset(v) => (
            &v.common,
            None,
            &v.recipient_envelope_public_key,
            &v.new_envelope,
        ),
        DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(v)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(v) => (
            &v.common,
            Some(v.shared_t3_context_digest),
            &v.recipient_envelope_public_key,
            &v.new_envelope,
        ),
        DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(v)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(v) => (
            &v.common,
            Some(v.shared_t3_context_digest),
            &v.recipient_envelope_public_key,
            &v.new_envelope,
        ),
        DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(_)
        | DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(_)
        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(_)
        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(_)
        | DeliveryStatementView::ChainedSchnorrBn254AssetMint(_)
        | DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(_)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(_)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(_) => {
            return Err(Lnp22VeProverError::UnsupportedVerifierForm { verifier_form });
        }
    };

    if common.purpose == DeliveryPurpose::Grant
        && (!form.identity_scope().admits_holder_assisted_grant()
            || verifier_form.is_conjunctive_hybrid())
    {
        return Err(
            Lnp22VeProverError::HolderAssistedGrantRefusedForEntitlement {
                purpose: common.purpose,
            },
        );
    }

    let pk_view = pk_prod
        .decode_receipt(EnvelopePublicKeyProductReceiptParams {
            accepted_form: form.recipient_public_key_form(),
        })
        .map_err(Lnp22VeProverError::EnvelopeForms)?;
    let (matrix_seed_b, t_b_bytes) = match &pk_view {
        EnvelopePublicKeyView::ModuleLweCat3Recipient(k)
        | EnvelopePublicKeyView::ModuleLweCat5Recipient(k) => {
            (k.matrix_seed_b, k.public_vector_t_b.as_slice())
        }
        EnvelopePublicKeyView::AlternativeDDualRecipient(k) => {
            (k.matrix_seed_b, k.public_vector_t_b.as_slice())
        }
        EnvelopePublicKeyView::ElGamalBls12_381Recipient(_)
        | EnvelopePublicKeyView::ElGamalBn254Recipient(_)
        | EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(_)
        | EnvelopePublicKeyView::MlKem1024P384PairwiseEphemeral(_) => {
            return Err(Lnp22VeProverError::UnsupportedVerifierForm { verifier_form });
        }
    };

    let env_view = env_prod
        .decode_receipt(EnvelopeProductReceiptParams {
            accepted_form: form.envelope_form(),
        })
        .map_err(Lnp22VeProverError::EnvelopeForms)?;
    let (ct_kem_bytes, ct_pay_bytes) = match &env_view {
        EnvelopeView::C12MpCat3AssetMlwe(e) | EnvelopeView::C12MpCat5AssetMlwe(e) => (
            e.kem_ciphertext_ct_kem.as_slice(),
            e.payload_stream_ct_pay.as_slice(),
        ),
        EnvelopeView::AlternativeDDualEntitlement(e) => (
            e.kem_ciphertext_ct_kem.as_slice(),
            e.payload_stream_ct_pay.as_slice(),
        ),
        EnvelopeView::BonehBoyenBls12_381AssetElGamal(_)
        | EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(_)
        | EnvelopeView::BonehBoyenBn254AssetElGamal(_)
        | EnvelopeView::BonehBoyenBn254EntitlementElGamal(_)
        | EnvelopeView::MlKem1024PairwiseSecretSync(_)
        | EnvelopeView::MlKem1024P384PairwiseSecretSync(_) => {
            return Err(Lnp22VeProverError::UnsupportedVerifierForm { verifier_form });
        }
    };

    let framing = build_injective_statement_bytes(
        statement_product,
        common,
        shared_t3,
        &matrix_seed_b,
        t_b_bytes,
        ct_kem_bytes,
        ct_pay_bytes,
    )?;
    if &framing.parameter_set_digest != public_parameters.parameter_set_digest() {
        return Err(Lnp22VeProverError::ParameterSetDigestMismatch);
    }

    let ring = parameter_set.payload_ring();
    let nu_env = parameter_set.nu_env();
    let erest_len = parameter_set.e_rest_len();
    let public_vector_tb = unpack_rp_poly_vector(ring_cap, ring, t_b_bytes, nu_env)?;
    let mut kem_polys =
        unpack_rp_poly_vector(ring_cap, ring, ct_kem_bytes, nu_env.saturating_add(1))?;
    let v_kem = kem_polys
        .pop()
        .ok_or(Lnp22VeProverError::DegenerateZeroPublicComponent)?;
    let u_kem = kem_polys;
    let ct_pay = unpack_rp_poly_vector(ring_cap, ring, ct_pay_bytes, erest_len)?;

    let expanded = expand_statement_mlwe_matrices(
        parameter_set,
        public_parameters.parameter_set_digest(),
        &matrix_seed_b,
    )?;

    Lnp22VePreparedStatement::try_new(Lnp22VePreparedStatementConstructorParams {
        parameter_set: parameter_set.clone(),
        statement_form: form,
        statement_version: form.statement_version(),
        verifier_form,
        credential_form: form.credential_form(),
        identity_scope: form.identity_scope(),
        purpose: common.purpose,
        parameter_set_digest: framing.parameter_set_digest,
        shared_t3_context_digest: shared_t3,
        matrix_seed_b,
        matrix_b0_rows: expanded.b0_rows,
        matrix_b0_transpose_rows: expanded.b0_t_rows,
        public_vector_tb,
        stream_matrix_rows: expanded.astr_rows,
        u_kem,
        v_kem,
        ct_pay,
        transcript_statement_bytes: framing.transcript_statement_bytes,
    })
}
