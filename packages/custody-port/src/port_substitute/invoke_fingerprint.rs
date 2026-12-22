//! Full-request `KMAC256` `InputFingerprint` derivation over canonical wire codes and product `keyed_digest`s for [`super`].

use boundary_wrappers::idempotency_primitives::{ExecutionIdempotencyScopeKind, InputFingerprint};
use boundary_wrappers::secret_wrapper::{KeyedDigestParams, SecretWrapper};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::credential_forms::CredentialSecretKeyedDigestParams;
use protocol_products::deployment_identity::ProductKeyedDigestParams;

use crate::declaration::{CustodyRecordKind, CustodyStagePlanParams};
use crate::port::CustodyFamilyInput;

use super::crypto_and_codec::compute_input_fingerprint;
use super::interface::{
    CUSTODY_SUBSTITUTE_FINGERPRINT_CUSTOMIZATION, CustodySubstituteMemberError,
};

const fn execution_scope_tag(scope: Option<ExecutionIdempotencyScopeKind>) -> u8 {
    match scope {
        None => 0_u8,
        Some(ExecutionIdempotencyScopeKind::StageExecution) => 1_u8,
        Some(ExecutionIdempotencyScopeKind::InnerFamilyCall) => 2_u8,
        Some(ExecutionIdempotencyScopeKind::SagaCompensation) => 3_u8,
        Some(ExecutionIdempotencyScopeKind::SagaFinalizer) => 4_u8,
    }
}

fn secret_product_digest_params<'a>(
    wrapping_key: &'a SecretWrapper,
    context: &'a [u8],
) -> CredentialSecretKeyedDigestParams<'a> {
    CredentialSecretKeyedDigestParams {
        digest_key: wrapping_key.expose_secret_bytes(),
        context,
    }
}

fn push_len_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len_u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    buf.extend_from_slice(&len_u64.to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn push_len_u64(buf: &mut Vec<u8>, count: usize) {
    let count_u64 = u64::try_from(count).unwrap_or(u64::MAX);
    buf.extend_from_slice(&count_u64.to_be_bytes());
}

fn product_digest_params<'a>(
    wrapping_key: &'a SecretWrapper,
    context: &'a [u8],
) -> ProductKeyedDigestParams<'a> {
    ProductKeyedDigestParams {
        secret: wrapping_key,
        digest_key: wrapping_key.expose_secret_bytes(),
        context,
    }
}

fn push_single_use_opt(
    buf: &mut Vec<u8>,
    wrapping_key: &SecretWrapper,
    context: &[u8],
    su_opt: Option<&SingleUseWrapper>,
) -> Result<(), CustodySubstituteMemberError> {
    match su_opt {
        Some(su) => {
            buf.push(1_u8);
            let digest = su
                .keyed_digest(KeyedDigestParams {
                    digest_key: wrapping_key.expose_secret_bytes(),
                    customization: CUSTODY_SUBSTITUTE_FINGERPRINT_CUSTOMIZATION,
                    context,
                })
                .map_err(|_| CustodySubstituteMemberError::CipherIntegrityCorrupted {
                    record_kind: CustodyRecordKind::HolderSeed,
                })?;
            buf.extend_from_slice(&digest.bytes);
        }
        None => buf.push(0_u8),
    }
    Ok(())
}

pub(super) fn fingerprint_fresh_request(
    wrapping_key: &SecretWrapper,
    plan_params: CustodyStagePlanParams,
    input: &CustodyFamilyInput,
) -> Result<InputFingerprint, CustodySubstituteMemberError> {
    let fp_err = || CustodySubstituteMemberError::CipherIntegrityCorrupted {
        record_kind: CustodyRecordKind::HolderSeed,
    };
    let mut buf = vec![
        plan_params.operation_kind().wire_code(),
        plan_params.device_role().wire_code(),
        plan_params.expected_blob_version().wire_code(),
        plan_params.wrapping_key_protection().wire_code(),
        plan_params.kdf_profile().wire_code(),
        plan_params.user_presence_mode().wire_code(),
        execution_scope_tag(plan_params.execution_scope()),
        u8::from(plan_params.has_wired_finalizer()),
        u8::from(plan_params.has_wired_compensation()),
        u8::from(plan_params.admits_crash_repetition()),
    ];
    match input {
        CustodyFamilyInput::ProvisionRootAuthority(req) => {
            buf.push(req.principal_id_form.wire_code());
            buf.extend_from_slice(&req.signing_scheme.wire_code().to_be_bytes());
            buf.push(req.handshake_commitment_form.wire_code());
            buf.push(req.pq_anchor_commitment_form.wire_code());
            push_len_bytes(&mut buf, req.holder_seed.expose_secret_bytes());
            for opt in [
                req.identity_signing_secret.as_ref(),
                req.pq_anchor_secret.as_ref(),
                req.publisher_derivation_seed.as_ref(),
            ] {
                if let Some(s) = opt {
                    buf.push(1_u8);
                    push_len_bytes(&mut buf, s.expose_secret_bytes());
                } else {
                    buf.push(0_u8);
                }
            }
        }
        CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(req) => {
            let p = req
                .principal_id
                .keyed_digest(product_digest_params(wrapping_key, b"dev-principal"))
                .map_err(|_| fp_err())?;
            buf.extend_from_slice(&p.bytes);
            buf.push(req.handshake_commitment_form.wire_code());
            if let Some(s) = &req.device_signing_secret {
                buf.push(1_u8);
                push_len_bytes(&mut buf, s.expose_secret_bytes());
            } else {
                buf.push(0_u8);
            }
            let primary = req
                .primary_envelope_secret
                .keyed_digest(secret_product_digest_params(
                    wrapping_key,
                    b"dev-primary-sk",
                ))
                .map_err(|_| fp_err())?;
            buf.push(req.primary_envelope_secret.form_descriptor().wire_code());
            buf.extend_from_slice(&primary.bytes);
            for slot in &req.additional_envelope_secrets {
                if let Some(extra) = slot {
                    buf.push(1_u8);
                    buf.push(extra.form_descriptor().wire_code());
                    let d = extra
                        .keyed_digest(secret_product_digest_params(wrapping_key, b"dev-extra-sk"))
                        .map_err(|_| fp_err())?;
                    buf.extend_from_slice(&d.bytes);
                } else {
                    buf.push(0_u8);
                }
            }
        }
        CustodyFamilyInput::StoreErasedRzIssuanceSecret(req) => {
            let dep = req
                .deployment_id
                .keyed_digest(product_digest_params(wrapping_key, b"iss-dep"))
                .map_err(|_| fp_err())?;
            let dig = req
                .expected_parameter_set_digest
                .keyed_digest(product_digest_params(wrapping_key, b"iss-param-dig"))
                .map_err(|_| fp_err())?;
            let sec = req
                .erased_rz_issuance_secret
                .keyed_digest(secret_product_digest_params(wrapping_key, b"iss-secret"))
                .map_err(|_| fp_err())?;
            buf.extend_from_slice(&dep.bytes);
            buf.push(req.credential_form.wire_code());
            buf.extend_from_slice(&dig.bytes);
            buf.push(req.issuance_origin.wire_code());
            buf.push(req.principal_id_form.wire_code());
            buf.push(req.erased_rz_issuance_secret.form_descriptor().wire_code());
            buf.extend_from_slice(&sec.bytes);
            push_single_use_opt(
                &mut buf,
                wrapping_key,
                b"iss-accompanying",
                req.accompanying_single_use.as_ref(),
            )?;
        }
        CustodyFamilyInput::PersistEntitlementEnvelope(req) => {
            buf.push(req.principal_id_form.wire_code());
            for digest in [
                req.entitlement_id
                    .keyed_digest(product_digest_params(wrapping_key, b"pers-ent"))
                    .map_err(|_| fp_err())?
                    .bytes,
                req.interval_index
                    .keyed_digest(product_digest_params(wrapping_key, b"pers-int"))
                    .map_err(|_| fp_err())?
                    .bytes,
                req.parameter_set_digest
                    .keyed_digest(product_digest_params(wrapping_key, b"pers-dig"))
                    .map_err(|_| fp_err())?
                    .bytes,
                req.envelope
                    .keyed_digest(product_digest_params(wrapping_key, b"pers-env"))
                    .map_err(|_| fp_err())?
                    .bytes,
            ] {
                buf.extend_from_slice(&digest);
            }
            push_single_use_opt(
                &mut buf,
                wrapping_key,
                b"pers-nonce",
                req.presence_confirmation_nonce.as_ref(),
            )?;
        }
        CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(req) => {
            let uf = &req.upgrade_form;
            buf.push(uf.source_blob_version().wire_code());
            buf.push(uf.target_blob_version().wire_code());
            buf.push(uf.device_role().wire_code());
            buf.push(uf.wrapping_key_protection().wire_code());
            buf.push(uf.kdf_profile().wire_code());
            buf.push(uf.principal_id_form().wire_code());
            buf.push(uf.handshake_commitment_form().wire_code());
            buf.extend_from_slice(&uf.signing_scheme().wire_code().to_be_bytes());
            buf.push(
                uf.pq_anchor_commitment_form()
                    .map_or(0_u8, |f| f.wire_code()),
            );
            push_len_u64(&mut buf, uf.registered_or_synced_envelope_algebras().len());
            for alg in uf.registered_or_synced_envelope_algebras() {
                buf.push(alg.wire_code());
            }
            push_len_u64(&mut buf, uf.held_envelope_suites().len());
            for suite in uf.held_envelope_suites() {
                buf.push(suite.wire_code());
            }
            let p = req
                .expected_principal
                .keyed_digest(product_digest_params(wrapping_key, b"upg-principal"))
                .map_err(|_| fp_err())?;
            let hc = req
                .expected_handshake_commitment
                .keyed_digest(product_digest_params(wrapping_key, b"upg-hc"))
                .map_err(|_| fp_err())?;
            buf.extend_from_slice(&p.bytes);
            buf.extend_from_slice(&hc.bytes);
            if let Some(pq) = &req.expected_pq_anchor_commitment {
                buf.push(1_u8);
                let d = pq
                    .keyed_digest(product_digest_params(wrapping_key, b"upg-pq"))
                    .map_err(|_| fp_err())?;
                buf.extend_from_slice(&d.bytes);
            } else {
                buf.push(0_u8);
            }
            push_len_u64(&mut buf, req.expected_envelope_public_keys.len());
            for (alg, pk) in &req.expected_envelope_public_keys {
                buf.push(alg.wire_code());
                let d = pk
                    .keyed_digest(product_digest_params(wrapping_key, b"upg-pk"))
                    .map_err(|_| fp_err())?;
                buf.extend_from_slice(&d.bytes);
            }
            push_len_u64(&mut buf, req.retained_blob_headers.len());
            for h in &req.retained_blob_headers {
                buf.extend_from_slice(&h.encode_wire());
            }
            push_len_u64(&mut buf, req.held_envelopes_to_verify.len());
            for target in &req.held_envelopes_to_verify {
                buf.push(target.credential_form.wire_code());
                for digest in [
                    target
                        .entitlement_id
                        .keyed_digest(product_digest_params(wrapping_key, b"upg-t-ent"))
                        .map_err(|_| fp_err())?
                        .bytes,
                    target
                        .interval_index
                        .keyed_digest(product_digest_params(wrapping_key, b"upg-t-int"))
                        .map_err(|_| fp_err())?
                        .bytes,
                    target
                        .parameter_set_digest
                        .keyed_digest(product_digest_params(wrapping_key, b"upg-t-dig"))
                        .map_err(|_| fp_err())?
                        .bytes,
                    target
                        .envelope
                        .keyed_digest(product_digest_params(wrapping_key, b"upg-t-env"))
                        .map_err(|_| fp_err())?
                        .bytes,
                ] {
                    buf.extend_from_slice(&digest);
                }
            }
            push_single_use_opt(
                &mut buf,
                wrapping_key,
                b"upg-nonce",
                req.presence_confirmation_nonce.as_ref(),
            )?;
        }
        CustodyFamilyInput::FinalizeVerifiedUpgrade(req) => {
            buf.push(req.source_blob_version.wire_code());
            buf.push(req.target_blob_version.wire_code());
            let p = req
                .principal_id
                .keyed_digest(product_digest_params(wrapping_key, b"fin-principal"))
                .map_err(|_| fp_err())?;
            buf.extend_from_slice(&p.bytes);
            push_len_u64(&mut buf, req.staged_blob_headers.len());
            for h in &req.staged_blob_headers {
                buf.extend_from_slice(&h.encode_wire());
            }
            push_len_u64(&mut buf, req.superseded_blob_headers.len());
            for h in &req.superseded_blob_headers {
                buf.extend_from_slice(&h.encode_wire());
            }
            push_single_use_opt(
                &mut buf,
                wrapping_key,
                b"fin-nonce",
                req.presence_confirmation_nonce.as_ref(),
            )?;
        }
        CustodyFamilyInput::RecoverRootFromHolderSeed(req) => {
            buf.push(req.recovery_mode.wire_code());
            push_len_bytes(&mut buf, req.holder_seed.expose_secret_bytes());
            if let Some(p) = &req.publisher_derivation_seed {
                buf.push(1_u8);
                push_len_bytes(&mut buf, p.expose_secret_bytes());
            } else {
                buf.push(0_u8);
            }
            let pr = req
                .expected_principal
                .keyed_digest(product_digest_params(wrapping_key, b"rec-principal"))
                .map_err(|_| fp_err())?;
            let hc = req
                .expected_handshake_commitment
                .keyed_digest(product_digest_params(wrapping_key, b"rec-hc"))
                .map_err(|_| fp_err())?;
            let pq = req
                .expected_pq_anchor_commitment
                .keyed_digest(product_digest_params(wrapping_key, b"rec-pq"))
                .map_err(|_| fp_err())?;
            buf.extend_from_slice(&pr.bytes);
            buf.extend_from_slice(&req.signing_scheme.wire_code().to_be_bytes());
            buf.extend_from_slice(&hc.bytes);
            buf.extend_from_slice(&pq.bytes);
            push_len_u64(&mut buf, req.target_envelope_algebras.len());
            for alg in &req.target_envelope_algebras {
                buf.push(alg.wire_code());
            }
            push_len_u64(&mut buf, req.chain_recovered_envelopes.len());
            for env in &req.chain_recovered_envelopes {
                for digest in [
                    env.entitlement_id
                        .keyed_digest(product_digest_params(wrapping_key, b"rec-env-ent"))
                        .map_err(|_| fp_err())?
                        .bytes,
                    env.interval_index
                        .keyed_digest(product_digest_params(wrapping_key, b"rec-env-int"))
                        .map_err(|_| fp_err())?
                        .bytes,
                    env.parameter_set_digest
                        .keyed_digest(product_digest_params(wrapping_key, b"rec-env-dig"))
                        .map_err(|_| fp_err())?
                        .bytes,
                    env.envelope
                        .keyed_digest(product_digest_params(wrapping_key, b"rec-env-body"))
                        .map_err(|_| fp_err())?
                        .bytes,
                ] {
                    buf.extend_from_slice(&digest);
                }
            }
        }
        CustodyFamilyInput::PurgeRevokedDeviceCustody(req) => {
            let pr = req
                .principal_id
                .keyed_digest(product_digest_params(wrapping_key, b"prg-principal"))
                .map_err(|_| fp_err())?;
            buf.extend_from_slice(&pr.bytes);
            push_len_u64(&mut buf, req.target_blob_headers.len());
            for h in &req.target_blob_headers {
                buf.extend_from_slice(&h.encode_wire());
            }
            if let Some(ent) = &req.entitlement_scope_filter {
                buf.push(1_u8);
                let d = ent
                    .keyed_digest(product_digest_params(wrapping_key, b"prg-ent"))
                    .map_err(|_| fp_err())?;
                buf.extend_from_slice(&d.bytes);
            } else {
                buf.push(0_u8);
            }
            push_single_use_opt(
                &mut buf,
                wrapping_key,
                b"prg-nonce",
                req.presence_confirmation_nonce.as_ref(),
            )?;
        }
        CustodyFamilyInput::ReadCustodiedMaterial(req) => {
            buf.push(req.principal_id_form.wire_code());
            buf.push(req.query.record_kind().wire_code());
        }
    }
    let fp = compute_input_fingerprint(wrapping_key, b"fresh-request", &buf)?;
    buf.fill(0_u8);
    Ok(fp)
}
