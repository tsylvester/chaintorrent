//! `RequestVoucher` TLS decode, upstream claim-set lookup, proof verification, active signing-key selection, monotonic `VoucherNonce` allocation, and single-use proof commit for [`ClaimVerifierPortSubstitute`].

use std::sync::PoisonError;

use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseWrapper,
};
use protocol_products::deployment_identity::{
    ParameterSetDigestReceiptParams, PrincipalIdReceiptParams, PrincipalIdView,
};
use protocol_products::intent_and_voucher_forms::{
    BaseDualSignedClaimVoucherView, CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT,
    ClaimVoucherConstructorParams, ClaimVoucherFormDescriptor, ClaimVoucherProduct,
    ClaimVoucherView, PqClaimVoucherView, VoucherNonce, VoucherNonceConstructorParams,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorReceiptParams,
};
use subtle::ConstantTimeEq;

use crate::acceptance::ClaimVerifierKeyRole;
use crate::declaration::{
    ClaimVerifierIdentifier, ClaimVerifierOutput, ClaimVerifierOutputBody,
    ClaimVoucherRequestInput, IssuedClaimVoucherOutput, IssuedClaimVoucherOutputConstructorParams,
    IssuedVoucherOutputForm, VerifierKeyFormDescriptor, VoucherDeduplicationIdentity,
    VoucherDeduplicationIdentityConstructorParams,
};
use crate::error::{
    ClaimVerifierError, ClaimVerifierMemberRefusalCategory,
    ClaimVerifierMemberValueRefusalConstructorParams, ClaimVerifierUnconsumedInput,
};
use crate::port::{ClaimVerifierPortParams, ClaimVerifierPortReturn};

use super::interface::{
    ClaimVerifierPortSubstitute, ClaimVerifierSubstituteConfigError, ClaimVerifierSubstituteError,
    SUBSTITUTE_CLASSICAL_SIGNING_CONTEXT, SubstituteProofDigestParams, SubstituteRegisteredKey,
    SubstituteUpstreamCatalogKey,
};
use super::substitute_state::{compute_deterministic_signature, scope_for_registered_key};

fn request_value_refusal(
    member_id: ClaimVerifierIdentifier,
    raw_proof_material: Option<SingleUseWrapper>,
    category: ClaimVerifierMemberRefusalCategory,
    source: ClaimVerifierSubstituteError,
) -> ClaimVerifierError {
    ClaimVerifierError::value_refusal(ClaimVerifierMemberValueRefusalConstructorParams {
        member_id,
        unconsumed: ClaimVerifierUnconsumedInput::VoucherRequest(raw_proof_material),
        category,
        source: Box::new(source),
    })
}

fn map_proof_digest_config_error(
    err: ClaimVerifierSubstituteConfigError,
) -> ClaimVerifierSubstituteError {
    match err {
        ClaimVerifierSubstituteConfigError::SingleUseWrapper(inner) => {
            ClaimVerifierSubstituteError::SingleUseWrapper(inner)
        }
        ClaimVerifierSubstituteConfigError::SignatureSchemeMismatch { .. }
        | ClaimVerifierSubstituteConfigError::ZeroInitialVoucherNonce
        | ClaimVerifierSubstituteConfigError::NamespacePrincipalMismatch { .. }
        | ClaimVerifierSubstituteConfigError::DuplicateRegisteredKey { .. }
        | ClaimVerifierSubstituteConfigError::CalldataKeyIdMismatch
        | ClaimVerifierSubstituteConfigError::CalldataKeySchemeMismatch { .. }
        | ClaimVerifierSubstituteConfigError::InvalidSigningSecretForm { .. }
        | ClaimVerifierSubstituteConfigError::UnregisteredKeyTarget { .. }
        | ClaimVerifierSubstituteConfigError::PredecessorKeyNotActive { .. }
        | ClaimVerifierSubstituteConfigError::ReplacementKeyScopeMismatch
        | ClaimVerifierSubstituteConfigError::ReplacementKeyNotActive { .. }
        | ClaimVerifierSubstituteConfigError::ReplacementKeyFormMismatch { .. }
        | ClaimVerifierSubstituteConfigError::CoveredRecordCountOutOfBounds { .. }
        | ClaimVerifierSubstituteConfigError::EmptyAdmittedProofClasses
        | ClaimVerifierSubstituteConfigError::DeclarationEnvelope(_) => {
            ClaimVerifierSubstituteError::ProofVerificationRejected
        }
    }
}

pub(super) fn handle_request_voucher(
    sub: &ClaimVerifierPortSubstitute,
    params: &ClaimVerifierPortParams,
    call_timestamp_unix_seconds: u64,
    req: ClaimVoucherRequestInput,
) -> ClaimVerifierPortReturn {
    let member_id = params.plan_params.member_id();
    let parts = req.into_parts();
    if let Err(err) = parts
        .tls_profile
        .decode_receipt(TlsProfileDescriptorReceiptParams {
            accepted_form: params.plan_params.required_tls_profile_form(),
        })
    {
        return Err(request_value_refusal(
            member_id,
            Some(parts.raw_proof_material),
            ClaimVerifierMemberRefusalCategory::RequestRefused,
            ClaimVerifierSubstituteError::TlsProfileDecode(err),
        ));
    }

    let catalog_key = SubstituteUpstreamCatalogKey {
        package_identifier: parts.upstream_target.package_identifier().to_owned(),
        version_specifier_digest: *parts.upstream_target.version_specifier_digest(),
    };
    let mut guard = sub.state.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(claim_set) = guard.upstream_catalog.get(&catalog_key).cloned() else {
        return Err(request_value_refusal(
            member_id,
            Some(parts.raw_proof_material),
            ClaimVerifierMemberRefusalCategory::RequestRefused,
            ClaimVerifierSubstituteError::UpstreamTargetIneligible,
        ));
    };
    let effective_max = parts
        .input_form
        .max_covered_records
        .min(parts.upstream_target.requested_max_covered_records());
    if claim_set.covered_record_count > effective_max {
        return Err(request_value_refusal(
            member_id,
            Some(parts.raw_proof_material),
            ClaimVerifierMemberRefusalCategory::RequestRefused,
            ClaimVerifierSubstituteError::CoveredRecordLimitExceeded {
                available_records: claim_set.covered_record_count,
                max_records: effective_max,
            },
        ));
    }
    if !claim_set
        .admitted_proof_classes
        .contains(&parts.proof_class)
        || parts
            .raw_proof_material
            .expose_secret_bytes()
            .iter()
            .all(|&b| b == 0)
    {
        return Err(request_value_refusal(
            member_id,
            Some(parts.raw_proof_material),
            ClaimVerifierMemberRefusalCategory::ProofRefused,
            ClaimVerifierSubstituteError::ProofVerificationRejected,
        ));
    }
    if let Some(expected_digest) = claim_set.expected_proof_digest {
        let computed =
            match ClaimVerifierPortSubstitute::compute_proof_digest(SubstituteProofDigestParams {
                raw_proof_material: &parts.raw_proof_material,
                upstream_target: &parts.upstream_target,
                proof_class: parts.proof_class,
            }) {
                Ok(digest) => digest,
                Err(err) => {
                    return Err(request_value_refusal(
                        member_id,
                        Some(parts.raw_proof_material),
                        ClaimVerifierMemberRefusalCategory::ProofRefused,
                        map_proof_digest_config_error(err),
                    ));
                }
            };
        if !bool::from(computed.bytes.ct_eq(&expected_digest.bytes)) {
            return Err(request_value_refusal(
                member_id,
                Some(parts.raw_proof_material),
                ClaimVerifierMemberRefusalCategory::ProofRefused,
                ClaimVerifierSubstituteError::ProofVerificationRejected,
            ));
        }
    }

    let max_ttl = params.plan_params.max_voucher_ttl_seconds();
    let pq_candidate: Option<SubstituteRegisteredKey> = guard
        .registered_keys
        .values()
        .find(|entry| {
            entry.chain_id == parts.chain_id
                && entry.registry_contract == parts.registry_contract
                && entry.record.key_form() == VerifierKeyFormDescriptor::MlDsa87Primary
                && entry.record.admits_issuance_at(call_timestamp_unix_seconds)
                && call_timestamp_unix_seconds
                    .saturating_add(max_ttl)
                    .min(entry.record.validity_window().valid_until_unix_seconds())
                    > call_timestamp_unix_seconds
        })
        .cloned();
    let Some(pq_key) = pq_candidate else {
        return Err(request_value_refusal(
            member_id,
            Some(parts.raw_proof_material),
            ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable,
            ClaimVerifierSubstituteError::NoActiveSigningKey {
                key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
            },
        ));
    };

    let classical_key: Option<SubstituteRegisteredKey> = match parts.input_form.voucher_form {
        ClaimVoucherFormDescriptor::PqPureMlDsa87 => None,
        ClaimVoucherFormDescriptor::BaseDualSigned => {
            let found = guard
                .registered_keys
                .values()
                .find(|entry| {
                    entry.chain_id == parts.chain_id
                        && entry.registry_contract == parts.registry_contract
                        && entry.record.key_form() == VerifierKeyFormDescriptor::BaseDualClassical
                        && entry.record.verifier_key_id() != pq_key.record.verifier_key_id()
                        && entry.record.admits_issuance_at(call_timestamp_unix_seconds)
                        && call_timestamp_unix_seconds
                            .saturating_add(max_ttl)
                            .min(pq_key.record.validity_window().valid_until_unix_seconds())
                            .min(entry.record.validity_window().valid_until_unix_seconds())
                            > call_timestamp_unix_seconds
                })
                .cloned();
            if found.is_none() {
                return Err(request_value_refusal(
                    member_id,
                    Some(parts.raw_proof_material),
                    ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable,
                    ClaimVerifierSubstituteError::NoActiveSigningKey {
                        key_role: ClaimVerifierKeyRole::DualClassical,
                    },
                ));
            }
            found
        }
    };

    let pq_scope = scope_for_registered_key(&pq_key);
    let initial_nonce = guard.initial_next_voucher_nonce;
    let current_nonce = *guard
        .next_voucher_nonces
        .entry(pq_scope.clone())
        .or_insert(initial_nonce);
    let Some(next_nonce) = current_nonce.checked_add(1) else {
        return Err(request_value_refusal(
            member_id,
            Some(parts.raw_proof_material),
            ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable,
            ClaimVerifierSubstituteError::VoucherNonceExhausted,
        ));
    };

    let registry_view = match parts
        .registry_contract
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: parts.registry_contract.form_descriptor(),
        }) {
        Ok(view) => view,
        Err(err) => {
            return Err(request_value_refusal(
                member_id,
                Some(parts.raw_proof_material),
                ClaimVerifierMemberRefusalCategory::RequestRefused,
                ClaimVerifierSubstituteError::DeploymentIdentity(err),
            ));
        }
    };
    let claimant_view = match parts
        .claimant_identity
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: parts.claimant_identity.form_descriptor(),
        }) {
        Ok(view) => view,
        Err(err) => {
            return Err(request_value_refusal(
                member_id,
                Some(parts.raw_proof_material),
                ClaimVerifierMemberRefusalCategory::RequestRefused,
                ClaimVerifierSubstituteError::DeploymentIdentity(err),
            ));
        }
    };
    let param_set_view =
        match parts
            .claimant_param_set_digest
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: parts.claimant_param_set_digest.form_descriptor(),
            }) {
            Ok(view) => view,
            Err(err) => {
                return Err(request_value_refusal(
                    member_id,
                    Some(parts.raw_proof_material),
                    ClaimVerifierMemberRefusalCategory::RequestRefused,
                    ClaimVerifierSubstituteError::DeploymentIdentity(err),
                ));
            }
        };
    let voucher_nonce = match VoucherNonce::try_new(VoucherNonceConstructorParams {
        replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
        nonce: current_nonce,
    }) {
        Ok(nonce) => nonce,
        Err(err) => {
            return Err(request_value_refusal(
                member_id,
                Some(parts.raw_proof_material),
                ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable,
                ClaimVerifierSubstituteError::VoucherProduct(err),
            ));
        }
    };

    let mut expires_at = call_timestamp_unix_seconds
        .saturating_add(max_ttl)
        .min(pq_key.record.validity_window().valid_until_unix_seconds());
    if let Some(ref c_key) = classical_key {
        expires_at = expires_at.min(c_key.record.validity_window().valid_until_unix_seconds());
    }

    let mut voucher_view = match (
        parts.input_form.voucher_form,
        registry_view,
        claimant_view,
        &classical_key,
    ) {
        (
            ClaimVoucherFormDescriptor::BaseDualSigned,
            PrincipalIdView::EvmBytes20(reg),
            PrincipalIdView::EvmBytes20(claimant),
            Some(c_key),
        ) => ClaimVoucherView::BaseDualSigned(BaseDualSignedClaimVoucherView {
            chain_id: parts.chain_id.chain_id(),
            registry_contract: reg.bytes,
            voucher_nonce,
            verifier_key_id: *pq_key.record.verifier_key_id(),
            claimant_identity: claimant.bytes,
            claimant_pq_commitment: parts.claimant_pq_commitment,
            claimant_param_set_digest: param_set_view.bytes,
            proof_class: parts.proof_class,
            claim_set_root: claim_set.claim_set_root.into_merkle_root(),
            issued_at_unix_seconds: call_timestamp_unix_seconds,
            expires_at_unix_seconds: expires_at,
            pq_verifier_scheme: pq_key.record.scheme_id(),
            pq_verifier_key_commitment: *pq_key.record.key_commitment(),
            mldsa87_signature: Vec::new(),
            classical_verifier_key_id: *c_key.record.verifier_key_id(),
            classical_verifier_scheme: c_key.record.scheme_id(),
            classical_verifier_key_commitment: *c_key.record.key_commitment(),
            classical_signature: Vec::new(),
        }),
        (
            ClaimVoucherFormDescriptor::PqPureMlDsa87,
            PrincipalIdView::ProtocolBytes64(reg),
            PrincipalIdView::ProtocolBytes64(claimant),
            None,
        ) => ClaimVoucherView::PqPureMlDsa87(PqClaimVoucherView {
            chain_id: parts.chain_id.chain_id(),
            registry_contract: reg.bytes,
            voucher_nonce,
            verifier_key_id: *pq_key.record.verifier_key_id(),
            claimant_identity: claimant.bytes,
            claimant_pq_commitment: parts.claimant_pq_commitment,
            claimant_param_set_digest: param_set_view.bytes,
            proof_class: parts.proof_class,
            claim_set_root: claim_set.claim_set_root.into_merkle_root(),
            issued_at_unix_seconds: call_timestamp_unix_seconds,
            expires_at_unix_seconds: expires_at,
            pq_verifier_scheme: pq_key.record.scheme_id(),
            pq_verifier_key_commitment: *pq_key.record.key_commitment(),
            mldsa87_signature: Vec::new(),
        }),
        (
            ClaimVoucherFormDescriptor::BaseDualSigned,
            PrincipalIdView::EvmBytes20(_),
            PrincipalIdView::EvmBytes20(_),
            None,
        )
        | (
            ClaimVoucherFormDescriptor::BaseDualSigned,
            PrincipalIdView::ProtocolBytes64(_),
            PrincipalIdView::EvmBytes20(_) | PrincipalIdView::ProtocolBytes64(_),
            Some(_) | None,
        )
        | (
            ClaimVoucherFormDescriptor::BaseDualSigned,
            PrincipalIdView::EvmBytes20(_),
            PrincipalIdView::ProtocolBytes64(_),
            Some(_) | None,
        )
        | (
            ClaimVoucherFormDescriptor::PqPureMlDsa87,
            PrincipalIdView::ProtocolBytes64(_),
            PrincipalIdView::ProtocolBytes64(_),
            Some(_),
        )
        | (
            ClaimVoucherFormDescriptor::PqPureMlDsa87,
            PrincipalIdView::EvmBytes20(_),
            PrincipalIdView::EvmBytes20(_) | PrincipalIdView::ProtocolBytes64(_),
            Some(_) | None,
        )
        | (
            ClaimVoucherFormDescriptor::PqPureMlDsa87,
            PrincipalIdView::ProtocolBytes64(_),
            PrincipalIdView::EvmBytes20(_),
            Some(_) | None,
        ) => {
            return Err(request_value_refusal(
                member_id,
                Some(parts.raw_proof_material),
                ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable,
                ClaimVerifierSubstituteError::NoActiveSigningKey {
                    key_role: ClaimVerifierKeyRole::DualClassical,
                },
            ));
        }
    };

    let unsigned_preimage = match voucher_view.encode_unsigned_voucher_preimage() {
        Ok(bytes) => bytes,
        Err(err) => {
            return Err(request_value_refusal(
                member_id,
                Some(parts.raw_proof_material),
                ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable,
                ClaimVerifierSubstituteError::VoucherProduct(err),
            ));
        }
    };
    let pq_sig = match compute_deterministic_signature(
        &pq_key.signing_secret,
        pq_key.record.verifier_key_id(),
        pq_key.record.scheme_id(),
        CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT,
        &unsigned_preimage,
    ) {
        Ok(sig) => sig,
        Err(err) => {
            return Err(request_value_refusal(
                member_id,
                Some(parts.raw_proof_material),
                ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable,
                ClaimVerifierSubstituteError::SecretWrapper(err),
            ));
        }
    };
    match (&mut voucher_view, &classical_key) {
        (ClaimVoucherView::BaseDualSigned(dual), Some(c_key)) => {
            let classical_sig = match compute_deterministic_signature(
                &c_key.signing_secret,
                c_key.record.verifier_key_id(),
                c_key.record.scheme_id(),
                SUBSTITUTE_CLASSICAL_SIGNING_CONTEXT,
                &unsigned_preimage,
            ) {
                Ok(sig) => sig,
                Err(err) => {
                    return Err(request_value_refusal(
                        member_id,
                        Some(parts.raw_proof_material),
                        ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable,
                        ClaimVerifierSubstituteError::SecretWrapper(err),
                    ));
                }
            };
            dual.mldsa87_signature = pq_sig;
            dual.classical_signature = classical_sig;
        }
        (ClaimVoucherView::PqPureMlDsa87(pq), None) => {
            pq.mldsa87_signature = pq_sig;
        }
        (ClaimVoucherView::BaseDualSigned(_), None)
        | (ClaimVoucherView::PqPureMlDsa87(_), Some(_)) => {
            return Err(request_value_refusal(
                member_id,
                Some(parts.raw_proof_material),
                ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable,
                ClaimVerifierSubstituteError::NoActiveSigningKey {
                    key_role: ClaimVerifierKeyRole::DualClassical,
                },
            ));
        }
    }

    let voucher = match ClaimVoucherProduct::try_new(ClaimVoucherConstructorParams {
        form_descriptor: parts.input_form.voucher_form,
        view: voucher_view,
    }) {
        Ok(product) => product,
        Err(err) => {
            return Err(request_value_refusal(
                member_id,
                Some(parts.raw_proof_material),
                ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable,
                ClaimVerifierSubstituteError::VoucherProduct(err),
            ));
        }
    };
    let deduplication_identity =
        match VoucherDeduplicationIdentity::try_new(VoucherDeduplicationIdentityConstructorParams {
            chain_id: parts.chain_id,
            registry_contract: parts.registry_contract,
            verifier_key_id: *pq_key.record.verifier_key_id(),
            voucher_nonce,
        }) {
            Ok(id) => id,
            Err(err) => {
                return Err(request_value_refusal(
                    member_id,
                    Some(parts.raw_proof_material),
                    ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable,
                    ClaimVerifierSubstituteError::DeclarationEnvelope(err),
                ));
            }
        };

    let commit_receipt = match parts.raw_proof_material.commit(SingleUseCommitParams {
        mode: SingleUseCommitMode::OutputEmission,
    }) {
        Ok(receipt) => receipt,
        Err(commit_err) => {
            let reason = commit_err.reason;
            return Err(request_value_refusal(
                member_id,
                Some(commit_err.into_unconsumed()),
                ClaimVerifierMemberRefusalCategory::ProofRefused,
                ClaimVerifierSubstituteError::SingleUseWrapper(reason),
            ));
        }
    };

    let output_form = IssuedVoucherOutputForm {
        voucher_version: parts.input_form.voucher_version,
        voucher_form: parts.input_form.voucher_form,
        caip2_namespace: parts.input_form.caip2_namespace,
        principal_form: parts.input_form.principal_form,
        proof_class: parts.input_form.proof_class,
        replay_keying_policy: parts.input_form.replay_keying_policy,
        claim_set_policy: parts.input_form.claim_set_policy,
        max_covered_records: parts.input_form.max_covered_records,
        exposes_raw_proof_material: false,
    };
    let issued =
        match IssuedClaimVoucherOutput::try_new(IssuedClaimVoucherOutputConstructorParams {
            output_form,
            voucher,
            deduplication_identity,
            claim_set_root: claim_set.claim_set_root,
            covered_record_count: claim_set.covered_record_count,
            signing_pq_key: pq_key.record,
            signing_classical_key: classical_key.map(|k| k.record),
            proof_material_commit_receipt: commit_receipt,
        }) {
            Ok(output) => output,
            Err(err) => {
                return Err(request_value_refusal(
                    member_id,
                    None,
                    ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable,
                    ClaimVerifierSubstituteError::DeclarationEnvelope(err.reason().clone()),
                ));
            }
        };

    guard.next_voucher_nonces.insert(pq_scope, next_nonce);
    guard.issued_voucher_count = guard.issued_voucher_count.saturating_add(1);
    Ok(ClaimVerifierOutput {
        body: ClaimVerifierOutputBody::IssuedVoucher(issued),
    })
}
