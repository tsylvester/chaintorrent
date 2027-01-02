//! `VerifyVoucher` decode, metadata, registered calldata key commitment, lifecycle/window, signature-byte-independent `VoucherNonce` replay, and constant-time signature verification for [`ClaimVerifierPortSubstitute`].

use std::sync::PoisonError;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalView,
};
use protocol_products::intent_and_voucher_forms::{
    CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT, Caip2ChainId, Caip2ChainIdConstructorParams,
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherProduct, ClaimVoucherReceiptParams,
    ClaimVoucherView, IntentAndVoucherFormsError, VoucherNonce,
};
use protocol_products::key_commitment::SignatureSchemeId;
use protocol_products::merkle_commitment::{CtMerkle512Root, MerkleRootNarrowing};
use subtle::ConstantTimeEq;

use crate::acceptance::ClaimVerifierKeyRole;
use crate::declaration::{
    CalldataVerifierPublicKey, ClaimVerifierIdentifier, ClaimVerifierOutput,
    ClaimVerifierOutputBody, ClaimVoucherVerificationInput, VerifiedClaimVoucherOutput,
    VerifiedClaimVoucherOutputConstructorParams, VerifiedVoucherOutputForm,
    VerifierKeyFormDescriptor, VerifierKeyRecord, VerifierKeyStatus, VoucherDeduplicationIdentity,
    VoucherDeduplicationIdentityConstructorParams,
};
use crate::error::{
    ClaimVerifierError, ClaimVerifierMemberRefusalCategory,
    ClaimVerifierMemberValueRefusalConstructorParams, ClaimVerifierRefusalConstructorParams,
    ClaimVerifierRefusalDetail, ClaimVerifierUnconsumedInput,
};
use crate::port::{ClaimVerifierPortParams, ClaimVerifierPortReturn};

use super::interface::{
    ClaimVerifierPortSubstitute, ClaimVerifierSubstituteError,
    SUBSTITUTE_CLASSICAL_SIGNING_CONTEXT, SubstituteKeyScope, SubstituteRegisteredKey,
};
use super::substitute_state::compute_deterministic_signature;

struct DecodedVoucherSummary<'a> {
    chain_id_num: u64,
    namespace: Caip2ChainNamespace,
    registry_principal_view: PrincipalIdView,
    registry_principal_form: PrincipalIdFormDescriptor,
    voucher_nonce: VoucherNonce,
    proof_class: ClaimProofClassIdentifier,
    claim_set_root: CtMerkle512Root,
    issued_at_unix_seconds: u64,
    expires_at_unix_seconds: u64,
    pq_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    pq_scheme: SignatureSchemeId,
    pq_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    mldsa87_signature: &'a [u8],
    classical: Option<DecodedClassicalAttestation<'a>>,
}

struct DecodedClassicalAttestation<'a> {
    key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    scheme: SignatureSchemeId,
    key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    signature: &'a [u8],
}

fn verify_value_refusal(
    member_id: ClaimVerifierIdentifier,
    voucher: ClaimVoucherProduct,
    source: ClaimVerifierSubstituteError,
) -> ClaimVerifierError {
    verify_boxed_value_refusal(member_id, voucher, Box::new(source))
}

fn verify_boxed_value_refusal(
    member_id: ClaimVerifierIdentifier,
    voucher: ClaimVoucherProduct,
    source: Box<ClaimVerifierSubstituteError>,
) -> ClaimVerifierError {
    ClaimVerifierError::value_refusal(ClaimVerifierMemberValueRefusalConstructorParams {
        member_id,
        unconsumed: ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(voucher))),
        category: ClaimVerifierMemberRefusalCategory::VoucherRefused,
        source,
    })
}

fn verify_voucher_forms_refusal(
    member_id: ClaimVerifierIdentifier,
    voucher: ClaimVoucherProduct,
    err: IntentAndVoucherFormsError,
) -> ClaimVerifierError {
    ClaimVerifierError::family_refusal(ClaimVerifierRefusalConstructorParams {
        member_id,
        unconsumed: ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(voucher))),
        detail: ClaimVerifierRefusalDetail::VoucherForms(err),
    })
}

fn extract_decoded_summary(
    view: &ClaimVoucherView,
) -> Result<DecodedVoucherSummary<'_>, IntentAndVoucherFormsError> {
    match view {
        ClaimVoucherView::BaseDualSigned(dual) => {
            let claim_set_root = match dual.claim_set_root.into_narrowing() {
                MerkleRootNarrowing::CtMerkle512_4kV1(root) => root,
                MerkleRootNarrowing::Blake3Bao1k(other) => {
                    return Err(IntentAndVoucherFormsError::NonCtMerkle512ClaimSetRoot {
                        actual_scheme_id: other.scheme_id(),
                    });
                }
            };
            Ok(DecodedVoucherSummary {
                chain_id_num: dual.chain_id,
                namespace: Caip2ChainNamespace::Eip155,
                registry_principal_view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: dual.registry_contract,
                }),
                registry_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                voucher_nonce: dual.voucher_nonce,
                proof_class: dual.proof_class,
                claim_set_root,
                issued_at_unix_seconds: dual.issued_at_unix_seconds,
                expires_at_unix_seconds: dual.expires_at_unix_seconds,
                pq_key_id: dual.verifier_key_id,
                pq_scheme: dual.pq_verifier_scheme,
                pq_key_commitment: dual.pq_verifier_key_commitment,
                mldsa87_signature: &dual.mldsa87_signature,
                classical: Some(DecodedClassicalAttestation {
                    key_id: dual.classical_verifier_key_id,
                    scheme: dual.classical_verifier_scheme,
                    key_commitment: dual.classical_verifier_key_commitment,
                    signature: &dual.classical_signature,
                }),
            })
        }
        ClaimVoucherView::PqPureMlDsa87(pq) => {
            let claim_set_root = match pq.claim_set_root.into_narrowing() {
                MerkleRootNarrowing::CtMerkle512_4kV1(root) => root,
                MerkleRootNarrowing::Blake3Bao1k(other) => {
                    return Err(IntentAndVoucherFormsError::NonCtMerkle512ClaimSetRoot {
                        actual_scheme_id: other.scheme_id(),
                    });
                }
            };
            Ok(DecodedVoucherSummary {
                chain_id_num: pq.chain_id,
                namespace: Caip2ChainNamespace::ChainPq,
                registry_principal_view: PrincipalIdView::ProtocolBytes64(
                    ProtocolBytes64PrincipalView {
                        bytes: pq.registry_contract,
                    },
                ),
                registry_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                voucher_nonce: pq.voucher_nonce,
                proof_class: pq.proof_class,
                claim_set_root,
                issued_at_unix_seconds: pq.issued_at_unix_seconds,
                expires_at_unix_seconds: pq.expires_at_unix_seconds,
                pq_key_id: pq.verifier_key_id,
                pq_scheme: pq.pq_verifier_scheme,
                pq_key_commitment: pq.pq_verifier_key_commitment,
                mldsa87_signature: &pq.mldsa87_signature,
                classical: None,
            })
        }
    }
}

struct KeyCommitmentCheckParams<'a> {
    key_role: ClaimVerifierKeyRole,
    expected_key_form: VerifierKeyFormDescriptor,
    voucher_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    voucher_scheme: SignatureSchemeId,
    voucher_commitment: &'a [u8; BYTES64_IDENTIFIER_BYTES],
    supplied_record: &'a VerifierKeyRecord,
    authoritative: &'a SubstituteRegisteredKey,
    supplied_calldata: &'a CalldataVerifierPublicKey,
}

fn check_key_commitment(
    check: &KeyCommitmentCheckParams<'_>,
) -> Result<(), Box<ClaimVerifierSubstituteError>> {
    let auth_record = &check.authoritative.record;
    let supplied_preimage = check.supplied_calldata.commitment_preimage();
    let auth_preimage = check
        .authoritative
        .calldata_public_key
        .commitment_preimage();
    let preimage_matches = supplied_preimage.len() == auth_preimage.len()
        && bool::from(supplied_preimage.ct_eq(auth_preimage));
    let supplied_commitment_matches = bool::from(
        check
            .supplied_record
            .key_commitment()
            .ct_eq(auth_record.key_commitment()),
    );
    let voucher_commitment_matches =
        bool::from(check.voucher_commitment.ct_eq(auth_record.key_commitment()));
    let all_match = auth_record.key_form() == check.expected_key_form
        && check.supplied_record.scheme_id() == auth_record.scheme_id()
        && supplied_commitment_matches
        && *check.supplied_calldata.verifier_key_id() == check.voucher_key_id
        && check.supplied_calldata.scheme_id() == auth_record.scheme_id()
        && preimage_matches
        && check.voucher_scheme == auth_record.scheme_id()
        && voucher_commitment_matches;
    if !all_match {
        return Err(Box::new(
            ClaimVerifierSubstituteError::CalldataKeyCommitmentMismatch {
                key_role: check.key_role,
                verifier_key_id: check.voucher_key_id,
            },
        ));
    }
    Ok(())
}

fn check_key_status_and_window(
    key_role: ClaimVerifierKeyRole,
    record: &VerifierKeyRecord,
    allow_rotated: bool,
    issued_at_unix_seconds: u64,
    expires_at_unix_seconds: u64,
) -> Result<(), Box<ClaimVerifierSubstituteError>> {
    match record.status() {
        VerifierKeyStatus::Active => {}
        VerifierKeyStatus::Rotated => {
            if !allow_rotated {
                return Err(Box::new(
                    ClaimVerifierSubstituteError::RotatedKeyDisallowed {
                        key_role,
                        verifier_key_id: *record.verifier_key_id(),
                    },
                ));
            }
        }
        VerifierKeyStatus::Revoked => {
            return Err(Box::new(ClaimVerifierSubstituteError::RevokedVerifierKey {
                key_role,
                verifier_key_id: *record.verifier_key_id(),
            }));
        }
    }
    if !record
        .validity_window()
        .contains_voucher_window(issued_at_unix_seconds, expires_at_unix_seconds)
    {
        return Err(Box::new(
            ClaimVerifierSubstituteError::VoucherWindowOutsideKeyValidity {
                key_role,
                verifier_key_id: *record.verifier_key_id(),
            },
        ));
    }
    Ok(())
}

fn verify_signature_bytes(
    key_role: ClaimVerifierKeyRole,
    authoritative: &SubstituteRegisteredKey,
    signing_context: &[u8],
    unsigned_preimage: &[u8],
    actual_signature: &[u8],
) -> Result<(), Box<ClaimVerifierSubstituteError>> {
    let expected = compute_deterministic_signature(
        &authoritative.signing_secret,
        authoritative.record.verifier_key_id(),
        authoritative.record.scheme_id(),
        signing_context,
        unsigned_preimage,
    )
    .map_err(|err| Box::new(ClaimVerifierSubstituteError::SecretWrapper(err)))?;
    if actual_signature.len() != expected.len() || !bool::from(actual_signature.ct_eq(&expected)) {
        return Err(Box::new(
            ClaimVerifierSubstituteError::SignatureVerificationFailed { key_role },
        ));
    }
    Ok(())
}

pub(super) fn handle_verify_voucher(
    sub: &ClaimVerifierPortSubstitute,
    params: &ClaimVerifierPortParams,
    call_timestamp_unix_seconds: u64,
    verify: ClaimVoucherVerificationInput,
) -> ClaimVerifierPortReturn {
    let member_id = params.plan_params.member_id();
    let parts = verify.into_parts();
    let decoded_view = match parts.voucher.decode_receipt(ClaimVoucherReceiptParams {
        accepted_form: parts.input_form.voucher_form,
    }) {
        Ok(view) => view,
        Err(err) => return Err(verify_voucher_forms_refusal(member_id, parts.voucher, err)),
    };
    let unsigned_preimage = match decoded_view.encode_unsigned_voucher_preimage() {
        Ok(bytes) => bytes,
        Err(err) => return Err(verify_voucher_forms_refusal(member_id, parts.voucher, err)),
    };
    let summary = match extract_decoded_summary(&decoded_view) {
        Ok(summary) => summary,
        Err(err) => return Err(verify_voucher_forms_refusal(member_id, parts.voucher, err)),
    };
    let voucher_chain_id = match Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
        namespace: summary.namespace,
        chain_id: summary.chain_id_num,
    }) {
        Ok(id) => id,
        Err(err) => return Err(verify_voucher_forms_refusal(member_id, parts.voucher, err)),
    };
    if voucher_chain_id != *params.plan_params.caip2_chain_id() {
        return Err(verify_value_refusal(
            member_id,
            parts.voucher,
            ClaimVerifierSubstituteError::VoucherChainIdMismatch {
                expected_chain_id: params.plan_params.caip2_chain_id().clone(),
                actual_chain_id: voucher_chain_id,
            },
        ));
    }
    if !params
        .plan_params
        .admitted_proof_classes()
        .contains(&summary.proof_class)
        || !sub
            .declaration
            .accepted_proof_classes()
            .contains(&summary.proof_class)
    {
        return Err(verify_value_refusal(
            member_id,
            parts.voucher,
            ClaimVerifierSubstituteError::UnadmittedVoucherProofClass {
                proof_class: summary.proof_class,
            },
        ));
    }
    let registry_contract = match PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: summary.registry_principal_form,
        view: summary.registry_principal_view,
    }) {
        Ok(principal) => principal,
        Err(err) => {
            return Err(verify_value_refusal(
                member_id,
                parts.voucher,
                ClaimVerifierSubstituteError::DeploymentIdentity(err),
            ));
        }
    };

    let mut guard = sub.state.lock().unwrap_or_else(PoisonError::into_inner);
    let pq_scope = SubstituteKeyScope {
        chain_id: voucher_chain_id.clone(),
        registry_contract: registry_contract.clone(),
        verifier_key_id: summary.pq_key_id,
    };
    let (Some(supplied_pq), Some(auth_pq)) = (
        parts.registered_keys.get(&summary.pq_key_id),
        guard.registered_keys.get(&pq_scope),
    ) else {
        return Err(verify_value_refusal(
            member_id,
            parts.voucher,
            ClaimVerifierSubstituteError::UnregisteredVerifierKey {
                key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
                verifier_key_id: summary.pq_key_id,
            },
        ));
    };
    if let Err(err) = check_key_commitment(&KeyCommitmentCheckParams {
        key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
        expected_key_form: VerifierKeyFormDescriptor::MlDsa87Primary,
        voucher_key_id: summary.pq_key_id,
        voucher_scheme: summary.pq_scheme,
        voucher_commitment: &summary.pq_key_commitment,
        supplied_record: supplied_pq,
        authoritative: auth_pq,
        supplied_calldata: &parts.pq_calldata_public_key,
    }) {
        return Err(verify_boxed_value_refusal(member_id, parts.voucher, err));
    }

    let auth_classical = match (&summary.classical, &parts.classical_calldata_public_key) {
        (Some(classical_att), Some(supplied_classical_calldata)) => {
            let c_scope = SubstituteKeyScope {
                chain_id: voucher_chain_id.clone(),
                registry_contract: registry_contract.clone(),
                verifier_key_id: classical_att.key_id,
            };
            let (Some(supplied_c), Some(auth_c)) = (
                parts.registered_keys.get(&classical_att.key_id),
                guard.registered_keys.get(&c_scope),
            ) else {
                return Err(verify_value_refusal(
                    member_id,
                    parts.voucher,
                    ClaimVerifierSubstituteError::UnregisteredVerifierKey {
                        key_role: ClaimVerifierKeyRole::DualClassical,
                        verifier_key_id: classical_att.key_id,
                    },
                ));
            };
            if classical_att.key_id == summary.pq_key_id {
                return Err(verify_value_refusal(
                    member_id,
                    parts.voucher,
                    ClaimVerifierSubstituteError::CalldataKeyCommitmentMismatch {
                        key_role: ClaimVerifierKeyRole::DualClassical,
                        verifier_key_id: classical_att.key_id,
                    },
                ));
            }
            if let Err(err) = check_key_commitment(&KeyCommitmentCheckParams {
                key_role: ClaimVerifierKeyRole::DualClassical,
                expected_key_form: VerifierKeyFormDescriptor::BaseDualClassical,
                voucher_key_id: classical_att.key_id,
                voucher_scheme: classical_att.scheme,
                voucher_commitment: &classical_att.key_commitment,
                supplied_record: supplied_c,
                authoritative: auth_c,
                supplied_calldata: supplied_classical_calldata,
            }) {
                return Err(verify_boxed_value_refusal(member_id, parts.voucher, err));
            }
            Some((auth_c.clone(), classical_att.signature))
        }
        (None, None) => None,
        (Some(classical_att), None) => {
            return Err(verify_value_refusal(
                member_id,
                parts.voucher,
                ClaimVerifierSubstituteError::UnregisteredVerifierKey {
                    key_role: ClaimVerifierKeyRole::DualClassical,
                    verifier_key_id: classical_att.key_id,
                },
            ));
        }
        (None, Some(extra)) => {
            return Err(verify_value_refusal(
                member_id,
                parts.voucher,
                ClaimVerifierSubstituteError::CalldataKeyCommitmentMismatch {
                    key_role: ClaimVerifierKeyRole::DualClassical,
                    verifier_key_id: *extra.verifier_key_id(),
                },
            ));
        }
    };
    let auth_pq_cloned = auth_pq.clone();

    let allow_rotated = params.plan_params.allow_rotated_keys_for_verification();
    if let Err(err) = check_key_status_and_window(
        ClaimVerifierKeyRole::PrimaryMlDsa87,
        &auth_pq_cloned.record,
        allow_rotated,
        summary.issued_at_unix_seconds,
        summary.expires_at_unix_seconds,
    ) {
        return Err(verify_boxed_value_refusal(member_id, parts.voucher, err));
    }
    if let Some((ref c_auth, _)) = auth_classical
        && let Err(err) = check_key_status_and_window(
            ClaimVerifierKeyRole::DualClassical,
            &c_auth.record,
            allow_rotated,
            summary.issued_at_unix_seconds,
            summary.expires_at_unix_seconds,
        )
    {
        return Err(verify_boxed_value_refusal(member_id, parts.voucher, err));
    }
    if call_timestamp_unix_seconds < summary.issued_at_unix_seconds
        || call_timestamp_unix_seconds > summary.expires_at_unix_seconds
    {
        return Err(verify_value_refusal(
            member_id,
            parts.voucher,
            ClaimVerifierSubstituteError::VerificationTimestampOutsideVoucherWindow {
                call_timestamp_unix_seconds,
                issued_at_unix_seconds: summary.issued_at_unix_seconds,
                expires_at_unix_seconds: summary.expires_at_unix_seconds,
            },
        ));
    }

    let deduplication_identity =
        match VoucherDeduplicationIdentity::try_new(VoucherDeduplicationIdentityConstructorParams {
            chain_id: voucher_chain_id,
            registry_contract,
            verifier_key_id: summary.pq_key_id,
            voucher_nonce: summary.voucher_nonce,
        }) {
            Ok(id) => id,
            Err(err) => {
                return Err(verify_value_refusal(
                    member_id,
                    parts.voucher,
                    ClaimVerifierSubstituteError::DeclarationEnvelope(err),
                ));
            }
        };

    // Enforce explicit VoucherNonce deduplication AHEAD OF signature verification (X33)
    if guard.spent_vouchers.contains(&deduplication_identity) {
        return Err(verify_value_refusal(
            member_id,
            parts.voucher,
            ClaimVerifierSubstituteError::VoucherNonceReplayed {
                deduplication_identity,
            },
        ));
    }

    if let Err(err) = verify_signature_bytes(
        ClaimVerifierKeyRole::PrimaryMlDsa87,
        &auth_pq_cloned,
        CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT,
        &unsigned_preimage,
        summary.mldsa87_signature,
    ) {
        return Err(verify_boxed_value_refusal(member_id, parts.voucher, err));
    }
    if let Some((ref c_auth, c_sig)) = auth_classical
        && let Err(err) = verify_signature_bytes(
            ClaimVerifierKeyRole::DualClassical,
            c_auth,
            SUBSTITUTE_CLASSICAL_SIGNING_CONTEXT,
            &unsigned_preimage,
            c_sig,
        )
    {
        return Err(verify_boxed_value_refusal(member_id, parts.voucher, err));
    }

    let output_form = VerifiedVoucherOutputForm {
        voucher_version: parts.input_form.voucher_version,
        voucher_form: parts.input_form.voucher_form,
        caip2_namespace: parts.input_form.caip2_namespace,
        principal_form: parts.input_form.principal_form,
        pq_verifier_key_form: parts.input_form.pq_verifier_key_form,
        classical_verifier_key_form: parts.input_form.classical_verifier_key_form,
        replay_keying_policy: parts.input_form.replay_keying_policy,
    };
    let verified =
        match VerifiedClaimVoucherOutput::try_new(VerifiedClaimVoucherOutputConstructorParams {
            output_form,
            voucher: parts.voucher,
            deduplication_identity: deduplication_identity.clone(),
            proof_class: summary.proof_class,
            claim_set_root: summary.claim_set_root,
            verified_pq_key: auth_pq_cloned.record,
            verified_classical_key: auth_classical.map(|(c_auth, _)| c_auth.record),
        }) {
            Ok(output) => output,
            Err(err) => {
                let reason = err.reason().clone();
                return Err(verify_value_refusal(
                    member_id,
                    err.into_unconsumed(),
                    ClaimVerifierSubstituteError::DeclarationEnvelope(reason),
                ));
            }
        };

    guard.spent_vouchers.insert(deduplication_identity);
    Ok(ClaimVerifierOutput {
        body: ClaimVerifierOutputBody::VerifiedVoucher(verified),
    })
}
