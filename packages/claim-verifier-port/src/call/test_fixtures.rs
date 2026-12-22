//! Test-only fixture builders for matching vouchers, keys, plans, and payloads used across [`super`] unit tests.

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalView, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    BaseDualSignedClaimVoucherView, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace,
    ClaimProofClassIdentifier, ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor,
    ClaimVoucherProduct, ClaimVoucherView, ED25519_SIGNATURE_BYTES, PqClaimVoucherView,
    VoucherNonceConstructorParamsOverrides, build_caip2_chain_id, build_claim_voucher_product,
    build_voucher_nonce,
};
use protocol_products::key_commitment::{
    ED25519_PUBLIC_KEY_BYTES, ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES,
    ReplayKeyingModeIdentifier, SignatureSchemeId, TlsProfileDescriptorConstructorParamsOverrides,
    TlsProfileDescriptorFormDescriptor, build_tls_profile_descriptor,
};
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use crate::declaration::{
    CalldataVerifierPublicKeyConstructorParamsOverrides, ClaimVerifierCallContext,
    ClaimVerifierCallContextConstructorParamsOverrides, ClaimVerifierOperationKind,
    ClaimVerifierPayload, ClaimVerifierPayloadBody, ClaimVerifierPlanParams,
    ClaimVerifierPlanParamsConstructorParamsOverrides,
    ClaimVoucherRequestInputConstructorParamsOverrides,
    ClaimVoucherVerificationInputConstructorParamsOverrides, VerifierKeyFormDescriptor,
    VerifierKeyQueryInputConstructorParamsOverrides, VerifierKeyRecord,
    VerifierKeyRecordConstructorParamsOverrides, VerifierKeySetConstructorParamsOverrides,
    VerifierKeyStatus, VoucherRequestInputFormOverrides, VoucherVerificationInputFormOverrides,
    build_calldata_verifier_public_key, build_claim_verifier_call_context,
    build_claim_verifier_plan_params, build_claim_voucher_request_input,
    build_claim_voucher_verification_input, build_verifier_key_query_input,
    build_verifier_key_record, build_verifier_key_set, build_voucher_request_input_form,
    build_voucher_verification_input_form,
};

pub(super) const TEST_TIMESTAMP: u64 = 1_700_000_500;
pub(super) const PQ_KEY_ID: [u8; BYTES64_IDENTIFIER_BYTES] = [0x11_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const CLASSICAL_KEY_ID: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x12_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const PQ_KEY_COMMITMENT: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x21_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const CLASSICAL_KEY_COMMITMENT: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x22_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const ALT_PQ_KEY_ID: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x19_u8; BYTES64_IDENTIFIER_BYTES];

pub(super) fn active_pq_key() -> VerifierKeyRecord {
    build_verifier_key_record(VerifierKeyRecordConstructorParamsOverrides {
        verifier_key_id: Some(PQ_KEY_ID),
        key_form: Some(VerifierKeyFormDescriptor::MlDsa87Primary),
        scheme_id: Some(SignatureSchemeId::MlDsa87),
        key_commitment: Some(PQ_KEY_COMMITMENT),
        status: Some(VerifierKeyStatus::Active),
        validity_window: None,
    })
}

pub(super) fn alt_active_pq_key() -> VerifierKeyRecord {
    build_verifier_key_record(VerifierKeyRecordConstructorParamsOverrides {
        verifier_key_id: Some(ALT_PQ_KEY_ID),
        key_form: Some(VerifierKeyFormDescriptor::MlDsa87Primary),
        scheme_id: Some(SignatureSchemeId::MlDsa87),
        key_commitment: Some([0x29_u8; BYTES64_IDENTIFIER_BYTES]),
        status: Some(VerifierKeyStatus::Active),
        validity_window: None,
    })
}

pub(super) fn active_classical_key() -> VerifierKeyRecord {
    build_verifier_key_record(VerifierKeyRecordConstructorParamsOverrides {
        verifier_key_id: Some(CLASSICAL_KEY_ID),
        key_form: Some(VerifierKeyFormDescriptor::BaseDualClassical),
        scheme_id: Some(SignatureSchemeId::Ed25519),
        key_commitment: Some(CLASSICAL_KEY_COMMITMENT),
        status: Some(VerifierKeyStatus::Active),
        validity_window: None,
    })
}

pub(super) fn build_matching_base_dual_voucher(nonce: u64) -> ClaimVoucherProduct {
    let claim_set_root =
        build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
            .into_merkle_root();
    let voucher_nonce = build_voucher_nonce(VoucherNonceConstructorParamsOverrides {
        replay_mode: Some(ReplayKeyingModeIdentifier::VoucherIdentifier),
        nonce: Some(nonce),
    });
    let view = ClaimVoucherView::BaseDualSigned(BaseDualSignedClaimVoucherView {
        chain_id: 8_453,
        registry_contract: [0x31_u8; EVM_PRINCIPAL_ID_BYTES],
        voucher_nonce,
        verifier_key_id: PQ_KEY_ID,
        claimant_identity: [0x32_u8; EVM_PRINCIPAL_ID_BYTES],
        claimant_pq_commitment: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
        claimant_param_set_digest: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
        proof_class: ClaimProofClassIdentifier::Provenance,
        claim_set_root,
        issued_at_unix_seconds: TEST_TIMESTAMP,
        expires_at_unix_seconds: TEST_TIMESTAMP.saturating_add(600),
        pq_verifier_scheme: SignatureSchemeId::MlDsa87,
        pq_verifier_key_commitment: PQ_KEY_COMMITMENT,
        mldsa87_signature: vec![0x77_u8; ML_DSA_87_SIGNATURE_BYTES],
        classical_verifier_key_id: CLASSICAL_KEY_ID,
        classical_verifier_scheme: SignatureSchemeId::Ed25519,
        classical_verifier_key_commitment: CLASSICAL_KEY_COMMITMENT,
        classical_signature: vec![0x7A_u8; ED25519_SIGNATURE_BYTES],
    });
    build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
        form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
        view: Some(view),
    })
}

pub(super) fn build_matching_pq_voucher(nonce: u64) -> ClaimVoucherProduct {
    let claim_set_root =
        build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
            .into_merkle_root();
    let voucher_nonce = build_voucher_nonce(VoucherNonceConstructorParamsOverrides {
        replay_mode: Some(ReplayKeyingModeIdentifier::VoucherIdentifier),
        nonce: Some(nonce),
    });
    let view = ClaimVoucherView::PqPureMlDsa87(PqClaimVoucherView {
        chain_id: 9001,
        registry_contract: [0x51_u8; BYTES64_IDENTIFIER_BYTES],
        voucher_nonce,
        verifier_key_id: PQ_KEY_ID,
        claimant_identity: [0x52_u8; BYTES64_IDENTIFIER_BYTES],
        claimant_pq_commitment: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
        claimant_param_set_digest: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
        proof_class: ClaimProofClassIdentifier::Provenance,
        claim_set_root,
        issued_at_unix_seconds: TEST_TIMESTAMP,
        expires_at_unix_seconds: TEST_TIMESTAMP.saturating_add(600),
        pq_verifier_scheme: SignatureSchemeId::MlDsa87,
        pq_verifier_key_commitment: PQ_KEY_COMMITMENT,
        mldsa87_signature: vec![0x77_u8; ML_DSA_87_SIGNATURE_BYTES],
    });
    build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
        form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
        view: Some(view),
    })
}

pub(super) fn build_test_context() -> ClaimVerifierCallContext {
    build_claim_verifier_call_context(ClaimVerifierCallContextConstructorParamsOverrides {
        idempotency_key: None,
        call_timestamp_unix_seconds: Some(TEST_TIMESTAMP),
    })
}

pub(super) fn build_pq_request_plan_and_payload() -> (ClaimVerifierPlanParams, ClaimVerifierPayload)
{
    let chain_id = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(9001),
    });
    let registry_contract = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            ProtocolBytes64PrincipalView {
                bytes: [0x51_u8; BYTES64_IDENTIFIER_BYTES],
            },
        )),
    });
    let claimant_identity = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            ProtocolBytes64PrincipalView {
                bytes: [0x52_u8; BYTES64_IDENTIFIER_BYTES],
            },
        )),
    });
    let plan =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::RequestVoucher),
            caip2_chain_id: Some(chain_id.clone()),
            admitted_verifier_key_forms: Some(BTreeSet::from([
                VerifierKeyFormDescriptor::MlDsa87Primary,
            ])),
            ..Default::default()
        });
    let req =
        build_claim_voucher_request_input(ClaimVoucherRequestInputConstructorParamsOverrides {
            input_form: Some(build_voucher_request_input_form(
                VoucherRequestInputFormOverrides {
                    voucher_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                    caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
                    principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    ..Default::default()
                },
            )),
            chain_id: Some(chain_id),
            registry_contract: Some(registry_contract),
            claimant_identity: Some(claimant_identity),
            tls_profile: Some(build_tls_profile_descriptor(
                TlsProfileDescriptorConstructorParamsOverrides {
                    form_descriptor: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
                    view: None,
                },
            )),
            ..Default::default()
        });
    (
        plan,
        ClaimVerifierPayload {
            context: build_test_context(),
            body: ClaimVerifierPayloadBody::VoucherRequest(req),
        },
    )
}

pub(super) fn build_query_plan_and_payload(
    filter: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
) -> (ClaimVerifierPlanParams, ClaimVerifierPayload) {
    let plan =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::QueryKeys),
            ..Default::default()
        });
    let query = build_verifier_key_query_input(VerifierKeyQueryInputConstructorParamsOverrides {
        filter_verifier_key_id: Some(filter),
        ..Default::default()
    });
    (
        plan,
        ClaimVerifierPayload {
            context: build_test_context(),
            body: ClaimVerifierPayloadBody::KeyQuery(query),
        },
    )
}

pub(super) fn build_verify_base_plan_and_payload(
    voucher: ClaimVoucherProduct,
    pq_status: VerifierKeyStatus,
) -> (ClaimVerifierPlanParams, ClaimVerifierPayload) {
    let plan =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
            ..Default::default()
        });
    let pq_key = build_verifier_key_record(VerifierKeyRecordConstructorParamsOverrides {
        verifier_key_id: Some(PQ_KEY_ID),
        key_form: Some(VerifierKeyFormDescriptor::MlDsa87Primary),
        scheme_id: Some(SignatureSchemeId::MlDsa87),
        key_commitment: Some(PQ_KEY_COMMITMENT),
        status: Some(pq_status),
        validity_window: None,
    });
    let verify = build_claim_voucher_verification_input(
        ClaimVoucherVerificationInputConstructorParamsOverrides {
            input_form: Some(build_voucher_verification_input_form(
                VoucherVerificationInputFormOverrides::default(),
            )),
            voucher: Some(voucher),
            registered_keys: Some(build_verifier_key_set(
                VerifierKeySetConstructorParamsOverrides {
                    records: Some(vec![pq_key, active_classical_key()]),
                },
            )),
            pq_calldata_public_key: Some(build_calldata_verifier_public_key(
                CalldataVerifierPublicKeyConstructorParamsOverrides {
                    verifier_key_id: Some(PQ_KEY_ID),
                    scheme_id: Some(SignatureSchemeId::MlDsa87),
                    public_key_bytes: Some(vec![0x5A_u8; ML_DSA_87_PUBLIC_KEY_BYTES]),
                },
            )),
            classical_calldata_public_key: Some(Some(build_calldata_verifier_public_key(
                CalldataVerifierPublicKeyConstructorParamsOverrides {
                    verifier_key_id: Some(CLASSICAL_KEY_ID),
                    scheme_id: Some(SignatureSchemeId::Ed25519),
                    public_key_bytes: Some(vec![0x6B_u8; ED25519_PUBLIC_KEY_BYTES]),
                },
            ))),
        },
    );
    (
        plan,
        ClaimVerifierPayload {
            context: build_test_context(),
            body: ClaimVerifierPayloadBody::VoucherVerification(verify),
        },
    )
}
