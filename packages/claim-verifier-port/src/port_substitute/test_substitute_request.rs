//! Unit tests covering `IClaimVerifierPort::invoke` `RequestVoucher` upstream/proof refusals, signing-key/nonce refusals, and valid `BaseDualSigned` + `PqPureMlDsa87` issuance in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::intent_and_voucher_forms::{
    ClaimProofClassIdentifier, ClaimVoucherFormDescriptor, ClaimVoucherReceiptParams,
    ClaimVoucherView,
};

use crate::acceptance::ClaimVerifierKeyRole;
use crate::declaration::{
    ClaimVerifierIdentifier, ClaimVerifierOutputBody, ClaimVerifierPayload,
    ClaimVerifierPayloadBody, ClaimVerifierUpstreamTargetConstructorParamsOverrides,
    ClaimVoucherRequestInputConstructorParamsOverrides, VoucherRequestInputFormOverrides,
    build_claim_verifier_payload, build_claim_verifier_plan_params,
    build_claim_verifier_upstream_target_descriptor, build_claim_voucher_request_input,
    build_voucher_request_input_form,
};
use crate::error::{
    ClaimVerifierDisposition, ClaimVerifierError, ClaimVerifierMemberRefusalCategory,
    ClaimVerifierMemberValueRefusalConstructorParams, ClaimVerifierRecoveryAction,
    ClaimVerifierUnconsumedInput,
};
use crate::port::{ClaimVerifierPortParams, IClaimVerifierPort};

use super::interface::{ClaimVerifierPortSubstitute, ClaimVerifierSubstituteError};
use super::mock::{
    ClaimVerifierPortSubstituteConstructorParamsOverrides, ClaimVerifierPortSubstituteOverrides,
    DEFAULT_CLASSICAL_KEY_ID, DEFAULT_PQ_KEY_ID, SubstituteProofDigestParamsOverrides,
    SubstituteRegisterKeyParamsOverrides, SubstituteRevokeKeyParamsOverrides,
    SubstituteUpstreamClaimSetOverrides, build_claim_verifier_port_substitute,
    build_claim_verifier_port_substitute_constructor_params, build_substitute_proof_digest_params,
    build_substitute_register_key_params, build_substitute_revoke_key_params,
    build_substitute_upstream_catalog_key, build_substitute_upstream_claim_set,
};
use super::test_harness::{
    PQ_CHAIN_KEY_ID, TEST_TIMESTAMP, build_proof_material, chain_pq_registered_key,
    chain_pq_request_plan_and_payload, poll_ready, test_call_context,
};

/// Covers: PC-04@v2, PC-06@v3, BRANCH-INVOKE-REQUEST-UPSTREAM-OR-PROOF-REFUSED@v2
/// Contract: RequestVoucher refuses ineligible upstream targets and exceeded covered record limits under RequestRefused (CorrectRequest) and unadmitted proof classes, all-zero raw proof bytes, and mismatched KMAC256 proof digests under ProofRefused (SupplyNewProof) without consuming raw_proof_material or advancing nonce.
/// Arrange: substitutes and request payloads triggering each of the five upstream/proof refusal conditions.
/// Act: invoke IClaimVerifierPort::invoke on each failing request.
/// Assert: each returns ValueRefusal, matching RequestRefused/CorrectRequest or ProofRefused/SupplyNewProof category and recovery action, exact downcasted ClaimVerifierSubstituteError, intact recovered SingleUseWrapper, and issued_voucher_count == 0.
#[test]
fn invoke_request_refuses_ineligible_upstream_and_invalid_proofs() -> Result<(), Box<dyn Error>> {
    // Arrange
    let plan = build_claim_verifier_plan_params(Default::default());
    let target = build_claim_verifier_upstream_target_descriptor(Default::default());
    let expected_proof = build_proof_material(vec![0xAA_u8; 32]);
    let expected_digest =
        ClaimVerifierPortSubstitute::compute_proof_digest(build_substitute_proof_digest_params(
            &expected_proof,
            &target,
            SubstituteProofDigestParamsOverrides::default(),
        ))?;
    let catalog_key = build_substitute_upstream_catalog_key(Default::default());
    let sub = build_claim_verifier_port_substitute(ClaimVerifierPortSubstituteOverrides {
        constructor_params: Some(build_claim_verifier_port_substitute_constructor_params(
            ClaimVerifierPortSubstituteConstructorParamsOverrides {
                upstream_catalog: Some(BTreeMap::from([(
                    catalog_key,
                    build_substitute_upstream_claim_set(SubstituteUpstreamClaimSetOverrides {
                        covered_record_count: Some(20),
                        admitted_proof_classes: Some(BTreeSet::from([
                            ClaimProofClassIdentifier::Provenance,
                        ])),
                        expected_proof_digest: Some(Some(expected_digest)),
                        ..Default::default()
                    }),
                )])),
                ..Default::default()
            },
        )),
    });

    let unknown_target_payload = ClaimVerifierPayload {
        context: test_call_context(TEST_TIMESTAMP),
        body: ClaimVerifierPayloadBody::VoucherRequest(build_claim_voucher_request_input(
            ClaimVoucherRequestInputConstructorParamsOverrides {
                upstream_target: Some(build_claim_verifier_upstream_target_descriptor(
                    ClaimVerifierUpstreamTargetConstructorParamsOverrides {
                        package_identifier: Some(String::from("@chaintorrent/missing")),
                        ..Default::default()
                    },
                )),
                raw_proof_material: Some(build_proof_material(vec![0x11_u8; 32])),
                ..Default::default()
            },
        )),
    };
    let tight_limit_payload = ClaimVerifierPayload {
        context: test_call_context(TEST_TIMESTAMP),
        body: ClaimVerifierPayloadBody::VoucherRequest(build_claim_voucher_request_input(
            ClaimVoucherRequestInputConstructorParamsOverrides {
                upstream_target: Some(build_claim_verifier_upstream_target_descriptor(
                    ClaimVerifierUpstreamTargetConstructorParamsOverrides {
                        requested_max_covered_records: Some(8),
                        ..Default::default()
                    },
                )),
                raw_proof_material: Some(build_proof_material(vec![0x22_u8; 32])),
                ..Default::default()
            },
        )),
    };
    let wrong_class_payload = ClaimVerifierPayload {
        context: test_call_context(TEST_TIMESTAMP),
        body: ClaimVerifierPayloadBody::VoucherRequest(build_claim_voucher_request_input(
            ClaimVoucherRequestInputConstructorParamsOverrides {
                input_form: Some(build_voucher_request_input_form(
                    VoucherRequestInputFormOverrides {
                        proof_class: Some(ClaimProofClassIdentifier::MaintainerOauth),
                        ..Default::default()
                    },
                )),
                proof_class: Some(ClaimProofClassIdentifier::MaintainerOauth),
                raw_proof_material: Some(build_proof_material(vec![0x33_u8; 32])),
                ..Default::default()
            },
        )),
    };
    let zero_proof_payload = ClaimVerifierPayload {
        context: test_call_context(TEST_TIMESTAMP),
        body: ClaimVerifierPayloadBody::VoucherRequest(build_claim_voucher_request_input(
            ClaimVoucherRequestInputConstructorParamsOverrides {
                raw_proof_material: Some(build_proof_material(vec![0_u8; 32])),
                ..Default::default()
            },
        )),
    };
    let wrong_digest_payload = ClaimVerifierPayload {
        context: test_call_context(TEST_TIMESTAMP),
        body: ClaimVerifierPayloadBody::VoucherRequest(build_claim_voucher_request_input(
            ClaimVoucherRequestInputConstructorParamsOverrides {
                raw_proof_material: Some(build_proof_material(vec![0xBB_u8; 32])),
                ..Default::default()
            },
        )),
    };

    // Act
    let e1 = poll_ready(sub.invoke(
        ClaimVerifierPortParams {
            plan_params: plan.clone(),
        },
        unknown_target_payload,
    ))?
    .unwrap_err();
    let e2 = poll_ready(sub.invoke(
        ClaimVerifierPortParams {
            plan_params: plan.clone(),
        },
        tight_limit_payload,
    ))?
    .unwrap_err();
    let e3 = poll_ready(sub.invoke(
        ClaimVerifierPortParams {
            plan_params: plan.clone(),
        },
        wrong_class_payload,
    ))?
    .unwrap_err();
    let e4 = poll_ready(sub.invoke(
        ClaimVerifierPortParams {
            plan_params: plan.clone(),
        },
        zero_proof_payload,
    ))?
    .unwrap_err();
    let e5 = poll_ready(sub.invoke(
        ClaimVerifierPortParams { plan_params: plan },
        wrong_digest_payload,
    ))?
    .unwrap_err();

    // Assert
    let expected_cases = [
        (
            e1,
            vec![0x11_u8; 32],
            ClaimVerifierMemberRefusalCategory::RequestRefused,
            ClaimVerifierRecoveryAction::CorrectRequest,
            ClaimVerifierSubstituteError::UpstreamTargetIneligible,
        ),
        (
            e2,
            vec![0x22_u8; 32],
            ClaimVerifierMemberRefusalCategory::RequestRefused,
            ClaimVerifierRecoveryAction::CorrectRequest,
            ClaimVerifierSubstituteError::CoveredRecordLimitExceeded {
                available_records: 20,
                max_records: 8,
            },
        ),
        (
            e3,
            vec![0x33_u8; 32],
            ClaimVerifierMemberRefusalCategory::ProofRefused,
            ClaimVerifierRecoveryAction::SupplyNewProof,
            ClaimVerifierSubstituteError::ProofVerificationRejected,
        ),
        (
            e4,
            vec![0_u8; 32],
            ClaimVerifierMemberRefusalCategory::ProofRefused,
            ClaimVerifierRecoveryAction::SupplyNewProof,
            ClaimVerifierSubstituteError::ProofVerificationRejected,
        ),
        (
            e5,
            vec![0xBB_u8; 32],
            ClaimVerifierMemberRefusalCategory::ProofRefused,
            ClaimVerifierRecoveryAction::SupplyNewProof,
            ClaimVerifierSubstituteError::ProofVerificationRejected,
        ),
    ];
    for (err, expected_bytes, expected_category, expected_recovery, expected_source) in
        expected_cases
    {
        let expected_err =
            ClaimVerifierError::value_refusal(ClaimVerifierMemberValueRefusalConstructorParams {
                member_id: ClaimVerifierIdentifier::Attestor,
                unconsumed: ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                    build_proof_material(expected_bytes.clone()),
                )),
                category: expected_category,
                source: Box::new(expected_source.clone()),
            });
        assert_eq!(err, expected_err);
        assert_eq!(err.disposition(), ClaimVerifierDisposition::ValueRefusal);
        assert_eq!(err.member_refusal_category(), Some(expected_category));
        assert_eq!(err.recovery_action(), expected_recovery);
        assert_eq!(
            err.member_source()
                .and_then(|s| s.downcast_ref::<ClaimVerifierSubstituteError>()),
            Some(&expected_source)
        );
        let ClaimVerifierUnconsumedInput::VoucherRequest(Some(recovered)) = err.into_unconsumed()
        else {
            return Err("expected recovered SingleUseWrapper".into());
        };
        assert_eq!(recovered, build_proof_material(expected_bytes));
    }
    assert_eq!(sub.issued_voucher_count(), 0);
    Ok(())
} // invoke_request_refuses_ineligible_upstream_and_invalid_proofs

/// Covers: PC-03, PC-06@v3, PC-07@v2, X33@v2, BRANCH-INVOKE-REQUEST-SIGNING-KEY-OR-NONCE-REFUSED@v2
/// Contract: RequestVoucher refuses under VerifierIssuanceUnavailable (RestoreVerifierAndResubmit) when no active PQ or classical signing key admits issuance or when VoucherNonce overflows u64::MAX, preserving raw_proof_material intact.
/// Arrange: substitutes with revoked classical key, revoked PQ key, and initial_next_voucher_nonce == u64::MAX.
/// Act: invoke RequestVoucher on each substitute.
/// Assert: returns NoActiveSigningKey(DualClassical), NoActiveSigningKey(PrimaryMlDsa87), and VoucherNonceExhausted under VerifierIssuanceUnavailable with RestoreVerifierAndResubmit and intact SingleUseWrapper recovery.
#[test]
fn invoke_request_refuses_missing_active_signing_key_or_nonce_exhaustion()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let plan = build_claim_verifier_plan_params(Default::default());
    let sub_no_classical = build_claim_verifier_port_substitute(Default::default());
    sub_no_classical.revoke_verifier_key(build_substitute_revoke_key_params(
        SubstituteRevokeKeyParamsOverrides {
            verifier_key_id: Some(DEFAULT_CLASSICAL_KEY_ID),
            ..Default::default()
        },
    ))?;
    let sub_no_pq = build_claim_verifier_port_substitute(Default::default());
    sub_no_pq.revoke_verifier_key(build_substitute_revoke_key_params(
        SubstituteRevokeKeyParamsOverrides {
            verifier_key_id: Some(DEFAULT_PQ_KEY_ID),
            ..Default::default()
        },
    ))?;
    let sub_max_nonce =
        build_claim_verifier_port_substitute(ClaimVerifierPortSubstituteOverrides {
            constructor_params: Some(build_claim_verifier_port_substitute_constructor_params(
                ClaimVerifierPortSubstituteConstructorParamsOverrides {
                    initial_next_voucher_nonce: Some(u64::MAX),
                    ..Default::default()
                },
            )),
        });

    let build_req_with_proof = |byte: u8| ClaimVerifierPayload {
        context: test_call_context(TEST_TIMESTAMP),
        body: ClaimVerifierPayloadBody::VoucherRequest(build_claim_voucher_request_input(
            ClaimVoucherRequestInputConstructorParamsOverrides {
                raw_proof_material: Some(build_proof_material(vec![byte; 32])),
                ..Default::default()
            },
        )),
    };

    // Act
    let e_classical = poll_ready(sub_no_classical.invoke(
        ClaimVerifierPortParams {
            plan_params: plan.clone(),
        },
        build_req_with_proof(0x51),
    ))?
    .unwrap_err();
    let e_pq = poll_ready(sub_no_pq.invoke(
        ClaimVerifierPortParams {
            plan_params: plan.clone(),
        },
        build_req_with_proof(0x52),
    ))?
    .unwrap_err();
    let e_nonce = poll_ready(sub_max_nonce.invoke(
        ClaimVerifierPortParams { plan_params: plan },
        build_req_with_proof(0x53),
    ))?
    .unwrap_err();

    // Assert
    let expected_cases = [
        (
            e_classical,
            0x51_u8,
            ClaimVerifierSubstituteError::NoActiveSigningKey {
                key_role: ClaimVerifierKeyRole::DualClassical,
            },
        ),
        (
            e_pq,
            0x52_u8,
            ClaimVerifierSubstituteError::NoActiveSigningKey {
                key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
            },
        ),
        (
            e_nonce,
            0x53_u8,
            ClaimVerifierSubstituteError::VoucherNonceExhausted,
        ),
    ];
    for (err, fill_byte, expected_source) in expected_cases {
        let expected_err =
            ClaimVerifierError::value_refusal(ClaimVerifierMemberValueRefusalConstructorParams {
                member_id: ClaimVerifierIdentifier::Attestor,
                unconsumed: ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                    build_proof_material(vec![fill_byte; 32]),
                )),
                category: ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable,
                source: Box::new(expected_source.clone()),
            });
        assert_eq!(err, expected_err);
        assert_eq!(err.disposition(), ClaimVerifierDisposition::ValueRefusal);
        assert_eq!(
            err.member_refusal_category(),
            Some(ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable)
        );
        assert_eq!(
            err.recovery_action(),
            ClaimVerifierRecoveryAction::RestoreVerifierAndResubmit
        );
        assert_eq!(
            err.member_source()
                .and_then(|s| s.downcast_ref::<ClaimVerifierSubstituteError>()),
            Some(&expected_source)
        );
        let ClaimVerifierUnconsumedInput::VoucherRequest(Some(recovered)) = err.into_unconsumed()
        else {
            return Err("expected recovered SingleUseWrapper".into());
        };
        assert_eq!(recovered, build_proof_material(vec![fill_byte; 32]));
    }
    Ok(())
} // invoke_request_refuses_missing_active_signing_key_or_nonce_exhaustion

/// Covers: PC-03, PC-04@v2, PC-06@v3, PC-07@v2, XA-11@v2, X33@v2, BRANCH-INVOKE-REQUEST-VOUCHER-ISSUED
/// Contract: RequestVoucher issues BaseDualSigned (Eip155) and PqPureMlDsa87 (ChainPq) vouchers with monotonic nonces, OutputEmission commit receipts, exposes_raw_proof_material == false, and incremented issued_voucher_count.
/// Arrange: a Healthy substitute registered with default Eip155 keys plus a ChainPq key.
/// Act: issue two consecutive BaseDualSigned vouchers and one PqPureMlDsa87 voucher.
/// Assert: nonces advance monotonically (1 then 2 on Eip155, 1 on ChainPq), forms and signing keys match, commit receipts use OutputEmission, exposes_raw_proof_material is false, and issued_voucher_count == 3.
#[test]
fn invoke_request_issues_base_dual_and_pq_vouchers_with_monotonic_nonces()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let sub = build_claim_verifier_port_substitute(Default::default());
    sub.register_verifier_key(build_substitute_register_key_params(
        SubstituteRegisterKeyParamsOverrides {
            key: Some(chain_pq_registered_key()),
        },
    ))?;
    let base_plan = build_claim_verifier_plan_params(Default::default());
    let (pq_plan, pq_payload) = chain_pq_request_plan_and_payload();

    // Act
    let out1 = poll_ready(sub.invoke(
        ClaimVerifierPortParams {
            plan_params: base_plan.clone(),
        },
        build_claim_verifier_payload(Default::default()),
    ))??;
    let out2 = poll_ready(sub.invoke(
        ClaimVerifierPortParams {
            plan_params: base_plan,
        },
        build_claim_verifier_payload(Default::default()),
    ))??;
    let out_pq = poll_ready(sub.invoke(
        ClaimVerifierPortParams {
            plan_params: pq_plan,
        },
        pq_payload,
    ))??;

    // Assert
    let ClaimVerifierOutputBody::IssuedVoucher(v1) = out1.body else {
        return Err("expected IssuedVoucher".into());
    };
    let ClaimVerifierOutputBody::IssuedVoucher(v2) = out2.body else {
        return Err("expected IssuedVoucher".into());
    };
    let ClaimVerifierOutputBody::IssuedVoucher(vpq) = out_pq.body else {
        return Err("expected IssuedVoucher".into());
    };
    assert!(!v1.output_form().exposes_raw_proof_material);
    assert_eq!(
        v1.proof_material_commit_receipt().commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(v1.deduplication_identity().voucher_nonce().nonce(), 1);
    assert_eq!(v2.deduplication_identity().voucher_nonce().nonce(), 2);
    assert!(v1.signing_classical_key().is_some());
    assert_eq!(
        vpq.output_form().voucher_form,
        ClaimVoucherFormDescriptor::PqPureMlDsa87
    );
    assert!(vpq.signing_classical_key().is_none());
    assert_eq!(*vpq.signing_pq_key().verifier_key_id(), PQ_CHAIN_KEY_ID);
    assert_eq!(vpq.deduplication_identity().voucher_nonce().nonce(), 1);
    let decoded_pq = vpq.voucher().decode_receipt(ClaimVoucherReceiptParams {
        accepted_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
    })?;
    assert!(matches!(decoded_pq, ClaimVoucherView::PqPureMlDsa87(_)));
    assert_eq!(sub.issued_voucher_count(), 3);
    assert_eq!(
        sub.declaration().member_id(),
        ClaimVerifierIdentifier::Attestor
    );
    Ok(())
} // invoke_request_issues_base_dual_and_pq_vouchers_with_monotonic_nonces
