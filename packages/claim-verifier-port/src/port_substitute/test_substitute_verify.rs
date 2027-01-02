//! Unit tests covering `IClaimVerifierPort::invoke` `VerifyVoucher` decode/metadata refusals, key lookup/commitment checks, key lifecycle/window enforcement, explicit `VoucherNonce` replay (exact and signature-malleated), signature verification, and success in [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::PoisonError;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, ClaimProofClassIdentifier,
    ClaimVoucherFormDescriptor, ClaimVoucherProduct, ClaimVoucherReceiptParams, ClaimVoucherView,
    arb_malformed_claim_voucher_product, build_caip2_chain_id,
};
use protocol_products::key_commitment::{ML_DSA_87_PUBLIC_KEY_BYTES, SignatureSchemeId};

use crate::acceptance::ClaimVerifierKeyRole;
use crate::declaration::{
    CalldataVerifierPublicKeyConstructorParamsOverrides, ClaimVerifierIdentifier,
    ClaimVerifierOperationKind, ClaimVerifierOutputBody, ClaimVerifierPayload,
    ClaimVerifierPayloadBody, ClaimVerifierPlanParams,
    ClaimVerifierPlanParamsConstructorParamsOverrides,
    ClaimVoucherVerificationInputConstructorParamsOverrides, VerifierKeyFormDescriptor,
    VerifierKeySetConstructorParamsOverrides, VoucherVerificationInputFormOverrides,
    build_calldata_verifier_public_key, build_claim_verifier_plan_params,
    build_claim_voucher_verification_input, build_verifier_key_record, build_verifier_key_set,
    build_voucher_verification_input_form,
};
use crate::error::{
    ClaimVerifierDisposition, ClaimVerifierError, ClaimVerifierMemberRefusalCategory,
    ClaimVerifierMemberValueRefusalConstructorParams, ClaimVerifierRecoveryAction,
    ClaimVerifierRefusalConstructorParams, ClaimVerifierRefusalDetail,
    ClaimVerifierUnconsumedInput,
};
use crate::port::{ClaimVerifierPortParams, IClaimVerifierPort};

use super::interface::{ClaimVerifierPortSubstitute, ClaimVerifierSubstituteError};
use super::mock::{
    DEFAULT_CLASSICAL_KEY_ID, DEFAULT_PQ_KEY_ID, SubstituteRegisterKeyParamsOverrides,
    SubstituteRevokeKeyParamsOverrides, SubstituteRotateKeyParamsOverrides,
    build_claim_verifier_port_substitute, build_substitute_register_key_params,
    build_substitute_revoke_key_params, build_substitute_rotate_key_params,
};
use super::test_harness::{
    PQ_CHAIN_KEY_ID, TEST_TIMESTAMP, chain_pq_id, chain_pq_registered_key,
    chain_pq_request_plan_and_payload, clone_voucher_with_mutation, poll_ready, test_call_context,
};

fn issue_base_voucher(
    sub: &ClaimVerifierPortSubstitute,
) -> Result<ClaimVoucherProduct, Box<dyn Error>> {
    let plan = build_claim_verifier_plan_params(Default::default());
    let out = poll_ready(sub.invoke(
        ClaimVerifierPortParams { plan_params: plan },
        crate::declaration::build_claim_verifier_payload(Default::default()),
    ))??;
    let ClaimVerifierOutputBody::IssuedVoucher(issued) = out.body else {
        return Err("expected IssuedVoucher".into());
    };
    Ok(issued.into_parts().voucher)
}

fn base_verify_plan(allow_rotated: bool) -> ClaimVerifierPlanParams {
    build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
        operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
        allow_rotated_keys_for_verification: Some(allow_rotated),
        ..Default::default()
    })
}

fn base_verify_payload(voucher: ClaimVoucherProduct, timestamp: u64) -> ClaimVerifierPayload {
    ClaimVerifierPayload {
        context: test_call_context(timestamp),
        body: ClaimVerifierPayloadBody::VoucherVerification(
            build_claim_voucher_verification_input(
                ClaimVoucherVerificationInputConstructorParamsOverrides {
                    voucher: Some(voucher),
                    ..Default::default()
                },
            ),
        ),
    }
}

fn invoke_verify_err(
    sub: &ClaimVerifierPortSubstitute,
    plan_params: ClaimVerifierPlanParams,
    payload: ClaimVerifierPayload,
) -> Result<ClaimVerifierError, Box<dyn Error>> {
    Ok(poll_ready(sub.invoke(ClaimVerifierPortParams { plan_params }, payload))?.unwrap_err())
}

fn assert_verify_member_refusal(
    err: ClaimVerifierError,
    expected_voucher: &ClaimVoucherProduct,
    expected_source: &ClaimVerifierSubstituteError,
) -> Result<(), Box<dyn Error>> {
    let expected_voucher_copy = clone_voucher_with_mutation(expected_voucher, |_| {})?;
    let expected_err =
        ClaimVerifierError::value_refusal(ClaimVerifierMemberValueRefusalConstructorParams {
            member_id: ClaimVerifierIdentifier::Attestor,
            unconsumed: ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                expected_voucher_copy,
            ))),
            category: ClaimVerifierMemberRefusalCategory::VoucherRefused,
            source: Box::new(expected_source.clone()),
        });
    assert_eq!(err, expected_err);
    assert_eq!(err.disposition(), ClaimVerifierDisposition::ValueRefusal);
    assert_eq!(
        err.member_refusal_category(),
        Some(ClaimVerifierMemberRefusalCategory::VoucherRefused)
    );
    assert_eq!(
        err.recovery_action(),
        ClaimVerifierRecoveryAction::RequestNewVoucher
    );
    assert_eq!(
        err.member_source()
            .and_then(|s| s.downcast_ref::<ClaimVerifierSubstituteError>()),
        Some(expected_source)
    );
    let ClaimVerifierUnconsumedInput::VoucherVerification(Some(recovered)) = err.into_unconsumed()
    else {
        return Err("expected recovered ClaimVoucherProduct".into());
    };
    assert_eq!(*recovered, *expected_voucher);
    Ok(())
}

/// Covers: PC-03, PC-06@v3, BRANCH-INVOKE-VERIFY-DECODE-OR-METADATA-REFUSED@v2
/// Contract: VerifyVoucher refuses malformed encodings with family_refusal(VoucherForms, None member_refusal_category), wrong chain_id with VoucherChainIdMismatch (VoucherRefused), and unadmitted proof_class with UnadmittedVoucherProofClass (VoucherRefused) while recovering ClaimVoucherProduct intact.
/// Arrange: a Healthy substitute, a malformed voucher sample, and an issued BaseDualSigned voucher verified against mismatched chain_id and restricted proof_class plan.
/// Act: invoke VerifyVoucher on all three refusal cases.
/// Assert: malformed yields whole family_refusal(VoucherForms) with None member_refusal_category, wrong chain yields VoucherChainIdMismatch with Some(VoucherRefused), restricted proof class yields UnadmittedVoucherProofClass with Some(VoucherRefused), all with whole outer error equality, RequestNewVoucher, and intact recovered ClaimVoucherProduct.
#[test]
fn invoke_verify_refuses_malformed_chain_mismatch_and_unadmitted_proof_class()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let sub = build_claim_verifier_port_substitute(Default::default());
    let sample_malformed = || -> Result<ClaimVoucherProduct, Box<dyn Error>> {
        let mut runner = TestRunner::deterministic();
        Ok(
            arb_malformed_claim_voucher_product(ClaimVoucherFormDescriptor::BaseDualSigned)
                .new_tree(&mut runner)
                .map_err(|reason| format!("malformed voucher strategy failed: {reason}"))?
                .current(),
        )
    };
    let malformed = sample_malformed()?;
    let expected_malformed = sample_malformed()?;
    let expected_decode_err = expected_malformed
        .decode_receipt(ClaimVoucherReceiptParams {
            accepted_form: ClaimVoucherFormDescriptor::BaseDualSigned,
        })
        .expect_err("malformed voucher sample must fail decode_receipt");
    let issued_voucher = issue_base_voucher(&sub)?;
    let voucher_expected = clone_voucher_with_mutation(&issued_voucher, |_| {})?;
    let voucher_copy = clone_voucher_with_mutation(&issued_voucher, |_| {})?;

    let other_chain_id = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::Eip155),
        chain_id: Some(1),
    });
    let wrong_chain_plan =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
            caip2_chain_id: Some(other_chain_id.clone()),
            ..Default::default()
        });
    let restricted_proof_plan =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
            admitted_proof_classes: Some(BTreeSet::from([
                ClaimProofClassIdentifier::MaintainerOauth,
            ])),
            ..Default::default()
        });

    // Act
    let e_malformed = invoke_verify_err(
        &sub,
        base_verify_plan(true),
        base_verify_payload(malformed, TEST_TIMESTAMP),
    )?;
    let e_chain = invoke_verify_err(
        &sub,
        wrong_chain_plan,
        base_verify_payload(issued_voucher, TEST_TIMESTAMP),
    )?;
    let e_proof_class = invoke_verify_err(
        &sub,
        restricted_proof_plan,
        base_verify_payload(voucher_copy, TEST_TIMESTAMP),
    )?;

    // Assert
    let expected_malformed_err =
        ClaimVerifierError::family_refusal(ClaimVerifierRefusalConstructorParams {
            member_id: ClaimVerifierIdentifier::Attestor,
            unconsumed: ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                expected_malformed,
            ))),
            detail: ClaimVerifierRefusalDetail::VoucherForms(expected_decode_err),
        });
    assert_eq!(e_malformed, expected_malformed_err);
    assert_eq!(
        e_malformed.disposition(),
        ClaimVerifierDisposition::ValueRefusal
    );
    assert_eq!(e_malformed.member_refusal_category(), None);
    assert_eq!(
        e_malformed.recovery_action(),
        ClaimVerifierRecoveryAction::RequestNewVoucher
    );
    let ClaimVerifierUnconsumedInput::VoucherVerification(Some(recovered_malformed)) =
        e_malformed.into_unconsumed()
    else {
        return Err("expected recovered malformed ClaimVoucherProduct".into());
    };
    assert_eq!(*recovered_malformed, sample_malformed()?);
    assert_verify_member_refusal(
        e_chain,
        &voucher_expected,
        &ClaimVerifierSubstituteError::VoucherChainIdMismatch {
            expected_chain_id: other_chain_id,
            actual_chain_id: build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::Eip155),
                chain_id: Some(8_453),
            }),
        },
    )?;
    assert_verify_member_refusal(
        e_proof_class,
        &voucher_expected,
        &ClaimVerifierSubstituteError::UnadmittedVoucherProofClass {
            proof_class: ClaimProofClassIdentifier::Provenance,
        },
    )?;
    Ok(())
} // invoke_verify_refuses_malformed_chain_mismatch_and_unadmitted_proof_class

/// Covers: PC-06@v3, PC-07@v2, BRANCH-INVOKE-VERIFY-KEY-LOOKUP-OR-COMMITMENT-REFUSED@v2
/// Contract: VerifyVoucher refuses missing registered keys with UnregisteredVerifierKey and calldata preimage or key-commitment mismatches with CalldataKeyCommitmentMismatch under VoucherRefused while recovering ClaimVoucherProduct intact.
/// Arrange: a Healthy substitute, an issued BaseDualSigned voucher verified with an absent classical key in registered_keys, and a copy verified with mutated PQ calldata public key bytes.
/// Act: invoke VerifyVoucher on both refusal cases.
/// Assert: returns whole outer errors with Some(VoucherRefused), UnregisteredVerifierKey(DualClassical) and CalldataKeyCommitmentMismatch(PrimaryMlDsa87), ValueRefusal, RequestNewVoucher, and intact recovered ClaimVoucherProduct.
#[test]
fn invoke_verify_refuses_unregistered_or_mismatched_calldata_keys() -> Result<(), Box<dyn Error>> {
    // Arrange
    let sub = build_claim_verifier_port_substitute(Default::default());
    let voucher_a = issue_base_voucher(&sub)?;
    let voucher_expected = clone_voucher_with_mutation(&voucher_a, |_| {})?;
    let voucher_b = clone_voucher_with_mutation(&voucher_a, |_| {})?;

    let missing_classical_payload = ClaimVerifierPayload {
        context: test_call_context(TEST_TIMESTAMP),
        body: ClaimVerifierPayloadBody::VoucherVerification(
            build_claim_voucher_verification_input(
                ClaimVoucherVerificationInputConstructorParamsOverrides {
                    voucher: Some(voucher_a),
                    registered_keys: Some(build_verifier_key_set(
                        VerifierKeySetConstructorParamsOverrides {
                            records: Some(vec![build_verifier_key_record(Default::default())]),
                        },
                    )),
                    ..Default::default()
                },
            ),
        ),
    };
    let wrong_calldata_payload = ClaimVerifierPayload {
        context: test_call_context(TEST_TIMESTAMP),
        body: ClaimVerifierPayloadBody::VoucherVerification(
            build_claim_voucher_verification_input(
                ClaimVoucherVerificationInputConstructorParamsOverrides {
                    voucher: Some(voucher_b),
                    pq_calldata_public_key: Some(build_calldata_verifier_public_key(
                        CalldataVerifierPublicKeyConstructorParamsOverrides {
                            verifier_key_id: Some(DEFAULT_PQ_KEY_ID),
                            scheme_id: Some(SignatureSchemeId::MlDsa87),
                            public_key_bytes: Some(vec![0x99_u8; ML_DSA_87_PUBLIC_KEY_BYTES]),
                        },
                    )),
                    ..Default::default()
                },
            ),
        ),
    };

    // Act
    let e_unreg = invoke_verify_err(&sub, base_verify_plan(true), missing_classical_payload)?;
    let e_commit = invoke_verify_err(&sub, base_verify_plan(true), wrong_calldata_payload)?;

    // Assert
    assert_verify_member_refusal(
        e_unreg,
        &voucher_expected,
        &ClaimVerifierSubstituteError::UnregisteredVerifierKey {
            key_role: ClaimVerifierKeyRole::DualClassical,
            verifier_key_id: DEFAULT_CLASSICAL_KEY_ID,
        },
    )?;
    assert_verify_member_refusal(
        e_commit,
        &voucher_expected,
        &ClaimVerifierSubstituteError::CalldataKeyCommitmentMismatch {
            key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
            verifier_key_id: DEFAULT_PQ_KEY_ID,
        },
    )?;
    Ok(())
} // invoke_verify_refuses_unregistered_or_mismatched_calldata_keys

/// Covers: PC-03, PC-06@v3, PC-07@v2, BRANCH-INVOKE-VERIFY-KEY-STATUS-OR-WINDOW-REFUSED@v2
/// Contract: VerifyVoucher refuses Revoked keys unconditionally, Rotated keys when allow_rotated_keys_for_verification == false, vouchers outside key validity windows, and calls outside voucher windows under VoucherRefused while recovering ClaimVoucherProduct intact.
/// Arrange: an issued BaseDualSigned voucher verified past voucher expiry, with an extended voucher expiry outside the key validity window, after rotating the PQ key (allow_rotated=false), and after revoking the PQ key (allow_rotated=true).
/// Act: invoke VerifyVoucher across all four lifecycle/window refusal cases.
/// Assert: each returns its exact whole outer error with Some(VoucherRefused) and ClaimVerifierSubstituteError variant, ValueRefusal, RequestNewVoucher, and intact recovered ClaimVoucherProduct.
#[test]
fn invoke_verify_refuses_revoked_disallowed_rotated_and_window_violations()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let sub = build_claim_verifier_port_substitute(Default::default());
    let issued = issue_base_voucher(&sub)?;
    let issued_expected = clone_voucher_with_mutation(&issued, |_| {})?;
    let (issued_at, expires_at) = match issued.decode_receipt(ClaimVoucherReceiptParams {
        accepted_form: ClaimVoucherFormDescriptor::BaseDualSigned,
    })? {
        ClaimVoucherView::BaseDualSigned(dual) => {
            (dual.issued_at_unix_seconds, dual.expires_at_unix_seconds)
        }
        ClaimVoucherView::PqPureMlDsa87(_) => return Err("expected BaseDualSigned".into()),
    };
    let out_of_key_window = clone_voucher_with_mutation(&issued, |view| {
        if let ClaimVoucherView::BaseDualSigned(dual) = view {
            dual.expires_at_unix_seconds = 1_700_200_000;
        }
    })?;
    let out_of_key_window_expected = clone_voucher_with_mutation(&out_of_key_window, |_| {})?;

    // Act 1: timestamp outside voucher window
    let e_ts = invoke_verify_err(
        &sub,
        base_verify_plan(true),
        base_verify_payload(clone_voucher_with_mutation(&issued, |_| {})?, 1_700_050_000),
    )?;

    // Act 2: voucher window outside key validity window
    let e_key_win = invoke_verify_err(
        &sub,
        base_verify_plan(true),
        base_verify_payload(out_of_key_window, TEST_TIMESTAMP),
    )?;

    // Act 3: rotate PQ key and verify with allow_rotated == false
    sub.rotate_verifier_key(build_substitute_rotate_key_params(
        SubstituteRotateKeyParamsOverrides::default(),
    ))?;
    let e_rot = invoke_verify_err(
        &sub,
        base_verify_plan(false),
        base_verify_payload(
            clone_voucher_with_mutation(&issued, |_| {})?,
            TEST_TIMESTAMP,
        ),
    )?;

    // Act 4: revoke PQ key and verify with allow_rotated == true (must STILL fail!)
    sub.revoke_verifier_key(build_substitute_revoke_key_params(
        SubstituteRevokeKeyParamsOverrides {
            verifier_key_id: Some(DEFAULT_PQ_KEY_ID),
            ..Default::default()
        },
    ))?;
    let e_rev = invoke_verify_err(
        &sub,
        base_verify_plan(true),
        base_verify_payload(issued, TEST_TIMESTAMP),
    )?;

    // Assert
    assert_verify_member_refusal(
        e_ts,
        &issued_expected,
        &ClaimVerifierSubstituteError::VerificationTimestampOutsideVoucherWindow {
            call_timestamp_unix_seconds: 1_700_050_000,
            issued_at_unix_seconds: issued_at,
            expires_at_unix_seconds: expires_at,
        },
    )?;
    assert_verify_member_refusal(
        e_key_win,
        &out_of_key_window_expected,
        &ClaimVerifierSubstituteError::VoucherWindowOutsideKeyValidity {
            key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
            verifier_key_id: DEFAULT_PQ_KEY_ID,
        },
    )?;
    assert_verify_member_refusal(
        e_rot,
        &issued_expected,
        &ClaimVerifierSubstituteError::RotatedKeyDisallowed {
            key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
            verifier_key_id: DEFAULT_PQ_KEY_ID,
        },
    )?;
    assert_verify_member_refusal(
        e_rev,
        &issued_expected,
        &ClaimVerifierSubstituteError::RevokedVerifierKey {
            key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
            verifier_key_id: DEFAULT_PQ_KEY_ID,
        },
    )?;
    Ok(())
} // invoke_verify_refuses_revoked_disallowed_rotated_and_window_violations

/// Covers: PC-03, PC-06@v3, PC-07@v2, X33@v2, BRANCH-INVOKE-VERIFY-SIGNATURE-FAILED@v2, BRANCH-INVOKE-VERIFY-VOUCHER-VERIFIED, BRANCH-INVOKE-VERIFY-NONCE-REPLAYED@v2
/// Contract: VerifyVoucher refuses forged PQ/classical signatures under VoucherRefused without spending the nonce, verifies valid BaseDualSigned (including Rotated with allow_rotated=true) and PqPureMlDsa87 vouchers while recording deduplication_identity, and refuses exact and signature-malleated replays under VoucherRefused with VoucherNonceReplayed ahead of signature verification.
/// Arrange: a Healthy substitute with default Eip155 keys and a ChainPq key, issuing one BaseDualSigned voucher and one PqPureMlDsa87 voucher.
/// Act: test forged PQ and classical signatures (confirming unspent), rotate PQ key and verify with allow_rotated=true, replay exact and signature-malleated copies, and verify the PqPureMlDsa87 voucher.
/// Assert: forged signatures return SignatureVerificationFailed(PrimaryMlDsa87 / DualClassical) under Some(VoucherRefused) without spending, valid verifications return VerifiedVoucher and mark spent, and both exact and signature-malleated replays return VoucherNonceReplayed under Some(VoucherRefused) recovering ClaimVoucherProduct intact.
#[test]
fn invoke_verify_enforces_signatures_replay_independence_and_success() -> Result<(), Box<dyn Error>>
{
    // Arrange
    let sub = build_claim_verifier_port_substitute(Default::default());
    sub.register_verifier_key(build_substitute_register_key_params(
        SubstituteRegisterKeyParamsOverrides {
            key: Some(chain_pq_registered_key()),
        },
    ))?;
    let base_voucher = issue_base_voucher(&sub)?;
    let forged_pq = clone_voucher_with_mutation(&base_voucher, |view| {
        if let ClaimVoucherView::BaseDualSigned(dual) = view {
            dual.mldsa87_signature[0] ^= 0xFF;
        }
    })?;
    let forged_pq_expected = clone_voucher_with_mutation(&forged_pq, |_| {})?;
    let forged_classical = clone_voucher_with_mutation(&base_voucher, |view| {
        if let ClaimVoucherView::BaseDualSigned(dual) = view {
            dual.classical_signature[0] ^= 0xFF;
        }
    })?;
    let forged_classical_expected = clone_voucher_with_mutation(&forged_classical, |_| {})?;

    // Act 1: forged signatures must fail without spending nonce
    let e_sig_pq = invoke_verify_err(
        &sub,
        base_verify_plan(true),
        base_verify_payload(forged_pq, TEST_TIMESTAMP),
    )?;
    let e_sig_classical = invoke_verify_err(
        &sub,
        base_verify_plan(true),
        base_verify_payload(forged_classical, TEST_TIMESTAMP),
    )?;

    // Act 2: rotate PQ key and verify original voucher with allow_rotated=true
    sub.rotate_verifier_key(build_substitute_rotate_key_params(
        SubstituteRotateKeyParamsOverrides::default(),
    ))?;
    let verified_out = poll_ready(sub.invoke(
        ClaimVerifierPortParams {
            plan_params: base_verify_plan(true),
        },
        base_verify_payload(base_voucher, TEST_TIMESTAMP),
    ))??;
    let ClaimVerifierOutputBody::VerifiedVoucher(verified) = verified_out.body else {
        return Err("expected VerifiedVoucher".into());
    };
    let dedup = verified.deduplication_identity().clone();
    let verified_voucher = verified.into_parts().voucher;
    let exact_replay = clone_voucher_with_mutation(&verified_voucher, |_| {})?;
    let exact_replay_expected = clone_voucher_with_mutation(&verified_voucher, |_| {})?;
    let malleated_replay = clone_voucher_with_mutation(&verified_voucher, |view| {
        if let ClaimVoucherView::BaseDualSigned(dual) = view {
            dual.mldsa87_signature[0] ^= 0x01;
            dual.classical_signature[0] ^= 0x01;
        }
    })?;
    let malleated_replay_expected = clone_voucher_with_mutation(&malleated_replay, |_| {})?;

    // Act 3: exact and signature-malleated replays must BOTH yield VoucherNonceReplayed ahead of signature check
    let e_exact_replay = invoke_verify_err(
        &sub,
        base_verify_plan(true),
        base_verify_payload(exact_replay, TEST_TIMESTAMP),
    )?;
    let e_malleated_replay = invoke_verify_err(
        &sub,
        base_verify_plan(true),
        base_verify_payload(malleated_replay, TEST_TIMESTAMP),
    )?;

    // Act 4: ChainPq PqPureMlDsa87 issue + verify round trip
    let (pq_req_plan, pq_req_payload) = chain_pq_request_plan_and_payload();
    let pq_issued_out = poll_ready(sub.invoke(
        ClaimVerifierPortParams {
            plan_params: pq_req_plan,
        },
        pq_req_payload,
    ))??;
    let ClaimVerifierOutputBody::IssuedVoucher(pq_issued) = pq_issued_out.body else {
        return Err("expected IssuedVoucher".into());
    };
    let pq_key_reg = chain_pq_registered_key();
    let pq_verify_plan =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
            caip2_chain_id: Some(chain_pq_id()),
            admitted_verifier_key_forms: Some(BTreeSet::from([
                VerifierKeyFormDescriptor::MlDsa87Primary,
            ])),
            ..Default::default()
        });
    let pq_verify_payload = ClaimVerifierPayload {
        context: test_call_context(TEST_TIMESTAMP),
        body: ClaimVerifierPayloadBody::VoucherVerification(
            build_claim_voucher_verification_input(
                ClaimVoucherVerificationInputConstructorParamsOverrides {
                    input_form: Some(build_voucher_verification_input_form(
                        VoucherVerificationInputFormOverrides {
                            voucher_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                            caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
                            principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                            classical_verifier_key_form: Some(None),
                            ..Default::default()
                        },
                    )),
                    voucher: Some(pq_issued.into_parts().voucher),
                    registered_keys: Some(build_verifier_key_set(
                        VerifierKeySetConstructorParamsOverrides {
                            records: Some(vec![pq_key_reg.record]),
                        },
                    )),
                    pq_calldata_public_key: Some(pq_key_reg.calldata_public_key),
                    classical_calldata_public_key: Some(None),
                },
            ),
        ),
    };
    let pq_verified_out = poll_ready(sub.invoke(
        ClaimVerifierPortParams {
            plan_params: pq_verify_plan,
        },
        pq_verify_payload,
    ))??;

    // Assert
    assert_verify_member_refusal(
        e_sig_pq,
        &forged_pq_expected,
        &ClaimVerifierSubstituteError::SignatureVerificationFailed {
            key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
        },
    )?;
    assert_verify_member_refusal(
        e_sig_classical,
        &forged_classical_expected,
        &ClaimVerifierSubstituteError::SignatureVerificationFailed {
            key_role: ClaimVerifierKeyRole::DualClassical,
        },
    )?;
    assert!(sub.is_voucher_spent(&dedup));
    assert_verify_member_refusal(
        e_exact_replay,
        &exact_replay_expected,
        &ClaimVerifierSubstituteError::VoucherNonceReplayed {
            deduplication_identity: dedup.clone(),
        },
    )?;
    assert_verify_member_refusal(
        e_malleated_replay,
        &malleated_replay_expected,
        &ClaimVerifierSubstituteError::VoucherNonceReplayed {
            deduplication_identity: dedup,
        },
    )?;
    let ClaimVerifierOutputBody::VerifiedVoucher(pq_verified) = pq_verified_out.body else {
        return Err("expected VerifiedVoucher for ChainPq".into());
    };
    assert_eq!(
        *pq_verified.verified_pq_key().verifier_key_id(),
        PQ_CHAIN_KEY_ID
    );
    assert!(pq_verified.verified_classical_key().is_none());
    Ok(())
} // invoke_verify_enforces_signatures_replay_independence_and_success

/// Covers: PC-06@v3, X33@v2, BRANCH-INVOKE-DROP-BEFORE-POLL-CANCEL-SAFE
/// Contract: dropping an unpolled VerifyVoucher future performs zero Mutex acquisition and leaves spent_vouchers unchanged so a subsequent VerifyVoucher call succeeds cleanly and marks the deduplication identity spent only upon polling.
/// Arrange: a Healthy substitute that has issued one valid BaseDualSigned voucher, cloned into two identical copies.
/// Act: hold sub.state.lock() while invoking and dropping an unpolled VerifyVoucher future on the first copy, release the lock, check is_voucher_spent, then invoke and poll VerifyVoucher on the second copy.
/// Assert: dropping the unpolled future while holding sub.state.lock() succeeds without blocking, is_voucher_spent remains false after drop, the subsequent VerifyVoucher call returns VerifiedVoucher with matching deduplication_identity, and is_voucher_spent becomes true only after that poll.
#[test]
fn invoke_verify_drop_before_poll_leaves_spent_ledger_unchanged() -> Result<(), Box<dyn Error>> {
    // Arrange
    let sub = build_claim_verifier_port_substitute(Default::default());
    let req_plan = build_claim_verifier_plan_params(Default::default());
    let issued_out = poll_ready(sub.invoke(
        ClaimVerifierPortParams {
            plan_params: req_plan,
        },
        crate::declaration::build_claim_verifier_payload(Default::default()),
    ))??;
    let ClaimVerifierOutputBody::IssuedVoucher(issued) = issued_out.body else {
        return Err("expected IssuedVoucher".into());
    };
    let expected_dedup = issued.deduplication_identity().clone();
    let voucher_dropped = issued.into_parts().voucher;
    let voucher_verified = clone_voucher_with_mutation(&voucher_dropped, |_| {})?;

    // Act
    {
        let guard = sub.state.lock().unwrap_or_else(PoisonError::into_inner);
        let unpolled_verify = sub.invoke(
            ClaimVerifierPortParams {
                plan_params: base_verify_plan(true),
            },
            base_verify_payload(voucher_dropped, TEST_TIMESTAMP),
        );
        drop(unpolled_verify);
        drop(guard);
    }
    let spent_after_drop = sub.is_voucher_spent(&expected_dedup);
    let verified_out = poll_ready(sub.invoke(
        ClaimVerifierPortParams {
            plan_params: base_verify_plan(true),
        },
        base_verify_payload(voucher_verified, TEST_TIMESTAMP),
    ))??;
    let spent_after_poll = sub.is_voucher_spent(&expected_dedup);

    // Assert
    assert!(!spent_after_drop);
    let ClaimVerifierOutputBody::VerifiedVoucher(verified) = verified_out.body else {
        return Err("expected VerifiedVoucher".into());
    };
    assert_eq!(verified.deduplication_identity(), &expected_dedup);
    assert!(spent_after_poll);
    Ok(())
} // invoke_verify_drop_before_poll_leaves_spent_ledger_unchanged
