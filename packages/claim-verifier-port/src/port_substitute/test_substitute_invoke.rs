//! Unit tests covering `IClaimVerifierPort::invoke` on [`ClaimVerifierPortSubstitute`] for cancel-safe drop-before-poll deferral, receipt acceptance, outer-edge `PreEffectFailure`, `XA-11` TLS profile decode, `RequestVoucher` issuance/refusals, and `QueryKeys` discovery, empty, and over-limit refusals in [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::PoisonError;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{
    SignatureSchemeId, TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorReceiptParams,
    arb_malformed_tls_profile_descriptor,
};

use crate::declaration::{
    ClaimVerifierDeclarationSetSlot, ClaimVerifierIdentifier, ClaimVerifierOperationKind,
    ClaimVerifierOutputBody, ClaimVerifierPayload, ClaimVerifierPayloadBody,
    ClaimVerifierPlanParamsConstructorParamsOverrides,
    ClaimVoucherRequestInputConstructorParamsOverrides, VerifierKeyFormDescriptor,
    VerifierKeyQueryInputConstructorParamsOverrides, VerifierKeyQueryInputFormOverrides,
    VerifierKeyStatus, build_claim_verifier_plan_params, build_claim_voucher_request_input,
    build_verifier_key_query_input, build_verifier_key_query_input_form,
};
use crate::error::{
    ClaimVerifierDisposition, ClaimVerifierError, ClaimVerifierMemberErrorConstructorParams,
    ClaimVerifierMemberRefusalCategory, ClaimVerifierMemberValueRefusalConstructorParams,
    ClaimVerifierRecoveryAction, ClaimVerifierRefusalConstructorParams, ClaimVerifierRefusalDetail,
    ClaimVerifierUnconsumedInput,
};
use crate::port::{ClaimVerifierPortParams, IClaimVerifierPort};

use super::interface::{
    ClaimVerifierOuterEdgeRefusalKind, ClaimVerifierSubstituteError,
    ClaimVerifierSubstituteServiceMode,
};
use super::mock::{
    ClaimVerifierPortSubstituteConstructorParamsOverrides, ClaimVerifierPortSubstituteOverrides,
    DEFAULT_ALT_KEY_ID, DEFAULT_PQ_KEY_ID, DEFAULT_REPLACEMENT_KEY_ID,
    SubstituteRotateKeyParamsOverrides, build_claim_verifier_port_substitute,
    build_claim_verifier_port_substitute_constructor_params, build_substitute_rotate_key_params,
};
use super::test_harness::{TEST_TIMESTAMP, build_proof_material, poll_ready, test_call_context};

/// Covers: PC-06@v3, PC-07@v2, BRANCH-INVOKE-RECEIPT-ACCEPTANCE-REFUSED
/// Contract: invoke runs admit_claim_verifier_composition ahead of decode or state access and returns ValueRefusal with None member_refusal_category, mapped ClaimVerifierRefusalDetail, and intact moved single-use input.
/// Arrange: a Healthy substitute and a VoucherRequest payload paired with QueryKeys plan_params.
/// Act: invoke IClaimVerifierPort::invoke on the substitute.
/// Assert: returns Err(ClaimVerifierError) with ValueRefusal, None member_refusal_category, ReceiptFormRefusal { slot: Operation }, None member_source, CorrectRequest recovery, and recovered raw_proof_material.
#[test]
fn invoke_refuses_receipt_acceptance_failure_with_move_recovery() -> Result<(), Box<dyn Error>> {
    // Arrange
    let sub = build_claim_verifier_port_substitute(ClaimVerifierPortSubstituteOverrides::default());
    let mismatched_plan =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::QueryKeys),
            ..Default::default()
        });
    let proof = build_proof_material(vec![0x3C_u8; 32]);
    let expected_form = proof.form_descriptor();
    let payload = ClaimVerifierPayload {
        context: test_call_context(TEST_TIMESTAMP),
        body: ClaimVerifierPayloadBody::VoucherRequest(build_claim_voucher_request_input(
            ClaimVoucherRequestInputConstructorParamsOverrides {
                raw_proof_material: Some(proof),
                ..Default::default()
            },
        )),
    };

    // Act
    let err = poll_ready(sub.invoke(
        ClaimVerifierPortParams {
            plan_params: mismatched_plan,
        },
        payload,
    ))?
    .expect_err("operation mismatch must be refused by receipt acceptance");

    // Assert
    let expected_err = ClaimVerifierError::family_refusal(ClaimVerifierRefusalConstructorParams {
        member_id: ClaimVerifierIdentifier::Attestor,
        unconsumed: ClaimVerifierUnconsumedInput::VoucherRequest(Some(build_proof_material(vec![
            0x3C_u8;
            32
        ]))),
        detail: ClaimVerifierRefusalDetail::ReceiptFormRefusal {
            slot: ClaimVerifierDeclarationSetSlot::Operation,
        },
    });
    assert_eq!(err, expected_err);
    assert_eq!(err.disposition(), ClaimVerifierDisposition::ValueRefusal);
    assert_eq!(err.member_refusal_category(), None);
    assert_eq!(
        err.refusal_detail(),
        Some(&ClaimVerifierRefusalDetail::ReceiptFormRefusal {
            slot: ClaimVerifierDeclarationSetSlot::Operation,
        })
    );
    assert_eq!(
        err.recovery_action(),
        ClaimVerifierRecoveryAction::CorrectRequest
    );
    assert!(err.member_source().is_none());
    let ClaimVerifierUnconsumedInput::VoucherRequest(Some(recovered)) = err.into_unconsumed()
    else {
        return Err("expected recovered SingleUseWrapper".into());
    };
    assert_eq!(recovered.form_descriptor(), expected_form);
    assert_eq!(recovered, build_proof_material(vec![0x3C_u8; 32]));
    Ok(())
} // invoke_refuses_receipt_acceptance_failure_with_move_recovery

/// Covers: PC-06@v3, XA-11@v2, BRANCH-INVOKE-OUTER-EDGE-PRE-EFFECT-FAILURE
/// Contract: every non-Healthy service_mode returns PreEffectFailure with None member_refusal_category, RestoreVerifierAndResubmit, downcastable ClaimVerifierSubstituteError source, intact moved SingleUseWrapper, and zero state mutation.
/// Arrange: all four ClaimVerifierOuterEdgeRefusalKind modes mapped to their expected ClaimVerifierSubstituteError variants.
/// Act: invoke IClaimVerifierPort::invoke for each mode.
/// Assert: each returns PreEffectFailure, None member_refusal_category, RestoreVerifierAndResubmit, exact downcasted ClaimVerifierSubstituteError, intact proof bytes, and issued_voucher_count == 0.
#[test]
fn invoke_returns_pre_effect_failure_across_all_outer_edge_modes() -> Result<(), Box<dyn Error>> {
    // Arrange
    let cases = [
        (
            ClaimVerifierOuterEdgeRefusalKind::TransportTimeout,
            ClaimVerifierSubstituteError::TransportTimeout,
        ),
        (
            ClaimVerifierOuterEdgeRefusalKind::EndpointUnavailable,
            ClaimVerifierSubstituteError::EndpointUnavailable,
        ),
        (
            ClaimVerifierOuterEdgeRefusalKind::RateLimited,
            ClaimVerifierSubstituteError::RateLimited,
        ),
        (
            ClaimVerifierOuterEdgeRefusalKind::TlsHandshakeRefused,
            ClaimVerifierSubstituteError::TlsHandshakeRefused,
        ),
    ];

    // Act & Assert
    for (kind, expected_source) in cases {
        let sub = build_claim_verifier_port_substitute(ClaimVerifierPortSubstituteOverrides {
            constructor_params: Some(build_claim_verifier_port_substitute_constructor_params(
                ClaimVerifierPortSubstituteConstructorParamsOverrides {
                    service_mode: Some(
                        ClaimVerifierSubstituteServiceMode::from_outer_edge_refusal(kind),
                    ),
                    ..Default::default()
                },
            )),
        });
        let plan = build_claim_verifier_plan_params(Default::default());
        let proof = build_proof_material(vec![0x7E_u8; 32]);
        let payload = ClaimVerifierPayload {
            context: test_call_context(TEST_TIMESTAMP),
            body: ClaimVerifierPayloadBody::VoucherRequest(build_claim_voucher_request_input(
                ClaimVoucherRequestInputConstructorParamsOverrides {
                    raw_proof_material: Some(proof),
                    ..Default::default()
                },
            )),
        };

        let err = poll_ready(sub.invoke(ClaimVerifierPortParams { plan_params: plan }, payload))?
            .expect_err("outer-edge refusal mode must fail");
        let expected_err =
            ClaimVerifierError::pre_effect_failure(ClaimVerifierMemberErrorConstructorParams {
                member_id: ClaimVerifierIdentifier::Attestor,
                unconsumed: ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                    build_proof_material(vec![0x7E_u8; 32]),
                )),
                source: Box::new(expected_source.clone()),
            });
        assert_eq!(err, expected_err);
        assert_eq!(
            err.disposition(),
            ClaimVerifierDisposition::PreEffectFailure
        );
        assert_eq!(err.member_refusal_category(), None);
        assert_eq!(
            err.recovery_action(),
            ClaimVerifierRecoveryAction::RestoreVerifierAndResubmit
        );
        assert_eq!(
            err.member_source()
                .and_then(|s| s.downcast_ref::<ClaimVerifierSubstituteError>()),
            Some(&expected_source)
        );
        assert_eq!(sub.issued_voucher_count(), 0);
        let ClaimVerifierUnconsumedInput::VoucherRequest(Some(recovered)) = err.into_unconsumed()
        else {
            return Err("expected intact unconsumed proof".into());
        };
        assert_eq!(recovered, build_proof_material(vec![0x7E_u8; 32]));
    }
    Ok(())
} // invoke_returns_pre_effect_failure_across_all_outer_edge_modes

/// Covers: PC-06@v3, XA-11@v2, BRANCH-INVOKE-TLS-PROFILE-DECODE-FAILED@v2
/// Contract: invoke fails closed with ValueRefusal, RequestRefused category, CorrectRequest recovery, and ClaimVerifierSubstituteError::TlsProfileDecode when TlsProfileDescriptor::decode_receipt refuses a malformed XA-11 profile on RequestVoucher or QueryKeys, preserving unconsumed raw_proof_material.
/// Arrange: a Healthy substitute and both a RequestVoucher and a QueryKeys payload carrying a malformed PinnedMlDsa87Channel TLS profile.
/// Act: invoke IClaimVerifierPort::invoke on both payloads.
/// Assert: both return ValueRefusal with Some(RequestRefused), CorrectRequest recovery, downcastable TlsProfileDecode(_), and RequestVoucher recovers raw_proof_material intact.
#[test]
fn invoke_refuses_malformed_tls_profile_on_request_and_query() -> Result<(), Box<dyn Error>> {
    // Arrange
    let sub = build_claim_verifier_port_substitute(ClaimVerifierPortSubstituteOverrides::default());
    let mut runner = TestRunner::deterministic();
    let malformed_tls = arb_malformed_tls_profile_descriptor(
        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
    )
    .new_tree(&mut runner)
    .map_err(|reason| format!("malformed TLS strategy failed: {reason}"))?
    .current();
    let expected_tls_err = malformed_tls
        .decode_receipt(TlsProfileDescriptorReceiptParams {
            accepted_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        })
        .expect_err("malformed TLS profile must fail decode_receipt");
    let req_plan = build_claim_verifier_plan_params(Default::default());
    let proof = build_proof_material(vec![0x44_u8; 32]);
    let req_payload = ClaimVerifierPayload {
        context: test_call_context(TEST_TIMESTAMP),
        body: ClaimVerifierPayloadBody::VoucherRequest(build_claim_voucher_request_input(
            ClaimVoucherRequestInputConstructorParamsOverrides {
                tls_profile: Some(malformed_tls.clone()),
                raw_proof_material: Some(proof),
                ..Default::default()
            },
        )),
    };
    let query_plan =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::QueryKeys),
            ..Default::default()
        });
    let query_payload = ClaimVerifierPayload {
        context: test_call_context(TEST_TIMESTAMP),
        body: ClaimVerifierPayloadBody::KeyQuery(build_verifier_key_query_input(
            VerifierKeyQueryInputConstructorParamsOverrides {
                tls_profile: Some(malformed_tls),
                ..Default::default()
            },
        )),
    };

    // Act
    let req_err = poll_ready(sub.invoke(
        ClaimVerifierPortParams {
            plan_params: req_plan,
        },
        req_payload,
    ))?
    .expect_err("malformed TLS profile must fail RequestVoucher");
    let query_err = poll_ready(sub.invoke(
        ClaimVerifierPortParams {
            plan_params: query_plan,
        },
        query_payload,
    ))?
    .expect_err("malformed TLS profile must fail QueryKeys");

    // Assert
    let expected_source = ClaimVerifierSubstituteError::TlsProfileDecode(expected_tls_err);
    assert_eq!(
        req_err,
        ClaimVerifierError::value_refusal(ClaimVerifierMemberValueRefusalConstructorParams {
            member_id: ClaimVerifierIdentifier::Attestor,
            unconsumed: ClaimVerifierUnconsumedInput::VoucherRequest(Some(build_proof_material(
                vec![0x44_u8; 32]
            ))),
            category: ClaimVerifierMemberRefusalCategory::RequestRefused,
            source: Box::new(expected_source.clone()),
        })
    );
    assert_eq!(
        req_err.disposition(),
        ClaimVerifierDisposition::ValueRefusal
    );
    assert_eq!(
        req_err.member_refusal_category(),
        Some(ClaimVerifierMemberRefusalCategory::RequestRefused)
    );
    assert_eq!(
        req_err.recovery_action(),
        ClaimVerifierRecoveryAction::CorrectRequest
    );
    assert_eq!(
        req_err
            .member_source()
            .and_then(|s| s.downcast_ref::<ClaimVerifierSubstituteError>()),
        Some(&expected_source)
    );
    let ClaimVerifierUnconsumedInput::VoucherRequest(Some(recovered)) = req_err.into_unconsumed()
    else {
        return Err("expected recovered SingleUseWrapper".into());
    };
    assert_eq!(recovered, build_proof_material(vec![0x44_u8; 32]));
    assert_eq!(
        query_err,
        ClaimVerifierError::value_refusal(ClaimVerifierMemberValueRefusalConstructorParams {
            member_id: ClaimVerifierIdentifier::Attestor,
            unconsumed: ClaimVerifierUnconsumedInput::KeyQuery,
            category: ClaimVerifierMemberRefusalCategory::RequestRefused,
            source: Box::new(expected_source.clone()),
        })
    );
    assert_eq!(
        query_err.disposition(),
        ClaimVerifierDisposition::ValueRefusal
    );
    assert_eq!(
        query_err.member_refusal_category(),
        Some(ClaimVerifierMemberRefusalCategory::RequestRefused)
    );
    assert_eq!(
        query_err.recovery_action(),
        ClaimVerifierRecoveryAction::CorrectRequest
    );
    assert_eq!(
        query_err
            .member_source()
            .and_then(|s| s.downcast_ref::<ClaimVerifierSubstituteError>()),
        Some(&expected_source)
    );
    Ok(())
} // invoke_refuses_malformed_tls_profile_on_request_and_query

/// Covers: PC-07@v2, XA-11@v2, BRANCH-INVOKE-QUERY-KEYS-EMPTY@v2, BRANCH-INVOKE-QUERY-KEYS-RETURNED@v2
/// Contract: QueryKeys refuses empty matches under RequestRefused with NoMatchingVerifierKeys and returns all matching Active, Rotated, and BoundSchemeAlternate keys within max_keys_returned in ascending verifier_key_id order without truncation.
/// Arrange: a substitute with a rotated PQ key and active replacement alongside the default BoundSchemeAlternate key.
/// Act: query with an absent filter ID, query MlDsa87Primary keys (both Active and Rotated), and query BoundSchemeAlternate keys.
/// Assert: absent filter returns whole ValueRefusal/RequestRefused/NoMatchingVerifierKeys error, MlDsa87Primary returns both Active and Rotated records in strictly ascending ID order, and BoundSchemeAlternate discovers MlDsa65.
#[test]
fn invoke_query_keys_handles_empty_and_discovers_statuses_and_alternate_schemes()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let sub = build_claim_verifier_port_substitute(Default::default());
    sub.rotate_verifier_key(build_substitute_rotate_key_params(
        SubstituteRotateKeyParamsOverrides::default(),
    ))?;
    let query_plan =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::QueryKeys),
            admitted_verifier_key_forms: Some(VerifierKeyFormDescriptor::ALL.into_iter().collect()),
            ..Default::default()
        });
    let empty_query = ClaimVerifierPayload {
        context: test_call_context(TEST_TIMESTAMP),
        body: ClaimVerifierPayloadBody::KeyQuery(build_verifier_key_query_input(
            VerifierKeyQueryInputConstructorParamsOverrides {
                filter_verifier_key_id: Some(Some([0xFD_u8; BYTES64_IDENTIFIER_BYTES])),
                ..Default::default()
            },
        )),
    };
    let pq_query = ClaimVerifierPayload {
        context: test_call_context(TEST_TIMESTAMP),
        body: ClaimVerifierPayloadBody::KeyQuery(build_verifier_key_query_input(
            VerifierKeyQueryInputConstructorParamsOverrides {
                input_form: Some(build_verifier_key_query_input_form(
                    VerifierKeyQueryInputFormOverrides {
                        verifier_key_form: Some(VerifierKeyFormDescriptor::MlDsa87Primary),
                        max_keys_returned: Some(16),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        )),
    };
    let alt_query = ClaimVerifierPayload {
        context: test_call_context(TEST_TIMESTAMP),
        body: ClaimVerifierPayloadBody::KeyQuery(build_verifier_key_query_input(
            VerifierKeyQueryInputConstructorParamsOverrides {
                input_form: Some(build_verifier_key_query_input_form(
                    VerifierKeyQueryInputFormOverrides {
                        verifier_key_form: Some(VerifierKeyFormDescriptor::BoundSchemeAlternate),
                        max_keys_returned: Some(16),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        )),
    };

    // Act
    let err_empty = poll_ready(sub.invoke(
        ClaimVerifierPortParams {
            plan_params: query_plan.clone(),
        },
        empty_query,
    ))?
    .unwrap_err();
    let pq_out = poll_ready(sub.invoke(
        ClaimVerifierPortParams {
            plan_params: query_plan.clone(),
        },
        pq_query,
    ))??;
    let alt_out = poll_ready(sub.invoke(
        ClaimVerifierPortParams {
            plan_params: query_plan,
        },
        alt_query,
    ))??;

    // Assert
    assert_eq!(
        err_empty,
        ClaimVerifierError::value_refusal(ClaimVerifierMemberValueRefusalConstructorParams {
            member_id: ClaimVerifierIdentifier::Attestor,
            unconsumed: ClaimVerifierUnconsumedInput::KeyQuery,
            category: ClaimVerifierMemberRefusalCategory::RequestRefused,
            source: Box::new(ClaimVerifierSubstituteError::NoMatchingVerifierKeys),
        })
    );
    assert_eq!(
        err_empty.disposition(),
        ClaimVerifierDisposition::ValueRefusal
    );
    assert_eq!(
        err_empty.member_refusal_category(),
        Some(ClaimVerifierMemberRefusalCategory::RequestRefused)
    );
    assert_eq!(
        err_empty.recovery_action(),
        ClaimVerifierRecoveryAction::CorrectRequest
    );
    assert_eq!(
        err_empty
            .member_source()
            .and_then(|s| s.downcast_ref::<ClaimVerifierSubstituteError>()),
        Some(&ClaimVerifierSubstituteError::NoMatchingVerifierKeys)
    );
    let ClaimVerifierOutputBody::QueriedKeys(pq_keys) = pq_out.body else {
        return Err("expected QueriedKeys".into());
    };
    let pq_ids: Vec<[u8; BYTES64_IDENTIFIER_BYTES]> =
        pq_keys.keys().records().keys().copied().collect();
    assert_eq!(pq_ids, vec![DEFAULT_PQ_KEY_ID, DEFAULT_REPLACEMENT_KEY_ID]);
    assert!(pq_ids.windows(2).all(|w| w[0] < w[1]));
    let statuses: BTreeSet<VerifierKeyStatus> = pq_keys
        .keys()
        .records()
        .values()
        .map(|r| r.status())
        .collect();
    assert_eq!(
        statuses,
        BTreeSet::from([VerifierKeyStatus::Active, VerifierKeyStatus::Rotated])
    );
    let ClaimVerifierOutputBody::QueriedKeys(alt_keys) = alt_out.body else {
        return Err("expected QueriedKeys".into());
    };
    let alt_record = alt_keys
        .keys()
        .get(&DEFAULT_ALT_KEY_ID)
        .ok_or("expected BoundSchemeAlternate key")?;
    assert_eq!(alt_record.scheme_id(), SignatureSchemeId::MlDsa65);
    Ok(())
} // invoke_query_keys_handles_empty_and_discovers_statuses_and_alternate_schemes

/// Covers: PC-07@v2, BRANCH-INVOKE-QUERY-KEYS-LIMIT-EXCEEDED
/// Contract: QueryKeys fails closed without silent truncation when matching VerifierKeyRecord entries exceed input_form.max_keys_returned, returning ValueRefusal under RequestRefused with MatchedVerifierKeysLimitExceeded.
/// Arrange: a Healthy substitute rotated so two MlDsa87Primary keys match (Rotated predecessor and Active replacement), paired with a KeyQuery input declaring max_keys_returned == 1.
/// Act: invoke IClaimVerifierPort::invoke on the over-limit KeyQuery payload.
/// Assert: returns Err(ClaimVerifierError) equal to the expected whole value_refusal error, with ValueRefusal disposition, Some(RequestRefused) member_refusal_category, CorrectRequest recovery_action, member_source() and Error::source() downcasting to MatchedVerifierKeysLimitExceeded { available_keys: 2, max_keys: 1 }, and ClaimVerifierUnconsumedInput::KeyQuery from into_unconsumed().
#[test]
fn invoke_query_keys_refuses_when_matches_exceed_max_keys_returned() -> Result<(), Box<dyn Error>> {
    // Arrange
    let sub = build_claim_verifier_port_substitute(Default::default());
    sub.rotate_verifier_key(build_substitute_rotate_key_params(
        SubstituteRotateKeyParamsOverrides::default(),
    ))?;
    let query_plan =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::QueryKeys),
            admitted_verifier_key_forms: Some(VerifierKeyFormDescriptor::ALL.into_iter().collect()),
            ..Default::default()
        });
    let over_limit_query = ClaimVerifierPayload {
        context: test_call_context(TEST_TIMESTAMP),
        body: ClaimVerifierPayloadBody::KeyQuery(build_verifier_key_query_input(
            VerifierKeyQueryInputConstructorParamsOverrides {
                input_form: Some(build_verifier_key_query_input_form(
                    VerifierKeyQueryInputFormOverrides {
                        verifier_key_form: Some(VerifierKeyFormDescriptor::MlDsa87Primary),
                        max_keys_returned: Some(1),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        )),
    };
    let expected_source = ClaimVerifierSubstituteError::MatchedVerifierKeysLimitExceeded {
        available_keys: 2,
        max_keys: 1,
    };

    // Act
    let err = poll_ready(sub.invoke(
        ClaimVerifierPortParams {
            plan_params: query_plan,
        },
        over_limit_query,
    ))?
    .expect_err("over-limit QueryKeys must fail closed instead of silently truncating");

    // Assert
    assert_eq!(
        err,
        ClaimVerifierError::value_refusal(ClaimVerifierMemberValueRefusalConstructorParams {
            member_id: ClaimVerifierIdentifier::Attestor,
            unconsumed: ClaimVerifierUnconsumedInput::KeyQuery,
            category: ClaimVerifierMemberRefusalCategory::RequestRefused,
            source: Box::new(expected_source.clone()),
        })
    );
    assert_eq!(err.disposition(), ClaimVerifierDisposition::ValueRefusal);
    assert_eq!(
        err.member_refusal_category(),
        Some(ClaimVerifierMemberRefusalCategory::RequestRefused)
    );
    assert_eq!(
        err.recovery_action(),
        ClaimVerifierRecoveryAction::CorrectRequest
    );
    assert_eq!(
        err.member_source()
            .and_then(|s| s.downcast_ref::<ClaimVerifierSubstituteError>()),
        Some(&expected_source)
    );
    assert_eq!(
        err.source()
            .and_then(|s| s.downcast_ref::<ClaimVerifierSubstituteError>()),
        Some(&expected_source)
    );
    assert_eq!(
        err.into_unconsumed(),
        ClaimVerifierUnconsumedInput::KeyQuery
    );
    Ok(())
} // invoke_query_keys_refuses_when_matches_exceed_max_keys_returned

/// Covers: PC-06@v3, X33@v2, BRANCH-INVOKE-DROP-BEFORE-POLL-CANCEL-SAFE
/// Contract: dropping an unpolled ClaimVerifierCallFuture from IClaimVerifierPort::invoke performs zero Mutex acquisition and zero state mutation, leaving monotonic VoucherNonce and issued_voucher_count unchanged while deferring execution until first poll.
/// Arrange: a Healthy substitute, RequestVoucher and QueryKeys payloads for dropped unpolled futures, follow-up payloads for polled calls, and a deferred RequestVoucher future created before switching service_mode to RateLimited.
/// Act: hold sub.state.lock() while invoking and dropping unpolled RequestVoucher and QueryKeys futures, release the lock, poll subsequent RequestVoucher and QueryKeys calls, then construct a RequestVoucher future, switch service_mode to RateLimited before polling, and poll it.
/// Assert: dropping unpolled futures while holding sub.state.lock() succeeds without blocking, issued_voucher_count stays 0 before any poll, the subsequent polled RequestVoucher issues VoucherNonce 1 with issued_voucher_count == 1, QueryKeys returns QueriedKeys, and the deferred future observes RateLimited PreEffectFailure with RestoreVerifierAndResubmit, downcastable RateLimited source, intact recovered SingleUseWrapper, and issued_voucher_count still 1.
#[test]
fn invoke_defers_execution_and_drop_before_poll_is_cancel_safe() -> Result<(), Box<dyn Error>> {
    // Arrange
    let sub = build_claim_verifier_port_substitute(ClaimVerifierPortSubstituteOverrides::default());
    let req_plan = build_claim_verifier_plan_params(Default::default());
    let query_plan =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::QueryKeys),
            ..Default::default()
        });
    let dropped_req_payload = ClaimVerifierPayload {
        context: test_call_context(TEST_TIMESTAMP),
        body: ClaimVerifierPayloadBody::VoucherRequest(build_claim_voucher_request_input(
            ClaimVoucherRequestInputConstructorParamsOverrides {
                raw_proof_material: Some(build_proof_material(vec![0x61_u8; 32])),
                ..Default::default()
            },
        )),
    };
    let dropped_query_payload = ClaimVerifierPayload {
        context: test_call_context(TEST_TIMESTAMP),
        body: ClaimVerifierPayloadBody::KeyQuery(
            build_verifier_key_query_input(Default::default()),
        ),
    };
    let polled_req_payload = ClaimVerifierPayload {
        context: test_call_context(TEST_TIMESTAMP),
        body: ClaimVerifierPayloadBody::VoucherRequest(build_claim_voucher_request_input(
            ClaimVoucherRequestInputConstructorParamsOverrides {
                raw_proof_material: Some(build_proof_material(vec![0x62_u8; 32])),
                ..Default::default()
            },
        )),
    };
    let polled_query_payload = ClaimVerifierPayload {
        context: test_call_context(TEST_TIMESTAMP),
        body: ClaimVerifierPayloadBody::KeyQuery(
            build_verifier_key_query_input(Default::default()),
        ),
    };
    let deferred_req_payload = ClaimVerifierPayload {
        context: test_call_context(TEST_TIMESTAMP),
        body: ClaimVerifierPayloadBody::VoucherRequest(build_claim_voucher_request_input(
            ClaimVoucherRequestInputConstructorParamsOverrides {
                raw_proof_material: Some(build_proof_material(vec![0x63_u8; 32])),
                ..Default::default()
            },
        )),
    };

    // Act
    {
        let guard = sub.state.lock().unwrap_or_else(PoisonError::into_inner);
        let unpolled_req = sub.invoke(
            ClaimVerifierPortParams {
                plan_params: req_plan.clone(),
            },
            dropped_req_payload,
        );
        let unpolled_query = sub.invoke(
            ClaimVerifierPortParams {
                plan_params: query_plan.clone(),
            },
            dropped_query_payload,
        );
        drop(unpolled_req);
        drop(unpolled_query);
        drop(guard);
    }
    let count_after_drop = sub.issued_voucher_count();
    let issued_out = poll_ready(sub.invoke(
        ClaimVerifierPortParams {
            plan_params: req_plan.clone(),
        },
        polled_req_payload,
    ))??;
    let count_after_issue = sub.issued_voucher_count();
    let query_out = poll_ready(sub.invoke(
        ClaimVerifierPortParams {
            plan_params: query_plan,
        },
        polled_query_payload,
    ))??;
    let deferred_fut = sub.invoke(
        ClaimVerifierPortParams {
            plan_params: req_plan,
        },
        deferred_req_payload,
    );
    sub.set_service_mode(ClaimVerifierSubstituteServiceMode::RateLimited);
    let deferred_err = match poll_ready(deferred_fut)? {
        Ok(_) => {
            return Err("deferred future must observe RateLimited set before first poll".into());
        }
        Err(err) => err,
    };

    // Assert
    assert_eq!(count_after_drop, 0);
    let ClaimVerifierOutputBody::IssuedVoucher(issued) = issued_out.body else {
        return Err("expected IssuedVoucher".into());
    };
    assert_eq!(issued.deduplication_identity().voucher_nonce().nonce(), 1);
    assert_eq!(count_after_issue, 1);
    assert!(matches!(
        query_out.body,
        ClaimVerifierOutputBody::QueriedKeys(_)
    ));
    let expected_deferred_err =
        ClaimVerifierError::pre_effect_failure(ClaimVerifierMemberErrorConstructorParams {
            member_id: ClaimVerifierIdentifier::Attestor,
            unconsumed: ClaimVerifierUnconsumedInput::VoucherRequest(Some(build_proof_material(
                vec![0x63_u8; 32],
            ))),
            source: Box::new(ClaimVerifierSubstituteError::RateLimited),
        });
    assert_eq!(deferred_err, expected_deferred_err);
    assert_eq!(
        deferred_err.disposition(),
        ClaimVerifierDisposition::PreEffectFailure
    );
    assert_eq!(
        deferred_err.recovery_action(),
        ClaimVerifierRecoveryAction::RestoreVerifierAndResubmit
    );
    assert_eq!(
        deferred_err
            .member_source()
            .and_then(|s| s.downcast_ref::<ClaimVerifierSubstituteError>()),
        Some(&ClaimVerifierSubstituteError::RateLimited)
    );
    let ClaimVerifierUnconsumedInput::VoucherRequest(Some(recovered)) =
        deferred_err.into_unconsumed()
    else {
        return Err("expected recovered SingleUseWrapper from deferred future".into());
    };
    assert_eq!(recovered, build_proof_material(vec![0x63_u8; 32]));
    assert_eq!(sub.issued_voucher_count(), 1);
    Ok(())
} // invoke_defers_execution_and_drop_before_poll_is_cancel_safe
