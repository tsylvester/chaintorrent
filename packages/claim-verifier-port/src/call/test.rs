//! Unit tests covering `ClaimVerifierCallDeps::fmt`, `call_claim_verifier` dispatch/refusal/error/cancel-safety, and production mocks in [`super`].

use std::collections::BTreeMap;
use std::error::Error;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::{
    KeyedDigestParams, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::intent_and_voucher_forms::IntentVoucherKeyedDigestParams;

use crate::declaration::{
    ClaimVerifierIdentifier, ClaimVerifierMemberDeclarationConstructorParamsOverrides,
    ClaimVerifierOperationKind, ClaimVerifierOutputBody, ClaimVerifierPayload,
    ClaimVerifierPayloadBody, ClaimVerifierPlanParamsConstructorParamsOverrides,
    ClaimVoucherRequestInputConstructorParamsOverrides,
    ClaimVoucherVerificationInputConstructorParamsOverrides, VerifierKeyStatus,
    build_claim_verifier_member_declaration, build_claim_verifier_plan_params,
    build_claim_voucher_request_input, build_claim_voucher_verification_input,
};
use crate::error::{
    ClaimVerifierDisposition, ClaimVerifierError, ClaimVerifierMemberErrorConstructorParams,
    ClaimVerifierMemberRefusalCategory, ClaimVerifierMemberValueRefusalConstructorParams,
    ClaimVerifierRecoveryAction, ClaimVerifierRefusalConstructorParams, ClaimVerifierRefusalDetail,
    ClaimVerifierUnconsumedInput,
};
use crate::port::IClaimVerifierPort;

use super::call_claim_verifier;
use super::interface::{ClaimVerifierCallDeps, ClaimVerifierCallFn, ClaimVerifierCallParams};
use super::mock::{
    ClaimVerifierCallDepsOverrides, ClaimVerifierCallParamsOverrides,
    build_claim_verifier_call_deps, build_claim_verifier_call_params, mock_call_claim_verifier,
};
use super::test_conforming_port::ConformingTestPort;
use super::test_fixtures::{
    build_matching_base_dual_voucher, build_query_plan_and_payload, build_test_context,
    build_verify_base_plan_and_payload,
};
use super::test_harness::{
    DropTrackingPendingPort, OpaqueTestMemberError, ScriptedPort, extract_unconsumed, poll_ready,
};

const DIGEST_KEY: &[u8] = b"claim-verifier-call-unit-test-key";
const DIGEST_CUSTOMIZATION: &[u8] = b"claim-verifier-call-unit-test.v1";

fn assert_send_sync<T: Send + Sync>() {}
fn assert_send_future<T: Send>(_future: &T) {}

/// Covers: PC-06@v3, BRANCH-CALL-DEPS-DEBUG-KEYS-ONLY
/// Contract: ClaimVerifierCallDeps::fmt renders strictly the sorted ClaimVerifierIdentifier keys without formatting collaborator internals or requiring IClaimVerifierPort: Debug.
/// Arrange: an empty ClaimVerifierCallDeps and a ClaimVerifierCallDeps holding an Attestor port.
/// Act: format both ClaimVerifierCallDeps instances via std::fmt::Debug.
/// Assert: empty deps renders an empty members list, populated deps lists Attestor and the struct name, and ClaimVerifierCallDeps satisfies Send + Sync.
#[test]
fn call_deps_debug_renders_keys_only() {
    // Arrange
    assert_send_sync::<ClaimVerifierCallDeps>();
    let empty_deps = build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides::default());
    let decl = build_claim_verifier_member_declaration(
        ClaimVerifierMemberDeclarationConstructorParamsOverrides::default(),
    );
    let populated_deps = build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
        members: Some(BTreeMap::from([(
            ClaimVerifierIdentifier::Attestor,
            ConformingTestPort::shared(decl),
        )])),
    });

    // Act
    let empty_debug = format!("{empty_deps:?}");
    let populated_debug = format!("{populated_deps:?}");

    // Assert
    assert_eq!(empty_debug, "ClaimVerifierCallDeps { members: [] }");
    assert_eq!(
        populated_debug,
        "ClaimVerifierCallDeps { members: [Attestor] }"
    );
} // call_deps_debug_renders_keys_only

/// Covers: PC-03, PC-06@v3, X33, BRANCH-CALL-UNSELECTED-IDENTIFIER@v2
/// Contract: when deps.members omits params.plan_params.member_id(), call_claim_verifier refuses without invoking any port and recovers every single-use input intact across VoucherRequest, KeyQuery, and VoucherVerification.
/// Arrange: an empty ClaimVerifierCallDeps and three payloads (VoucherRequest carrying a sentinel secret, KeyQuery, and VoucherVerification carrying a BaseDualSigned voucher).
/// Act: invoke call_claim_verifier for each payload and inspect the returned error and recovered input KMAC256 digest.
/// Assert: every call equals the whole expected ClaimVerifierError (ValueRefusal, UnselectedIdentifier, SelectConfiguredMember, None source), and recovers the exact pre-call single-use wrapper digest on VoucherRequest and VoucherVerification and KeyQuery on KeyQuery.
#[test]
fn call_claim_verifier_refuses_unselected_identifier_and_recovers_all_operations()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let deps = build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides::default());
    let sentinel_secret = b"SECRET_PROOF_SENTINEL_DO_NOT_LOG";
    let proof_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: sentinel_secret.len(),
        },
    };
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: sentinel_secret.len(),
        },
        secret_bytes: sentinel_secret.to_vec(),
    })?;
    let raw_proof = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: proof_form,
        material: SingleUseMaterial::Secret(secret),
    })?;
    let expected_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: sentinel_secret.len(),
        },
        secret_bytes: sentinel_secret.to_vec(),
    })?;
    let expected_req_proof = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: proof_form,
        material: SingleUseMaterial::Secret(expected_secret),
    })?;
    let expected_req_err =
        ClaimVerifierError::family_refusal(ClaimVerifierRefusalConstructorParams {
            member_id: ClaimVerifierIdentifier::Attestor,
            unconsumed: ClaimVerifierUnconsumedInput::VoucherRequest(Some(expected_req_proof)),
            detail: ClaimVerifierRefusalDetail::UnselectedIdentifier,
        });
    let expected_proof_digest = raw_proof.keyed_digest(KeyedDigestParams {
        digest_key: DIGEST_KEY,
        customization: DIGEST_CUSTOMIZATION,
        context: b"unselected-request",
    })?;
    let req_input =
        build_claim_voucher_request_input(ClaimVoucherRequestInputConstructorParamsOverrides {
            raw_proof_material: Some(raw_proof),
            ..Default::default()
        });
    let req_payload = ClaimVerifierPayload {
        context: build_test_context(),
        body: ClaimVerifierPayloadBody::VoucherRequest(req_input),
    };
    let req_params = build_claim_verifier_call_params(ClaimVerifierCallParamsOverrides::default());

    let (query_plan, query_payload) = build_query_plan_and_payload(None);
    let query_params = ClaimVerifierCallParams {
        plan_params: query_plan,
    };

    let voucher = build_matching_base_dual_voucher(42);
    let expected_verify_err =
        ClaimVerifierError::family_refusal(ClaimVerifierRefusalConstructorParams {
            member_id: ClaimVerifierIdentifier::Attestor,
            unconsumed: ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                build_matching_base_dual_voucher(42),
            ))),
            detail: ClaimVerifierRefusalDetail::UnselectedIdentifier,
        });
    let expected_voucher_digest = voucher.keyed_digest(IntentVoucherKeyedDigestParams {
        digest_key: DIGEST_KEY,
        context: b"unselected-verify",
    })?;
    let (verify_plan, verify_payload) =
        build_verify_base_plan_and_payload(voucher, VerifierKeyStatus::Active);
    let verify_params = ClaimVerifierCallParams {
        plan_params: verify_plan,
    };

    // Act
    let req_fut = call_claim_verifier(&deps, req_params, req_payload);
    assert_send_future(&req_fut);
    let req_result = poll_ready(req_fut)?;
    let query_result = poll_ready(call_claim_verifier(&deps, query_params, query_payload))?;
    let verify_result = poll_ready(call_claim_verifier(&deps, verify_params, verify_payload))?;

    // Assert
    let Err(req_err) = req_result else {
        return Err("unselected request must fail".into());
    };
    assert_eq!(req_err, expected_req_err);
    assert_eq!(
        req_err.disposition(),
        ClaimVerifierDisposition::ValueRefusal
    );
    assert_eq!(
        req_err.refusal_detail(),
        Some(&ClaimVerifierRefusalDetail::UnselectedIdentifier)
    );
    assert_eq!(
        req_err.recovery_action(),
        ClaimVerifierRecoveryAction::SelectConfiguredMember
    );
    assert_eq!(
        req_err.operation_kind(),
        ClaimVerifierOperationKind::RequestVoucher
    );
    assert!(req_err.member_source().is_none());
    assert!(req_err.source().is_none());
    match req_err.into_unconsumed() {
        ClaimVerifierUnconsumedInput::VoucherRequest(Some(recovered)) => {
            assert_eq!(recovered.form_descriptor(), proof_form);
            let actual_digest = recovered.keyed_digest(KeyedDigestParams {
                digest_key: DIGEST_KEY,
                customization: DIGEST_CUSTOMIZATION,
                context: b"unselected-request",
            })?;
            assert_eq!(actual_digest, expected_proof_digest);
        }
        ClaimVerifierUnconsumedInput::VoucherRequest(None)
        | ClaimVerifierUnconsumedInput::KeyQuery
        | ClaimVerifierUnconsumedInput::VoucherVerification(_) => {
            return Err("expected VoucherRequest(Some)".into());
        }
    }

    let Err(query_err) = query_result else {
        return Err("unselected query must fail".into());
    };
    assert_eq!(
        query_err,
        ClaimVerifierError::family_refusal(ClaimVerifierRefusalConstructorParams {
            member_id: ClaimVerifierIdentifier::Attestor,
            unconsumed: ClaimVerifierUnconsumedInput::KeyQuery,
            detail: ClaimVerifierRefusalDetail::UnselectedIdentifier,
        })
    );
    assert!(query_err.member_source().is_none());
    assert!(query_err.source().is_none());

    let Err(verify_err) = verify_result else {
        return Err("unselected verify must fail".into());
    };
    assert_eq!(verify_err, expected_verify_err);
    assert_eq!(
        verify_err.disposition(),
        ClaimVerifierDisposition::ValueRefusal
    );
    assert_eq!(
        verify_err.refusal_detail(),
        Some(&ClaimVerifierRefusalDetail::UnselectedIdentifier)
    );
    assert_eq!(
        verify_err.recovery_action(),
        ClaimVerifierRecoveryAction::SelectConfiguredMember
    );
    assert!(verify_err.member_source().is_none());
    assert!(verify_err.source().is_none());
    match verify_err.into_unconsumed() {
        ClaimVerifierUnconsumedInput::VoucherVerification(Some(recovered)) => {
            let actual_digest = recovered.keyed_digest(IntentVoucherKeyedDigestParams {
                digest_key: DIGEST_KEY,
                context: b"unselected-verify",
            })?;
            assert_eq!(actual_digest, expected_voucher_digest);
        }
        ClaimVerifierUnconsumedInput::VoucherVerification(None)
        | ClaimVerifierUnconsumedInput::VoucherRequest(_)
        | ClaimVerifierUnconsumedInput::KeyQuery => {
            return Err("expected VoucherVerification(Some)".into());
        }
    }
    Ok(())
} // call_claim_verifier_refuses_unselected_identifier_and_recovers_all_operations

/// Covers: PC-03, PC-04, PC-06@v3, PC-07, XA-11, X33, BRANCH-CALL-MEMBER-DISPATCH-SUCCESS@v2
/// Contract: call_claim_verifier forwards ClaimVerifierPortParams and payload unchanged to the registered IClaimVerifierPort, returns ClaimVerifierOutput directly, and is cancel-safe when dropped while pending.
/// Arrange: a ConformingTestPort registered under Attestor with a RequestVoucher carrying a sentinel secret, and a DropTrackingPendingPort registered under Attestor for cancel-safety verification.
/// Act: dispatch a RequestVoucher call through call_claim_verifier, and drop a pending call future without polling to completion.
/// Assert: the conforming call returns Ok(IssuedVoucher) with exposes_raw_proof_material == false, and dropping the pending future drops the inner port future immediately.
#[test]
fn call_claim_verifier_dispatches_success_and_is_cancel_safe() -> Result<(), Box<dyn Error>> {
    // Arrange
    let decl = build_claim_verifier_member_declaration(
        ClaimVerifierMemberDeclarationConstructorParamsOverrides::default(),
    );
    let deps = build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
        members: Some(BTreeMap::from([(
            ClaimVerifierIdentifier::Attestor,
            ConformingTestPort::shared(decl),
        )])),
    });
    let params = build_claim_verifier_call_params(ClaimVerifierCallParamsOverrides::default());
    let sentinel_secret = b"SECRET_PROOF_SENTINEL_DO_NOT_LOG";
    let proof_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: sentinel_secret.len(),
        },
    };
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: sentinel_secret.len(),
        },
        secret_bytes: sentinel_secret.to_vec(),
    })?;
    let raw_proof = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: proof_form,
        material: SingleUseMaterial::Secret(secret),
    })?;
    let req_input =
        build_claim_voucher_request_input(ClaimVoucherRequestInputConstructorParamsOverrides {
            raw_proof_material: Some(raw_proof),
            ..Default::default()
        });
    let payload = ClaimVerifierPayload {
        context: build_test_context(),
        body: ClaimVerifierPayloadBody::VoucherRequest(req_input),
    };
    let dropped_flag = Arc::new(AtomicBool::new(false));
    let pending_port: Arc<dyn IClaimVerifierPort> = Arc::new(DropTrackingPendingPort {
        dropped: Arc::clone(&dropped_flag),
    });
    let pending_deps = build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
        members: Some(BTreeMap::from([(
            ClaimVerifierIdentifier::Attestor,
            pending_port,
        )])),
    });
    let pending_params =
        build_claim_verifier_call_params(ClaimVerifierCallParamsOverrides::default());
    let pending_payload = ClaimVerifierPayload {
        context: build_test_context(),
        body: ClaimVerifierPayloadBody::VoucherRequest(build_claim_voucher_request_input(
            ClaimVoucherRequestInputConstructorParamsOverrides::default(),
        )),
    };

    // Act
    let output = poll_ready(call_claim_verifier(&deps, params, payload))??;
    let mut pending_fut = call_claim_verifier(&pending_deps, pending_params, pending_payload);
    let mut cx = Context::from_waker(Waker::noop());
    let poll_state = Future::poll(pending_fut.as_mut(), &mut cx);
    drop(pending_fut);

    // Assert
    assert_eq!(
        output.operation_kind(),
        ClaimVerifierOperationKind::RequestVoucher
    );
    match output.body {
        ClaimVerifierOutputBody::IssuedVoucher(issued) => {
            assert!(!issued.output_form().exposes_raw_proof_material);
        }
        ClaimVerifierOutputBody::QueriedKeys(_) | ClaimVerifierOutputBody::VerifiedVoucher(_) => {
            return Err("expected IssuedVoucher".into());
        }
    }
    assert!(matches!(poll_state, Poll::Pending));
    assert!(dropped_flag.load(Ordering::SeqCst));
    Ok(())
} // call_claim_verifier_dispatches_success_and_is_cancel_safe

/// Covers: PC-06@v3, PC-07, XA-11, X33, BRANCH-CALL-MEMBER-DISPATCH-ERROR@v3
/// Contract: when a registered member returns Err(err), call_claim_verifier preserves err unchanged (disposition, member_refusal_category, opaque member source downcast, recovery action, and moved unconsumed input).
/// Arrange: ScriptedPort collaborators returning PreEffectFailure and ValueRefusal (with VoucherRefused) wrapping OpaqueTestMemberError with a sentinel private_detail string and returning the unconsumed ClaimVoucherProduct by move.
/// Act: invoke call_claim_verifier on both scripted error ports, downcast member_source() and Error::source(), inspect member_refusal_category(), and inspect into_unconsumed().
/// Assert: PreEffectFailure error preserves None member_refusal_category and RestoreVerifierAndResubmit, ValueRefusal error preserves Some(VoucherRefused) and RequestNewVoucher, both match expected whole ClaimVerifierError, downcast to OpaqueTestMemberError, and recover the exact voucher KMAC256 digest.
#[test]
fn call_claim_verifier_preserves_member_error_and_recovers_unconsumed_input()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let private_sentinel = "OPAQUE_MEMBER_INTERNAL_SECRET_STRING";
    let expected_source = OpaqueTestMemberError {
        code: 503,
        private_detail: String::from(private_sentinel),
    };
    let source_for_port = expected_source.clone();
    let port = ScriptedPort::shared(move |port_params, payload| {
        Err(ClaimVerifierError::pre_effect_failure(
            ClaimVerifierMemberErrorConstructorParams {
                member_id: port_params.plan_params.member_id(),
                unconsumed: extract_unconsumed(payload.body),
                source: Box::new(source_for_port.clone()),
            },
        ))
    });
    let deps = build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
        members: Some(BTreeMap::from([(ClaimVerifierIdentifier::Attestor, port)])),
    });
    let voucher = build_matching_base_dual_voucher(77);
    let expected_outer_err =
        ClaimVerifierError::pre_effect_failure(ClaimVerifierMemberErrorConstructorParams {
            member_id: ClaimVerifierIdentifier::Attestor,
            unconsumed: ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                build_matching_base_dual_voucher(77),
            ))),
            source: Box::new(expected_source.clone()),
        });
    let expected_voucher_digest = voucher.keyed_digest(IntentVoucherKeyedDigestParams {
        digest_key: DIGEST_KEY,
        context: b"member-err-verify",
    })?;
    let (verify_plan, verify_payload) =
        build_verify_base_plan_and_payload(voucher, VerifierKeyStatus::Active);
    let params = ClaimVerifierCallParams {
        plan_params: verify_plan,
    };

    let val_source = OpaqueTestMemberError {
        code: 409,
        private_detail: String::from(private_sentinel),
    };
    let val_source_for_port = val_source.clone();
    let val_port = ScriptedPort::shared(move |port_params, payload| {
        Err(ClaimVerifierError::value_refusal(
            ClaimVerifierMemberValueRefusalConstructorParams {
                member_id: port_params.plan_params.member_id(),
                unconsumed: extract_unconsumed(payload.body),
                category: ClaimVerifierMemberRefusalCategory::VoucherRefused,
                source: Box::new(val_source_for_port.clone()),
            },
        ))
    });
    let val_deps = build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
        members: Some(BTreeMap::from([(
            ClaimVerifierIdentifier::Attestor,
            val_port,
        )])),
    });
    let val_voucher = build_matching_base_dual_voucher(78);
    let expected_val_err =
        ClaimVerifierError::value_refusal(ClaimVerifierMemberValueRefusalConstructorParams {
            member_id: ClaimVerifierIdentifier::Attestor,
            unconsumed: ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                build_matching_base_dual_voucher(78),
            ))),
            category: ClaimVerifierMemberRefusalCategory::VoucherRefused,
            source: Box::new(val_source.clone()),
        });
    let expected_val_digest = val_voucher.keyed_digest(IntentVoucherKeyedDigestParams {
        digest_key: DIGEST_KEY,
        context: b"member-val-err-verify",
    })?;
    let (val_verify_plan, val_verify_payload) =
        build_verify_base_plan_and_payload(val_voucher, VerifierKeyStatus::Active);
    let val_params = ClaimVerifierCallParams {
        plan_params: val_verify_plan,
    };

    // Act
    let result = poll_ready(call_claim_verifier(&deps, params, verify_payload))?;
    let val_result = poll_ready(call_claim_verifier(
        &val_deps,
        val_params,
        val_verify_payload,
    ))?;

    // Assert
    let Err(err) = result else {
        return Err("scripted member must fail".into());
    };
    assert_eq!(err, expected_outer_err);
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
            .and_then(|src| src.downcast_ref::<OpaqueTestMemberError>()),
        Some(&expected_source)
    );
    assert_eq!(
        err.source()
            .and_then(|src| src.downcast_ref::<OpaqueTestMemberError>()),
        Some(&expected_source)
    );
    match err.into_unconsumed() {
        ClaimVerifierUnconsumedInput::VoucherVerification(Some(recovered)) => {
            let actual_digest = recovered.keyed_digest(IntentVoucherKeyedDigestParams {
                digest_key: DIGEST_KEY,
                context: b"member-err-verify",
            })?;
            assert_eq!(actual_digest, expected_voucher_digest);
        }
        ClaimVerifierUnconsumedInput::VoucherVerification(None)
        | ClaimVerifierUnconsumedInput::VoucherRequest(_)
        | ClaimVerifierUnconsumedInput::KeyQuery => {
            return Err("expected VoucherVerification(Some)".into());
        }
    }

    let Err(val_err) = val_result else {
        return Err("scripted value-refusal member must fail".into());
    };
    assert_eq!(val_err, expected_val_err);
    assert_eq!(
        val_err.disposition(),
        ClaimVerifierDisposition::ValueRefusal
    );
    assert_eq!(
        val_err.member_refusal_category(),
        Some(ClaimVerifierMemberRefusalCategory::VoucherRefused)
    );
    assert_eq!(
        val_err.recovery_action(),
        ClaimVerifierRecoveryAction::RequestNewVoucher
    );
    assert_eq!(
        val_err
            .member_source()
            .and_then(|src| src.downcast_ref::<OpaqueTestMemberError>()),
        Some(&val_source)
    );
    assert_eq!(
        val_err
            .source()
            .and_then(|src| src.downcast_ref::<OpaqueTestMemberError>()),
        Some(&val_source)
    );
    match val_err.into_unconsumed() {
        ClaimVerifierUnconsumedInput::VoucherVerification(Some(recovered)) => {
            let actual_digest = recovered.keyed_digest(IntentVoucherKeyedDigestParams {
                digest_key: DIGEST_KEY,
                context: b"member-val-err-verify",
            })?;
            assert_eq!(actual_digest, expected_val_digest);
        }
        ClaimVerifierUnconsumedInput::VoucherVerification(None)
        | ClaimVerifierUnconsumedInput::VoucherRequest(_)
        | ClaimVerifierUnconsumedInput::KeyQuery => {
            return Err("expected VoucherVerification(Some)".into());
        }
    }
    Ok(())
} // call_claim_verifier_preserves_member_error_and_recovers_unconsumed_input

/// Covers: PC-03, PC-04, PC-06@v3, PC-07, XA-11, X33
/// Contract: mock_call_claim_verifier matches ClaimVerifierCallFn and returns a ready default IssuedVoucher output, and ClaimVerifierCallParams builds with plan_params defaults.
/// Arrange: default built ClaimVerifierCallDeps, ClaimVerifierCallParams, and VoucherVerification payload.
/// Act: coerce mock_call_claim_verifier to ClaimVerifierCallFn and poll its returned future.
/// Assert: mock_call_claim_verifier returns Ok(IssuedVoucher) immediately without invoking any port.
#[test]
fn mock_call_claim_verifier_matches_fn_signature_and_returns_default_output()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let fn_ptr: ClaimVerifierCallFn = mock_call_claim_verifier;
    let deps = build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides::default());
    let params = build_claim_verifier_call_params(ClaimVerifierCallParamsOverrides {
        plan_params: Some(build_claim_verifier_plan_params(
            ClaimVerifierPlanParamsConstructorParamsOverrides::default(),
        )),
    });
    let payload = ClaimVerifierPayload {
        context: build_test_context(),
        body: ClaimVerifierPayloadBody::VoucherVerification(
            build_claim_voucher_verification_input(
                ClaimVoucherVerificationInputConstructorParamsOverrides::default(),
            ),
        ),
    };

    // Act
    let outcome = poll_ready(fn_ptr(&deps, params, payload))?;

    // Assert
    let output = outcome?;
    assert_eq!(
        output.operation_kind(),
        ClaimVerifierOperationKind::RequestVoucher
    );
    Ok(())
} // mock_call_claim_verifier_matches_fn_signature_and_returns_default_output
