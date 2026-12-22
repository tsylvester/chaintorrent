//! Unit tests covering `ClaimVerifierCallDeps::fmt`, `call_claim_verifier` dispatch/refusal/error/telemetry/cancel-safety, and production mocks in [`super`].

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
    DropTrackingPendingPort, OpaqueTestMemberError, ScriptedPort, capture_telemetry,
    extract_unconsumed, poll_ready,
};

const DIGEST_KEY: &[u8] = b"claim-verifier-call-unit-test-key";
const DIGEST_CUSTOMIZATION: &[u8] = b"claim-verifier-call-unit-test.v1";

fn assert_send_sync<T: Send + Sync>() {}
fn assert_send_future<T: Send>(_future: &T) {}

/// Covers: PC-06, BRANCH-CALL-DEPS-DEBUG-KEYS-ONLY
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

/// Covers: PC-03, PC-06, X33, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// Contract: when deps.members omits params.plan_params.member_id(), call_claim_verifier refuses without invoking any port, recovers every single-use input intact across VoucherRequest, KeyQuery, and VoucherVerification, and emits secret-free telemetry.
/// Arrange: an empty ClaimVerifierCallDeps and three payloads (VoucherRequest carrying a sentinel secret, KeyQuery, and VoucherVerification carrying a BaseDualSigned voucher).
/// Act: invoke call_claim_verifier inside capture_telemetry for each payload and inspect the returned error, recovered input KMAC256 digest, and recorded tracing span/event fields.
/// Assert: every call equals the whole expected ClaimVerifierError (ValueRefusal, UnselectedIdentifier, SelectConfiguredMember, None source), recovers the exact pre-call single-use wrapper digest on VoucherRequest and VoucherVerification and KeyQuery on KeyQuery, and emits span/event metadata omitting the sentinel bytes.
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
    let req_capture = capture_telemetry(|| {
        let fut = call_claim_verifier(&deps, req_params, req_payload);
        assert_send_future(&fut);
        poll_ready(fut)
    });
    let query_result = poll_ready(call_claim_verifier(&deps, query_params, query_payload))?;
    let verify_result = poll_ready(call_claim_verifier(&deps, verify_params, verify_payload))?;

    // Assert
    let Err(req_err) = req_capture.value? else {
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
    let span = req_capture
        .telemetry
        .spans
        .first()
        .ok_or("call span recorded")?;
    assert_eq!(
        span.fields.get("member").map(String::as_str),
        Some("attestor")
    );
    assert_eq!(
        span.fields.get("operation").map(String::as_str),
        Some("request_voucher")
    );
    let event = req_capture
        .telemetry
        .events
        .first()
        .ok_or("error event recorded")?;
    assert_eq!(
        event.fields.get("disposition").map(String::as_str),
        Some("value_refusal")
    );
    assert_eq!(
        event.fields.get("refusal_detail").map(String::as_str),
        Some("unselected_identifier")
    );
    assert_eq!(
        event.fields.get("recovery_action").map(String::as_str),
        Some("select_configured_member")
    );
    assert!(event.fields.contains_key("duration_micros"));
    let rendered_telemetry = format!("{:?}", req_capture.telemetry);
    assert!(!rendered_telemetry.contains("SECRET_PROOF_SENTINEL_DO_NOT_LOG"));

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

/// Covers: PC-03, PC-04, PC-06, PC-07, XA-11, X33, BRANCH-CALL-MEMBER-DISPATCH-SUCCESS
/// Contract: call_claim_verifier forwards ClaimVerifierPortParams and payload unchanged to the registered IClaimVerifierPort, returns ClaimVerifierOutput directly, emits a secret-free success telemetry event, and is cancel-safe when dropped while pending.
/// Arrange: a ConformingTestPort registered under Attestor with a RequestVoucher carrying a sentinel secret, and a DropTrackingPendingPort registered under Attestor for cancel-safety verification.
/// Act: dispatch a RequestVoucher call through call_claim_verifier inside capture_telemetry, and drop a pending call future without polling to completion.
/// Assert: the conforming call returns Ok(IssuedVoucher) with exposes_raw_proof_material == false, telemetry records member/operation/output_form/duration_micros with zero secret bytes, and dropping the pending future drops the inner port future immediately.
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
    let capture = capture_telemetry(|| poll_ready(call_claim_verifier(&deps, params, payload)));
    let mut pending_fut = call_claim_verifier(&pending_deps, pending_params, pending_payload);
    let mut cx = Context::from_waker(Waker::noop());
    let poll_state = Future::poll(pending_fut.as_mut(), &mut cx);
    drop(pending_fut);

    // Assert
    let output = capture.value??;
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
    let event = capture
        .telemetry
        .events
        .first()
        .ok_or("success event recorded")?;
    assert_eq!(
        event.fields.get("member").map(String::as_str),
        Some("attestor")
    );
    assert_eq!(
        event.fields.get("operation").map(String::as_str),
        Some("request_voucher")
    );
    assert!(event.fields.contains_key("output_form"));
    assert!(event.fields.contains_key("duration_micros"));
    let rendered_telemetry = format!("{:?}", capture.telemetry);
    assert!(!rendered_telemetry.contains("SECRET_PROOF_SENTINEL_DO_NOT_LOG"));
    assert!(matches!(poll_state, Poll::Pending));
    assert!(dropped_flag.load(Ordering::SeqCst));
    Ok(())
} // call_claim_verifier_dispatches_success_and_is_cancel_safe

/// Covers: PC-06, PC-07, XA-11, X33, BRANCH-CALL-MEMBER-DISPATCH-ERROR
/// Contract: when a registered member returns Err(err), call_claim_verifier preserves err unchanged (disposition, opaque member source downcast, recovery action, and moved unconsumed input) and never logs opaque member error text in telemetry.
/// Arrange: a ScriptedPort returning PreEffectFailure with an OpaqueTestMemberError holding a sentinel private_detail string and returning the unconsumed ClaimVoucherProduct by move.
/// Act: invoke call_claim_verifier inside capture_telemetry, downcast member_source() and Error::source(), and inspect captured telemetry and into_unconsumed().
/// Assert: outer error equals the expected PreEffectFailure ClaimVerifierError, disposition is PreEffectFailure, recovery_action is RestoreVerifierAndResubmit, member_source and Error::source downcast to OpaqueTestMemberError, voucher recovers intact by KMAC256 digest, and telemetry omits the opaque error's private_detail text.
#[test]
fn call_claim_verifier_preserves_member_error_and_hides_opaque_text_in_telemetry()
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

    // Act
    let capture =
        capture_telemetry(|| poll_ready(call_claim_verifier(&deps, params, verify_payload)));

    // Assert
    let Err(err) = capture.value? else {
        return Err("scripted member must fail".into());
    };
    assert_eq!(err, expected_outer_err);
    assert_eq!(
        err.disposition(),
        ClaimVerifierDisposition::PreEffectFailure
    );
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
    let event = capture
        .telemetry
        .events
        .first()
        .ok_or("error event recorded")?;
    assert_eq!(
        event.fields.get("disposition").map(String::as_str),
        Some("pre_effect_failure")
    );
    assert_eq!(
        event.fields.get("recovery_action").map(String::as_str),
        Some("restore_verifier_and_resubmit")
    );
    assert_eq!(
        event.fields.get("refusal_detail").map(String::as_str),
        Some("opaque_member_source")
    );
    assert!(event.fields.contains_key("duration_micros"));
    let rendered_telemetry = format!("{:?}", capture.telemetry);
    assert!(!rendered_telemetry.contains(private_sentinel));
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
    Ok(())
} // call_claim_verifier_preserves_member_error_and_hides_opaque_text_in_telemetry

/// Covers: PC-03, PC-04, PC-06, PC-07, XA-11, X33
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
