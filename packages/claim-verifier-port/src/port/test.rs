//! In-folder unit tests verifying `dyn`-compatibility, `Send + Sync` bounds, direct returns, opaque member error downcasting, single-use recovery, lifetime borrowing, and `ClaimVerifierPortParams` builders for [`super`].

use std::collections::{BTreeSet, HashSet};
use std::error::Error;
use std::fmt;
use std::future::{Future, pending, ready};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::declaration::{
    ClaimVerifierIdentifier, ClaimVerifierOperationKind, ClaimVerifierOutputBody,
    ClaimVerifierOutputOverrides, ClaimVerifierPayload, ClaimVerifierPayloadBody,
    ClaimVerifierPayloadOverrides, ClaimVerifierPlanParamsConstructorParamsOverrides,
    ClaimVoucherRequestInputConstructorParamsOverrides,
    ClaimVoucherVerificationInputConstructorParamsOverrides,
    IssuedClaimVoucherOutputConstructorParamsOverrides,
    VerifiedClaimVoucherOutputConstructorParamsOverrides,
    VerifierKeyQueryInputConstructorParamsOverrides,
    VerifierKeyQueryOutputConstructorParamsOverrides, build_claim_verifier_output,
    build_claim_verifier_payload, build_claim_verifier_plan_params,
    build_claim_voucher_request_input, build_claim_voucher_verification_input,
    build_issued_claim_voucher_output, build_verified_claim_voucher_output,
    build_verifier_key_query_input, build_verifier_key_query_output,
};
use crate::error::{
    ClaimVerifierDisposition, ClaimVerifierError, ClaimVerifierMemberErrorConstructorParams,
    ClaimVerifierMemberErrorConstructorParamsOverrides, ClaimVerifierMemberRefusalCategory,
    ClaimVerifierMemberValueRefusalConstructorParams,
    ClaimVerifierMemberValueRefusalConstructorParamsOverrides, ClaimVerifierRecoveryAction,
    ClaimVerifierUnconsumedInput, build_claim_verifier_member_error_constructor_params,
    build_claim_verifier_member_value_refusal_constructor_params,
};

use super::interface::{
    ClaimVerifierCallFuture, ClaimVerifierPortParams, ClaimVerifierPortReturn, IClaimVerifierPort,
};
use super::mock::{ClaimVerifierPortParamsOverrides, build_claim_verifier_port_params};

fn assert_send<T: Send>() {}

fn assert_sync<T: Sync>() {}

fn assert_send_value<T: Send>(_value: &T) {}

fn poll_once(mut fut: ClaimVerifierCallFuture<'_>) -> Poll<ClaimVerifierPortReturn> {
    let mut cx = Context::from_waker(Waker::noop());
    Future::poll(fut.as_mut(), &mut cx)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StubMemberFailure {
    TlsHandshakeRefused,
    VoucherNonceReplayed,
}

impl fmt::Display for StubMemberFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TlsHandshakeRefused => write!(f, "tls_handshake_refused"),
            Self::VoucherNonceReplayed => write!(f, "voucher_nonce_replayed"),
        }
    }
}

impl Error for StubMemberFailure {}

struct EchoOperationPort;

impl IClaimVerifierPort for EchoOperationPort {
    fn invoke<'a>(
        &'a self,
        _params: ClaimVerifierPortParams,
        payload: ClaimVerifierPayload,
    ) -> ClaimVerifierCallFuture<'a> {
        let output = match payload.body {
            ClaimVerifierPayloadBody::VoucherRequest(_) => {
                build_claim_verifier_output(ClaimVerifierOutputOverrides {
                    body: Some(ClaimVerifierOutputBody::IssuedVoucher(
                        build_issued_claim_voucher_output(
                            IssuedClaimVoucherOutputConstructorParamsOverrides::default(),
                        ),
                    )),
                })
            }
            ClaimVerifierPayloadBody::KeyQuery(_) => {
                build_claim_verifier_output(ClaimVerifierOutputOverrides {
                    body: Some(ClaimVerifierOutputBody::QueriedKeys(
                        build_verifier_key_query_output(
                            VerifierKeyQueryOutputConstructorParamsOverrides::default(),
                        ),
                    )),
                })
            }
            ClaimVerifierPayloadBody::VoucherVerification(_) => {
                build_claim_verifier_output(ClaimVerifierOutputOverrides {
                    body: Some(ClaimVerifierOutputBody::VerifiedVoucher(
                        build_verified_claim_voucher_output(
                            VerifiedClaimVoucherOutputConstructorParamsOverrides::default(),
                        ),
                    )),
                })
            }
        };
        Box::pin(ready(Ok(output)))
    }
}

struct MemberErrorPort {
    failure: StubMemberFailure,
}

impl IClaimVerifierPort for MemberErrorPort {
    fn invoke<'a>(
        &'a self,
        params: ClaimVerifierPortParams,
        payload: ClaimVerifierPayload,
    ) -> ClaimVerifierCallFuture<'a> {
        let member_id = params.plan_params.member_id();
        let unconsumed = match payload.body {
            ClaimVerifierPayloadBody::VoucherRequest(req) => {
                ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                    req.into_parts().raw_proof_material,
                ))
            }
            ClaimVerifierPayloadBody::KeyQuery(_) => ClaimVerifierUnconsumedInput::KeyQuery,
            ClaimVerifierPayloadBody::VoucherVerification(verify) => {
                ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                    verify.into_parts().voucher,
                )))
            }
        };
        let err = match self.failure {
            StubMemberFailure::TlsHandshakeRefused => {
                ClaimVerifierError::pre_effect_failure(ClaimVerifierMemberErrorConstructorParams {
                    member_id,
                    unconsumed,
                    source: Box::new(self.failure),
                })
            }
            StubMemberFailure::VoucherNonceReplayed => ClaimVerifierError::value_refusal(
                ClaimVerifierMemberValueRefusalConstructorParams {
                    member_id,
                    unconsumed,
                    category: ClaimVerifierMemberRefusalCategory::VoucherRefused,
                    source: Box::new(self.failure),
                },
            ),
        };
        Box::pin(ready(Err(err)))
    }
}

struct BorrowedPendingPort {
    expected_member: ClaimVerifierIdentifier,
}

impl IClaimVerifierPort for BorrowedPendingPort {
    fn invoke<'a>(
        &'a self,
        params: ClaimVerifierPortParams,
        _payload: ClaimVerifierPayload,
    ) -> ClaimVerifierCallFuture<'a> {
        Box::pin(async move {
            let _borrowed_member = &self.expected_member;
            let _plan_member = params.plan_params.member_id();
            pending::<ClaimVerifierPortReturn>().await
        })
    }
}

/// Covers: PC-03, PC-04, PC-06@v2, PC-07@v2, XA-11, X33
/// Contract: IClaimVerifierPort is dyn-compatible across &, Box, and Arc trait objects, satisfies Send + Sync bounds alongside ClaimVerifierPortParams and ClaimVerifierPortReturn, and dispatches all three operations directly to ClaimVerifierOutput.
/// Arrange: EchoOperationPort behind &dyn, Box<dyn>, and Arc<dyn IClaimVerifierPort> plus VoucherRequest, KeyQuery, and VoucherVerification payloads.
/// Act: check static Send/Sync bounds and invoke each trait-object form for one operation kind, asserting the returned future is Send and polling it once.
/// Assert: every trait-object invocation resolves Poll::Ready(Ok(output)) with matching ClaimVerifierOperationKind (RequestVoucher, QueryKeys, VerifyVoucher).
#[test]
fn port_types_satisfy_send_sync_and_dyn_compatibility_across_trait_objects() {
    // Arrange
    let concrete = EchoOperationPort;
    let ref_port: &dyn IClaimVerifierPort = &concrete;
    let boxed_port: Box<dyn IClaimVerifierPort> = Box::new(EchoOperationPort);
    let arc_port: Arc<dyn IClaimVerifierPort> = Arc::new(EchoOperationPort);

    let req_params = build_claim_verifier_port_params(ClaimVerifierPortParamsOverrides::default());
    let req_payload = build_claim_verifier_payload(ClaimVerifierPayloadOverrides {
        context: None,
        body: Some(ClaimVerifierPayloadBody::VoucherRequest(
            build_claim_voucher_request_input(
                ClaimVoucherRequestInputConstructorParamsOverrides::default(),
            ),
        )),
    });

    let query_params = build_claim_verifier_port_params(ClaimVerifierPortParamsOverrides {
        plan_params: Some(build_claim_verifier_plan_params(
            ClaimVerifierPlanParamsConstructorParamsOverrides {
                operation_kind: Some(ClaimVerifierOperationKind::QueryKeys),
                ..Default::default()
            },
        )),
    });
    let query_payload = build_claim_verifier_payload(ClaimVerifierPayloadOverrides {
        context: None,
        body: Some(ClaimVerifierPayloadBody::KeyQuery(
            build_verifier_key_query_input(
                VerifierKeyQueryInputConstructorParamsOverrides::default(),
            ),
        )),
    });

    let verify_params = build_claim_verifier_port_params(ClaimVerifierPortParamsOverrides {
        plan_params: Some(build_claim_verifier_plan_params(
            ClaimVerifierPlanParamsConstructorParamsOverrides {
                operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
                ..Default::default()
            },
        )),
    });
    let verify_payload = build_claim_verifier_payload(ClaimVerifierPayloadOverrides {
        context: None,
        body: Some(ClaimVerifierPayloadBody::VoucherVerification(
            build_claim_voucher_verification_input(
                ClaimVoucherVerificationInputConstructorParamsOverrides::default(),
            ),
        )),
    });

    // Act
    assert_send::<ClaimVerifierPortParams>();
    assert_sync::<ClaimVerifierPortParams>();
    assert_send::<ClaimVerifierPortReturn>();
    assert_sync::<ClaimVerifierPortReturn>();
    assert_send::<Box<dyn IClaimVerifierPort>>();
    assert_sync::<Box<dyn IClaimVerifierPort>>();
    assert_send::<Arc<dyn IClaimVerifierPort>>();
    assert_sync::<Arc<dyn IClaimVerifierPort>>();
    assert_send::<&dyn IClaimVerifierPort>();
    assert_sync::<&dyn IClaimVerifierPort>();

    let req_fut = ref_port.invoke(req_params, req_payload);
    assert_send_value(&req_fut);
    let req_outcome = poll_once(req_fut);

    let query_fut = boxed_port.invoke(query_params, query_payload);
    assert_send_value(&query_fut);
    let query_outcome = poll_once(query_fut);

    let verify_fut = arc_port.invoke(verify_params, verify_payload);
    assert_send_value(&verify_fut);
    let verify_outcome = poll_once(verify_fut);

    // Assert
    assert!(matches!(
        req_outcome,
        Poll::Ready(Ok(output)) if output.operation_kind() == ClaimVerifierOperationKind::RequestVoucher
    ));
    assert!(matches!(
        query_outcome,
        Poll::Ready(Ok(output)) if output.operation_kind() == ClaimVerifierOperationKind::QueryKeys
    ));
    assert!(matches!(
        verify_outcome,
        Poll::Ready(Ok(output)) if output.operation_kind() == ClaimVerifierOperationKind::VerifyVoucher
    ));
} // port_types_satisfy_send_sync_and_dyn_compatibility_across_trait_objects

/// Covers: PC-03, PC-07@v2, XA-11
/// Contract: build_claim_verifier_port_params delegates omitted plan_params to build_claim_verifier_plan_params(Default::default()), applies explicit overrides verbatim, and preserves Clone, Debug, PartialEq, Eq, Ord, and Hash.
/// Arrange: default ClaimVerifierPortParamsOverrides and an explicit override replacing operation_kind, caip2_chain_id, and required_tls_profile_form.
/// Act: construct default and overridden ClaimVerifierPortParams, clone, format via Debug, and insert both into BTreeSet and HashSet.
/// Assert: default params equal build_claim_verifier_plan_params(Default::default()), clone equals original, overridden params match the explicit plan_params, Debug contains ClaimVerifierPortParams, and BTreeSet/HashSet reflect deterministic ordering and distinctness.
#[test]
fn port_params_builder_delegates_defaults_and_applies_overrides() {
    // Arrange
    let expected_default_plan = build_claim_verifier_plan_params(Default::default());
    let custom_plan =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
            caip2_chain_id: Some(build_caip2_chain_id(
                Caip2ChainIdConstructorParamsOverrides {
                    namespace: Some(Caip2ChainNamespace::ChainPq),
                    chain_id: Some(7_001),
                },
            )),
            required_tls_profile_form: Some(
                TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            ),
            ..Default::default()
        });

    // Act
    let built_default =
        build_claim_verifier_port_params(ClaimVerifierPortParamsOverrides::default());
    let built_override = build_claim_verifier_port_params(ClaimVerifierPortParamsOverrides {
        plan_params: Some(custom_plan.clone()),
    });
    let cloned_default = built_default.clone();
    let ordered: BTreeSet<ClaimVerifierPortParams> =
        BTreeSet::from([built_override.clone(), built_default.clone()]);
    let hashed: HashSet<ClaimVerifierPortParams> = HashSet::from([
        built_default.clone(),
        cloned_default.clone(),
        built_override.clone(),
    ]);
    let debug_text = format!("{built_default:?}");

    // Assert
    assert_eq!(built_default.plan_params, expected_default_plan);
    assert_eq!(built_default, cloned_default);
    assert_eq!(built_override.plan_params, custom_plan);
    assert_ne!(built_default, built_override);
    assert_eq!(
        ordered.into_iter().collect::<Vec<_>>(),
        vec![built_default, built_override]
    );
    assert_eq!(hashed.len(), 2);
    assert!(debug_text.contains("ClaimVerifierPortParams"));
} // port_params_builder_delegates_defaults_and_applies_overrides

/// Covers: PC-03, PC-04, PC-06@v2, PC-07@v2, XA-11, X33
/// Contract: IClaimVerifierPort::invoke surfaces ClaimVerifierError directly on PreEffectFailure and ValueRefusal with whole-error equality, member_refusal_category projection, unchanged downcastable member error sources, and by-value single-use recovery.
/// Arrange: Arc<dyn IClaimVerifierPort> instances returning PreEffectFailure(TlsHandshakeRefused) on RequestVoucher and ValueRefusal(VoucherRefused, VoucherNonceReplayed) on VerifyVoucher alongside matching expected ClaimVerifierError values.
/// Act: invoke both trait objects, poll once, downcast member_source() and Error::source(), compare whole ClaimVerifierError values, and consume both via into_unconsumed().
/// Assert: both errors equal their expected ClaimVerifierError, carry expected disposition, member_refusal_category, and recovery action, downcast both source accessors to the exact StubMemberFailure variant, and return the intact SingleUseWrapper and ClaimVoucherProduct by move.
#[test]
fn port_invoke_surfaces_member_errors_with_opaque_source_and_single_use_recovery() {
    // Arrange
    let tls_port: Arc<dyn IClaimVerifierPort> = Arc::new(MemberErrorPort {
        failure: StubMemberFailure::TlsHandshakeRefused,
    });
    let replay_port: Arc<dyn IClaimVerifierPort> = Arc::new(MemberErrorPort {
        failure: StubMemberFailure::VoucherNonceReplayed,
    });

    let req_params = build_claim_verifier_port_params(ClaimVerifierPortParamsOverrides::default());
    let req_input = build_claim_voucher_request_input(
        ClaimVoucherRequestInputConstructorParamsOverrides::default(),
    );
    let req_payload = build_claim_verifier_payload(ClaimVerifierPayloadOverrides {
        context: None,
        body: Some(ClaimVerifierPayloadBody::VoucherRequest(req_input)),
    });
    let expected_tls_err = ClaimVerifierError::pre_effect_failure(
        build_claim_verifier_member_error_constructor_params(
            Box::new(StubMemberFailure::TlsHandshakeRefused),
            ClaimVerifierMemberErrorConstructorParamsOverrides {
                unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                    build_claim_voucher_request_input(
                        ClaimVoucherRequestInputConstructorParamsOverrides::default(),
                    )
                    .into_parts()
                    .raw_proof_material,
                ))),
                ..Default::default()
            },
        ),
    );
    let expected_proof = build_claim_voucher_request_input(
        ClaimVoucherRequestInputConstructorParamsOverrides::default(),
    )
    .into_parts()
    .raw_proof_material;

    let verify_params = build_claim_verifier_port_params(ClaimVerifierPortParamsOverrides {
        plan_params: Some(build_claim_verifier_plan_params(
            ClaimVerifierPlanParamsConstructorParamsOverrides {
                operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
                ..Default::default()
            },
        )),
    });
    let verify_input = build_claim_voucher_verification_input(
        ClaimVoucherVerificationInputConstructorParamsOverrides::default(),
    );
    let verify_payload = build_claim_verifier_payload(ClaimVerifierPayloadOverrides {
        context: None,
        body: Some(ClaimVerifierPayloadBody::VoucherVerification(verify_input)),
    });
    let expected_replay_err = ClaimVerifierError::value_refusal(
        build_claim_verifier_member_value_refusal_constructor_params(
            Box::new(StubMemberFailure::VoucherNonceReplayed),
            ClaimVerifierMemberValueRefusalConstructorParamsOverrides {
                unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherVerification(Some(
                    Box::new(
                        build_claim_voucher_verification_input(
                            ClaimVoucherVerificationInputConstructorParamsOverrides::default(),
                        )
                        .into_parts()
                        .voucher,
                    ),
                ))),
                category: Some(ClaimVerifierMemberRefusalCategory::VoucherRefused),
                ..Default::default()
            },
        ),
    );
    let expected_voucher = build_claim_voucher_verification_input(
        ClaimVoucherVerificationInputConstructorParamsOverrides::default(),
    )
    .into_parts()
    .voucher;

    // Act
    let tls_outcome = poll_once(tls_port.invoke(req_params, req_payload));
    let replay_outcome = poll_once(replay_port.invoke(verify_params, verify_payload));

    // Assert
    match tls_outcome {
        Poll::Ready(Err(err)) => {
            assert_eq!(err, expected_tls_err);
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
                    .and_then(|src| src.downcast_ref::<StubMemberFailure>()),
                Some(&StubMemberFailure::TlsHandshakeRefused)
            );
            assert_eq!(
                err.source()
                    .and_then(|src| src.downcast_ref::<StubMemberFailure>()),
                Some(&StubMemberFailure::TlsHandshakeRefused)
            );
            match err.into_unconsumed() {
                ClaimVerifierUnconsumedInput::VoucherRequest(Some(recovered)) => {
                    assert_eq!(recovered, expected_proof);
                }
                ClaimVerifierUnconsumedInput::VoucherRequest(None) => {
                    assert_eq!("voucher_request_none", "voucher_request_some");
                }
                ClaimVerifierUnconsumedInput::KeyQuery => {
                    assert_eq!("key_query", "voucher_request_some");
                }
                ClaimVerifierUnconsumedInput::VoucherVerification(_) => {
                    assert_eq!("voucher_verification", "voucher_request_some");
                }
            }
        }
        Poll::Ready(Ok(_)) => assert_eq!("ready_ok", "ready_err"),
        Poll::Pending => assert_eq!("pending", "ready_err"),
    }

    match replay_outcome {
        Poll::Ready(Err(err)) => {
            assert_eq!(err, expected_replay_err);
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
                    .and_then(|src| src.downcast_ref::<StubMemberFailure>()),
                Some(&StubMemberFailure::VoucherNonceReplayed)
            );
            assert_eq!(
                err.source()
                    .and_then(|src| src.downcast_ref::<StubMemberFailure>()),
                Some(&StubMemberFailure::VoucherNonceReplayed)
            );
            match err.into_unconsumed() {
                ClaimVerifierUnconsumedInput::VoucherVerification(Some(recovered)) => {
                    assert_eq!(*recovered, expected_voucher);
                }
                ClaimVerifierUnconsumedInput::VoucherVerification(None) => {
                    assert_eq!("voucher_verification_none", "voucher_verification_some");
                }
                ClaimVerifierUnconsumedInput::VoucherRequest(_) => {
                    assert_eq!("voucher_request", "voucher_verification_some");
                }
                ClaimVerifierUnconsumedInput::KeyQuery => {
                    assert_eq!("key_query", "voucher_verification_some");
                }
            }
        }
        Poll::Ready(Ok(_)) => assert_eq!("ready_ok", "ready_err"),
        Poll::Pending => assert_eq!("pending", "ready_err"),
    }
} // port_invoke_surfaces_member_errors_with_opaque_source_and_single_use_recovery

/// Covers: PC-06@v2, XA-11
/// Contract: ClaimVerifierCallFuture<'a> ties its lifetime to &'a self, remains Send while borrowing self, returns Poll::Pending while in flight, and releases its borrow cleanly when dropped before completion.
/// Arrange: a stack-owned BorrowedPendingPort coerced to &dyn IClaimVerifierPort with valid ClaimVerifierPortParams and KeyQuery payload.
/// Act: invoke through &dyn IClaimVerifierPort, verify Send, poll once without consuming the future, and drop the pending future before reusing the port.
/// Assert: the poll yields Poll::Pending and the stack-owned port remains usable after dropping the canceled future.
#[test]
fn port_future_borrows_self_across_lifetime_and_cancels_cleanly_on_drop() {
    // Arrange
    let owned_port = BorrowedPendingPort {
        expected_member: ClaimVerifierIdentifier::Attestor,
    };
    let dyn_port: &dyn IClaimVerifierPort = &owned_port;
    let params = build_claim_verifier_port_params(ClaimVerifierPortParamsOverrides {
        plan_params: Some(build_claim_verifier_plan_params(
            ClaimVerifierPlanParamsConstructorParamsOverrides {
                operation_kind: Some(ClaimVerifierOperationKind::QueryKeys),
                ..Default::default()
            },
        )),
    });
    let payload = build_claim_verifier_payload(ClaimVerifierPayloadOverrides {
        context: None,
        body: Some(ClaimVerifierPayloadBody::KeyQuery(
            build_verifier_key_query_input(
                VerifierKeyQueryInputConstructorParamsOverrides::default(),
            ),
        )),
    });

    // Act
    let mut fut = dyn_port.invoke(params, payload);
    assert_send_value(&fut);
    let mut cx = Context::from_waker(Waker::noop());
    let poll_result = Future::poll(fut.as_mut(), &mut cx);
    drop(fut);
    let member_after_drop = owned_port.expected_member;

    // Assert
    assert!(matches!(poll_result, Poll::Pending));
    assert_eq!(member_after_drop, ClaimVerifierIdentifier::Attestor);
} // port_future_borrows_self_across_lifetime_and_cancels_cleanly_on_drop
