//! Unit tests and shared [`TestSeedHostPort`] harness for [`super`] covering Option C1 verified-streaming Merkle custody challenges (`SW-04`).

#![allow(clippy::expect_used)]

use std::task::{Context, Poll, Waker};

use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, DecodeMerkleCustodyChallengeParams,
    MerkleCodecKind, MerkleCustodyChallengeAuditPacketViewOverrides, MerkleCustodyChallengeForm,
    MerkleCustodyChallengeProductConstructorParamsOverrides,
    MerkleCustodyChallengeRequestViewOverrides, MerkleCustodyChallengeView, MerkleRoot,
    MerkleRootConstructorParamsOverrides, build_merkle_custody_challenge_audit_packet_view,
    build_merkle_custody_challenge_product, build_merkle_custody_challenge_request_view,
    build_merkle_root,
};

use crate::declaration::{
    SeedHostChallengeCustodyRequestOverrides, SeedHostCustodyAuditStatus, SeedHostCustodyState,
    SeedHostHoldingRecord, SeedHostHoldingRecordOverrides, SeedHostIdentifier, SeedHostInput,
    SeedHostInputOverrides, SeedHostInvocationEnvelope, SeedHostOperationKind,
    SeedHostOperationPayload, SeedHostOutputOverrides, SeedHostOutputPayload,
    SeedHostPlanParamsOverrides, SeedHostSingleUseTicket,
    build_seed_host_challenge_custody_request, build_seed_host_holding_record,
    build_seed_host_input, build_seed_host_output, build_seed_host_plan_params,
};
use crate::error::{
    SeedHostAnyDispositionRefusal, SeedHostCustodyChallengeFailureDetailOverrides,
    SeedHostDispositionCustody, SeedHostError, SeedHostErrorParams, SeedHostInfallibleCause,
    SeedHostPreEffectDisposition, SeedHostRecoverableValueRefusal,
    build_seed_host_custody_challenge_failure_detail,
};

use super::test_archive_snapshot::evaluate_archive_inspection;
use super::test_custody_lifecycle::{CustodyLifecycleDirective, evaluate_custody_lifecycle};
use super::{
    ISeedHostPort, SeedHostPortFuture, SeedHostPortParams, SeedHostPortParamsOverrides,
    SeedHostPortPayload, SeedHostPortPayloadOverrides, SeedHostPortReturn,
    build_seed_host_port_params, build_seed_host_port_payload,
};

#[derive(Clone, Debug)]
pub(super) enum TestPortDirective {
    Lifecycle(CustodyLifecycleDirective),
    VerifyCustodyChallenge {
        verified_holding: SeedHostHoldingRecord,
    },
    RefuseCustodyChallenge {
        target_root: MerkleRoot,
    },
    InspectArchiveHoldings {
        raw_holdings: Vec<SeedHostHoldingRecord>,
    },
}

pub(super) struct TestSeedHostPortParams {
    pub(super) member_id: SeedHostIdentifier,
    pub(super) directive: TestPortDirective,
}

pub(super) struct TestSeedHostPort {
    member_id: SeedHostIdentifier,
    directive: TestPortDirective,
}

impl TestSeedHostPort {
    pub(super) fn new(params: TestSeedHostPortParams) -> Self {
        Self {
            member_id: params.member_id,
            directive: params.directive,
        }
    }
}

pub(super) fn refuse_invalid_invocation(
    member_id: SeedHostIdentifier,
    params: SeedHostPortParams,
    unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket>,
) -> SeedHostError {
    SeedHostError::new(SeedHostErrorParams {
        operation: Some(params.plan_params.operation()),
        cause: SeedHostInfallibleCause::RecoverableValueRefusal {
            member_id: Some(member_id),
            refusal: SeedHostRecoverableValueRefusal::AuthorityScopeDenied {
                operation: params.plan_params.operation(),
                object_role: params.plan_params.object_role(),
                holding_kind: params.plan_params.holding_kind(),
                scheme_id: params.plan_params.commitment_scheme_id(),
            },
            unconsumed_single_use_ticket,
        },
    })
}

pub(super) fn require_fresh_operation(
    member_id: SeedHostIdentifier,
    params: SeedHostPortParams,
    payload: SeedHostPortPayload,
    expected_operation: SeedHostOperationKind,
) -> Result<SeedHostInput, SeedHostError> {
    match payload.envelope {
        SeedHostInvocationEnvelope::Fresh(input)
            if params.plan_params.operation() == expected_operation
                && input.operation_kind() == expected_operation =>
        {
            Ok(input)
        }
        SeedHostInvocationEnvelope::Fresh(input) => Err(refuse_invalid_invocation(
            member_id,
            params,
            input.into_single_use_ticket(),
        )),
        SeedHostInvocationEnvelope::ResumeByKey => {
            Err(refuse_invalid_invocation(member_id, params, None))
        }
    }
}

fn evaluate_challenge_verification(
    member_id: SeedHostIdentifier,
    params: SeedHostPortParams,
    payload: SeedHostPortPayload,
    verified_holding: &SeedHostHoldingRecord,
) -> SeedHostPortReturn {
    let input = require_fresh_operation(
        member_id,
        params,
        payload,
        SeedHostOperationKind::ChallengeCustody,
    )?;
    let expected_request_form = MerkleCustodyChallengeForm::Request {
        scheme_id: params.plan_params.commitment_scheme_id(),
        codec_kind: params.plan_params.merkle_codec_kind(),
    };
    let decoded_request = match input.payload() {
        SeedHostOperationPayload::ChallengeCustody(req)
            if req.challenge_request().form() == expected_request_form
                && req.object_role() == verified_holding.object_role()
                && req.target_root() == verified_holding.object_root() =>
        {
            req.challenge_request()
                .decode_receipt(DecodeMerkleCustodyChallengeParams {
                    accepted_form: expected_request_form,
                    expected_request: None,
                })
                .expect("Request-form challenge product in test port decodes cleanly")
        }
        SeedHostOperationPayload::ChallengeCustody(_)
        | SeedHostOperationPayload::PinCustody(_)
        | SeedHostOperationPayload::Settlement(_)
        | SeedHostOperationPayload::UpdateHoldingPolicy(_)
        | SeedHostOperationPayload::EvictVoluntary(_)
        | SeedHostOperationPayload::InspectArchive(_) => {
            return Err(refuse_invalid_invocation(
                member_id,
                params,
                input.into_single_use_ticket(),
            ));
        }
    };
    let audit_view = match decoded_request.view {
        MerkleCustodyChallengeView::Request(req_view) => {
            build_merkle_custody_challenge_audit_packet_view(
                MerkleCustodyChallengeAuditPacketViewOverrides {
                    scheme_id: Some(req_view.scheme_id),
                    challenge_nonce: Some(req_view.challenge_nonce),
                    target_root: Some(req_view.target_root),
                    total_byte_length: Some(req_view.total_byte_length),
                    challenged_leaf_index: Some(req_view.challenged_leaf_index),
                    ..Default::default()
                },
            )
        }
        MerkleCustodyChallengeView::AuditPacket(pkt_view) => pkt_view,
    };
    let audit_packet = build_merkle_custody_challenge_product(
        MerkleCustodyChallengeProductConstructorParamsOverrides {
            form: Some(MerkleCustodyChallengeForm::AuditPacket {
                scheme_id: params.plan_params.commitment_scheme_id(),
                codec_kind: params.plan_params.merkle_codec_kind(),
            }),
            view: Some(MerkleCustodyChallengeView::AuditPacket(audit_view)),
        },
    );
    Ok(build_seed_host_output(SeedHostOutputOverrides {
        payload: Some(SeedHostOutputPayload::CustodyChallengeVerified {
            holding: verified_holding.clone(),
            audit_packet,
        }),
        ..Default::default()
    }))
}

fn evaluate_directive(
    directive: &TestPortDirective,
    member_id: SeedHostIdentifier,
    params: SeedHostPortParams,
    payload: SeedHostPortPayload,
) -> SeedHostPortReturn {
    match directive {
        TestPortDirective::Lifecycle(lifecycle) => {
            evaluate_custody_lifecycle(lifecycle, member_id, params, payload)
        }
        TestPortDirective::VerifyCustodyChallenge { verified_holding } => {
            evaluate_challenge_verification(member_id, params, payload, verified_holding)
        }
        TestPortDirective::RefuseCustodyChallenge { target_root } => {
            let unconsumed_ticket = payload.envelope.into_single_use_ticket();
            let detail = build_seed_host_custody_challenge_failure_detail(
                SeedHostCustodyChallengeFailureDetailOverrides {
                    target_root: Some(*target_root),
                    challenge_form: Some(Some(MerkleCustodyChallengeForm::Request {
                        scheme_id: target_root.scheme_id(),
                        codec_kind: params.plan_params.merkle_codec_kind(),
                    })),
                    ..Default::default()
                },
            );
            Err(SeedHostError::new(SeedHostErrorParams {
                operation: Some(params.plan_params.operation()),
                cause: SeedHostInfallibleCause::AnyDispositionRefusal {
                    member_id: Some(member_id),
                    refusal: SeedHostAnyDispositionRefusal::CustodyChallengeFailed(Box::new(
                        detail,
                    )),
                    custody: SeedHostDispositionCustody::PreEffect {
                        disposition: SeedHostPreEffectDisposition::ValueRefusal,
                        unconsumed_single_use_ticket: unconsumed_ticket,
                    },
                },
            }))
        }
        TestPortDirective::InspectArchiveHoldings { raw_holdings } => {
            evaluate_archive_inspection(member_id, params, payload, raw_holdings)
        }
    }
}

impl ISeedHostPort for TestSeedHostPort {
    fn invoke<'a>(
        &'a self,
        params: SeedHostPortParams,
        payload: SeedHostPortPayload,
    ) -> SeedHostPortFuture<'a> {
        Box::pin(
            async move { evaluate_directive(&self.directive, self.member_id, params, payload) },
        )
    }
}

pub(super) fn poll_ready(mut future: SeedHostPortFuture<'_>) -> SeedHostPortReturn {
    let mut cx = Context::from_waker(Waker::noop());
    let ready = match future.as_mut().poll(&mut cx) {
        Poll::Ready(result) => Some(result),
        Poll::Pending => None,
    };
    ready.expect("immediate test SeedHostPortFuture resolves on first poll")
}

/// Covers: SW-04
/// Contract: invoking ChallengeCustody through dyn ISeedHostPort over a Fresh Request MerkleCustodyChallengeProduct evaluates the request and returns CustodyChallengeVerified pairing the derived AuditPacket product with the DelegatedChallenge holding record.
/// Arrange: a ChallengeCustody SeedHostPortParams under CtMerkle512_4kV1 FieldFrame, a Fresh ChallengeCustody SeedHostPortPayload carrying non-default 0xC7 challenge_nonce bytes and leaf index 2, a DelegatedChallenge VerifiedSeeding holding record, and a dyn ISeedHostPort configured to evaluate ChallengeCustody requests.
/// Act: invoke port.invoke(params, payload) and poll the returned SeedHostPortFuture to completion.
/// Assert: the resolved outcome reports ChallengeCustody operation_kind, carries AuditPacket(CtMerkle512_4kV1, FieldFrame) form over the 0xC7 nonce and leaf index 2, and equals Ok(expected_output).
#[test]
fn dyn_seed_host_port_verifies_merkle_custody_challenge_audit_packet() {
    // Arrange
    let challenge_plan_params = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        operation: Some(SeedHostOperationKind::ChallengeCustody),
        ..Default::default()
    });
    let params = build_seed_host_port_params(SeedHostPortParamsOverrides {
        plan_params: Some(challenge_plan_params),
    });
    let custom_nonce = [0xC7_u8; CUSTODY_CHALLENGE_NONCE_BYTES];
    let request_product = build_merkle_custody_challenge_product(
        MerkleCustodyChallengeProductConstructorParamsOverrides {
            form: Some(MerkleCustodyChallengeForm::Request {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            view: Some(MerkleCustodyChallengeView::Request(
                build_merkle_custody_challenge_request_view(
                    MerkleCustodyChallengeRequestViewOverrides {
                        challenge_nonce: Some(custom_nonce),
                        challenged_leaf_index: Some(2_u64),
                        ..Default::default()
                    },
                ),
            )),
        },
    );
    let challenge_request =
        build_seed_host_challenge_custody_request(SeedHostChallengeCustodyRequestOverrides {
            challenge_request: Some(request_product),
            ..Default::default()
        });
    let challenge_input = build_seed_host_input(SeedHostInputOverrides {
        payload: Some(SeedHostOperationPayload::ChallengeCustody(
            challenge_request,
        )),
    });
    let payload = build_seed_host_port_payload(SeedHostPortPayloadOverrides {
        envelope: Some(SeedHostInvocationEnvelope::Fresh(challenge_input)),
        ..Default::default()
    });
    let verified_holding = build_seed_host_holding_record(SeedHostHoldingRecordOverrides {
        custody_state: Some(SeedHostCustodyState::VerifiedSeeding),
        audit_status: Some(Some(SeedHostCustodyAuditStatus::DelegatedChallenge)),
        ..Default::default()
    });
    let adapter = TestSeedHostPort::new(TestSeedHostPortParams {
        member_id: SeedHostIdentifier::Rqbit,
        directive: TestPortDirective::VerifyCustodyChallenge {
            verified_holding: verified_holding.clone(),
        },
    });
    let port: &dyn ISeedHostPort = &adapter;
    let audit_packet_form = MerkleCustodyChallengeForm::AuditPacket {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let expected_audit_packet = build_merkle_custody_challenge_product(
        MerkleCustodyChallengeProductConstructorParamsOverrides {
            form: Some(audit_packet_form),
            view: Some(MerkleCustodyChallengeView::AuditPacket(
                build_merkle_custody_challenge_audit_packet_view(
                    MerkleCustodyChallengeAuditPacketViewOverrides {
                        challenge_nonce: Some(custom_nonce),
                        challenged_leaf_index: Some(2_u64),
                        ..Default::default()
                    },
                ),
            )),
        },
    );
    let expected_output = build_seed_host_output(SeedHostOutputOverrides {
        payload: Some(SeedHostOutputPayload::CustodyChallengeVerified {
            holding: verified_holding,
            audit_packet: expected_audit_packet,
        }),
        ..Default::default()
    });

    // Act
    let outcome = poll_ready(port.invoke(params, payload));

    // Assert
    let resolved_output = outcome
        .as_ref()
        .expect("valid ChallengeCustody request resolves Ok(SeedHostOutput)");
    assert_eq!(
        resolved_output.operation_kind(),
        SeedHostOperationKind::ChallengeCustody
    );
    let returned_audit_form = match resolved_output.payload() {
        SeedHostOutputPayload::CustodyChallengeVerified { audit_packet, .. } => {
            Some(audit_packet.form())
        }
        SeedHostOutputPayload::CustodyPinned { .. }
        | SeedHostOutputPayload::CustodyFinalized { .. }
        | SeedHostOutputPayload::CustodyCompensated { .. }
        | SeedHostOutputPayload::HoldingPolicyUpdated { .. }
        | SeedHostOutputPayload::VoluntaryEvicted { .. }
        | SeedHostOutputPayload::ArchiveSnapshot { .. } => None,
    };
    assert_eq!(returned_audit_form, Some(audit_packet_form));
    assert_eq!(outcome, Ok(expected_output));
} // dyn_seed_host_port_verifies_merkle_custody_challenge_audit_packet

/// Covers: SW-04
/// Contract: invoking ChallengeCustody through dyn ISeedHostPort under Option C1 Blake3Bao1k EvmAbi deployment commitments fails closed with whole-error-equal CustodyChallengeFailed(MerkleAuthenticationInvalid) when Bao Merkle authentication fails.
/// Arrange: a ChallengeCustody SeedHostPortParams under Blake3Bao1k and EvmAbi, a Blake3Bao1k target MerkleRoot, and a delegated Rqbit dyn ISeedHostPort configured to refuse invalid Merkle authentication.
/// Act: invoke port.invoke(params, payload) and poll the returned SeedHostPortFuture to completion.
/// Assert: the returned SeedHostPortReturn equals Err(expected_error) carrying ValueRefusal, Rqbit attribution, ChallengeCustody operation, and MerkleAuthenticationInvalid over the Blake3Bao1k EvmAbi challenge form.
#[test]
fn dyn_seed_host_port_refuses_failed_merkle_custody_challenge_fail_closed() {
    // Arrange
    let target_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });
    let challenge_plan_params = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        operation: Some(SeedHostOperationKind::ChallengeCustody),
        commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        merkle_codec_kind: Some(MerkleCodecKind::EvmAbi),
        ..Default::default()
    });
    let params = build_seed_host_port_params(SeedHostPortParamsOverrides {
        plan_params: Some(challenge_plan_params),
    });
    let payload = build_seed_host_port_payload(SeedHostPortPayloadOverrides {
        envelope: Some(SeedHostInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let adapter = TestSeedHostPort::new(TestSeedHostPortParams {
        member_id: SeedHostIdentifier::Rqbit,
        directive: TestPortDirective::RefuseCustodyChallenge { target_root },
    });
    let port: &dyn ISeedHostPort = &adapter;
    let expected_detail = build_seed_host_custody_challenge_failure_detail(
        SeedHostCustodyChallengeFailureDetailOverrides {
            target_root: Some(target_root),
            challenge_form: Some(Some(MerkleCustodyChallengeForm::Request {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: MerkleCodecKind::EvmAbi,
            })),
            ..Default::default()
        },
    );
    let expected_error = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::ChallengeCustody),
        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
            member_id: Some(SeedHostIdentifier::Rqbit),
            refusal: SeedHostAnyDispositionRefusal::CustodyChallengeFailed(Box::new(
                expected_detail,
            )),
            custody: SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                unconsumed_single_use_ticket: None,
            },
        },
    });

    // Act
    let outcome = poll_ready(port.invoke(params, payload));

    // Assert
    assert_eq!(outcome, Err(expected_error));
} // dyn_seed_host_port_refuses_failed_merkle_custody_challenge_fail_closed
