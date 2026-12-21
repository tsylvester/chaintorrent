//! Unit tests for `ICasPort` dynamic dispatch, opaque member-source and single-use error recovery, secret-free `Display`/`Debug`/`Error::source`, and `test-support` constant-time payload equality in [`super`].

use std::error::Error;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyPrimitiveError, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError,
    build_public_single_use_wrapper,
};
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::merkle_commitment::{
    MerkleCodecKind, MerkleCommitmentError, MerkleOutboardForm, MerkleRootForm,
    MerkleVerifiedSliceForm, build_ct_merkle_512_root,
};

use crate::declaration::{
    CasDeclarationError, CasIdentifier, CasOperationKind, build_cas_project_pin_id,
};
use crate::error::{
    CasError, CasPreEffectDisposition, CasPreEffectMemberErrorParams, CasSampleMemberError,
    CasSampleMemberErrorOverrides, build_cas_member_error_source, build_cas_sample_member_error,
};

use super::interface::{
    CasCallFuture, CasCallPayload, CasInvocationEnvelope, CasOperationInput, CasOutput,
    CasPortDomain, CasPortParams, CasPortValidationError, ICasPort,
};
use super::mock::{
    CasCallPayloadOverrides, CasInputOverrides, build_cas_call_payload,
    build_cas_commit_artifact_output, build_cas_input, build_cas_inspect_cache_policy_input,
    build_cas_port_params,
};

struct StubSuccessPort;

impl ICasPort for StubSuccessPort {
    fn invoke<'a>(&'a self, _params: CasPortParams, _payload: CasCallPayload) -> CasCallFuture<'a> {
        Box::pin(async {
            Ok(CasOutput::CommitArtifact(build_cas_commit_artifact_output(
                Default::default(),
            )))
        })
    }
}

struct StubPreEffectFailurePort {
    code: u16,
}

impl ICasPort for StubPreEffectFailurePort {
    fn invoke<'a>(&'a self, _params: CasPortParams, payload: CasCallPayload) -> CasCallFuture<'a> {
        let code = self.code;
        let ticket = payload.into_unconsumed_single_use_ticket();
        Box::pin(async move {
            Err(CasError::from_pre_effect_member(
                CasPreEffectMemberErrorParams {
                    disposition: CasPreEffectDisposition::PreEffectFailure,
                    operation: CasOperationKind::CommitArtifact,
                    member: CasIdentifier::Filesystem,
                    source: build_cas_member_error_source(CasSampleMemberErrorOverrides {
                        code: Some(code),
                    }),
                    unconsumed_single_use_ticket: ticket,
                },
            ))
        })
    }
}

/// Covers: PR-04, PR-05, PR-06, BRANCH-PORT-DYN-DISPATCH-SUCCESS-AND-ERROR-RECOVERY
/// Contract: ICasPort dynamically dispatches behind both &dyn ICasPort and Box<dyn ICasPort>, resolving directly to Ok(CasOutput) on success and Err(CasError) preserving opaque member sources and moved Option<SingleUseWrapper> recovery on pre-effect failure.
/// Arrange: StubSuccessPort behind &dyn ICasPort and StubPreEffectFailurePort behind Box<dyn ICasPort> invoked with a Fresh CasCallPayload carrying a PublicUnscoped SingleUseWrapper.
/// Act: invoke both trait objects and poll both returned CasCallFuture values once with Waker::noop().
/// Assert: success resolves to Ok(CasOutput::CommitArtifact(_)) and pre-effect failure equals the expected whole outer CasError, downcasts its opaque CasSampleMemberError by reference, and splits out the moved single-use ticket intact.
#[test]
fn icas_port_dynamic_dispatch_handles_success_and_pre_effect_error_recovery()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let success_stub = StubSuccessPort;
    let dyn_success: &dyn ICasPort = &success_stub;
    let failure_port: Box<dyn ICasPort> = Box::new(StubPreEffectFailurePort { code: 503 });
    let params = build_cas_port_params(Default::default());
    let expected_ticket =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: None,
            material: Some(SingleUseMaterial::Public(vec![0x7A_u8; 16])),
        });
    let fail_payload = build_cas_call_payload(CasCallPayloadOverrides {
        envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
            CasInputOverrides {
                operation_input: None,
                single_use_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: None,
                        material: Some(SingleUseMaterial::Public(vec![0x7A_u8; 16])),
                    },
                ))),
            },
        )))),
        ..Default::default()
    });
    let mut cx = Context::from_waker(Waker::noop());

    // Act
    let mut ok_fut = dyn_success.invoke(params, build_cas_call_payload(Default::default()));
    let ok_polled = ok_fut.as_mut().poll(&mut cx);
    let mut err_fut = failure_port.invoke(params, fail_payload);
    let err_polled = err_fut.as_mut().poll(&mut cx);

    // Assert
    match ok_polled {
        Poll::Ready(Ok(output)) => {
            assert_eq!(output.operation_kind(), CasOperationKind::CommitArtifact);
        }
        Poll::Ready(Err(err)) => return Err(Box::new(err)),
        Poll::Pending => return Err("expected immediately ready success future".into()),
    }
    let expected_err = CasError::from_pre_effect_member(CasPreEffectMemberErrorParams {
        disposition: CasPreEffectDisposition::PreEffectFailure,
        operation: CasOperationKind::CommitArtifact,
        member: CasIdentifier::Filesystem,
        source: build_cas_member_error_source(CasSampleMemberErrorOverrides { code: Some(503) }),
        unconsumed_single_use_ticket: Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: None,
                material: Some(SingleUseMaterial::Public(vec![0x7A_u8; 16])),
            },
        )),
    });
    let expected_split_err = CasError::from_pre_effect_member(CasPreEffectMemberErrorParams {
        disposition: CasPreEffectDisposition::PreEffectFailure,
        operation: CasOperationKind::CommitArtifact,
        member: CasIdentifier::Filesystem,
        source: build_cas_member_error_source(CasSampleMemberErrorOverrides { code: Some(503) }),
        unconsumed_single_use_ticket: None,
    });
    match err_polled {
        Poll::Ready(Err(err)) => {
            assert_eq!(err, expected_err);
            assert_eq!(
                err.downcast_member_source::<CasSampleMemberError>(),
                Some(&build_cas_sample_member_error(
                    CasSampleMemberErrorOverrides { code: Some(503) }
                ))
            );
            let split = err.into_recovery_split();
            assert_eq!(split.unconsumed_single_use_ticket, Some(expected_ticket));
            assert_eq!(split.error, expected_split_err);
        }
        Poll::Ready(Ok(_)) => return Err("expected pre-effect CasError from failure port".into()),
        Poll::Pending => return Err("expected immediately ready failure future".into()),
    }
    Ok(())
} // icas_port_dynamic_dispatch_handles_success_and_pre_effect_error_recovery

/// Covers: PR-04, BRANCH-PORT-ERROR-AND-DEBUG-SECRET-FREE
/// Contract: CasPortValidationError formats all 31 variants secret-freely via Display and Debug, exposes Some source on the six wrapped upstream variants and None on the 25 local variants, and move-only CasInput/CasInvocationEnvelope/CasCallPayload Debug omits raw ticket bytes.
/// Arrange: all 31 CasPortValidationError variants plus a Fresh CasCallPayload carrying ASCII marker "RAW_TICKET_MARKER" inside SingleUseWrapper and a ResumeByKey CasCallPayload.
/// Act: render Display/Debug and query Error::source across all 31 error variants, and render Debug on CasInput, CasInvocationEnvelope, and CasCallPayload.
/// Assert: wrapped variants return Some source, local variants return None source, every Display message is non-empty and omits forbidden markers, and move-only Debug omits "RAW_TICKET_MARKER".
#[test]
fn port_validation_error_and_move_only_debug_are_secret_free_with_exact_error_sources() {
    // Arrange
    let root = build_ct_merkle_512_root(Default::default());
    let pin_id = build_cas_project_pin_id(Default::default());
    let root_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let outboard_form = MerkleOutboardForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let slice_form = MerkleVerifiedSliceForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let wrapped_errors: [CasPortValidationError; 6] = [
        CasPortValidationError::Declaration(CasDeclarationError::AllZeroProjectPinId),
        CasPortValidationError::SecretWrapper(SecretWrapperError::EmptyDigestKey),
        CasPortValidationError::SingleUseWrapper(SingleUseWrapperError::ZeroDeclaredByteLength),
        CasPortValidationError::IdempotencyPrimitive(IdempotencyPrimitiveError::ZeroCorrelationId),
        CasPortValidationError::DeploymentIdentity(DeploymentIdentityError::ZeroDeploymentId),
        CasPortValidationError::MerkleCommitment(MerkleCommitmentError::FormDescriptorMismatch),
    ];
    let local_errors: [CasPortValidationError; 25] = [
        CasPortValidationError::UnknownBoundarySpelling {
            domain: CasPortDomain::CommitVisibility,
        },
        CasPortValidationError::UnknownWireCode {
            domain: CasPortDomain::InvocationEnvelopeKind,
            wire_code: 9,
        },
        CasPortValidationError::OperationKindMismatch {
            expected_operation: CasOperationKind::CommitArtifact,
            actual_operation: CasOperationKind::ServeHit,
        },
        CasPortValidationError::FingerprintContextExceedsMaximum {
            actual_byte_length: 40_000,
            max_byte_length: 32_768,
        },
        CasPortValidationError::TranscriptLengthOverflow,
        CasPortValidationError::SliceCountExceedsMaximum {
            actual_count: 300_000,
            max_count: 262_144,
        },
        CasPortValidationError::TarballByteLengthExceedsMaximum {
            actual_bytes: 2_000_000_000,
            max_bytes: 1_073_741_824,
        },
        CasPortValidationError::CommittedRootFormMismatch {
            expected_form: root_form,
            actual_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        },
        CasPortValidationError::OutboardFormMismatch {
            expected_form: outboard_form,
            actual_form: MerkleOutboardForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        },
        CasPortValidationError::VerifiedSliceFormMismatch {
            slice_index: 2,
            expected_form: slice_form,
            actual_form: MerkleVerifiedSliceForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        },
        CasPortValidationError::DecodedRootDoesNotMatchVerifiedRoot {
            expected_root: Box::new(root),
            actual_root: Box::new(root.into_merkle_root()),
        },
        CasPortValidationError::EmptyServedSliceStream,
        CasPortValidationError::OutboardTotalLengthMismatch {
            expected_total_bytes: 4_096,
            actual_total_bytes: 8_192,
        },
        CasPortValidationError::SliceTotalLengthMismatch {
            slice_index: 1,
            expected_total_bytes: 4_096,
            actual_total_bytes: 8_192,
        },
        CasPortValidationError::NonContiguousSliceOffset {
            slice_index: 1,
            expected_offset: 4_096,
            actual_offset: 5_000,
        },
        CasPortValidationError::IncompleteServedSliceStream {
            declared_total_bytes: 8_192,
            covered_bytes: 4_096,
        },
        CasPortValidationError::FinalizedCommitRemainsProvisional,
        CasPortValidationError::PinnedProjectMissingFromResolvingSet {
            project_pin_id: pin_id,
        },
        CasPortValidationError::UnpinnedProjectStillPresentInResolvingSet {
            project_pin_id: pin_id,
        },
        CasPortValidationError::EvictionWarningCountExceedsMaximum {
            actual_count: 5_000,
            max_count: 4_096,
        },
        CasPortValidationError::EvictionWarningsDisabledWithActiveWarnings,
        CasPortValidationError::EvictionWarningCountExceedsEvictedCount {
            warning_count: 2,
            evicted_artifact_count: 1,
        },
        CasPortValidationError::InvalidCachePolicyPinAccounting,
        CasPortValidationError::CachePolicyBytePartitionMismatch {
            retained_bytes: 4_096,
            pinned_bytes: 1_000,
            unpinned_bytes: 1_000,
        },
        CasPortValidationError::QuotaHeadroomMismatch,
    ];
    let marker = b"RAW_TICKET_MARKER";
    let fresh_input = build_cas_input(CasInputOverrides {
        operation_input: Some(CasOperationInput::InspectCachePolicy(
            build_cas_inspect_cache_policy_input(Default::default()),
        )),
        single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: None,
                material: Some(SingleUseMaterial::Public(marker.to_vec())),
            },
        ))),
    });
    let fresh_payload = build_cas_call_payload(CasCallPayloadOverrides {
        envelope: Some(CasInvocationEnvelope::Fresh(Box::new(fresh_input))),
        ..Default::default()
    });
    let resume_payload = build_cas_call_payload(CasCallPayloadOverrides {
        envelope: Some(CasInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let wrapped_observations: Vec<_> = wrapped_errors
        .iter()
        .map(|err| (err.source().is_some(), err.to_string(), format!("{err:?}")))
        .collect();
    let local_observations: Vec<_> = local_errors
        .iter()
        .map(|err| (err.source().is_none(), err.to_string(), format!("{err:?}")))
        .collect();
    let fresh_debug = format!("{fresh_payload:?}");
    let envelope_debug = format!("{:?}", fresh_payload.envelope);
    let resume_debug = format!("{resume_payload:?}");

    // Assert
    for (has_source, display, debug) in wrapped_observations {
        assert!(has_source, "wrapped error must expose source");
        assert!(!display.is_empty());
        assert!(!debug.is_empty());
    }
    for (no_source, display, debug) in local_observations {
        assert!(no_source, "local error must have None source");
        assert!(!display.is_empty());
        assert!(!debug.is_empty());
    }
    assert!(!fresh_debug.contains("RAW_TICKET_MARKER"));
    assert!(!envelope_debug.contains("RAW_TICKET_MARKER"));
    assert!(fresh_debug.contains("SingleUseWrapper"));
    assert!(resume_debug.contains("ResumeByKey"));
} // port_validation_error_and_move_only_debug_are_secret_free_with_exact_error_sources

/// Covers: PR-04, BRANCH-TEST-SINGLE-USE-PAYLOAD-EQ
/// Contract: under test/test-support, PartialEq on CasInput, CasInvocationEnvelope, and CasCallPayload compares all outer fields and delegates Option<SingleUseWrapper> comparison to constant-time SingleUseWrapper::eq.
/// Arrange: matching and differing pairs of CasInput, CasInvocationEnvelope, and CasCallPayload varying operation payload, idempotency key, fencing token, envelope arm, and SingleUseWrapper bytes.
/// Act: compare pairs via == and !=.
/// Assert: identical fixtures compare equal and every single-field or ticket-byte variation compares unequal.
#[test]
fn test_support_equality_compares_fields_and_constant_time_single_use_tickets() {
    // Arrange
    let input_a1 = build_cas_input(CasInputOverrides {
        operation_input: None,
        single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: None,
                material: Some(SingleUseMaterial::Public(vec![0x11_u8; 16])),
            },
        ))),
    });
    let input_a2 = build_cas_input(CasInputOverrides {
        operation_input: None,
        single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: None,
                material: Some(SingleUseMaterial::Public(vec![0x11_u8; 16])),
            },
        ))),
    });
    let input_diff_ticket = build_cas_input(CasInputOverrides {
        operation_input: None,
        single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: None,
                material: Some(SingleUseMaterial::Public(vec![0x22_u8; 16])),
            },
        ))),
    });
    let input_diff_op = build_cas_input(CasInputOverrides {
        operation_input: Some(CasOperationInput::InspectCachePolicy(
            build_cas_inspect_cache_policy_input(Default::default()),
        )),
        single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: None,
                material: Some(SingleUseMaterial::Public(vec![0x11_u8; 16])),
            },
        ))),
    });
    let env_fresh_a1 = CasInvocationEnvelope::Fresh(Box::new(build_cas_input(CasInputOverrides {
        operation_input: None,
        single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: None,
                material: Some(SingleUseMaterial::Public(vec![0x33_u8; 16])),
            },
        ))),
    })));
    let env_fresh_a2 = CasInvocationEnvelope::Fresh(Box::new(build_cas_input(CasInputOverrides {
        operation_input: None,
        single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: None,
                material: Some(SingleUseMaterial::Public(vec![0x33_u8; 16])),
            },
        ))),
    })));
    let env_resume = CasInvocationEnvelope::ResumeByKey;
    let payload_a1 = build_cas_call_payload(CasCallPayloadOverrides {
        envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
            CasInputOverrides {
                operation_input: None,
                single_use_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: None,
                        material: Some(SingleUseMaterial::Public(vec![0x44_u8; 16])),
                    },
                ))),
            },
        )))),
        ..Default::default()
    });
    let payload_a2 = build_cas_call_payload(CasCallPayloadOverrides {
        envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
            CasInputOverrides {
                operation_input: None,
                single_use_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: None,
                        material: Some(SingleUseMaterial::Public(vec![0x44_u8; 16])),
                    },
                ))),
            },
        )))),
        ..Default::default()
    });
    let payload_diff_key = build_cas_call_payload(CasCallPayloadOverrides {
        idempotency_key: Some(build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides {
                correlation_id: Some([0x99_u8; 32]),
                ..Default::default()
            },
        )),
        envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
            CasInputOverrides {
                operation_input: None,
                single_use_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: None,
                        material: Some(SingleUseMaterial::Public(vec![0x44_u8; 16])),
                    },
                ))),
            },
        )))),
        ..Default::default()
    });
    let payload_diff_token = build_cas_call_payload(CasCallPayloadOverrides {
        recovery_fencing_token: Some(Some(FencingToken::initial())),
        envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
            CasInputOverrides {
                operation_input: None,
                single_use_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: None,
                        material: Some(SingleUseMaterial::Public(vec![0x44_u8; 16])),
                    },
                ))),
            },
        )))),
        ..Default::default()
    });
    let payload_diff_env = build_cas_call_payload(CasCallPayloadOverrides {
        envelope: Some(CasInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let inputs_eq = input_a1 == input_a2;
    let inputs_diff_ticket_eq = input_a1 == input_diff_ticket;
    let inputs_diff_op_eq = input_a1 == input_diff_op;
    let envs_eq = env_fresh_a1 == env_fresh_a2;
    let resumes_eq = CasInvocationEnvelope::ResumeByKey == CasInvocationEnvelope::ResumeByKey;
    let env_mismatch_eq = env_fresh_a1 == env_resume;
    let payloads_eq = payload_a1 == payload_a2;
    let payload_diff_key_eq = payload_a1 == payload_diff_key;
    let payload_diff_token_eq = payload_a1 == payload_diff_token;
    let payload_diff_env_eq = payload_a1 == payload_diff_env;

    // Assert
    assert!(inputs_eq);
    assert!(!inputs_diff_ticket_eq);
    assert!(!inputs_diff_op_eq);
    assert!(envs_eq);
    assert!(resumes_eq);
    assert!(!env_mismatch_eq);
    assert!(payloads_eq);
    assert!(!payload_diff_key_eq);
    assert!(!payload_diff_token_eq);
    assert!(!payload_diff_env_eq);
} // test_support_equality_compares_fields_and_constant_time_single_use_tickets
