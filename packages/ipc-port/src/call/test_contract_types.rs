//! Unit tests for `test-support` [`super::IpcContractFixturePayload`] secret-free Debug/PartialEq and [`super::IpcContractViolation`] Display/Error surface.

use std::collections::BTreeMap;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseFormDescriptor,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::acceptance::IpcCompositionRefusal;
use crate::declaration::{
    IpcCallerAuthorityTier, IpcDeclarationDomain, IpcDeclarationError, IpcFrameBoundFormDescriptor,
    IpcFrameDirection, IpcFrameEnvelopeFormDescriptor, IpcIdentifier, IpcOperationIdentifier,
    MIN_CONTROL_AUTH_TOKEN_BYTES, MIN_PRE_PARSE_FRAME_BYTES,
};
use crate::error::{
    IpcDisposition, IpcError, IpcLiveRefusalDetail, IpcPreEffectDisposition, IpcUnconsumedInputs,
    PreEffectRefusalErrorParams,
};

use super::interface::{IpcCallDeps, IpcCallParams, IpcCallPayload, IpcContractViolation};
use super::mock::{IpcContractFixturePayloadOverrides, build_ipc_contract_fixture_payload};

/// Covers: XA-01@v2, XA-09@v2, BRANCH-CONTRACT-FIXTURE-PAYLOAD-SECRET-FREE-DEBUG
/// Contract: IpcContractFixturePayload delegates SecretWrapper formatting to form-descriptor-only Debug without exposing raw token or digest-key bytes, and compares secret fields via constant-time PartialEq.
/// Arrange: two IpcContractFixturePayload fixtures carrying identifiable ASCII secret bytes in control_auth_tokens and fingerprint_digest_key, plus a third fixture with different token bytes.
/// Act: format via Debug and compare all three via PartialEq.
/// Assert: Debug omits both raw ASCII secret substrings, identical fixtures compare equal, and differing token bytes compare unequal.
#[test]
fn contract_fixture_payload_debug_omits_raw_secrets_and_compares_deterministically() {
    // Arrange
    let token_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
    };
    let digest_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
    };
    let fixture_a = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides {
        control_auth_tokens: Some(BTreeMap::from([(
            token_form,
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(token_form),
                secret_bytes: Some(b"CANARY_CONTROL_AUTH_TOKEN_32BYTE".to_vec()),
            }),
        )])),
        fingerprint_digest_key: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(digest_form),
                secret_bytes: Some(b"CANARY_KMAC_DIGEST_KEY_BYTES_32B".to_vec()),
            },
        )),
        ..Default::default()
    });
    let fixture_b = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides {
        control_auth_tokens: Some(BTreeMap::from([(
            token_form,
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(token_form),
                secret_bytes: Some(b"CANARY_CONTROL_AUTH_TOKEN_32BYTE".to_vec()),
            }),
        )])),
        fingerprint_digest_key: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(digest_form),
                secret_bytes: Some(b"CANARY_KMAC_DIGEST_KEY_BYTES_32B".to_vec()),
            },
        )),
        ..Default::default()
    });
    let fixture_diff = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides {
        control_auth_tokens: Some(BTreeMap::from([(
            token_form,
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(token_form),
                secret_bytes: Some(b"DIFFERENT_CONTROL_AUTH_TOKEN_32B".to_vec()),
            }),
        )])),
        fingerprint_digest_key: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(digest_form),
                secret_bytes: Some(b"CANARY_KMAC_DIGEST_KEY_BYTES_32B".to_vec()),
            },
        )),
        ..Default::default()
    });

    // Act
    let debug_text = format!("{fixture_a:?}");

    // Assert
    assert!(!debug_text.contains("CANARY_CONTROL_AUTH_TOKEN"));
    assert!(!debug_text.contains("CANARY_KMAC_DIGEST_KEY"));
    assert_eq!(fixture_a, fixture_b);
    assert_ne!(fixture_a, fixture_diff);
} // contract_fixture_payload_debug_omits_raw_secrets_and_compares_deterministically

struct DirectViolationDisplayCase {
    variant: IpcContractViolation,
    expected_substring: &'static str,
}

struct RenderedDirectViolationCase {
    variant: IpcContractViolation,
    rendered: String,
    expected_substring: &'static str,
}

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-CONTRACT-VIOLATION-DISPLAY-AND-SOURCE
/// Contract: every closed IpcContractViolation variant formats a secret-free Display summary from canonical spellings and exposes std::error::Error::source solely for the five wrapped variants.
/// Arrange: all 22 closed IpcContractViolation variants covering fixture, acceptance, bound, dispatch, producer output, and consumer recovery violations alongside expected canonical substrings.
/// Act: format every variant through Display.
/// Assert: IpcCallDeps, IpcCallParams, IpcCallPayload, and IpcContractViolation satisfy Send + Sync + 'static, every Display string contains its expected canonical identifier or form-descriptor summary, wrapped variants return Some(source) downcasting to their exact inner error, and direct variants return None.
#[test]
fn contract_violation_display_and_error_source_cover_all_closed_variants() {
    // Arrange
    let frame_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_inbound_queue_depth: 16,
    };
    let outbound_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Outbound,
        frame_bound,
        authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
        requires_idempotency_key: false,
    };
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: MIN_CONTROL_AUTH_TOKEN_BYTES,
    };
    let single_use_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 105,
    };
    let call_err = IpcError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        disposition: IpcPreEffectDisposition::ValueRefusal,
        member_id: Some(IpcIdentifier::UnixSocket),
        refusal_detail: IpcLiveRefusalDetail::LiveLeaseConflict,
        unconsumed_inputs: IpcUnconsumedInputs::empty(),
    });
    let expected_call_err = IpcError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        disposition: IpcPreEffectDisposition::ValueRefusal,
        member_id: Some(IpcIdentifier::UnixSocket),
        refusal_detail: IpcLiveRefusalDetail::LiveLeaseConflict,
        unconsumed_inputs: IpcUnconsumedInputs::empty(),
    });

    let direct_cases = [
        DirectViolationDisplayCase {
            variant: IpcContractViolation::ZeroSampleCount,
            expected_substring: "sample_count_per_form >= 1",
        },
        DirectViolationDisplayCase {
            variant: IpcContractViolation::ZeroObservedTimestamp,
            expected_substring: "observed_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS",
        },
        DirectViolationDisplayCase {
            variant: IpcContractViolation::InstallingPrincipalForm {
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            expected_substring: "expected principal_id_evm_bytes20, actual principal_id_protocol_bytes64",
        },
        DirectViolationDisplayCase {
            variant: IpcContractViolation::FingerprintDigestKeyForm {
                actual_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 32,
                },
            },
            expected_substring: "wrapping_key:custody_protected:32B",
        },
        DirectViolationDisplayCase {
            variant: IpcContractViolation::MissingControlAuthToken {
                expected_form: secret_form,
            },
            expected_substring: "verification_secret:memory_only:32B",
        },
        DirectViolationDisplayCase {
            variant: IpcContractViolation::UnregisteredMember {
                member_id: IpcIdentifier::NamedPipe,
            },
            expected_substring: "named_pipe",
        },
        DirectViolationDisplayCase {
            variant: IpcContractViolation::NoAcceptedFormCombinations {
                member_id: IpcIdentifier::UnixSocket,
            },
            expected_substring: "unix_socket",
        },
        DirectViolationDisplayCase {
            variant: IpcContractViolation::AcceptanceAdmittedInvalidCombination {
                member_id: IpcIdentifier::UnixSocket,
            },
            expected_substring: "unix_socket",
        },
        DirectViolationDisplayCase {
            variant: IpcContractViolation::BoundCheck {
                member_id: IpcIdentifier::UnixSocket,
                domain: IpcDeclarationDomain::FrameBoundForm,
            },
            expected_substring: "frame_bound_form",
        },
        DirectViolationDisplayCase {
            variant: IpcContractViolation::CallAdmittedInvalidInput {
                member_id: IpcIdentifier::UnixSocket,
                operation: IpcOperationIdentifier::PackageResolve,
            },
            expected_substring: "package.resolve",
        },
        DirectViolationDisplayCase {
            variant: IpcContractViolation::OutboundFrameConformance {
                member_id: IpcIdentifier::UnixSocket,
                expected_form: outbound_form,
                actual_form: outbound_form,
            },
            expected_substring: "framed_operation_envelope",
        },
        DirectViolationDisplayCase {
            variant: IpcContractViolation::OutboundEnvelopeSemantics {
                member_id: IpcIdentifier::UnixSocket,
                operation: IpcOperationIdentifier::IdentityCreate,
            },
            expected_substring: "identity.create",
        },
        DirectViolationDisplayCase {
            variant: IpcContractViolation::PresenceOutcome {
                member_id: IpcIdentifier::UnixSocket,
                operation: IpcOperationIdentifier::IdentityCreate,
            },
            expected_substring: "identity.create",
        },
        DirectViolationDisplayCase {
            variant: IpcContractViolation::PresenceCommitReceipt {
                member_id: IpcIdentifier::UnixSocket,
                expected_single_use_form: single_use_form,
                actual_single_use_form: single_use_form,
                actual_commit_mode: SingleUseCommitMode::DurableStoreCustody,
            },
            expected_substring: "durable_store_custody",
        },
        DirectViolationDisplayCase {
            variant: IpcContractViolation::RefusalDisposition {
                member_id: IpcIdentifier::UnixSocket,
                expected: IpcDisposition::ValueRefusal,
                actual: IpcDisposition::PreEffectFailure,
            },
            expected_substring: "expected value_refusal, actual pre_effect_failure",
        },
        DirectViolationDisplayCase {
            variant: IpcContractViolation::MissingRecoveredControlPrincipal {
                member_id: IpcIdentifier::UnixSocket,
            },
            expected_substring: "control_principal",
        },
        DirectViolationDisplayCase {
            variant: IpcContractViolation::MissingRecoveredPresenceNonce {
                member_id: IpcIdentifier::UnixSocket,
            },
            expected_substring: "presence_nonce",
        },
    ];

    let sample_encoding = IpcContractViolation::SampleEncoding {
        member_id: IpcIdentifier::UnixSocket,
        source: IpcDeclarationError::ZeroTimestamp,
    };
    let acceptance_refused = IpcContractViolation::AcceptanceRefusedValidCombination {
        member_id: IpcIdentifier::UnixSocket,
        refusal: IpcCompositionRefusal::InboundSlotDirectionMismatch {
            actual_direction: IpcFrameDirection::Outbound,
        },
    };
    let call_rejected = IpcContractViolation::CallRejectedAcceptedInput {
        member_id: IpcIdentifier::UnixSocket,
        source: Box::new(call_err),
    };
    let outbound_decode = IpcContractViolation::OutboundReceiptDecode {
        member_id: IpcIdentifier::UnixSocket,
        source: IpcDeclarationError::EmptyEncodedBytes,
    };
    let presence_decode = IpcContractViolation::PresenceReceiptDecode {
        member_id: IpcIdentifier::UnixSocket,
        source: IpcDeclarationError::ConsentTraceNotRecorded,
    };

    // Act
    let rendered_direct: Vec<RenderedDirectViolationCase> = direct_cases
        .into_iter()
        .map(|case| {
            let rendered = case.variant.to_string();
            RenderedDirectViolationCase {
                variant: case.variant,
                rendered,
                expected_substring: case.expected_substring,
            }
        })
        .collect();
    let sample_encoding_rendered = sample_encoding.to_string();
    let acceptance_refused_rendered = acceptance_refused.to_string();
    let call_rejected_rendered = call_rejected.to_string();
    let outbound_decode_rendered = outbound_decode.to_string();
    let presence_decode_rendered = presence_decode.to_string();

    // Assert
    assert_send_sync_static::<IpcCallDeps>();
    assert_send_sync_static::<IpcCallParams>();
    assert_send_sync_static::<IpcCallPayload>();
    assert_send_sync_static::<IpcContractViolation>();

    for case in &rendered_direct {
        assert!(
            case.rendered.contains(case.expected_substring),
            "expected substring {:?} in {:?}",
            case.expected_substring,
            case.rendered
        );
        assert!(case.variant.source().is_none());
    }

    assert!(sample_encoding_rendered.contains("unix_socket"));
    assert_eq!(
        sample_encoding
            .source()
            .and_then(|err| err.downcast_ref::<IpcDeclarationError>()),
        Some(&IpcDeclarationError::ZeroTimestamp)
    );

    assert!(acceptance_refused_rendered.contains("unix_socket"));
    assert_eq!(
        acceptance_refused
            .source()
            .and_then(|err| err.downcast_ref::<IpcCompositionRefusal>()),
        Some(&IpcCompositionRefusal::InboundSlotDirectionMismatch {
            actual_direction: IpcFrameDirection::Outbound,
        })
    );

    assert!(call_rejected_rendered.contains("unix_socket"));
    assert_eq!(
        call_rejected
            .source()
            .and_then(|err| err.downcast_ref::<IpcError>()),
        Some(&expected_call_err)
    );

    assert!(outbound_decode_rendered.contains("unix_socket"));
    assert_eq!(
        outbound_decode
            .source()
            .and_then(|err| err.downcast_ref::<IpcDeclarationError>()),
        Some(&IpcDeclarationError::EmptyEncodedBytes)
    );

    assert!(presence_decode_rendered.contains("unix_socket"));
    assert_eq!(
        presence_decode
            .source()
            .and_then(|err| err.downcast_ref::<IpcDeclarationError>()),
        Some(&IpcDeclarationError::ConsentTraceNotRecorded)
    );
} // contract_violation_display_and_error_source_cover_all_closed_variants
