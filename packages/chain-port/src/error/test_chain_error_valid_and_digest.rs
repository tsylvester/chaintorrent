//! Unit tests for post-admission proof constructors, all ten [`ChainError::from_valid`] arms, outer equality, secret-free diagnostics, and `KMAC256` keyed digests.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, InputFingerprintConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
    build_settlement_outcome_envelope, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    MAX_PRODUCT_DIGEST_CONTEXT_BYTES, ProductKeyedDigestParams,
};

use crate::declaration::{
    ChainAccessScopeOverrides, ChainInputSlot, ChainOperation, build_chain_access_scope,
};
use crate::ledger_views::ChainIdentifier;

use super::chain_error::checked_transcript_dimensions;
use super::interface::{
    ChainDisposition, ChainErrorDigestError, ChainErrorDomain, ChainErrorDomainAdmissionError,
    ChainErrorInvariantViolation, ChainPostEffectDisposition, ChainPreEffectDisposition,
    ChainReceiptSlot, ChainRefusalKind, ChainReplayDisposition, ChainSafeRecoveryAction,
};
use super::interface_chain_error::{
    ChainAccessScopeTarget, ChainCauseInput, ChainError, ChainFailureOutcomeRecord,
    ChainMismatchedFingerprints, ChainValidFailureEnvelope, ChainVerifiedScopeRejection,
};
use super::mock::{
    ChainQuorumRefusalOverrides, ChainRecoveredSingleUseInputOverrides,
    SampleChainMemberErrorOverrides, build_chain_quorum_refusal,
    build_chain_recovered_single_use_input, build_sample_chain_member_error,
};
use super::mock_service_and_error::{
    ChainErrorOverrides, ChainFailureOutcomeRecordConstructorParamsOverrides,
    ChainFailureOutcomeRecordOverrides, ChainMismatchedFingerprintsConstructorParamsOverrides,
    ChainMismatchedFingerprintsOverrides, ChainValidErrorParamsOverrides,
    ChainVerifiedScopeRejectionConstructorParamsOverrides, ChainVerifiedScopeRejectionOverrides,
    build_chain_error, build_chain_failure_outcome_record,
    build_chain_failure_outcome_record_constructor_params, build_chain_mismatched_fingerprints,
    build_chain_mismatched_fingerprints_constructor_params, build_chain_valid_error_params,
    build_chain_verified_scope_rejection, build_chain_verified_scope_rejection_constructor_params,
};

/// Covers: XA-04, XA-06, BRANCH-CHAIN-ERROR-FROM-VALID-INFALLIBLE
/// Contract: proof constructors reject invalid proof inputs and ChainError::from_valid maps all ten ChainValidFailureEnvelope arms infallibly with zero runtime checks.
/// Arrange: invalid inputs for the three post-admission proof constructors plus valid fixtures for all ten ChainValidFailureEnvelope arms.
/// Act: test proof refusals and construct all ten ChainValidFailureEnvelope arms via ChainError::from_valid.
/// Assert: proof refusals return exact ChainErrorInvariantViolation variants and all ten from_valid errors expose expected disposition, member, operation, refusal kind, and recovered single-use input count.
#[test]
fn chain_error_proof_constructors_and_all_ten_from_valid_arms_hold() {
    // Arrange
    let output_outcome = build_settlement_outcome_envelope(
        SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
    );
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides::default());
    let fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let admitted_scope = build_chain_access_scope(ChainAccessScopeOverrides::default());
    let failure_record =
        build_chain_failure_outcome_record(ChainFailureOutcomeRecordOverrides::default());
    let mismatch =
        build_chain_mismatched_fingerprints(ChainMismatchedFingerprintsOverrides::default());
    let rejection =
        build_chain_verified_scope_rejection(ChainVerifiedScopeRejectionOverrides::default());
    let quorum = build_chain_quorum_refusal(ChainQuorumRefusalOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        operation: Some(ChainOperation::VerifyStateAndEventProofs),
        ..ChainQuorumRefusalOverrides::default()
    });

    let envelopes = [
        (
            "pre_effect_member",
            ChainValidFailureEnvelope::PreEffectMember {
                disposition: ChainPreEffectDisposition::PreEffectFailure,
                member: ChainIdentifier::Base,
                operation: ChainOperation::EvaluateAuthorization,
                source: Box::new(build_sample_chain_member_error(
                    SampleChainMemberErrorOverrides::default(),
                )),
                recovered_input: Some(build_chain_recovered_single_use_input(
                    ChainRecoveredSingleUseInputOverrides::default(),
                )),
            },
            ChainDisposition::PreEffectFailure,
            Some(ChainIdentifier::Base),
            ChainOperation::EvaluateAuthorization,
            None,
            1_usize,
        ),
        (
            "post_effect_member",
            ChainValidFailureEnvelope::PostEffectMember {
                disposition: ChainPostEffectDisposition::AmbiguousInFlight,
                member: ChainIdentifier::ChainPq,
                operation: ChainOperation::EstimateFeeAndResources,
                source: Box::new(build_sample_chain_member_error(
                    SampleChainMemberErrorOverrides::default(),
                )),
            },
            ChainDisposition::AmbiguousInFlightFailure,
            Some(ChainIdentifier::ChainPq),
            ChainOperation::EstimateFeeAndResources,
            None,
            0_usize,
        ),
        (
            "receipt_form",
            ChainValidFailureEnvelope::ReceiptForm {
                member: None,
                operation: ChainOperation::ReadDeploymentAndLocators,
                slot: ChainReceiptSlot::Input(ChainInputSlot::DeploymentLookup),
                declaration_error: None,
                recovered_input: None,
            },
            ChainDisposition::ValueRefusal,
            None,
            ChainOperation::ReadDeploymentAndLocators,
            Some(ChainRefusalKind::ReceiptForm),
            0_usize,
        ),
        (
            "unselected_member",
            ChainValidFailureEnvelope::UnselectedMember {
                member: Some(ChainIdentifier::Base),
                operation: ChainOperation::CurrentSettlementReference,
                identifier: ChainIdentifier::ChainPq,
                recovered_input: None,
            },
            ChainDisposition::ValueRefusal,
            Some(ChainIdentifier::Base),
            ChainOperation::CurrentSettlementReference,
            Some(ChainRefusalKind::UnselectedMember),
            0_usize,
        ),
        (
            "replayed_outcome",
            ChainValidFailureEnvelope::ReplayedOutcome {
                disposition: ChainReplayDisposition::SettledPostEffectFailure,
                member: Some(ChainIdentifier::Base),
                operation: ChainOperation::EvaluateAuthorization,
                failure_record,
            },
            ChainDisposition::SettledPostEffectFailure,
            Some(ChainIdentifier::Base),
            ChainOperation::EvaluateAuthorization,
            Some(ChainRefusalKind::ReplayedOutcome),
            0_usize,
        ),
        (
            "lease_conflict",
            ChainValidFailureEnvelope::LeaseConflict {
                disposition: ChainPreEffectDisposition::PreEffectFailure,
                member: Some(ChainIdentifier::Base),
                operation: ChainOperation::EvaluateAuthorization,
                idempotency_key: key,
                active_fencing_token: token,
                recovered_input: None,
            },
            ChainDisposition::PreEffectFailure,
            Some(ChainIdentifier::Base),
            ChainOperation::EvaluateAuthorization,
            Some(ChainRefusalKind::LiveLeaseConflict),
            0_usize,
        ),
        (
            "payload_mismatch",
            ChainValidFailureEnvelope::PayloadMismatch {
                member: Some(ChainIdentifier::Base),
                operation: ChainOperation::EvaluateAuthorization,
                mismatch,
                recovered_input: None,
            },
            ChainDisposition::ValueRefusal,
            Some(ChainIdentifier::Base),
            ChainOperation::EvaluateAuthorization,
            Some(ChainRefusalKind::KeyPayloadMismatch),
            0_usize,
        ),
        (
            "claimed_output",
            ChainValidFailureEnvelope::ClaimedOutput {
                member: Some(ChainIdentifier::Base),
                operation: ChainOperation::RecoverArchiveEnvelope,
                idempotency_key: key,
                output_form: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: 16,
                },
                recovered_input: None,
            },
            ChainDisposition::ValueRefusal,
            Some(ChainIdentifier::Base),
            ChainOperation::RecoverArchiveEnvelope,
            Some(ChainRefusalKind::AlreadyClaimedOutput),
            0_usize,
        ),
        (
            "scope_violation",
            ChainValidFailureEnvelope::ScopeViolation {
                operation: ChainOperation::EstimateFeeAndResources,
                rejection,
                recovered_input: None,
            },
            ChainDisposition::ValueRefusal,
            Some(ChainIdentifier::Base),
            ChainOperation::EstimateFeeAndResources,
            Some(ChainRefusalKind::AccessScopeViolation),
            0_usize,
        ),
        (
            "quorum_refusal",
            ChainValidFailureEnvelope::QuorumRefusal {
                disposition: ChainPreEffectDisposition::PreEffectFailure,
                quorum,
                recovered_input: None,
            },
            ChainDisposition::PreEffectFailure,
            Some(ChainIdentifier::ChainPq),
            ChainOperation::VerifyStateAndEventProofs,
            Some(ChainRefusalKind::QuorumVerification),
            0_usize,
        ),
    ];

    // Act
    let bad_failure_record =
        ChainFailureOutcomeRecord::try_new(build_chain_failure_outcome_record_constructor_params(
            ChainFailureOutcomeRecordConstructorParamsOverrides {
                outcome: Some(output_outcome),
            },
        ));
    let bad_mismatch = ChainMismatchedFingerprints::try_new(
        build_chain_mismatched_fingerprints_constructor_params(
            ChainMismatchedFingerprintsConstructorParamsOverrides {
                idempotency_key: Some(key),
                recorded_fingerprint: Some(fp),
                presented_fingerprint: Some(fp),
            },
        ),
    );
    let bad_scope_rejection = ChainVerifiedScopeRejection::try_new(
        build_chain_verified_scope_rejection_constructor_params(
            ChainVerifiedScopeRejectionConstructorParamsOverrides {
                active_scope: Some(admitted_scope),
                target: Some(ChainAccessScopeTarget::ArchiveHistoryDisabled),
            },
        ),
    );
    let constructed: Vec<_> = envelopes
        .into_iter()
        .map(
            |(
                case_name,
                envelope,
                expected_disp,
                expected_member,
                expected_operation,
                expected_kind,
                expected_recovered_len,
            )| {
                let err = ChainError::from_valid(build_chain_valid_error_params(
                    ChainValidErrorParamsOverrides {
                        envelope: Some(envelope),
                        observation_context: Some(None),
                    },
                ));
                (
                    case_name,
                    err,
                    expected_disp,
                    expected_member,
                    expected_operation,
                    expected_kind,
                    expected_recovered_len,
                )
            },
        )
        .collect();

    // Assert
    assert_eq!(
        bad_failure_record,
        Err(ChainErrorInvariantViolation::ReplayedFailureCarriesOutputProducts)
    );
    assert_eq!(
        bad_mismatch,
        Err(ChainErrorInvariantViolation::KeyPayloadFingerprintsIdentical)
    );
    assert_eq!(
        bad_scope_rejection,
        Err(ChainErrorInvariantViolation::AccessScopeTargetAlreadyAdmitted)
    );
    for (
        case_name,
        err,
        expected_disp,
        expected_member,
        expected_operation,
        expected_kind,
        expected_recovered_len,
    ) in constructed
    {
        assert_eq!(err.disposition(), expected_disp, "{case_name}");
        assert_eq!(err.member(), expected_member, "{case_name}");
        assert_eq!(err.operation(), expected_operation, "{case_name}");
        assert_eq!(err.refusal_kind(), expected_kind, "{case_name}");
        assert_eq!(
            err.unconsumed_single_use_inputs().len(),
            expected_recovered_len,
            "{case_name}"
        );
    }
} // chain_error_proof_constructors_and_all_ten_from_valid_arms_hold

/// Covers: XA-04, BRANCH-CHAIN-ERROR-OUTER-EQUALITY-AND-SECRET-FREE-DIAGNOSTICS, BRANCH-CHAIN-ERROR-KEYED-DIGEST-VALID, BRANCH-CHAIN-ERROR-KEYED-DIGEST-BOUNDS-OR-SECRET-WRAPPER-REFUSAL
/// Contract: ChainError implements outer equality ignoring opaque member sources while comparing recovered single-use wrappers in constant time under test config, renders secret-free diagnostics across all error types, computes deterministic KMAC256 keyed_digest values, and refuses oversized context, transcript overflow, and empty digest keys.
/// Arrange: pairs of MemberSource ChainErrors with different opaque sources and differing single-use bytes, SecretWrapper digest key material, and boundary error values.
/// Act: compare outer equality and ChainCauseRef equality, format Display/Debug and check Error::source across all error types, invoke keyed_digest on valid/oversized/empty-key inputs, and test checked_transcript_dimensions overflow.
/// Assert: MemberSource errors with same recovered bytes compare equal, differing recovered bytes compare unequal, Display/Debug omit raw bytes and render domain/disposition/recovery spellings, Error::source returns SecretWrapperError on SecretWrapper and None on local error variants, valid keyed_digest differs across distinct contexts, and error branches return exact ChainErrorDigestError variants.
#[test]
fn chain_error_outer_equality_diagnostics_and_keyed_digest_hold() {
    // Arrange
    let marker_a = b"ALPHA_SINGLE_USE".to_vec();
    let marker_b = b"BRAVO_SINGLE_USE".to_vec();
    let form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: marker_a.len(),
    };
    let first = build_chain_error(ChainErrorOverrides {
        disposition: Some(ChainDisposition::PreEffectFailure),
        member: Some(Some(ChainIdentifier::Base)),
        operation: Some(ChainOperation::EstimateFeeAndResources),
        cause: Some(ChainCauseInput::MemberSource(Box::new(
            build_sample_chain_member_error(SampleChainMemberErrorOverrides {
                code: Some(1),
                ..SampleChainMemberErrorOverrides::default()
            }),
        ))),
        unconsumed_single_use_inputs: Some(vec![build_chain_recovered_single_use_input(
            ChainRecoveredSingleUseInputOverrides {
                wrapper: Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(form),
                        material: Some(SingleUseMaterial::Public(marker_a.clone())),
                    },
                )),
                ..ChainRecoveredSingleUseInputOverrides::default()
            },
        )]),
        ..ChainErrorOverrides::default()
    });
    let second = build_chain_error(ChainErrorOverrides {
        disposition: Some(ChainDisposition::PreEffectFailure),
        member: Some(Some(ChainIdentifier::Base)),
        operation: Some(ChainOperation::EstimateFeeAndResources),
        cause: Some(ChainCauseInput::MemberSource(Box::new(
            build_sample_chain_member_error(SampleChainMemberErrorOverrides {
                code: Some(2),
                ..SampleChainMemberErrorOverrides::default()
            }),
        ))),
        unconsumed_single_use_inputs: Some(vec![build_chain_recovered_single_use_input(
            ChainRecoveredSingleUseInputOverrides {
                wrapper: Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(form),
                        material: Some(SingleUseMaterial::Public(marker_a)),
                    },
                )),
                ..ChainRecoveredSingleUseInputOverrides::default()
            },
        )]),
        ..ChainErrorOverrides::default()
    });
    let different_bytes = build_chain_error(ChainErrorOverrides {
        disposition: Some(ChainDisposition::PreEffectFailure),
        member: Some(Some(ChainIdentifier::Base)),
        operation: Some(ChainOperation::EstimateFeeAndResources),
        cause: Some(ChainCauseInput::MemberSource(Box::new(
            build_sample_chain_member_error(SampleChainMemberErrorOverrides {
                code: Some(1),
                ..SampleChainMemberErrorOverrides::default()
            }),
        ))),
        unconsumed_single_use_inputs: Some(vec![build_chain_recovered_single_use_input(
            ChainRecoveredSingleUseInputOverrides {
                wrapper: Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(form),
                        material: Some(SingleUseMaterial::Public(marker_b)),
                    },
                )),
                ..ChainRecoveredSingleUseInputOverrides::default()
            },
        )]),
        ..ChainErrorOverrides::default()
    });
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x77_u8; 32]),
    });

    // Act
    let digest_one = first.keyed_digest(ProductKeyedDigestParams {
        secret: &secret,
        digest_key: b"chain-error-unit-key",
        context: b"ctx-a",
    });
    let digest_two = second.keyed_digest(ProductKeyedDigestParams {
        secret: &secret,
        digest_key: b"chain-error-unit-key",
        context: b"ctx-a",
    });
    let digest_diff_ctx = first.keyed_digest(ProductKeyedDigestParams {
        secret: &secret,
        digest_key: b"chain-error-unit-key",
        context: b"ctx-b",
    });
    let oversized_ctx = vec![0x11_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES.saturating_add(1)];
    let oversized_res = first.keyed_digest(ProductKeyedDigestParams {
        secret: &secret,
        digest_key: b"chain-error-unit-key",
        context: &oversized_ctx,
    });
    let empty_key_res = first.keyed_digest(ProductKeyedDigestParams {
        secret: &secret,
        digest_key: b"",
        context: b"ctx-a",
    });
    let overflow_res = checked_transcript_dimensions(5, usize::MAX);

    // Assert
    assert_eq!(first, second);
    assert_eq!(first.cause(), second.cause());
    assert_ne!(first, different_bytes);
    assert_eq!(digest_one, digest_two);
    assert!(digest_one.is_ok());
    assert_ne!(digest_one, digest_diff_ctx);
    assert_eq!(
        oversized_res,
        Err(ChainErrorDigestError::ContextExceedsMaximum {
            actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES.saturating_add(1),
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        empty_key_res,
        Err(ChainErrorDigestError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    let sw_digest_err = ChainErrorDigestError::SecretWrapper(SecretWrapperError::EmptyDigestKey);
    let Some(sw_src) = sw_digest_err.source() else {
        panic!("expected SecretWrapperError as Error::source");
    };
    assert_eq!(
        sw_src.downcast_ref::<SecretWrapperError>(),
        Some(&SecretWrapperError::EmptyDigestKey)
    );
    assert_eq!(
        overflow_res,
        Err(ChainErrorDigestError::TranscriptLengthOverflow)
    );
    assert!(
        ChainErrorDigestError::TranscriptLengthOverflow
            .source()
            .is_none()
    );
    let rendered = format!("{first} / {first:?}");
    assert!(!rendered.contains("ALPHA_SINGLE_USE"));
    assert!(rendered.contains(ChainDisposition::PreEffectFailure.name()));
    assert!(rendered.contains(ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints.name()));
    let admission_err = ChainErrorDomainAdmissionError::UnknownIdentifierName {
        domain: ChainErrorDomain::Disposition,
    };
    assert!(admission_err.source().is_none());
    assert!(format!("{admission_err}").contains(ChainErrorDomain::Disposition.name()));
    assert!(
        ChainErrorInvariantViolation::MemberSourceRequiresChainIdentifier
            .source()
            .is_none()
    );
} // chain_error_outer_equality_diagnostics_and_keyed_digest_hold
