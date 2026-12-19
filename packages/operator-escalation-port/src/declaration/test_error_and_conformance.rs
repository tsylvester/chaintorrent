//! Unit and conformance tests for [`super::OperatorEscalationDeclarationError`] (`Display` and `Error::source`) and [`super::run_operator_escalation_declaration_conformance_suite`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{IdempotencyPrimitiveError, IdempotencyScopeKind};
use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapperError};
use protocol_products::credential_forms::{CredentialFormsDomain, CredentialFormsError};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentAndVoucherFormsError,
};
use protocol_products::key_commitment::{KeyCommitmentError, ReplayKeyingModeIdentifier};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCommitmentError};

use super::{
    EscalatedDurableJobState, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationAlertProductConstructorParamsOverrides, OperatorEscalationConformanceCheck,
    OperatorEscalationConformanceDepsOverrides, OperatorEscalationConformanceError,
    OperatorEscalationConformanceParamsOverrides, OperatorEscalationConformancePayloadOverrides,
    OperatorEscalationDeclarationError, OperatorEscalationDomain, OperatorEscalationFinalityMode,
    OperatorEscalationIncidentKind, OperatorEscalationProductSample,
    OperatorEscalationReceiptFormDescriptor, OperatorEscalationRegressionCase,
    OperatorEscalationRegressionCaseOverrides, build_operator_escalation_alert_product,
    build_operator_escalation_conformance_deps, build_operator_escalation_conformance_params,
    build_operator_escalation_conformance_payload, build_operator_escalation_regression_case,
    build_raw_operator_escalation_alert_product,
    run_operator_escalation_declaration_conformance_suite,
};

/// Covers: XA-04@v2, RO-05, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-UPSTREAM, BRANCH-ERROR-SOURCE-NONE
/// Contract: OperatorEscalationDeclarationError::fmt formats secret-free messages across all upstream and local variants without echoing untrusted identifier strings, and Error::source surfaces all 7 upstream callee errors for type-preserving downcasting while returning None on every local variant.
/// Arrange: all 7 upstream error wrapper variants and all local declaration, custody, protocol-anchor, compensation-trail, framing, and digest variants (including an UnknownIdentifierName holding marker "RAW_SECRET_TEXT").
/// Act: format every error variant via Display and inspect std::error::Error::source() with reference downcasting.
/// Assert: all 7 upstream variants downcast by reference to their exact inner error, every local variant returns None from source(), and no Display string contains "RAW_SECRET_TEXT".
#[test]
fn declaration_error_formats_secret_free_messages_and_exposes_all_seven_upstream_sources() {
    // Arrange
    let sw_inner = SecretWrapperError::EmptyDigestKey;
    let idem_inner = IdempotencyPrimitiveError::ZeroFencingToken;
    let dep_inner = DeploymentIdentityError::ZeroDeploymentId;
    let merkle_inner = MerkleCommitmentError::AllZeroMerkleRoot {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let kc_inner = KeyCommitmentError::EmptyProductEncoding;
    let cred_inner = CredentialFormsError::UnknownWireCode {
        domain: CredentialFormsDomain::CredentialForm,
        wire_code: 99,
    };
    let iv_inner = IntentAndVoucherFormsError::ZeroVoucherNonce;

    let sw_err = OperatorEscalationDeclarationError::SecretWrapper(sw_inner);
    let idem_err = OperatorEscalationDeclarationError::IdempotencyPrimitive(idem_inner);
    let dep_err = OperatorEscalationDeclarationError::DeploymentIdentity(dep_inner.clone());
    let merkle_err = OperatorEscalationDeclarationError::MerkleCommitment(merkle_inner.clone());
    let kc_err = OperatorEscalationDeclarationError::KeyCommitment(kc_inner.clone());
    let cred_err = OperatorEscalationDeclarationError::CredentialForms(cred_inner.clone());
    let iv_err = OperatorEscalationDeclarationError::IntentAndVoucherForms(iv_inner.clone());

    let local_variants = [
        OperatorEscalationDeclarationError::UnknownIdentifierName {
            domain: OperatorEscalationDomain::MemberIdentifier,
            unrecognized_name: "RAW_SECRET_TEXT".to_owned(),
        },
        OperatorEscalationDeclarationError::UnknownWireCode {
            domain: OperatorEscalationDomain::AlertForm,
            wire_code: 0,
        },
        OperatorEscalationDeclarationError::EmptyAcceptedAlertForms,
        OperatorEscalationDeclarationError::CrossSlotRelationUnsupportedForSingleSlotFamily,
        OperatorEscalationDeclarationError::InnerFamilySelectionsForbiddenOnLeafPort,
        OperatorEscalationDeclarationError::IrreversibleSideEffectRequired,
        OperatorEscalationDeclarationError::NonResumableFinalityMode {
            attempted_mode: OperatorEscalationFinalityMode::Compensable,
        },
        OperatorEscalationDeclarationError::RefusalAfterOwnEffectForbiddenForResumableFinality,
        OperatorEscalationDeclarationError::AlertFormViewMismatch {
            declared_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            view_form: OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
        },
        OperatorEscalationDeclarationError::AlertReceiptFormMismatch {
            accepted_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            actual_form: OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
        },
        OperatorEscalationDeclarationError::AcknowledgementReceiptFormMismatch {
            accepted_form: OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
            actual_form: OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded,
        },
        OperatorEscalationDeclarationError::IncompatibleIdempotencyScopeForIncident {
            incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
            scope_kind: IdempotencyScopeKind::SagaCompensation,
        },
        OperatorEscalationDeclarationError::EscalationTimestampPrecedesIssueTime {
            issued_at_unix_millis: 100,
            actual_unix_millis: 99,
        },
        OperatorEscalationDeclarationError::AttemptCountOutOfBounds {
            attempt_count: 0,
            min_attempts: 1,
            max_attempts: 65_535,
        },
        OperatorEscalationDeclarationError::IncompatibleDurableJobStateForIncident {
            incident_kind: OperatorEscalationIncidentKind::CompensationFailure,
            durable_job_state: EscalatedDurableJobState::FinalizerBlocked,
        },
        OperatorEscalationDeclarationError::MemoryOnlyCustodySecretForbidden {
            material_kind: SecretMaterialKind::PieceGroupKey,
        },
        OperatorEscalationDeclarationError::CustodiedSecretByteLengthOutOfBounds {
            declared_byte_length: 0,
            min_bytes: 1,
            max_bytes: 8_388_608,
        },
        OperatorEscalationDeclarationError::CustodiedSingleUseByteLengthOutOfBounds {
            declared_byte_length: 0,
            min_bytes: 1,
            max_bytes: 8_388_608,
        },
        OperatorEscalationDeclarationError::ProtocolChainNamespaceMismatch {
            expected_namespace: Caip2ChainNamespace::Eip155,
            actual_namespace: Caip2ChainNamespace::ChainPq,
        },
        OperatorEscalationDeclarationError::ProtocolPrincipalFormMismatch {
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
        OperatorEscalationDeclarationError::ProtocolEntitlementFormMismatch {
            expected_form: EntitlementIdFormDescriptor::EvmUint256,
            actual_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        },
        OperatorEscalationDeclarationError::InvalidRotationReplayWitness {
            replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
            rotation_counter: 0,
        },
        OperatorEscalationDeclarationError::EmptyCompensationTrail,
        OperatorEscalationDeclarationError::CompensationTrailExceedsMaximum {
            actual_steps: 33,
            max_steps: 32,
        },
        OperatorEscalationDeclarationError::InvalidCompensationStepScope {
            scope_kind: IdempotencyScopeKind::StageExecution,
        },
        OperatorEscalationDeclarationError::CompensationStepCorrelationMismatch,
        OperatorEscalationDeclarationError::EmptyProductEncoding,
        OperatorEscalationDeclarationError::ProductEncodingExceedsMaximum {
            actual_bytes: 9_000,
            max_bytes: 8_192,
        },
        OperatorEscalationDeclarationError::UnsupportedEncodingVersion { wire_code: 9 },
        OperatorEscalationDeclarationError::TruncatedCanonicalFrame {
            expected_min_bytes: 8,
            remaining_bytes: 3,
        },
        OperatorEscalationDeclarationError::MalformedCanonicalOptionTag { tag_value: 2 },
        OperatorEscalationDeclarationError::MalformedSecretMaterialTag { tag_value: 99 },
        OperatorEscalationDeclarationError::MalformedSingleUseFormTag { tag_value: 99 },
        OperatorEscalationDeclarationError::MalformedPublicSingleUseMaterialTag { tag_value: 99 },
        OperatorEscalationDeclarationError::MalformedMerkleObjectRoleWireCode { wire_code: 99 },
        OperatorEscalationDeclarationError::MalformedReplayWitnessTag { tag_value: 99 },
        OperatorEscalationDeclarationError::MalformedCanonicalUtf8 { byte_length: 5 },
        OperatorEscalationDeclarationError::TrailingCanonicalBytes { trailing_bytes: 4 },
        OperatorEscalationDeclarationError::CanonicalLengthArithmeticOverflow,
        OperatorEscalationDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: 32_769,
            max_bytes: 32_768,
        },
        OperatorEscalationDeclarationError::DigestTranscriptLengthOverflow {
            context_bytes: 32_768,
            encoding_bytes: usize::MAX,
        },
    ];

    // Act
    let sw_source = sw_err
        .source()
        .and_then(|e| e.downcast_ref::<SecretWrapperError>());
    let idem_source = idem_err
        .source()
        .and_then(|e| e.downcast_ref::<IdempotencyPrimitiveError>());
    let dep_source = dep_err
        .source()
        .and_then(|e| e.downcast_ref::<DeploymentIdentityError>());
    let merkle_source = merkle_err
        .source()
        .and_then(|e| e.downcast_ref::<MerkleCommitmentError>());
    let kc_source = kc_err
        .source()
        .and_then(|e| e.downcast_ref::<KeyCommitmentError>());
    let cred_source = cred_err
        .source()
        .and_then(|e| e.downcast_ref::<CredentialFormsError>());
    let iv_source = iv_err
        .source()
        .and_then(|e| e.downcast_ref::<IntentAndVoucherFormsError>());

    // Assert
    assert_eq!(sw_source, Some(&sw_inner));
    assert_eq!(idem_source, Some(&idem_inner));
    assert_eq!(dep_source, Some(&dep_inner));
    assert_eq!(merkle_source, Some(&merkle_inner));
    assert_eq!(kc_source, Some(&kc_inner));
    assert_eq!(cred_source, Some(&cred_inner));
    assert_eq!(iv_source, Some(&iv_inner));
    for upstream in [
        &sw_err,
        &idem_err,
        &dep_err,
        &merkle_err,
        &kc_err,
        &cred_err,
        &iv_err,
    ] {
        assert!(!upstream.to_string().is_empty());
    }
    for local in &local_variants {
        assert!(local.source().is_none());
        let rendered = local.to_string();
        assert!(!rendered.is_empty());
        assert!(!rendered.contains("RAW_SECRET_TEXT"));
    }
} // declaration_error_formats_secret_free_messages_and_exposes_all_seven_upstream_sources

/// Covers: XA-04@v2, RO-05, BRANCH-ALERT-DECODE-RECEIPT-VALID, BRANCH-ALERT-DECODE-RECEIPT-FRAMING-OR-CONFORMANCE-REFUSED, BRANCH-RECEIPT-DECODE-RECEIPT-VALID, BRANCH-RECEIPT-DECODE-RECEIPT-FRAMING-OR-CONFORMANCE-REFUSED
/// Contract: run_operator_escalation_declaration_conformance_suite replays persisted regressions ahead of seeded proptest generation across all 6 alert forms and all 6 receipt forms, and surfaces typed conformance errors when a valid check receives malformed bytes or a malformed check receives valid bytes.
/// Arrange: built conformance deps, deterministic 8-case-per-strategy params, empty payload, plus intentional failing regression payloads.
/// Act: execute run_operator_escalation_declaration_conformance_suite on the valid suite and on both intentional failing payloads.
/// Assert: valid suite verifies all committed fixtures and seeded proptest cases cleanly, while failing payloads return ValidSampleDecodeFailed and MalformedSampleAccepted.
#[test]
fn declaration_conformance_suite_replays_regressions_and_verifies_all_forms_and_malformed_generators()
 {
    // Arrange
    let deps =
        build_operator_escalation_conformance_deps(OperatorEscalationConformanceDepsOverrides);
    let params = build_operator_escalation_conformance_params(
        OperatorEscalationConformanceParamsOverrides {
            proptest_cases: Some(8),
            seed: Some([0xA7_u8; 32]),
        },
    );
    let payload = build_operator_escalation_conformance_payload(
        OperatorEscalationConformancePayloadOverrides::default(),
    );
    let bad_valid_payload = build_operator_escalation_conformance_payload(
        OperatorEscalationConformancePayloadOverrides {
            regression_cases: Some(vec![build_operator_escalation_regression_case(
                OperatorEscalationRegressionCaseOverrides {
                    check: Some(OperatorEscalationConformanceCheck::ValidRoundTrip),
                    sample: Some(OperatorEscalationProductSample::Alert(
                        build_raw_operator_escalation_alert_product(
                            OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                            Vec::new(),
                        ),
                    )),
                },
            )]),
        },
    );
    let bad_malformed_payload = build_operator_escalation_conformance_payload(
        OperatorEscalationConformancePayloadOverrides {
            regression_cases: Some(vec![build_operator_escalation_regression_case(
                OperatorEscalationRegressionCaseOverrides {
                    check: Some(OperatorEscalationConformanceCheck::MalformedRejected),
                    sample: Some(OperatorEscalationProductSample::Alert(
                        build_operator_escalation_alert_product(
                            OperatorEscalationAlertProductConstructorParamsOverrides::default(),
                        ),
                    )),
                },
            )]),
        },
    );

    // Act
    let ok_outcome = run_operator_escalation_declaration_conformance_suite(&deps, params, payload)
        .expect("conformance suite passes across all 12 valid and malformed form pairs");
    let bad_valid_outcome =
        run_operator_escalation_declaration_conformance_suite(&deps, params, bad_valid_payload);
    let bad_malformed_outcome =
        run_operator_escalation_declaration_conformance_suite(&deps, params, bad_malformed_payload);

    // Assert
    assert!(ok_outcome.cases_verified >= 48 + 24 * 8);
    assert_eq!(
        bad_valid_outcome,
        Err(
            OperatorEscalationConformanceError::ValidSampleDecodeFailed {
                check: OperatorEscalationConformanceCheck::ValidRoundTrip,
                minimized_regression: OperatorEscalationRegressionCase {
                    check: OperatorEscalationConformanceCheck::ValidRoundTrip,
                    sample: OperatorEscalationProductSample::Alert(
                        build_raw_operator_escalation_alert_product(
                            OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                            Vec::new(),
                        ),
                    ),
                },
                error: OperatorEscalationDeclarationError::EmptyProductEncoding,
            }
        )
    );
    assert_eq!(
        bad_malformed_outcome,
        Err(
            OperatorEscalationConformanceError::MalformedSampleAccepted {
                check: OperatorEscalationConformanceCheck::MalformedRejected,
                minimized_regression: OperatorEscalationRegressionCase {
                    check: OperatorEscalationConformanceCheck::MalformedRejected,
                    sample: OperatorEscalationProductSample::Alert(
                        build_operator_escalation_alert_product(
                            OperatorEscalationAlertProductConstructorParamsOverrides::default(),
                        ),
                    ),
                },
            }
        )
    );
} // declaration_conformance_suite_replays_regressions_and_verifies_all_forms_and_malformed_generators
