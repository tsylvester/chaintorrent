//! Unit tests for `test-support` closed contract sets and [`IdentityContractError`] `Display` and `std::error::Error::source` across [`super`].

use std::collections::BTreeSet;
use std::error::Error as _;

use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use crate::acceptance::IdentityCompositionRefusal;
use crate::declaration::{
    DidAnchorRecordFormDescriptor, EscrowIdentityCommitmentFormDescriptor, IdentityCapabilityLayer,
    IdentityDeclarationError, IdentityOperationKind, IdentityOutputSlotForms,
    PublisherAuthorityBindingFormDescriptor,
};
use crate::error::{
    IdentityDisposition, IdentityError, IdentityRecoverableDisposition,
    IdentityRecoverableRefusalDetail, IdentityRecoverableRefusalErrorParams,
    IdentityRecoveryAction,
};

use super::test_fixtures::build_secret_single_use_input;
use super::{
    IdentityConsumerExpectedRefusalKind, IdentityContractCheck, IdentityContractError,
    IdentityUnacceptedFormVariant,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IW-01@v3, IW-03@v3, PC-01@v3, PC-02@v3, S42@v3, BRANCH-CONTRACT-CLOSED-SET-ORDER-AND-SPELLING
/// Contract: IdentityContractCheck::ALL and IdentityConsumerExpectedRefusalKind::ALL are strictly ascending in derived Ord order matching BTreeSet iteration with distinct canonical snake-case names, and IdentityUnacceptedFormVariant orders by variant then carried descriptor while delegating name() to the carried descriptor.
/// Arrange: ALL arrays of IdentityContractCheck and IdentityConsumerExpectedRefusalKind plus an ordered list spanning all ten IdentityUnacceptedFormVariant arms.
/// Act: check strict ascending pairwise ordering, BTreeSet iteration order, and name() output across every variant.
/// Assert: ALL and BTreeSet orders match identically, all spellings match their canonical snake-case strings, and every IdentityUnacceptedFormVariant::name() equals its carried descriptor's name().
#[test]
fn contract_closed_sets_preserve_strict_ord_order_and_canonical_spellings() {
    // Arrange
    let checks = IdentityContractCheck::ALL;
    let refusal_kinds = IdentityConsumerExpectedRefusalKind::ALL;
    let unaccepted_variants = [
        IdentityUnacceptedFormVariant::PublisherBinding(
            PublisherAuthorityBindingFormDescriptor::BaseEvmIdentityBinding,
        ),
        IdentityUnacceptedFormVariant::PublisherBinding(
            PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
        ),
        IdentityUnacceptedFormVariant::Principal(PrincipalIdFormDescriptor::EvmBytes20),
        IdentityUnacceptedFormVariant::Handshake(
            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
        ),
        IdentityUnacceptedFormVariant::PqAnchor(
            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        ),
        IdentityUnacceptedFormVariant::DidAnchor(DidDocumentAnchorFormDescriptor::OnChainJcsDigest),
        IdentityUnacceptedFormVariant::ReplayKeyingMode(ReplayKeyingModeIdentifier::IntentCounter),
        IdentityUnacceptedFormVariant::EnvelopePublicKey(
            EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
        ),
        IdentityUnacceptedFormVariant::PopStatement(
            PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
        ),
        IdentityUnacceptedFormVariant::Escrow(
            EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
        ),
        IdentityUnacceptedFormVariant::UpstreamAttestation(
            UpstreamAttestationPresence::RecordedAbsence,
        ),
    ];

    // Act
    let checks_set: Vec<IdentityContractCheck> = checks
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let check_names: Vec<&str> = checks.iter().map(|c| c.name()).collect();
    let kinds_set: Vec<IdentityConsumerExpectedRefusalKind> = refusal_kinds
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let kind_names: Vec<&str> = refusal_kinds.iter().map(|k| k.name()).collect();
    let variant_names: Vec<&str> = unaccepted_variants.iter().map(|v| v.name()).collect();

    // Assert
    assert!(checks.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(checks_set, checks.to_vec());
    assert_eq!(
        check_names,
        vec![
            "producer_case_admitted",
            "producer_output_receipt_decoded",
            "producer_declared_coverage_complete",
            "consumer_accepted_succeeded",
            "consumer_unaccepted_form_refused",
            "consumer_bound_admitted",
            "consumer_outside_bound_refused",
            "consumer_malformed_encoding_value_refusal",
        ]
    );
    assert!(refusal_kinds.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(kinds_set, refusal_kinds.to_vec());
    assert_eq!(
        kind_names,
        vec!["outside_declared_bound", "malformed_encoding"]
    );
    assert!(unaccepted_variants.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(
        variant_names,
        vec![
            PublisherAuthorityBindingFormDescriptor::BaseEvmIdentityBinding.name(),
            PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher.name(),
            PrincipalIdFormDescriptor::EvmBytes20.name(),
            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner.name(),
            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor.name(),
            DidDocumentAnchorFormDescriptor::OnChainJcsDigest.name(),
            ReplayKeyingModeIdentifier::IntentCounter.name(),
            EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral.name(),
            PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding.name(),
            EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow.name(),
            UpstreamAttestationPresence::RecordedAbsence.name(),
        ]
    );
} // contract_closed_sets_preserve_strict_ord_order_and_canonical_spellings

/// Covers: IW-01@v3, IW-03@v3, PC-01@v3, PC-02@v3, S42@v3, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE
/// Contract: Every IdentityContractError variant formats secret-free Display text with canonical name() spellings and returns the exact chained Error::source() on wrapped variants and None on self-contained variants.
/// Arrange: all 24 IdentityContractError variants including secret-backed IdentityError values in boxed error variants.
/// Act: render Display and inspect Error::source() across all 24 variants.
/// Assert: IdentityContractError is Send + Sync + 'static, every Display string is non-empty and omits secret bytes while containing canonical spellings, and Error::source() matches the exact chained type or None on every variant.
#[test]
fn contract_error_display_and_source_cover_all_variants_secret_free() {
    // Arrange
    assert_send_sync_static::<IdentityContractError>();
    let (_, secret_wrapper_a) = build_secret_single_use_input();
    let (_, secret_wrapper_b) = build_secret_single_use_input();
    let make_secret_identity_error = |wrapper| {
        IdentityError::from_recoverable_refusal(IdentityRecoverableRefusalErrorParams {
            disposition: IdentityRecoverableDisposition::ValueRefusal,
            operation: IdentityOperationKind::BindPublisherAuthority,
            capability_layer: IdentityCapabilityLayer::PrincipalAccount,
            recovery_action: IdentityRecoveryAction::ProvideAcceptedSlotForm,
            detail: IdentityRecoverableRefusalDetail::Declaration(
                IdentityDeclarationError::ZeroAssetRoot,
            ),
            unconsumed_single_use_inputs: vec![wrapper],
        })
    };
    let refusal = IdentityCompositionRefusal::UnsupportedOperation {
        operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
    };

    let err_producer_not_admitted = IdentityContractError::ProducerCaseNotAdmitted {
        case_index: 2,
        refusal,
    };
    let err_producer_call_failed = IdentityContractError::ProducerCallFailed {
        case_index: 3,
        error: Box::new(make_secret_identity_error(secret_wrapper_a)),
    };
    let err_receipt_decode = IdentityContractError::ProducerOutputReceiptDecodeFailed {
        case_index: 4,
        error: IdentityDeclarationError::ZeroAssetRoot,
    };
    let err_wrong_detail = IdentityContractError::UnacceptedCaseWrongRefusalDetail {
        case_index: 5,
        error: Box::new(make_secret_identity_error(secret_wrapper_b)),
    };
    let err_bound_not_admitted = IdentityContractError::BoundOrMalformedCaseNotAdmitted {
        case_index: 6,
        expected_refusal_kind: IdentityConsumerExpectedRefusalKind::OutsideDeclaredBound,
        refusal,
    };

    let self_contained: Vec<(IdentityContractError, &str)> = vec![
        (IdentityContractError::EmptyCaseList, "empty"),
        (IdentityContractError::EmptyBoundCases, "bound"),
        (
            IdentityContractError::EmptyMalformedEncodingCases,
            "malformed",
        ),
        (
            IdentityContractError::ProducerOutputOperationMismatch {
                case_index: 1,
                expected_operation: IdentityOperationKind::BindPublisherAuthority,
                actual_operation: IdentityOperationKind::VerifyDidAnchor,
            },
            IdentityOperationKind::BindPublisherAuthority.name(),
        ),
        (
            IdentityContractError::MissingSupportedOperationCoverage {
                operation: IdentityOperationKind::ConstructDidAnchor,
            },
            IdentityOperationKind::ConstructDidAnchor.name(),
        ),
        (
            IdentityContractError::MissingAcceptedChainCoverage {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
            },
            SuiteChainFormsIdentifier::ChainPq.name(),
        ),
        (
            IdentityContractError::MissingAcceptedPublisherBindingFormCoverage {
                binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            },
            PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher.name(),
        ),
        (
            IdentityContractError::MissingAcceptedEscrowFormCoverage {
                escrow_form: EscrowIdentityCommitmentFormDescriptor::AppendOnlyDeadRootReplacement,
            },
            EscrowIdentityCommitmentFormDescriptor::AppendOnlyDeadRootReplacement.name(),
        ),
        (
            IdentityContractError::MissingAcceptedDidRecordFormCoverage {
                operation: IdentityOperationKind::VerifyDidAnchor,
                did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
            },
            DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp.name(),
        ),
        (
            IdentityContractError::UnacceptedCaseUnexpectedlyAdmitted {
                case_index: 7,
                output_forms: IdentityOutputSlotForms::EscrowCommitted {
                    escrow_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
                    inherited_properties: BTreeSet::new(),
                },
            },
            EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow.name(),
        ),
        (
            IdentityContractError::UnacceptedCaseUnexpectedlySucceeded {
                case_index: 8,
                output_operation: IdentityOperationKind::BindPublisherAuthority,
            },
            IdentityOperationKind::BindPublisherAuthority.name(),
        ),
        (
            IdentityContractError::UnacceptedCaseWrongDisposition {
                case_index: 9,
                actual_disposition: IdentityDisposition::SettledPostEffectFailure,
            },
            IdentityDisposition::SettledPostEffectFailure.name(),
        ),
        (
            IdentityContractError::MissingUnacceptedOperationCoverage {
                operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
            },
            IdentityOperationKind::CommitZeroMaintainerEscrow.name(),
        ),
        (
            IdentityContractError::MissingUnacceptedChainCoverage {
                chain_forms: SuiteChainFormsIdentifier::Evm,
            },
            SuiteChainFormsIdentifier::Evm.name(),
        ),
        (
            IdentityContractError::MissingUnacceptedPostureCoverage {
                posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            },
            DeploymentAuthorityPosture::FirstFinderEscrow.name(),
        ),
        (
            IdentityContractError::MissingUnacceptedFormCoverage {
                variant: IdentityUnacceptedFormVariant::Handshake(
                    HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                ),
            },
            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner.name(),
        ),
        (
            IdentityContractError::BoundOrMalformedCaseUnexpectedlySucceeded {
                case_index: 10,
                expected_refusal_kind: IdentityConsumerExpectedRefusalKind::MalformedEncoding,
                output_operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
            },
            IdentityConsumerExpectedRefusalKind::MalformedEncoding.name(),
        ),
        (
            IdentityContractError::BoundOrMalformedCaseWrongDisposition {
                case_index: 11,
                expected_refusal_kind: IdentityConsumerExpectedRefusalKind::OutsideDeclaredBound,
                actual_disposition: IdentityDisposition::AmbiguousInFlightFailure,
            },
            IdentityDisposition::AmbiguousInFlightFailure.name(),
        ),
        (
            IdentityContractError::UnexpectedSingleUseInputRetained {
                case_index: 12,
                retained_count: 1,
            },
            "12",
        ),
    ];

    // Act
    let producer_not_admitted_source = err_producer_not_admitted
        .source()
        .and_then(|s| s.downcast_ref::<IdentityCompositionRefusal>())
        .copied();
    let producer_not_admitted_text = err_producer_not_admitted.to_string();
    let producer_call_failed_has_source = err_producer_call_failed
        .source()
        .and_then(|s| s.downcast_ref::<IdentityError>())
        .is_some();
    let call_failed_text = err_producer_call_failed.to_string();
    let receipt_decode_source = err_receipt_decode
        .source()
        .and_then(|s| s.downcast_ref::<IdentityDeclarationError>())
        .cloned();
    let receipt_decode_text = err_receipt_decode.to_string();
    let wrong_detail_has_source = err_wrong_detail
        .source()
        .and_then(|s| s.downcast_ref::<IdentityError>())
        .is_some();
    let wrong_detail_text = err_wrong_detail.to_string();
    let bound_not_admitted_source = err_bound_not_admitted
        .source()
        .and_then(|s| s.downcast_ref::<IdentityCompositionRefusal>())
        .copied();
    let bound_not_admitted_text = err_bound_not_admitted.to_string();
    let self_contained_results: Vec<(String, bool, &str)> = self_contained
        .into_iter()
        .map(|(err, expected_substring)| {
            (err.to_string(), err.source().is_none(), expected_substring)
        })
        .collect();

    // Assert
    assert_eq!(producer_not_admitted_source, Some(refusal));
    assert!(producer_not_admitted_text.contains("2"));
    assert!(producer_call_failed_has_source);
    assert!(call_failed_text.contains("3"));
    assert!(!call_failed_text.contains("CALL_TEST_SECRET_BYTES"));
    assert_eq!(
        receipt_decode_source,
        Some(IdentityDeclarationError::ZeroAssetRoot)
    );
    assert!(receipt_decode_text.contains("4"));
    assert!(wrong_detail_has_source);
    assert!(wrong_detail_text.contains("5"));
    assert!(!wrong_detail_text.contains("CALL_TEST_SECRET_BYTES"));
    assert_eq!(bound_not_admitted_source, Some(refusal));
    assert!(bound_not_admitted_text.contains("6"));
    assert!(
        bound_not_admitted_text
            .contains(IdentityConsumerExpectedRefusalKind::OutsideDeclaredBound.name())
    );
    assert_eq!(self_contained_results.len(), 19);
    for (rendered, source_is_none, expected_substring) in self_contained_results {
        assert!(rendered.contains(expected_substring));
        assert!(source_is_none);
    }
} // contract_error_display_and_source_cover_all_variants_secret_free
