//! Unit tests covering `SubmissionDeclarationError` `Display`/source downcasting and `run_submission_declaration_form_conformance` (`LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-11`, `X33`).

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, IntentAndVoucherFormsError,
};
use protocol_products::key_commitment::{
    KeyCommitmentError, ReplayKeyingModeIdentifier, SignatureSchemeId,
    TlsProfileDescriptorFormDescriptor,
};

use super::interface::{
    MAX_SPONSOR_UNITS, MIN_SPONSOR_UNITS, QuotaAllowanceFormDescriptor,
    SponsorshipEnvelopeFormDescriptor, SubmissionCrashRepetitionPolicy,
    SubmissionDeclarationDomain, SubmissionDeclarationError, SubmissionDeclarationSetKind,
    SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier, SubmissionOperationKind,
    SubmissionOutputProperty, SubmissionPaymentClassForm, SubmissionReceiptFormDescriptor,
    SubmissionSettlementStatus,
};
use super::mock::{
    SubmissionDeclarationConformanceDepsOverrides, SubmissionDeclarationConformanceParamsOverrides,
    SubmissionDeclarationConformancePayloadOverrides, SubmissionReceiptReceiptParamsOverrides,
    arb_malformed_submission_receipt, build_submission_declaration_conformance_deps,
    build_submission_declaration_conformance_params,
    build_submission_declaration_conformance_payload, build_submission_receipt_receipt_params,
    run_submission_declaration_form_conformance,
};

/// Covers: LC-13, LC07, RO-01, RO-02, XA-11, X33, BRANCH-ERROR-DISPLAY-AND-SOURCE, BRANCH-CONFORMANCE-REGRESSION-AND-VALID-ROUNDTRIP
/// Contract: SubmissionDeclarationError formats every variant cleanly and returns Some(source) solely for its five callee-error variants; run_submission_declaration_form_conformance replays regressions and passes all seeded valid/malformed checks.
/// Arrange: callee-wrapping and leaf SubmissionDeclarationError variants, plus conformance deps, params (8 cases), and default regression payload.
/// Act: inspect Display and Error::source on error variants, and run run_submission_declaration_form_conformance.
/// Assert: callee variants downcast to their exact upstream error type while leaf variants return None; conformance runner returns Ok with expected cases_verified count.
#[test]
fn error_display_source_and_form_conformance_runner_succeed() {
    // Arrange
    let secret_err = SubmissionDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey);
    let idem_err = SubmissionDeclarationError::IdempotencyPrimitive(
        IdempotencyPrimitiveError::EmptyFingerprintDigestKey,
    );
    let dep_err = SubmissionDeclarationError::DeploymentIdentity(
        DeploymentIdentityError::EmptyProductEncoding,
    );
    let key_err =
        SubmissionDeclarationError::KeyCommitment(KeyCommitmentError::ZeroRttEarlyDataEnabled);
    let intent_err =
        SubmissionDeclarationError::IntentAndVoucherForms(IntentAndVoucherFormsError::ZeroChainId);
    let leaf_variants = [
        SubmissionDeclarationError::EmptyCanonicalEncoding,
        SubmissionDeclarationError::UnsupportedEncodingVersion { wire_code: 9 },
        SubmissionDeclarationError::TruncatedCanonicalFrame {
            expected_min_bytes: 10,
            actual_bytes: 2,
        },
        SubmissionDeclarationError::TrailingCanonicalBytes {
            consumed_bytes: 10,
            actual_bytes: 12,
        },
        SubmissionDeclarationError::InvalidBooleanWireByte { byte: 3 },
        SubmissionDeclarationError::UnknownIdentifierName {
            domain: SubmissionDeclarationDomain::SubmissionMember,
            unrecognized_name: "bundler".to_owned(),
        },
        SubmissionDeclarationError::UnknownWireCode {
            domain: SubmissionDeclarationDomain::SubmissionMember,
            wire_code: 0,
        },
        SubmissionDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: 40_000,
            max_bytes: 32_768,
        },
        SubmissionDeclarationError::DigestTranscriptLengthOverflow {
            context_bytes: 1,
            encoding_bytes: 1,
        },
        SubmissionDeclarationError::PrincipalFormNamespaceMismatch {
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
        SubmissionDeclarationError::ZeroExpiryTimestamp,
        SubmissionDeclarationError::ZeroUnsignedIntentCommitment,
        SubmissionDeclarationError::InvalidReplayKeyingMode {
            actual_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
        },
        SubmissionDeclarationError::SponsorshipFormMismatch {
            expected_form: SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
            actual_form: SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87,
        },
        SubmissionDeclarationError::SponsorshipNamespaceMismatch {
            expected_namespace: Caip2ChainNamespace::Eip155,
            actual_namespace: Caip2ChainNamespace::ChainPq,
        },
        SubmissionDeclarationError::SponsorMatchesBeneficiary,
        SubmissionDeclarationError::SponsorUnitsOutOfBounds {
            actual_units: 0,
            min_units: MIN_SPONSOR_UNITS,
            max_units: MAX_SPONSOR_UNITS,
        },
        SubmissionDeclarationError::SponsorSchemeDisallowed {
            form_descriptor: SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87,
            scheme_id: SignatureSchemeId::Secp256k1,
        },
        SubmissionDeclarationError::ZeroSponsorKeyCommitment,
        SubmissionDeclarationError::SponsorSignatureLengthOutOfBounds {
            scheme_id: SignatureSchemeId::Secp256k1,
            min_bytes: 64,
            max_bytes: 65,
            actual_bytes: 10,
        },
        SubmissionDeclarationError::ZeroSponsorSignatureBytes {
            scheme_id: SignatureSchemeId::Secp256k1,
        },
        SubmissionDeclarationError::QuotaFormMismatch {
            expected_form: QuotaAllowanceFormDescriptor::PeriodicWindow,
            actual_form: QuotaAllowanceFormDescriptor::AllowedActions,
        },
        SubmissionDeclarationError::GranterMatchesGrantee,
        SubmissionDeclarationError::QuotaUnitsOutOfBounds {
            actual_units: 0,
            min_units: 1,
            max_units: 10,
        },
        SubmissionDeclarationError::QuotaRemainingExceedsLimit {
            remaining_units: 2,
            limit_units: 1,
        },
        SubmissionDeclarationError::QuotaPeriodDurationOutOfBounds {
            actual_seconds: 0,
            min_seconds: 1,
            max_seconds: 10,
        },
        SubmissionDeclarationError::QuotaPeriodLimitExceedsTotal {
            period_limit_units: 2,
            total_limit_units: 1,
        },
        SubmissionDeclarationError::ZeroQuotaPeriodResetTimestamp,
        SubmissionDeclarationError::MissingQuotaPeriodicWindow,
        SubmissionDeclarationError::UnexpectedQuotaPeriodicWindow,
        SubmissionDeclarationError::EmptyQuotaAllowedActions,
        SubmissionDeclarationError::UnexpectedQuotaAllowedActions,
        SubmissionDeclarationError::QuotaAllowedActionCountExceedsMaximum {
            actual_count: 26,
            max_count: 25,
        },
        SubmissionDeclarationError::NonAscendingQuotaActionWireCode {
            previous_wire_code: 9,
            offending_wire_code: 7,
        },
        SubmissionDeclarationError::UnsponsorableActionRefused {
            action_kind: IntentActionKind::Lock,
        },
        SubmissionDeclarationError::ActionNotAdmittedByQuota {
            action_kind: IntentActionKind::Deliver,
        },
        SubmissionDeclarationError::QuotaExpired {
            now_unix_seconds: 20,
            expires_at_unix_seconds: 10,
        },
        SubmissionDeclarationError::ZeroQuotaDebitUnits,
        SubmissionDeclarationError::InsufficientQuotaUnits {
            requested_units: 20,
            available_units: 10,
        },
        SubmissionDeclarationError::ReceiptFormMismatch {
            expected_form: SubmissionReceiptFormDescriptor::OnChainCommit,
            actual_form: SubmissionReceiptFormDescriptor::ConfirmedSettlement,
        },
        SubmissionDeclarationError::ReceiptFinalityMismatch {
            expected_mode: SubmissionFinalityMode::Terminal,
            actual_mode: SubmissionFinalityMode::Compensable,
        },
        SubmissionDeclarationError::ReceiptStatusDisallowedForForm {
            form_descriptor: SubmissionReceiptFormDescriptor::OnChainCommit,
            status: SubmissionSettlementStatus::ObservedRefusal,
        },
        SubmissionDeclarationError::ZeroTxOrOperationId,
        SubmissionDeclarationError::ZeroSettlementTimestamp,
        SubmissionDeclarationError::SelfFundedSponsorshipUnitsNonzero { actual_units: 1 },
        SubmissionDeclarationError::NonCanonicalReencoding,
        SubmissionDeclarationError::OutcomeIdentifierMismatch {
            expected_identifier: SubmissionIdentifier::SelfFunded,
            actual_identifier: SubmissionIdentifier::Relayer,
        },
        SubmissionDeclarationError::OutcomeDeduplicationKeyMismatch,
        SubmissionDeclarationError::OutcomeRecordVersionMismatch {
            expected_version: SettlementOutcomeRecordVersion::V1,
            actual_version: SettlementOutcomeRecordVersion::V1,
        },
        SubmissionDeclarationError::OutcomeEnvelopeSlotCountInvalid { actual_count: 2 },
        SubmissionDeclarationError::OutcomeEnvelopeSlotIndexInvalid {
            actual_slot_index: 1,
        },
        SubmissionDeclarationError::OutcomeEnvelopeSlotCustodyInvalid {
            actual_mode: OutputSlotCustodyMode::EncryptedMultiUse,
        },
        SubmissionDeclarationError::SignedIntentNamespaceMismatch {
            expected_namespace: Caip2ChainNamespace::Eip155,
            actual_namespace: Caip2ChainNamespace::ChainPq,
        },
        SubmissionDeclarationError::OperationFinalityMismatch {
            operation_kind: SubmissionOperationKind::QueryReceipt,
            finality_mode: SubmissionFinalityMode::Terminal,
        },
        SubmissionDeclarationError::NonzeroPaidRequiresSelfFunded {
            funding_mode: SubmissionFundingMode::Sponsored,
            payment_class: SubmissionPaymentClassForm::NonzeroPaidNative,
        },
        SubmissionDeclarationError::PricedSubmissionTierBelowSoft {
            actual_tier: SettlementTierIdentifier::Included,
        },
        SubmissionDeclarationError::SelfFundedForbidsSponsorship,
        SubmissionDeclarationError::SponsoredPlanRequiresMechanism,
        SubmissionDeclarationError::CallPayloadBoundOutOfBounds {
            actual_bytes: 0,
            min_bytes: 1,
            max_bytes: 10,
        },
        SubmissionDeclarationError::DeadlineMillisOutOfBounds {
            actual_millis: 1,
            min_millis: 100,
            max_millis: 300_000,
        },
        SubmissionDeclarationError::EmptyDeclarationSet {
            set_kind: SubmissionDeclarationSetKind::AcceptedActions,
        },
        SubmissionDeclarationError::ZeroRttMustBeDisabled,
        SubmissionDeclarationError::UnexpectedInnerFamilySelection,
        SubmissionDeclarationError::InvalidIrreversibleOperationSet,
        SubmissionDeclarationError::MissingCompensableHooks,
        SubmissionDeclarationError::UnexpectedCompensableHooks {
            finality_mode: SubmissionFinalityMode::Terminal,
        },
        SubmissionDeclarationError::InvalidPostEffectRefusalDeclaration,
        SubmissionDeclarationError::CrashRepetitionPolicyMismatch {
            expected_policy: SubmissionCrashRepetitionPolicy::KeyedLeaseReconciliation,
            actual_policy: SubmissionCrashRepetitionPolicy::DirectIdempotentRetry,
        },
        SubmissionDeclarationError::IncompleteOutputFieldInheritance {
            missing_property: SubmissionOutputProperty::ChainId,
        },
        SubmissionDeclarationError::TlsProfileFormNotAccepted {
            actual_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        },
    ];
    let deps = build_submission_declaration_conformance_deps(
        SubmissionDeclarationConformanceDepsOverrides,
    );
    let params = build_submission_declaration_conformance_params(
        SubmissionDeclarationConformanceParamsOverrides {
            proptest_cases: Some(8),
            seed: Some([0x7E_u8; 32]),
        },
    );
    let payload = build_submission_declaration_conformance_payload(
        SubmissionDeclarationConformancePayloadOverrides::default(),
    );

    // Act
    let conformance = run_submission_declaration_form_conformance(&deps, params, payload);

    // Assert
    assert!(!secret_err.to_string().is_empty());
    assert_eq!(
        secret_err
            .source()
            .and_then(|s| s.downcast_ref::<SecretWrapperError>()),
        Some(&SecretWrapperError::EmptyDigestKey)
    );
    assert!(!idem_err.to_string().is_empty());
    assert_eq!(
        idem_err
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>()),
        Some(&IdempotencyPrimitiveError::EmptyFingerprintDigestKey)
    );
    assert!(!dep_err.to_string().is_empty());
    assert_eq!(
        dep_err
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&DeploymentIdentityError::EmptyProductEncoding)
    );
    assert!(!key_err.to_string().is_empty());
    assert_eq!(
        key_err
            .source()
            .and_then(|s| s.downcast_ref::<KeyCommitmentError>()),
        Some(&KeyCommitmentError::ZeroRttEarlyDataEnabled)
    );
    assert!(!intent_err.to_string().is_empty());
    assert_eq!(
        intent_err
            .source()
            .and_then(|s| s.downcast_ref::<IntentAndVoucherFormsError>()),
        Some(&IntentAndVoucherFormsError::ZeroChainId)
    );
    for err in &leaf_variants {
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_none());
    }
    let summary = conformance.expect("form conformance runner succeeds");
    assert_eq!(summary.cases_verified, 1 + 1 + 8 * 8);
} // error_display_source_and_form_conformance_runner_succeed

/// Covers: LC-13, RO-01, RO-02, X33, BRANCH-RECEIPT-ENCODE-AND-DECODE, BRANCH-CONFORMANCE-REGRESSION-AND-VALID-ROUNDTRIP
/// Contract: arb_malformed_submission_receipt emits malformed SubmissionReceipt instances across every SubmissionReceiptFormDescriptor variant (ProvisionalReservation, OnChainCommit, ConfirmedSettlement), and every emitted instance fails SubmissionReceipt::decode_receipt.
/// Arrange: deterministic ChaCha TestRunner seeded with [0x5C_u8; 32] drawing 64 samples from arb_malformed_submission_receipt.
/// Act: record each sample's form_descriptor and invoke SubmissionReceipt::decode_receipt with accepted_form equal to that form_descriptor.
/// Assert: observed form descriptors equal SubmissionReceiptFormDescriptor::ALL, all 64 samples are evaluated, and every sampled instance returns Err from decode_receipt.
#[test]
fn arb_malformed_submission_receipt_covers_all_form_descriptors_and_fails_decode() {
    // Arrange
    let config = Config {
        failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
        ..Config::default()
    };
    let mut runner = TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x5C_u8; 32]),
    );
    let strategy = arb_malformed_submission_receipt();
    let expected_forms: BTreeSet<SubmissionReceiptFormDescriptor> =
        SubmissionReceiptFormDescriptor::ALL.into_iter().collect();

    // Act
    let mut seen_forms = BTreeSet::new();
    let mut decoded_results = Vec::with_capacity(64);
    for _ in 0..64 {
        let sample = strategy
            .new_tree(&mut runner)
            .expect("malformed submission receipt strategy generates value")
            .current();
        let form = sample.form_descriptor();
        seen_forms.insert(form);
        let decoded = sample.decode_receipt(build_submission_receipt_receipt_params(
            SubmissionReceiptReceiptParamsOverrides {
                accepted_form: Some(form),
            },
        ));
        decoded_results.push(decoded);
    }

    // Assert
    assert_eq!(seen_forms, expected_forms);
    assert_eq!(decoded_results.len(), 64);
    for (idx, decoded) in decoded_results.into_iter().enumerate() {
        assert!(decoded.is_err(), "sample {idx} must fail decode_receipt");
    }
} // arb_malformed_submission_receipt_covers_all_form_descriptors_and_fails_decode
