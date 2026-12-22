//! Unit tests for slot-form kinds, receipt-form and key-payload mismatches, and refusal-detail admission and widening in [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingToken,
    ObservedSettlementOutcomeConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_observed_settlement_outcome,
};
use protocol_products::compatibility_suite::UpstreamAttestationPresence;
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    DeploymentBootstrapInputFormOverrides, EscrowKemAndDeliveryInputFormOverrides,
    FirstFinderDeclaredSlotKind, FirstFinderStageIdentifier, FirstFinderStageInputForm,
    FirstFinderStageOutputForm, ForegroundIngestInputFormOverrides,
    RegistrationAndSeedingInputFormOverrides, build_deployment_bootstrap_input_form,
    build_escrow_kem_and_delivery_input_form, build_foreground_ingest_input_form,
    build_registration_and_seeding_input_form,
};

use super::interface::{
    FirstFinderKeyPayloadComparison, FirstFinderKeyPayloadMismatch, FirstFinderReceiptFormMismatch,
    FirstFinderRefusalDetailKind, FirstFinderSettledRefusalDetail, FirstFinderSlotFormComparison,
    FirstFinderStageDisposition, FirstFinderStageErrorValidationError,
    FirstFinderStageRefusalDetail, FirstFinderStageSlotForm, FirstFinderValueRefusalDetail,
};
use super::mock::{
    FirstFinderKeyPayloadComparisonParamsOverrides,
    FirstFinderKeyPayloadMismatchConstructorParamsOverrides,
    FirstFinderKeyPayloadMismatchOverrides,
    FirstFinderReceiptFormMismatchConstructorParamsOverrides,
    FirstFinderReceiptFormMismatchOverrides, build_first_finder_key_payload_comparison_params,
    build_first_finder_key_payload_mismatch,
    build_first_finder_key_payload_mismatch_constructor_params,
    build_first_finder_receipt_form_mismatch,
    build_first_finder_receipt_form_mismatch_constructor_params,
};

/// Covers: FF-01, FF-02, FF-04, FF-05, FF-06, FF-07, FF-08, FF-09, CR-05, BRANCH-SLOT-FORM-INPUT-KIND, BRANCH-SLOT-FORM-OUTPUT-KIND
/// Contract: FirstFinderStageSlotForm::slot_kind maps every input slot form variant to its matching FirstFinderDeclaredSlotKind and every output variant to EmittedOutput.
/// Arrange: all four FirstFinderStageInputForm variants and one FirstFinderStageOutputForm variant wrapped in FirstFinderStageSlotForm.
/// Act: evaluate slot_kind() across all five slot forms.
/// Assert: each input variant maps to its matching input FirstFinderDeclaredSlotKind and Output maps to EmittedOutput.
#[test]
fn slot_form_derives_exact_declared_slot_kind_for_all_inputs_and_outputs() {
    // Arrange
    let ingest = FirstFinderStageSlotForm::Input(FirstFinderStageInputForm::ForegroundIngest(
        build_foreground_ingest_input_form(ForegroundIngestInputFormOverrides::default()),
    ));
    let bootstrap =
        FirstFinderStageSlotForm::Input(FirstFinderStageInputForm::DeploymentBootstrap(
            build_deployment_bootstrap_input_form(DeploymentBootstrapInputFormOverrides::default()),
        ));
    let escrow = FirstFinderStageSlotForm::Input(FirstFinderStageInputForm::EscrowKemAndDelivery(
        build_escrow_kem_and_delivery_input_form(EscrowKemAndDeliveryInputFormOverrides::default()),
    ));
    let reg = FirstFinderStageSlotForm::Input(FirstFinderStageInputForm::RegistrationAndSeeding(
        build_registration_and_seeding_input_form(
            RegistrationAndSeedingInputFormOverrides::default(),
        ),
    ));
    let output =
        FirstFinderStageSlotForm::Output(FirstFinderStageOutputForm::ForegroundCasServed {
            plaintext_root_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            upstream_attestation_presence: UpstreamAttestationPresence::SignedSourceStatement,
        });

    // Act
    let kinds = [
        ingest.slot_kind(),
        bootstrap.slot_kind(),
        escrow.slot_kind(),
        reg.slot_kind(),
        output.slot_kind(),
    ];

    // Assert
    assert_eq!(
        kinds,
        [
            FirstFinderDeclaredSlotKind::ForegroundIngest,
            FirstFinderDeclaredSlotKind::DeploymentBootstrap,
            FirstFinderDeclaredSlotKind::EscrowKemAndDelivery,
            FirstFinderDeclaredSlotKind::RegistrationAndSeeding,
            FirstFinderDeclaredSlotKind::EmittedOutput,
        ]
    );
} // slot_form_derives_exact_declared_slot_kind_for_all_inputs_and_outputs

/// Covers: FF-01, FF-02, BRANCH-RECEIPT-FORM-COMPARE-OR-TRY-NEW-IDENTICAL, BRANCH-RECEIPT-FORM-COMPARE-OR-TRY-NEW-MISMATCHED
/// Contract: Identical expected and actual forms narrow to Matched in compare_receipt_form and return IdenticalReceiptFormExpectedAndActual in try_new, while distinct forms produce a validated mismatch deriving slot_kind from expected_form.
/// Arrange: valid built FirstFinderReceiptFormMismatchConstructorParams with distinct expected and actual forms.
/// Act: compare equal forms, call try_new with equal forms, compare distinct forms, and call try_new with distinct forms.
/// Assert: equal forms yield Matched and Err(IdenticalReceiptFormExpectedAndActual); distinct forms yield identical Mismatched/Ok mismatch with expected_form, actual_form, and expected_form.slot_kind().
#[test]
fn receipt_form_mismatch_rejects_identical_forms_and_accepts_distinct_forms() {
    // Arrange
    let params = build_first_finder_receipt_form_mismatch_constructor_params(
        FirstFinderReceiptFormMismatchConstructorParamsOverrides::default(),
    );
    let expected_form = params.expected_form;
    let actual_form = params.actual_form;
    let identical_params = build_first_finder_receipt_form_mismatch_constructor_params(
        FirstFinderReceiptFormMismatchConstructorParamsOverrides {
            expected_form: Some(expected_form),
            actual_form: Some(expected_form),
        },
    );

    // Act
    let matched_cmp = expected_form.compare_receipt_form(expected_form);
    let identical_err = FirstFinderReceiptFormMismatch::try_new(identical_params);
    let mismatched_cmp = expected_form.compare_receipt_form(actual_form);
    let valid_mismatch = FirstFinderReceiptFormMismatch::try_new(params);

    // Assert
    assert_eq!(
        matched_cmp,
        FirstFinderSlotFormComparison::Matched(expected_form)
    );
    assert_eq!(
        identical_err,
        Err(
            FirstFinderStageErrorValidationError::IdenticalReceiptFormExpectedAndActual {
                slot_kind: expected_form.slot_kind(),
                form: Box::new(expected_form),
            }
        )
    );
    let expected_mismatch = valid_mismatch.expect("distinct forms construct valid mismatch");
    assert_eq!(
        mismatched_cmp,
        FirstFinderSlotFormComparison::Mismatched(expected_mismatch)
    );
    assert_eq!(expected_mismatch.slot_kind(), expected_form.slot_kind());
    assert_eq!(expected_mismatch.expected_form(), expected_form);
    assert_eq!(expected_mismatch.actual_form(), actual_form);
} // receipt_form_mismatch_rejects_identical_forms_and_accepts_distinct_forms

/// Covers: FF-03, FF-07, BRANCH-KEY-PAYLOAD-COMPARE-OR-TRY-NEW-IDENTICAL, BRANCH-KEY-PAYLOAD-COMPARE-OR-TRY-NEW-MISMATCHED
/// Contract: Identical fingerprints narrow to Matched in compare_fingerprints and return IdenticalKeyPayloadMismatchFingerprints in try_new, while distinct fingerprints produce a validated FirstFinderKeyPayloadMismatch.
/// Arrange: valid built FirstFinderKeyPayloadComparisonParams and FirstFinderKeyPayloadMismatchConstructorParams.
/// Act: run compare_fingerprints and try_new on both equal and distinct fingerprint pairs.
/// Assert: equal fingerprints yield Matched and Err(IdenticalKeyPayloadMismatchFingerprints); distinct fingerprints yield matching Mismatched/Ok mismatch preserving key and both fingerprints.
#[test]
fn key_payload_mismatch_rejects_identical_fingerprints_and_accepts_distinct_fingerprints() {
    // Arrange
    let cmp_params = build_first_finder_key_payload_comparison_params(
        FirstFinderKeyPayloadComparisonParamsOverrides::default(),
    );
    let try_params = build_first_finder_key_payload_mismatch_constructor_params(
        FirstFinderKeyPayloadMismatchConstructorParamsOverrides {
            idempotency_key: Some(cmp_params.idempotency_key),
            expected_fingerprint: Some(cmp_params.expected_fingerprint),
            actual_fingerprint: Some(cmp_params.actual_fingerprint),
        },
    );

    let identical_params = build_first_finder_key_payload_mismatch_constructor_params(
        FirstFinderKeyPayloadMismatchConstructorParamsOverrides {
            idempotency_key: Some(cmp_params.idempotency_key),
            expected_fingerprint: Some(cmp_params.expected_fingerprint),
            actual_fingerprint: Some(cmp_params.expected_fingerprint),
        },
    );
    let identical_cmp_params = build_first_finder_key_payload_comparison_params(
        FirstFinderKeyPayloadComparisonParamsOverrides {
            idempotency_key: Some(cmp_params.idempotency_key),
            expected_fingerprint: Some(cmp_params.expected_fingerprint),
            actual_fingerprint: Some(cmp_params.expected_fingerprint),
        },
    );

    // Act
    let matched_cmp = FirstFinderKeyPayloadMismatch::compare_fingerprints(identical_cmp_params);
    let identical_err = FirstFinderKeyPayloadMismatch::try_new(identical_params);
    let mismatched_cmp = FirstFinderKeyPayloadMismatch::compare_fingerprints(cmp_params);
    let valid_mismatch = FirstFinderKeyPayloadMismatch::try_new(try_params);

    // Assert
    assert_eq!(
        matched_cmp,
        FirstFinderKeyPayloadComparison::Matched {
            idempotency_key: cmp_params.idempotency_key,
            fingerprint: cmp_params.expected_fingerprint,
        }
    );
    assert_eq!(
        identical_err,
        Err(
            FirstFinderStageErrorValidationError::IdenticalKeyPayloadMismatchFingerprints {
                idempotency_key: Box::new(cmp_params.idempotency_key),
            }
        )
    );
    let expected_mismatch =
        valid_mismatch.expect("distinct fingerprints construct valid key-payload mismatch");
    assert_eq!(
        mismatched_cmp,
        FirstFinderKeyPayloadComparison::Mismatched(expected_mismatch)
    );
    assert_eq!(
        expected_mismatch.idempotency_key(),
        &cmp_params.idempotency_key
    );
    assert_eq!(
        expected_mismatch.expected_fingerprint(),
        &cmp_params.expected_fingerprint
    );
    assert_eq!(
        expected_mismatch.actual_fingerprint(),
        &cmp_params.actual_fingerprint
    );
} // key_payload_mismatch_rejects_identical_fingerprints_and_accepts_distinct_fingerprints

/// Covers: FF-03, FF-07, BRANCH-REFUSAL-DETAIL-PRE-EFFECT-VALUE-REFUSAL, BRANCH-REFUSAL-DETAIL-LIVE-LEASE-CONFLICT, BRANCH-REFUSAL-DETAIL-SETTLED-REPLAY-OR-CLAIMED
/// Contract: Each FirstFinderStageRefusalDetail maps to its exact kind, admits only its contractually allowed dispositions, enforces forbids_unconsumed_inputs, and widens losslessly from narrowed subsets.
/// Arrange: all six FirstFinderStageRefusalDetail variants plus all three FirstFinderValueRefusalDetail and both FirstFinderSettledRefusalDetail variants.
/// Act: evaluate kind(), admits_disposition() across all four dispositions, forbids_unconsumed_inputs(), and into_refusal_detail() widening.
/// Assert: ValueRefusal details admit solely ValueRefusal and permit recovery, LiveLeaseConflict admits solely PreEffectFailure and permits recovery, and ReplayedFailure/AlreadyClaimedSingleUseOutput admit ValueRefusal and SettledPostEffectFailure while forbidding recovery.
#[test]
fn refusal_details_enforce_kind_disposition_admission_recovery_and_subset_widening() {
    // Arrange
    let receipt_mismatch = build_first_finder_receipt_form_mismatch(
        FirstFinderReceiptFormMismatchOverrides::default(),
    );
    let key_mismatch =
        build_first_finder_key_payload_mismatch(FirstFinderKeyPayloadMismatchOverrides::default());
    let key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
    );
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );

    let value_subset_variants = [
        (
            FirstFinderValueRefusalDetail::ReceiptFormRefusal(Box::new(receipt_mismatch)),
            FirstFinderRefusalDetailKind::ReceiptFormRefusal,
        ),
        (
            FirstFinderValueRefusalDetail::UnselectedIdentifier {
                identifier: FirstFinderStageIdentifier::Bootstrap,
            },
            FirstFinderRefusalDetailKind::UnselectedIdentifier,
        ),
        (
            FirstFinderValueRefusalDetail::KeyPayloadMismatch(Box::new(key_mismatch)),
            FirstFinderRefusalDetailKind::KeyPayloadMismatch,
        ),
    ];
    let live_lease = FirstFinderStageRefusalDetail::LiveLeaseConflict {
        idempotency_key: key,
        active_fencing_token: FencingToken::initial(),
    };
    let settled_subset_variants = [
        (
            FirstFinderSettledRefusalDetail::ReplayedFailure { outcome },
            FirstFinderRefusalDetailKind::ReplayedFailure,
        ),
        (
            FirstFinderSettledRefusalDetail::AlreadyClaimedSingleUseOutput {
                idempotency_key: key,
                output_slot_index: 2_u16,
            },
            FirstFinderRefusalDetailKind::AlreadyClaimedSingleUseOutput,
        ),
    ];

    // Act
    let value_results: Vec<(
        FirstFinderRefusalDetailKind,
        FirstFinderRefusalDetailKind,
        bool,
        [bool; 4],
    )> = value_subset_variants
        .into_iter()
        .map(|(subset, expected_kind)| {
            let widened = subset.into_refusal_detail();
            (
                widened.kind(),
                expected_kind,
                widened.forbids_unconsumed_inputs(),
                FirstFinderStageDisposition::ALL.map(|d| widened.admits_disposition(d)),
            )
        })
        .collect();
    let live_lease_kind = live_lease.kind();
    let live_lease_forbids = live_lease.forbids_unconsumed_inputs();
    let live_lease_admissions =
        FirstFinderStageDisposition::ALL.map(|d| live_lease.admits_disposition(d));
    let settled_results: Vec<(
        FirstFinderRefusalDetailKind,
        FirstFinderRefusalDetailKind,
        bool,
        [bool; 4],
    )> = settled_subset_variants
        .into_iter()
        .map(|(subset, expected_kind)| {
            let widened = subset.into_refusal_detail();
            (
                widened.kind(),
                expected_kind,
                widened.forbids_unconsumed_inputs(),
                FirstFinderStageDisposition::ALL.map(|d| widened.admits_disposition(d)),
            )
        })
        .collect();

    // Assert
    for (actual_kind, expected_kind, forbids_recovery, admissions) in value_results {
        assert_eq!(actual_kind, expected_kind);
        assert!(!forbids_recovery);
        assert_eq!(admissions, [true, false, false, false]);
    }

    assert_eq!(
        live_lease_kind,
        FirstFinderRefusalDetailKind::LiveLeaseConflict
    );
    assert!(!live_lease_forbids);
    assert_eq!(live_lease_admissions, [false, true, false, false]);

    for (actual_kind, expected_kind, forbids_recovery, admissions) in settled_results {
        assert_eq!(actual_kind, expected_kind);
        assert!(forbids_recovery);
        assert_eq!(admissions, [true, false, true, false]);
    }
} // refusal_details_enforce_kind_disposition_admission_recovery_and_subset_widening
