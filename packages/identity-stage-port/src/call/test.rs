//! Unit tests covering collaborator `Debug`, output-mismatch error `Display`/`Error::source`, contract closed-set `ALL`/`Ord`/`name()` spellings, and `IdentityStageContractError` `Display`/`Error::source` for [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::acceptance::IdentityStageCompositionRefusal;
use crate::declaration::{
    IdentityStageIdentifier, IdentityStageInputSlot,
    IdentityStageMemberDeclarationConstructorParamsOverrides, IdentityStageOperationKind,
    IdentityStageOutputFormDescriptor, build_identity_stage_member_declaration,
};
use crate::error::{
    IdentityStageDisposition, IdentityStageRefusalDetail, IdentityStageUnconsumedInputForm,
};

use super::interface::IdentityStageCallOutputMismatchError;
use super::interface_contract::{
    IdentityStageConformanceDefect, IdentityStageContractCheck, IdentityStageContractError,
    MAX_CONTRACT_SAMPLES_PER_SLOT, MIN_CONTRACT_SAMPLES_PER_SLOT,
};
use super::mock::{
    IdentityStageCallDepsOverrides, IdentityStageContractDepsOverrides,
    IdentityStagePairingBaselineOverrides, build_identity_stage_call_deps,
    build_identity_stage_contract_deps, build_identity_stage_pairing_baseline,
};
use super::test_support::{ConfigurableIdentityStagePort, TestPortFault};

/// Covers: IW-04@v3, IW-05@v3, BRANCH-CALL-DEPS-DEBUG-SECRET-FREE
/// Contract: IdentityStageCallDeps::fmt renders only ordered IdentityStageIdentifier::name() spellings without inspecting member internals or secret bytes, and IdentityStageContractDeps / IdentityStagePairingBaseline Debug remain secret-free.
/// Arrange: an empty IdentityStageCallDeps, a wired IdentityStageCallDeps holding AccountLifecycle, an IdentityStageContractDeps, and an IdentityStagePairingBaseline carrying a recipient_envelope_secret.
/// Act: format each value via std::fmt::Debug.
/// Assert: empty deps debug omits "account_lifecycle"; wired deps debug contains "IdentityStageCallDeps" and "account_lifecycle" without exposing concrete type names; contract deps debug contains "account_lifecycle"; pairing baseline debug contains form descriptors and zero raw secret bytes.
#[test]
fn call_deps_and_contract_debug_format_metadata_only_without_secrets() {
    // Arrange
    let empty_deps = build_identity_stage_call_deps(IdentityStageCallDepsOverrides::default());
    let declaration = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let wired_deps = ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
        declaration.clone(),
        TestPortFault::None,
    ));
    let contract_deps = build_identity_stage_contract_deps(
        &wired_deps,
        &declaration,
        IdentityStageContractDepsOverrides::default(),
    );
    let pairing_baseline =
        build_identity_stage_pairing_baseline(IdentityStagePairingBaselineOverrides::default());
    let secret_bytes = pairing_baseline
        .recipient_envelope_secret
        .expose_for_custody()
        .expect("recipient envelope secret exposes custody bytes in test");
    let secret_decimal_fragment = format!("{:?}", &secret_bytes[..8]);

    // Act
    let empty_debug = format!("{empty_deps:?}");
    let wired_debug = format!("{wired_deps:?}");
    let contract_debug = format!("{contract_deps:?}");
    let pairing_debug = format!("{pairing_baseline:?}");

    // Assert
    assert!(empty_debug.contains("IdentityStageCallDeps"));
    assert!(!empty_debug.contains("account_lifecycle"));
    assert!(wired_debug.contains("IdentityStageCallDeps"));
    assert!(wired_debug.contains("account_lifecycle"));
    assert!(!wired_debug.contains("ConfigurableIdentityStagePort"));
    assert!(contract_debug.contains("IdentityStageContractDeps"));
    assert!(contract_debug.contains("account_lifecycle"));
    assert!(pairing_debug.contains("IdentityStagePairingBaseline"));
    assert!(pairing_debug.contains("ModuleLweCat5Recipient"));
    assert!(!pairing_debug.contains(&secret_decimal_fragment));
} // call_deps_and_contract_debug_format_metadata_only_without_secrets

/// Covers: IW-04@v3, IW-05@v3, BRANCH-CALL-OUTPUT-MISMATCH-ERROR-DISPLAY-AND-SOURCE
/// Contract: IdentityStageCallOutputMismatchError formats every variant via Display using closed .name() spellings without secrets and returns None from Error::source().
/// Arrange: all three IdentityStageCallOutputMismatchError variants (DescriptorOperation, BundleOperation, PrincipalForm).
/// Act: format each variant via to_string() and inspect Error::source().
/// Assert: each Display string contains the exact closed .name() spellings for expected and actual descriptors and source() returns None on every variant.
#[test]
fn output_mismatch_error_display_and_source_cover_all_three_variants() {
    // Arrange
    let cases = [
        (
            "descriptor_operation",
            IdentityStageCallOutputMismatchError::DescriptorOperation {
                expected_operation: IdentityStageOperationKind::BindIdentity,
                actual_output_form: IdentityStageOutputFormDescriptor::RecoveredIdentity,
            },
            "bind_identity",
            "recovered_identity",
        ),
        (
            "bundle_operation",
            IdentityStageCallOutputMismatchError::BundleOperation {
                expected_operation: IdentityStageOperationKind::RotatePqKeyCommitment,
                actual_bundle_operation: IdentityStageOperationKind::BindIdentity,
            },
            "rotate_pq_key_commitment",
            "bind_identity",
        ),
        (
            "principal_form",
            IdentityStageCallOutputMismatchError::PrincipalForm {
                expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            "protocol_bytes64",
            "evm_bytes20",
        ),
    ];

    for (case_name, err, expected_token, actual_token) in cases {
        // Act
        let rendered = err.to_string();
        let source = err.source();

        // Assert
        assert!(
            rendered.contains(expected_token),
            "case {case_name}: missing expected token {expected_token}"
        );
        assert!(
            rendered.contains(actual_token),
            "case {case_name}: missing actual token {actual_token}"
        );
        assert!(
            source.is_none(),
            "case {case_name}: output mismatch error must carry no source"
        );
    }
} // output_mismatch_error_display_and_source_cover_all_three_variants

/// Covers: IW-01@v3, IW-02@v3, IW-03@v3, IW-04@v3, IW-05@v3, IW-06@v3, IW-07@v3, EC-04@v3, LC-13@v3, X33@v3, BRANCH-CONTRACT-CLOSED-SET-ORDER, BRANCH-CONTRACT-IDENTIFIER-SPELLING
/// Contract: IdentityStageContractCheck::ALL (9) and IdentityStageConformanceDefect::ALL (12) are in strictly ascending Ord order matching BTreeSet iteration, and every variant maps to a distinct lowercase snake-case name().
/// Arrange: IdentityStageContractCheck::ALL and IdentityStageConformanceDefect::ALL.
/// Act: verify adjacent Ord comparisons, collect into BTreeSet, and collect all name() spellings into BTreeSet<&'static str>.
/// Assert: ALL lengths equal 9 and 12, adjacent pairs strictly ascend, BTreeSet iteration matches ALL identically, every spelling is non-empty lowercase ASCII snake-case, and all spellings are pairwise distinct.
#[test]
fn contract_closed_enums_preserve_strict_ord_and_distinct_snake_case_spellings() {
    // Arrange
    let checks = IdentityStageContractCheck::ALL;
    let defects = IdentityStageConformanceDefect::ALL;

    // Act
    let checks_ascending = checks.windows(2).all(|w| w[0] < w[1]);
    let defects_ascending = defects.windows(2).all(|w| w[0] < w[1]);
    let check_set: Vec<_> = checks
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let defect_set: Vec<_> = defects
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let check_names: BTreeSet<&'static str> = checks.iter().map(|c| c.name()).collect();
    let defect_names: BTreeSet<&'static str> = defects.iter().map(|d| d.name()).collect();

    // Assert
    assert_eq!(checks.len(), 9);
    assert_eq!(defects.len(), 12);
    assert!(checks_ascending);
    assert!(defects_ascending);
    assert_eq!(check_set.as_slice(), &checks);
    assert_eq!(defect_set.as_slice(), &defects);
    assert_eq!(check_names.len(), checks.len());
    assert_eq!(defect_names.len(), defects.len());
    for name in check_names.iter().chain(defect_names.iter()) {
        assert!(!name.is_empty());
        assert!(
            name.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        );
    }
} // contract_closed_enums_preserve_strict_ord_and_distinct_snake_case_spellings

/// Covers: IW-04@v3, IW-05@v3, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE
/// Contract: Every IdentityStageContractError variant formats secret-free Display text from closed identifiers and counts, delegating Error::source() to Some(refusal) solely on ProducerInputRejectedByAcceptance and ConsumerBaselineRejectedByAcceptance and returning None on all other variants.
/// Arrange: all 20 IdentityStageContractError variants constructed with closed descriptors and an IdentityStageCompositionRefusal.
/// Act: call to_string() and Error::source() on each variant.
/// Assert: every Display string is non-empty and carries its variant's closed identifier tokens; source() downcasts to IdentityStageCompositionRefusal on ProducerInputRejectedByAcceptance and ConsumerBaselineRejectedByAcceptance and returns None on the remaining 18 variants.
#[test]
fn contract_error_display_and_source_cover_every_variant() {
    // Arrange
    let refusal = IdentityStageCompositionRefusal::OperationNotAccepted {
        operation: IdentityStageOperationKind::BindIdentity,
    };
    let variants: [(IdentityStageContractError, bool, &str); 20] = [
        (IdentityStageContractError::EmptyFreshCases, false, "empty"),
        (
            IdentityStageContractError::UnexpectedEnvelopeKind {
                case_index: 2,
                expected_resume: true,
            },
            false,
            "2",
        ),
        (
            IdentityStageContractError::InvalidSampleCount {
                actual_samples: 0,
                min_samples: MIN_CONTRACT_SAMPLES_PER_SLOT,
                max_samples: MAX_CONTRACT_SAMPLES_PER_SLOT,
            },
            false,
            "64",
        ),
        (
            IdentityStageContractError::MissingAcceptedOperationCoverage {
                missing_operation: IdentityStageOperationKind::RotateAuthority,
            },
            false,
            "rotate_authority",
        ),
        (
            IdentityStageContractError::MissingConsumerBaseline {
                operation: IdentityStageOperationKind::CoordinateQ17gPairing,
            },
            false,
            "coordinate_q17g_pairing",
        ),
        (
            IdentityStageContractError::UnselectedContractIdentifier {
                identifier: IdentityStageIdentifier::AccountLifecycle,
            },
            false,
            "account_lifecycle",
        ),
        (
            IdentityStageContractError::ProducerInputRejectedByAcceptance {
                case_index: 1,
                refusal: refusal.clone(),
            },
            true,
            "bind_identity",
        ),
        (
            IdentityStageContractError::ConsumerBaselineRejectedByAcceptance {
                operation: IdentityStageOperationKind::BindIdentity,
                refusal: refusal.clone(),
            },
            true,
            "bind_identity",
        ),
        (
            IdentityStageContractError::ProducerCallFailed {
                case_index: 0,
                disposition: IdentityStageDisposition::PreEffectFailure,
                refusal_detail: Some(IdentityStageRefusalDetail::LiveLeaseConflict),
                has_member_source: false,
            },
            false,
            "pre_effect_failure",
        ),
        (
            IdentityStageContractError::ResumeCallFailed {
                case_index: 3,
                disposition: IdentityStageDisposition::AmbiguousInFlightFailure,
                refusal_detail: None,
                has_member_source: true,
            },
            false,
            "ambiguous_in_flight_failure",
        ),
        (
            IdentityStageContractError::OutputConformanceViolation {
                case_index: 4,
                check: IdentityStageContractCheck::ProducerOutputReceiptDecoding,
                defect: IdentityStageConformanceDefect::PrincipalReceiptDecodeFailed,
            },
            false,
            "principal_receipt_decode_failed",
        ),
        (
            IdentityStageContractError::ConsumerAcceptedCaseFailed {
                case_index: 5,
                disposition: IdentityStageDisposition::ValueRefusal,
                refusal_detail: None,
                has_member_source: true,
            },
            false,
            "value_refusal",
        ),
        (
            IdentityStageContractError::UnacceptedVariantAdmitted {
                check: IdentityStageContractCheck::ConsumerUnacceptedVariantRefusal,
                slot: IdentityStageInputSlot::HandshakeKeyCommitment,
            },
            false,
            "handshake_key_commitment",
        ),
        (
            IdentityStageContractError::DeclaredBoundAdmittanceViolation {
                check: IdentityStageContractCheck::ConsumerDeclaredBoundEnforcement,
                slot: IdentityStageInputSlot::RevocationStateView,
            },
            false,
            "revocation_state_view",
        ),
        (
            IdentityStageContractError::DeclaredBoundRefusalViolation {
                check: IdentityStageContractCheck::ConsumerDeclaredBoundEnforcement,
                slot: IdentityStageInputSlot::CustodySecret,
            },
            false,
            "custody_secret",
        ),
        (
            IdentityStageContractError::MalformedEncodingAccepted {
                slot: IdentityStageInputSlot::DidDocumentAnchor,
                sample_index: 0,
            },
            false,
            "did_document_anchor",
        ),
        (
            IdentityStageContractError::MalformedEncodingWrongDisposition {
                slot: IdentityStageInputSlot::PopStatement,
                sample_index: 1,
                actual_disposition: IdentityStageDisposition::PreEffectFailure,
            },
            false,
            "pre_effect_failure",
        ),
        (
            IdentityStageContractError::SingleUseMoveRecoveryViolation {
                slot: IdentityStageInputSlot::SignedIntent,
                expected_form: IdentityStageUnconsumedInputForm::None,
                actual_form: IdentityStageUnconsumedInputForm::None,
            },
            false,
            "signed_intent",
        ),
        (
            IdentityStageContractError::OperationMismatchAccepted {
                expected_operation: IdentityStageOperationKind::BindIdentity,
            },
            false,
            "bind_identity",
        ),
        (
            IdentityStageContractError::DiagnosticSecretLeakDetected {
                check: IdentityStageContractCheck::ConsumerMalformedEncodingAndSingleUseRecovery,
            },
            false,
            "consumer_malformed_encoding_and_single_use_recovery",
        ),
    ];

    for (idx, (err, expects_source, expected_token)) in variants.into_iter().enumerate() {
        // Act
        let rendered = err.to_string();
        let source = err.source();

        // Assert
        assert!(
            !rendered.is_empty(),
            "variant {idx}: Display must be non-empty"
        );
        assert!(
            rendered.contains(expected_token),
            "variant {idx}: Display must contain {expected_token}"
        );
        if expects_source {
            let src = source.and_then(|s| s.downcast_ref::<IdentityStageCompositionRefusal>());
            assert_eq!(
                src,
                Some(&refusal),
                "variant {idx}: source must downcast to expected IdentityStageCompositionRefusal"
            );
        } else {
            assert!(source.is_none(), "variant {idx}: source must be None");
        }
    }
} // contract_error_display_and_source_cover_every_variant
