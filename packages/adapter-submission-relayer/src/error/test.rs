//! Unit tests covering closed error-classification identifiers and [`super::RelayerSubmissionCause`] projections.

use std::collections::BTreeSet;
use std::error::Error;

use chain_forms_port::declaration::ChainFormsOperationKind;
use chain_forms_port::error::{ChainFormsErrorParamsOverrides, build_chain_forms_error};
use chain_port::declaration::ChainOperation;
use chain_port::error::{ChainErrorOverrides, build_chain_error};
use clock_port::declaration::ClockOperationKind;
use clock_port::error::{ClockErrorConstructorParamsOverrides, build_clock_error};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::{
    IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use protocol_products::deployment_identity::PaymentAssetIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentNonceConstructorParamsOverrides, build_intent_nonce,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
};
use signature_port::declaration::SignatureOperationKind;
use signature_port::error::{SignatureErrorConstructorParamsOverrides, build_signature_error};
use submission_port::declaration::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor, SubmissionFinalityMode,
};
use submission_port::error::{NonzeroPaidPaymentClassForm, UnsponsorableIntentAction};

use crate::declaration::RelayerDeclarationError;

use super::{
    RelayerErrorDomain, RelayerErrorIdentifierRefusal, RelayerFailureCategory,
    RelayerInnerPortFamily, RelayerSubmissionCause, RelayerTransportStage,
    RelayerWireResponseRejection,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: LC-13, LC07, RO-01, XA-04, XA-11, BRANCH-RELAYER-ERROR-IDENTIFIER-ORDER-SPELLING-AND-CODE, BRANCH-RELAYER-ERROR-IDENTIFIER-ADMIT-KNOWN, BRANCH-RELAYER-ERROR-IDENTIFIER-REFUSE-UNKNOWN, BRANCH-RELAYER-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE, BRANCH-RELAYER-ERROR-SOURCE-CHAIN
/// Contract: All five closed error-classification identifiers declare strictly ascending Ord and nonzero wire_code order, delegate Display to name(), admit exact known spellings and wire codes, and fail closed on unknown or reserved 0_u8 inputs with secret-free Display and None Error::source.
/// Arrange: Verify RelayerErrorIdentifierRefusal is Send + Sync + 'static and prepare valid ALL tables plus invalid text and wire-code boundary inputs for each of the five identifier domains.
/// Act: Evaluate ALL ordering, wire_code, Display, try_from_name, TryFrom<&str>, try_from_wire_code, TryFrom<u8>, and refusal Display/Error::source across all five domains.
/// Assert: Every domain's ALL matches strictly ascending BTreeSet order and 1..=N wire codes, Display equals name(), known inputs admit Ok(variant), unknown/0_u8 inputs return exact RelayerErrorIdentifierRefusal variants with domain-named Display text and source() == None.
#[test]
fn closed_identifiers_enforce_order_spelling_wire_code_and_boundary_admission() {
    // Arrange
    assert_send_sync_static::<RelayerErrorIdentifierRefusal>();
    let domain_sorted: Vec<_> = BTreeSet::from(RelayerErrorDomain::ALL)
        .into_iter()
        .collect();
    let category_sorted: Vec<_> = BTreeSet::from(RelayerFailureCategory::ALL)
        .into_iter()
        .collect();
    let stage_sorted: Vec<_> = BTreeSet::from(RelayerTransportStage::ALL)
        .into_iter()
        .collect();
    let rejection_sorted: Vec<_> = BTreeSet::from(RelayerWireResponseRejection::ALL)
        .into_iter()
        .collect();
    let family_sorted: Vec<_> = BTreeSet::from(RelayerInnerPortFamily::ALL)
        .into_iter()
        .collect();

    // Act
    let bad_domain_name = RelayerErrorDomain::try_from_name("Domain");
    let bad_domain_code = RelayerErrorDomain::try_from_wire_code(0_u8);
    let bad_cat_name = RelayerFailureCategory::try_from_name("");
    let bad_cat_code = RelayerFailureCategory::try_from_wire_code(9_u8);
    let bad_stage_name = RelayerTransportStage::try_from_name(" tls_handshake ");
    let bad_stage_code = RelayerTransportStage::try_from_wire_code(0_u8);
    let bad_rejection_name = RelayerWireResponseRejection::try_from_name("unknown");
    let bad_rejection_code = RelayerWireResponseRejection::try_from_wire_code(99_u8);
    let bad_family_name = RelayerInnerPortFamily::try_from_name("bundler");
    let bad_family_code = RelayerInnerPortFamily::try_from_wire_code(0_u8);

    // Assert
    assert_eq!(RelayerErrorDomain::ALL.len(), 5);
    assert_eq!(domain_sorted, RelayerErrorDomain::ALL);
    for (idx, &variant) in RelayerErrorDomain::ALL.iter().enumerate() {
        let expected_code = u8::try_from(idx + 1).expect("small enum count fits u8");
        assert_eq!(variant.wire_code(), expected_code);
        assert_eq!(variant.to_string(), variant.name());
        assert_eq!(
            RelayerErrorDomain::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(RelayerErrorDomain::try_from(variant.name()), Ok(variant));
        assert_eq!(
            RelayerErrorDomain::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            RelayerErrorDomain::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    assert_eq!(
        bad_domain_name,
        Err(RelayerErrorIdentifierRefusal::UnrecognizedName {
            domain: RelayerErrorDomain::Domain,
            unrecognized_name: "Domain".to_owned(),
        })
    );
    if let Err(refusal) = bad_domain_name {
        assert!(refusal.to_string().contains("domain"));
        assert!(refusal.source().is_none());
    }
    assert_eq!(
        bad_domain_code,
        Err(RelayerErrorIdentifierRefusal::InvalidWireCode {
            domain: RelayerErrorDomain::Domain,
            wire_code: 0_u8,
        })
    );

    assert_eq!(RelayerFailureCategory::ALL.len(), 8);
    assert_eq!(category_sorted, RelayerFailureCategory::ALL);
    for (idx, &variant) in RelayerFailureCategory::ALL.iter().enumerate() {
        let expected_code = u8::try_from(idx + 1).expect("small enum count fits u8");
        assert_eq!(variant.wire_code(), expected_code);
        assert_eq!(variant.to_string(), variant.name());
        assert_eq!(
            RelayerFailureCategory::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            RelayerFailureCategory::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            RelayerFailureCategory::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            RelayerFailureCategory::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    assert_eq!(
        bad_cat_name,
        Err(RelayerErrorIdentifierRefusal::UnrecognizedName {
            domain: RelayerErrorDomain::FailureCategory,
            unrecognized_name: String::new(),
        })
    );
    assert_eq!(
        bad_cat_code,
        Err(RelayerErrorIdentifierRefusal::InvalidWireCode {
            domain: RelayerErrorDomain::FailureCategory,
            wire_code: 9_u8,
        })
    );
    if let Err(refusal) = bad_cat_code {
        assert!(refusal.to_string().contains("failure_category"));
        assert!(refusal.source().is_none());
    }

    assert_eq!(RelayerTransportStage::ALL.len(), 7);
    assert_eq!(stage_sorted, RelayerTransportStage::ALL);
    for (idx, &variant) in RelayerTransportStage::ALL.iter().enumerate() {
        let expected_code = u8::try_from(idx + 1).expect("small enum count fits u8");
        assert_eq!(variant.wire_code(), expected_code);
        assert_eq!(variant.to_string(), variant.name());
        assert_eq!(
            RelayerTransportStage::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(RelayerTransportStage::try_from(variant.name()), Ok(variant));
        assert_eq!(
            RelayerTransportStage::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            RelayerTransportStage::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    assert_eq!(
        bad_stage_name,
        Err(RelayerErrorIdentifierRefusal::UnrecognizedName {
            domain: RelayerErrorDomain::TransportStage,
            unrecognized_name: " tls_handshake ".to_owned(),
        })
    );
    assert_eq!(
        bad_stage_code,
        Err(RelayerErrorIdentifierRefusal::InvalidWireCode {
            domain: RelayerErrorDomain::TransportStage,
            wire_code: 0_u8,
        })
    );

    assert_eq!(RelayerWireResponseRejection::ALL.len(), 8);
    assert_eq!(rejection_sorted, RelayerWireResponseRejection::ALL);
    for (idx, &variant) in RelayerWireResponseRejection::ALL.iter().enumerate() {
        let expected_code = u8::try_from(idx + 1).expect("small enum count fits u8");
        assert_eq!(variant.wire_code(), expected_code);
        assert_eq!(variant.to_string(), variant.name());
        assert_eq!(
            RelayerWireResponseRejection::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            RelayerWireResponseRejection::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            RelayerWireResponseRejection::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            RelayerWireResponseRejection::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    assert_eq!(
        bad_rejection_name,
        Err(RelayerErrorIdentifierRefusal::UnrecognizedName {
            domain: RelayerErrorDomain::WireResponseRejection,
            unrecognized_name: "unknown".to_owned(),
        })
    );
    assert_eq!(
        bad_rejection_code,
        Err(RelayerErrorIdentifierRefusal::InvalidWireCode {
            domain: RelayerErrorDomain::WireResponseRejection,
            wire_code: 99_u8,
        })
    );

    assert_eq!(RelayerInnerPortFamily::ALL.len(), 5);
    assert_eq!(family_sorted, RelayerInnerPortFamily::ALL);
    for (idx, &variant) in RelayerInnerPortFamily::ALL.iter().enumerate() {
        let expected_code = u8::try_from(idx + 1).expect("small enum count fits u8");
        assert_eq!(variant.wire_code(), expected_code);
        assert_eq!(variant.to_string(), variant.name());
        assert_eq!(
            RelayerInnerPortFamily::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            RelayerInnerPortFamily::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            RelayerInnerPortFamily::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            RelayerInnerPortFamily::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    assert_eq!(
        bad_family_name,
        Err(RelayerErrorIdentifierRefusal::UnrecognizedName {
            domain: RelayerErrorDomain::InnerPortFamily,
            unrecognized_name: "bundler".to_owned(),
        })
    );
    assert_eq!(
        bad_family_code,
        Err(RelayerErrorIdentifierRefusal::InvalidWireCode {
            domain: RelayerErrorDomain::InnerPortFamily,
            wire_code: 0_u8,
        })
    );
}

/// Covers: LC-13, LC07, RO-01, RO-02, XA-11, X33, BRANCH-RELAYER-CAUSE-CLASSIFICATION, BRANCH-RELAYER-CAUSE-PAYMENT-ASSET-FORM
/// Contract: Every RelayerSubmissionCause variant maps to its exact RelayerFailureCategory, inner_port_family, and required_payment_asset_form.
/// Arrange: Build a table covering every RelayerSubmissionCause variant (including all three NonzeroPaidPaymentClassForm values and all five *Port variants) paired with its expected category, inner port family, and payment asset form.
/// Act: Evaluate category(), inner_port_family(), and required_payment_asset_form() for every case.
/// Assert: Every evaluated triple equals the expected (RelayerFailureCategory, Option<RelayerInnerPortFamily>, Option<PaymentAssetIdFormDescriptor>).
#[test]
fn cause_classification_inner_port_family_and_payment_asset_form() {
    // Arrange
    let cases: Vec<(
        RelayerSubmissionCause,
        RelayerFailureCategory,
        Option<RelayerInnerPortFamily>,
        Option<PaymentAssetIdFormDescriptor>,
    )> = vec![
        (
            RelayerSubmissionCause::TlsChannelRejected {
                stage: RelayerTransportStage::PinnedMlDsa87Verify,
                profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            },
            RelayerFailureCategory::TlsChannelViolation,
            None,
            None,
        ),
        (
            RelayerSubmissionCause::TransportFault {
                stage: RelayerTransportStage::RetryBudgetExhausted,
                http_status_code: Some(503_u16),
                retry_after_seconds: Some(10_u64),
                attempts_made: 3_u8,
            },
            RelayerFailureCategory::TransportExchange,
            None,
            None,
        ),
        (
            RelayerSubmissionCause::WireResponseRejected {
                rejection: RelayerWireResponseRejection::ReceiptCommitmentMismatch,
                http_status_code: Some(200_u16),
                observed_body_bytes: 256,
            },
            RelayerFailureCategory::WireResponseMalformed,
            None,
            None,
        ),
        (
            RelayerSubmissionCause::NonzeroPaidIntentRefused {
                payment_class: NonzeroPaidPaymentClassForm::Native,
            },
            RelayerFailureCategory::SponsorshipPolicyRefusal,
            None,
            Some(PaymentAssetIdFormDescriptor::Caip19Native),
        ),
        (
            RelayerSubmissionCause::NonzeroPaidIntentRefused {
                payment_class: NonzeroPaidPaymentClassForm::ContractAsset,
            },
            RelayerFailureCategory::SponsorshipPolicyRefusal,
            None,
            Some(PaymentAssetIdFormDescriptor::Caip19ContractAsset),
        ),
        (
            RelayerSubmissionCause::NonzeroPaidIntentRefused {
                payment_class: NonzeroPaidPaymentClassForm::Digest,
            },
            RelayerFailureCategory::SponsorshipPolicyRefusal,
            None,
            Some(PaymentAssetIdFormDescriptor::Digest),
        ),
        (
            RelayerSubmissionCause::UnsponsorableActionRefused {
                action_kind: UnsponsorableIntentAction::Lock,
            },
            RelayerFailureCategory::SponsorshipPolicyRefusal,
            None,
            None,
        ),
        (
            RelayerSubmissionCause::LiabilityCeilingBreached {
                requested_sponsor_units: 500_u64,
                ceiling_sponsor_units: 100_u64,
                quota_form: Some(QuotaAllowanceFormDescriptor::PeriodicWindow),
            },
            RelayerFailureCategory::LiabilityCeilingExceeded,
            None,
            None,
        ),
        (
            RelayerSubmissionCause::NonceReplayRejected {
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                chain_namespace: Caip2ChainNamespace::Eip155,
                intent_nonce: Some(build_intent_nonce(
                    IntentNonceConstructorParamsOverrides::default(),
                )),
            },
            RelayerFailureCategory::NonceReplayConflict,
            None,
            None,
        ),
        (
            RelayerSubmissionCause::SponsorshipFormRejected {
                envelope_form: Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster),
                quota_form: Some(QuotaAllowanceFormDescriptor::AllowedActions),
                chain_namespace: Caip2ChainNamespace::Eip155,
            },
            RelayerFailureCategory::SponsorshipPolicyRefusal,
            None,
            None,
        ),
        (
            RelayerSubmissionCause::DeclarationMismatch(
                RelayerDeclarationError::UnsupportedFinalityMode {
                    finality_mode: SubmissionFinalityMode::Terminal,
                },
            ),
            RelayerFailureCategory::DeclarationMismatch,
            None,
            None,
        ),
        (
            RelayerSubmissionCause::ClockPort {
                operation: ClockOperationKind::WallClockSample,
                source: Box::new(build_clock_error(
                    ClockErrorConstructorParamsOverrides::default(),
                )),
            },
            RelayerFailureCategory::InnerPortFailure,
            Some(RelayerInnerPortFamily::Clock),
            None,
        ),
        (
            RelayerSubmissionCause::IdempotencyStorePort {
                operation: IdempotencyStoreOperationKind::AcquireStageLease,
                source: Box::new(build_idempotency_store_error(
                    IdempotencyStoreErrorOverrides::default(),
                )),
            },
            RelayerFailureCategory::InnerPortFailure,
            Some(RelayerInnerPortFamily::IdempotencyStore),
            None,
        ),
        (
            RelayerSubmissionCause::SignaturePort {
                operation: SignatureOperationKind::Verify,
                source: Box::new(build_signature_error(
                    SignatureErrorConstructorParamsOverrides::default(),
                )),
            },
            RelayerFailureCategory::InnerPortFailure,
            Some(RelayerInnerPortFamily::Signature),
            None,
        ),
        (
            RelayerSubmissionCause::ChainFormsPort {
                operation: ChainFormsOperationKind::DerivePrincipal,
                source: Box::new(build_chain_forms_error(
                    ChainFormsErrorParamsOverrides::default(),
                )),
            },
            RelayerFailureCategory::InnerPortFailure,
            Some(RelayerInnerPortFamily::ChainForms),
            None,
        ),
        (
            RelayerSubmissionCause::ChainPort {
                operation: ChainOperation::CurrentSettlementReference,
                source: Box::new(build_chain_error(ChainErrorOverrides::default())),
            },
            RelayerFailureCategory::InnerPortFailure,
            Some(RelayerInnerPortFamily::Chain),
            None,
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|(cause, _, _, _)| {
            (
                cause.category(),
                cause.inner_port_family(),
                cause.required_payment_asset_form(),
            )
        })
        .collect();

    // Assert
    for (actual_triple, (_, expected_category, expected_family, expected_asset)) in
        actual.into_iter().zip(cases)
    {
        assert_eq!(
            actual_triple,
            (expected_category, expected_family, expected_asset)
        );
    }
}
