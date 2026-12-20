//! Unit tests proving `ChainProofVerificationOutcome` projections, non-consuming single-use estimation borrows, and pre-fold vs post-admission error separation with opaque member-source downcasting for [`super`].

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherReceiptParams,
    SignedIntentConstructorParamsOverrides, SignedIntentReceiptParams, build_claim_voucher_product,
    build_signed_intent_product,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::declaration::ChainOperation;
use crate::error::{
    ChainDisposition, ChainError, ChainPreEffectDisposition, ChainRefusalDetail,
    ChainValidErrorParams, ChainValidFailureEnvelope, ChainVerifiedScopeRejectionOverrides,
    SampleChainMemberError, SampleChainMemberErrorOverrides, ServiceDeclarationFailureKind,
    ServiceDeclarationRefusal, ValidServiceDeclarationFailure,
    ValidServiceDeclarationRefusalParams, build_chain_verified_scope_rejection,
    build_sample_chain_member_error,
};
use crate::ledger_views::{
    BaseSettlementReferenceOverrides, ChainIdentifier, VerifiedChainProofBundleOverrides,
    build_base_settlement_reference, build_verified_chain_proof_bundle,
};

use super::interface::IChainPort;
use super::interface_catalog_and_proofs::{
    ChainProofVerificationOutcome, ResourceEstimationTarget,
};
use super::mock::{
    CurrentSettlementReferenceParamsOverrides, CurrentSettlementReferencePayloadOverrides,
    ReadServiceDeclarationParamsOverrides, ReadServiceDeclarationPayloadOverrides,
    build_current_settlement_reference_params, build_current_settlement_reference_payload,
    build_read_service_declaration_params, build_read_service_declaration_payload,
};
use super::mock_proofs_and_estimate::{
    EstimateFeeAndResourcesParamsOverrides, EstimateFeeAndResourcesPayloadOverrides,
    build_estimate_fee_and_resources_params, build_estimate_fee_and_resources_payload,
};
use super::test::{FixtureChainPort, TestPortMode, poll_ready};

fn hash_value<T: Hash>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// Covers: LC-06, LC-12, BS36, BRANCH-PROOF-OUTCOME-BASE-RECEIPT-EVENTS
/// Contract: given ChainProofVerificationOutcome::BaseReceiptEvents { settlement_reference, matched_event_count }, chain_identifier() returns ChainIdentifier::Base, settlement_reference() returns settlement_reference.into_settlement_reference(), and chain_pq_bundle() returns None.
/// Arrange: a Base BaseSettlementReference paired with matched_event_count values 0 and 5.
/// Act: invoke chain_identifier(), settlement_reference(), chain_pq_bundle(), PartialEq, and Hash on the BaseReceiptEvents outcomes.
/// Assert: both outcomes project ChainIdentifier::Base, their exact widened Base SettlementReference, and None from chain_pq_bundle(), while differing event counts compare unequal and matching clones share equal hashes.
#[test]
fn proof_outcome_base_receipt_events_projects_base_reference_and_none_bundle() {
    // Arrange
    let base_ref = build_base_settlement_reference(BaseSettlementReferenceOverrides::default());
    let zero_events = ChainProofVerificationOutcome::BaseReceiptEvents {
        settlement_reference: base_ref,
        matched_event_count: 0,
    };
    let five_events = ChainProofVerificationOutcome::BaseReceiptEvents {
        settlement_reference: base_ref,
        matched_event_count: 5,
    };
    let five_events_clone = five_events.clone();

    // Act
    let zero_chain = zero_events.chain_identifier();
    let zero_ref = zero_events.settlement_reference();
    let zero_bundle = zero_events.chain_pq_bundle();
    let five_chain = five_events.chain_identifier();
    let five_ref = five_events.settlement_reference();
    let five_bundle = five_events.chain_pq_bundle();

    // Assert
    assert_eq!(zero_chain, ChainIdentifier::Base);
    assert_eq!(zero_ref, base_ref.into_settlement_reference());
    assert_eq!(zero_bundle, None);
    assert_eq!(five_chain, ChainIdentifier::Base);
    assert_eq!(five_ref, base_ref.into_settlement_reference());
    assert_eq!(five_bundle, None);
    assert_ne!(zero_events, five_events);
    assert_eq!(five_events, five_events_clone);
    assert_eq!(hash_value(&five_events), hash_value(&five_events_clone));
} // proof_outcome_base_receipt_events_projects_base_reference_and_none_bundle

/// Covers: LC-06, LC-12, BS36, BRANCH-PROOF-OUTCOME-CHAIN-PQ-BUNDLE
/// Contract: given ChainProofVerificationOutcome::ChainPqBundle(bundle), chain_identifier() returns ChainIdentifier::ChainPq, settlement_reference() returns *bundle.settlement_reference(), and chain_pq_bundle() returns Some(&bundle).
/// Arrange: a validated Chain_PQ VerifiedChainProofBundle and a Base BaseReceiptEvents outcome for cross-variant discrimination.
/// Act: invoke chain_identifier(), settlement_reference(), chain_pq_bundle(), PartialEq, and Hash on ChainProofVerificationOutcome::ChainPqBundle(bundle).
/// Assert: projects ChainIdentifier::ChainPq, *bundle.settlement_reference(), and Some(&bundle), compares unequal to BaseReceiptEvents, and matches its clone in equality and hash.
#[test]
fn proof_outcome_chain_pq_bundle_projects_pq_reference_and_borrowed_bundle() {
    // Arrange
    let pq_bundle = build_verified_chain_proof_bundle(VerifiedChainProofBundleOverrides::default());
    let pq_outcome = ChainProofVerificationOutcome::ChainPqBundle(pq_bundle.clone());
    let pq_outcome_clone = pq_outcome.clone();
    let base_outcome = ChainProofVerificationOutcome::BaseReceiptEvents {
        settlement_reference: build_base_settlement_reference(
            BaseSettlementReferenceOverrides::default(),
        ),
        matched_event_count: 1,
    };

    // Act
    let chain = pq_outcome.chain_identifier();
    let reference = pq_outcome.settlement_reference();
    let borrowed = pq_outcome.chain_pq_bundle();

    // Assert
    assert_eq!(chain, ChainIdentifier::ChainPq);
    assert_eq!(reference, *pq_bundle.settlement_reference());
    assert_eq!(borrowed, Some(&pq_bundle));
    assert_ne!(pq_outcome, base_outcome);
    assert_eq!(pq_outcome, pq_outcome_clone);
    assert_eq!(hash_value(&pq_outcome), hash_value(&pq_outcome_clone));
} // proof_outcome_chain_pq_bundle_projects_pq_reference_and_borrowed_bundle

/// Covers: LC-04, LC-05, LC-07, LC-10, LC-13
/// Contract: EstimateFeeAndResourcesPayload<'a> inspects borrowed SignedIntentProduct and ClaimVoucherProduct by shared reference without consuming SingleUseWrapper custody.
/// Arrange: a FixtureChainPort in Success mode, a valid SignedIntentProduct, and a valid ClaimVoucherProduct.
/// Act: dispatch estimate_fee_and_resources with ResourceEstimationTarget::SignedIntentBorrow and ResourceEstimationTarget::ClaimVoucherBorrow, then decode both products via decode_receipt after the calls complete.
/// Assert: both estimate_fee_and_resources calls return Ok and both single-use products remain unconsumed and decode cleanly afterward.
#[test]
fn estimate_fee_and_resources_preserves_unconsumed_single_use_borrows() {
    // Arrange
    let port: Arc<dyn IChainPort> = Arc::new(FixtureChainPort {
        mode: TestPortMode::Success,
    });
    let signed_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let claim_voucher =
        build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides::default());

    // Act
    let intent_est = poll_ready(port.estimate_fee_and_resources(
        build_estimate_fee_and_resources_params(EstimateFeeAndResourcesParamsOverrides::default()),
        build_estimate_fee_and_resources_payload(
            ResourceEstimationTarget::SignedIntentBorrow {
                signed_intent: &signed_intent,
            },
            EstimateFeeAndResourcesPayloadOverrides::default(),
        ),
    ));
    let voucher_est = poll_ready(port.estimate_fee_and_resources(
        build_estimate_fee_and_resources_params(EstimateFeeAndResourcesParamsOverrides::default()),
        build_estimate_fee_and_resources_payload(
            ResourceEstimationTarget::ClaimVoucherBorrow {
                claim_voucher: &claim_voucher,
            },
            EstimateFeeAndResourcesPayloadOverrides::default(),
        ),
    ));
    let decoded_intent = signed_intent.decode_receipt(SignedIntentReceiptParams {
        accepted_form: signed_intent.form_descriptor(),
    });
    let decoded_voucher = claim_voucher.decode_receipt(ClaimVoucherReceiptParams {
        accepted_form: claim_voucher.form_descriptor(),
    });

    // Assert
    assert!(intent_est.is_ok());
    assert!(voucher_est.is_ok());
    assert!(decoded_intent.is_ok());
    assert!(decoded_voucher.is_ok());
} // estimate_fee_and_resources_preserves_unconsumed_single_use_borrows

/// Covers: LC-01, LC-04, LC-06
/// Contract: IChainPort separates pre-fold ServiceDeclarationRefusal from post-admission ChainError (PreEffectFailure with downcastable opaque member source and ValueRefusal with AccessScopeViolation).
/// Arrange: FixtureChainPort in PreFoldAndTransportRefusal mode and AccessScopeRefusal mode.
/// Act: invoke read_service_declaration and current_settlement_reference on both ports and inspect outer error equality, opaque member-source downcasting, and refusal detail.
/// Assert: pre-fold failure returns TlsProfileRejected with SampleChainMemberError code 401; transport failure returns PreEffectFailure with SampleChainMemberError code 503; access-scope failure returns ValueRefusal carrying AccessScopeViolation.
#[test]
fn ichain_port_separates_pre_fold_refusal_transport_member_source_and_scope_violation() {
    // Arrange
    let transport_port: Arc<dyn IChainPort> = Arc::new(FixtureChainPort {
        mode: TestPortMode::PreFoldAndTransportRefusal,
    });
    let scope_port: Arc<dyn IChainPort> = Arc::new(FixtureChainPort {
        mode: TestPortMode::AccessScopeRefusal,
    });
    let expected_pre_fold =
        ServiceDeclarationRefusal::from_valid(ValidServiceDeclarationRefusalParams {
            failure: ValidServiceDeclarationFailure::TlsProfileRejected {
                chain_identifier: ChainIdentifier::Base,
                expected_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            },
            member_source: None,
        });
    let expected_transport = ChainError::from_valid(ChainValidErrorParams {
        envelope: ChainValidFailureEnvelope::PreEffectMember {
            disposition: ChainPreEffectDisposition::PreEffectFailure,
            member: ChainIdentifier::Base,
            operation: ChainOperation::CurrentSettlementReference,
            source: Box::new(build_sample_chain_member_error(
                SampleChainMemberErrorOverrides::default(),
            )),
            recovered_input: None,
        },
        observation_context: None,
    });
    let expected_scope = ChainError::from_valid(ChainValidErrorParams {
        envelope: ChainValidFailureEnvelope::ScopeViolation {
            operation: ChainOperation::CurrentSettlementReference,
            rejection: build_chain_verified_scope_rejection(
                ChainVerifiedScopeRejectionOverrides::default(),
            ),
            recovered_input: None,
        },
        observation_context: None,
    });

    // Act
    let pre_fold_err = poll_ready(transport_port.read_service_declaration(
        build_read_service_declaration_params(ReadServiceDeclarationParamsOverrides::default()),
        build_read_service_declaration_payload(ReadServiceDeclarationPayloadOverrides::default()),
    ))
    .unwrap_err();
    let transport_err = poll_ready(transport_port.current_settlement_reference(
        build_current_settlement_reference_params(
            CurrentSettlementReferenceParamsOverrides::default(),
        ),
        build_current_settlement_reference_payload(
            CurrentSettlementReferencePayloadOverrides::default(),
        ),
    ))
    .unwrap_err();
    let scope_err = poll_ready(scope_port.current_settlement_reference(
        build_current_settlement_reference_params(
            CurrentSettlementReferenceParamsOverrides::default(),
        ),
        build_current_settlement_reference_payload(
            CurrentSettlementReferencePayloadOverrides::default(),
        ),
    ))
    .unwrap_err();

    // Assert
    assert_eq!(pre_fold_err, expected_pre_fold);
    assert_eq!(
        pre_fold_err.failure_kind(),
        ServiceDeclarationFailureKind::TlsProfileRejected
    );
    assert_eq!(
        pre_fold_err.downcast_member_source_ref::<SampleChainMemberError>(),
        Some(&SampleChainMemberError {
            member: ChainIdentifier::Base,
            operation: ChainOperation::ReadServiceDeclaration,
            code: 401,
        })
    );
    assert_eq!(transport_err, expected_transport);
    assert_eq!(
        transport_err.disposition(),
        ChainDisposition::PreEffectFailure
    );
    assert_eq!(
        transport_err.downcast_member_source_ref::<SampleChainMemberError>(),
        Some(&SampleChainMemberError {
            member: ChainIdentifier::Base,
            operation: ChainOperation::CurrentSettlementReference,
            code: 503,
        })
    );
    assert_eq!(scope_err, expected_scope);
    assert_eq!(scope_err.disposition(), ChainDisposition::ValueRefusal);
    assert!(matches!(
        scope_err.refusal_detail(),
        Some(ChainRefusalDetail::AccessScopeViolation { .. })
    ));
} // ichain_port_separates_pre_fold_refusal_transport_member_source_and_scope_violation
