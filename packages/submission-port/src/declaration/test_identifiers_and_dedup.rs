//! Unit tests covering closed-set ordering, identifier/form boundary admission, funding/finality/slot/payment/status/form predicates, and standalone helpers (`LC-13`, `LC07`, `RO-01`, `RO-02`, `X33`).

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, MAX_EVM_SIGNED_INTENT_ENCODED_BYTES,
    MAX_PQ_SIGNED_INTENT_ENCODED_BYTES, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::SignatureSchemeId;

use super::interface::{
    QuotaAllowanceFormDescriptor, SUBMISSION_RECEIPT_FIELD_INHERITANCE,
    SponsorshipEnvelopeFormDescriptor, SubmissionCrashRepetitionPolicy,
    SubmissionDeclarationConformanceCheck, SubmissionDeclarationDomain, SubmissionDeclarationError,
    SubmissionDeclarationSetKind, SubmissionEncodingVersion, SubmissionFinalityMode,
    SubmissionFundingMode, SubmissionIdentifier, SubmissionInheritanceSource,
    SubmissionOperationKind, SubmissionOutputProperty, SubmissionPaymentClassForm,
    SubmissionReceiptFormDescriptor, SubmissionSettlementStatus, SubmissionSlotIdentifier,
};
use super::mock::{
    SubmissionOutputFieldInheritanceOverrides, build_submission_output_field_inheritance,
};
use super::{is_action_sponsorable_on_free_path, signed_intent_single_use_form_descriptor};

macro_rules! assert_closed_wire_set {
    ($ty:ty, $domain:expr) => {{
        let all = <$ty>::ALL;
        assert!(!all.is_empty());
        let mut set = BTreeSet::new();
        for (idx, &variant) in all.iter().enumerate() {
            let expected_code = u8::try_from(idx.checked_add(1).expect("small enum")).expect("u8");
            assert_eq!(variant.wire_code(), expected_code);
            assert_eq!(<$ty>::try_from_name(variant.name()), Ok(variant));
            assert_eq!(<$ty>::try_from(variant.name()), Ok(variant));
            assert_eq!(<$ty>::try_from_wire_code(expected_code), Ok(variant));
            assert_eq!(<$ty>::try_from(expected_code), Ok(variant));
            set.insert(variant);
        }
        let ordered: Vec<$ty> = set.into_iter().collect();
        assert_eq!(ordered.as_slice(), &all);
        for pair in all.windows(2) {
            assert!(pair[0] < pair[1]);
        }
        assert_eq!(
            <$ty>::try_from_name("__unknown_submission_ident__"),
            Err(SubmissionDeclarationError::UnknownIdentifierName {
                domain: $domain,
                unrecognized_name: "__unknown_submission_ident__".to_owned(),
            })
        );
        assert_eq!(
            <$ty>::try_from_wire_code(0_u8),
            Err(SubmissionDeclarationError::UnknownWireCode {
                domain: $domain,
                wire_code: 0_u8,
            })
        );
        assert_eq!(
            <$ty>::try_from_wire_code(u8::MAX),
            Err(SubmissionDeclarationError::UnknownWireCode {
                domain: $domain,
                wire_code: u8::MAX,
            })
        );
    }};
}

/// Covers: LC-13, LC07, RO-01, RO-02, XA-11, X33, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-WIRE-CODE-ADMIT-KNOWN, BRANCH-WIRE-CODE-REFUSE-UNKNOWN
/// Contract: every closed identifier and form-descriptor set orders ALL in strictly ascending Ord and 1..=N wire_code order, round-trips name/wire_code via try_from_* and TryFrom, and fails closed on unknown names (including "bundler") and 0_u8.
/// Arrange: all sixteen wire-coded closed enums, SubmissionDeclarationConformanceCheck::ALL, and two distinct SubmissionOutputFieldInheritance values.
/// Act: check ALL ordering, BTreeSet iteration, try_from_name/wire_code, TryFrom, unknown-name refusal ("bundler"), and 0_u8 refusal across every set.
/// Assert: every set round-trips identically, rejects unknown names and 0_u8 with exact typed domain errors, and orders SubmissionOutputFieldInheritance deterministically.
#[test]
fn closed_sets_enforce_strict_order_and_boundary_admission() {
    // Arrange
    let first_inh =
        build_submission_output_field_inheritance(SubmissionOutputFieldInheritanceOverrides {
            output_property: Some(SubmissionOutputProperty::ChainId),
            source: Some(SubmissionInheritanceSource::SignedIntentSlot),
        });
    let second_inh =
        build_submission_output_field_inheritance(SubmissionOutputFieldInheritanceOverrides {
            output_property: Some(SubmissionOutputProperty::RouteIdentifier),
            source: Some(SubmissionInheritanceSource::MemberSelection),
        });

    // Act
    let bundler_res = SubmissionIdentifier::try_from_name("bundler");
    let mock_res = SubmissionIdentifier::try_from_name("mock");
    let checks: Vec<_> = BTreeSet::from(SubmissionDeclarationConformanceCheck::ALL)
        .into_iter()
        .collect();

    // Assert
    assert_closed_wire_set!(
        SubmissionDeclarationDomain,
        SubmissionDeclarationDomain::Domain
    );
    assert_closed_wire_set!(
        SubmissionEncodingVersion,
        SubmissionDeclarationDomain::EncodingVersion
    );
    assert_closed_wire_set!(
        SubmissionIdentifier,
        SubmissionDeclarationDomain::SubmissionMember
    );
    assert_closed_wire_set!(
        SubmissionFundingMode,
        SubmissionDeclarationDomain::FundingMode
    );
    assert_closed_wire_set!(
        SubmissionDeclarationSetKind,
        SubmissionDeclarationDomain::DeclarationSetKind
    );
    assert_closed_wire_set!(
        SubmissionFinalityMode,
        SubmissionDeclarationDomain::FinalityMode
    );
    assert_closed_wire_set!(
        SubmissionOperationKind,
        SubmissionDeclarationDomain::OperationKind
    );
    assert_closed_wire_set!(SubmissionSlotIdentifier, SubmissionDeclarationDomain::Slot);
    assert_closed_wire_set!(
        SubmissionPaymentClassForm,
        SubmissionDeclarationDomain::PaymentClassForm
    );
    assert_closed_wire_set!(
        SubmissionCrashRepetitionPolicy,
        SubmissionDeclarationDomain::CrashRepetitionPolicy
    );
    assert_closed_wire_set!(
        SponsorshipEnvelopeFormDescriptor,
        SubmissionDeclarationDomain::SponsorshipEnvelopeForm
    );
    assert_closed_wire_set!(
        QuotaAllowanceFormDescriptor,
        SubmissionDeclarationDomain::QuotaAllowanceForm
    );
    assert_closed_wire_set!(
        SubmissionReceiptFormDescriptor,
        SubmissionDeclarationDomain::ReceiptForm
    );
    assert_closed_wire_set!(
        SubmissionSettlementStatus,
        SubmissionDeclarationDomain::SettlementStatus
    );
    assert_closed_wire_set!(
        SubmissionOutputProperty,
        SubmissionDeclarationDomain::OutputProperty
    );
    assert_closed_wire_set!(
        SubmissionInheritanceSource,
        SubmissionDeclarationDomain::InheritanceSource
    );

    assert_eq!(
        bundler_res,
        Err(SubmissionDeclarationError::UnknownIdentifierName {
            domain: SubmissionDeclarationDomain::SubmissionMember,
            unrecognized_name: "bundler".to_owned(),
        })
    );
    assert_eq!(
        mock_res,
        Err(SubmissionDeclarationError::UnknownIdentifierName {
            domain: SubmissionDeclarationDomain::SubmissionMember,
            unrecognized_name: "mock".to_owned(),
        })
    );
    assert_eq!(
        checks.as_slice(),
        &SubmissionDeclarationConformanceCheck::ALL
    );
    for check in SubmissionDeclarationConformanceCheck::ALL {
        assert!(!check.name().is_empty());
    }
    assert!(first_inh < second_inh);
    assert_eq!(SUBMISSION_RECEIPT_FIELD_INHERITANCE.len(), 8);
} // closed_sets_enforce_strict_order_and_boundary_admission

/// Covers: RO-01, RO-02, LC07, X33, BRANCH-FUNDING-MODE-SPONSORED-AND-PAID-POLICY, BRANCH-FINALITY-AND-OPERATION-POLICY, BRANCH-SLOT-PAYMENT-AND-STATUS-POLICY
/// Contract: funding mode, finality mode, operation kind, slot identifier, payment class form, and settlement status predicates return exact policy classifications across every variant.
/// Arrange: all closed variants of the six policy enums.
/// Act: evaluate every predicate across all variants.
/// Assert: SelfFunded admits nonzero paid and is not sponsored; Compensable requires hooks and allows post-effect refusal; SignedIntent alone is single-use; ZeroPricedFreePath alone is non-paid; ObservedRefusal alone is non-positive.
#[test]
fn policy_predicates_classify_funding_finality_slots_payments_and_status() {
    // Arrange
    let self_funded = SubmissionFundingMode::SelfFunded;
    let sponsored = SubmissionFundingMode::Sponsored;

    // Act
    let self_funded_flags = (
        self_funded.is_sponsored(),
        self_funded.admits_nonzero_paid(),
    );
    let sponsored_flags = (sponsored.is_sponsored(), sponsored.admits_nonzero_paid());
    let status_flags: Vec<_> = SubmissionSettlementStatus::ALL
        .into_iter()
        .map(|s| (s, s.is_positive_settlement()))
        .collect();

    // Assert
    assert_eq!(self_funded_flags, (false, true));
    assert_eq!(sponsored_flags, (true, false));

    assert!(SubmissionFinalityMode::Compensable.requires_compensation_and_finalizer());
    assert!(SubmissionFinalityMode::Compensable.permits_refusal_after_own_effect());
    assert_eq!(
        SubmissionFinalityMode::Compensable.default_crash_repetition_policy(),
        SubmissionCrashRepetitionPolicy::KeyedLeaseReconciliation
    );
    assert!(!SubmissionFinalityMode::Terminal.requires_compensation_and_finalizer());
    assert!(!SubmissionFinalityMode::Terminal.permits_refusal_after_own_effect());
    assert_eq!(
        SubmissionFinalityMode::Terminal.default_crash_repetition_policy(),
        SubmissionCrashRepetitionPolicy::KeyedLeaseReconciliation
    );
    assert!(!SubmissionFinalityMode::Resumable.requires_compensation_and_finalizer());
    assert!(!SubmissionFinalityMode::Resumable.permits_refusal_after_own_effect());
    assert_eq!(
        SubmissionFinalityMode::Resumable.default_crash_repetition_policy(),
        SubmissionCrashRepetitionPolicy::DirectIdempotentRetry
    );

    assert!(SubmissionOperationKind::SubmitIntent.performs_irreversible_effect());
    assert!(!SubmissionOperationKind::QueryReceipt.performs_irreversible_effect());
    assert!(SubmissionOperationKind::CompensateProvisional.performs_irreversible_effect());
    assert!(SubmissionOperationKind::FinalizeProvisional.performs_irreversible_effect());
    assert!(
        SubmissionOperationKind::SubmitIntent
            .admits_finality_mode(SubmissionFinalityMode::Compensable)
    );
    assert!(
        SubmissionOperationKind::SubmitIntent
            .admits_finality_mode(SubmissionFinalityMode::Terminal)
    );
    assert!(
        !SubmissionOperationKind::SubmitIntent
            .admits_finality_mode(SubmissionFinalityMode::Resumable)
    );
    assert!(
        SubmissionOperationKind::QueryReceipt
            .admits_finality_mode(SubmissionFinalityMode::Resumable)
    );
    assert!(
        !SubmissionOperationKind::QueryReceipt
            .admits_finality_mode(SubmissionFinalityMode::Terminal)
    );
    assert!(
        SubmissionOperationKind::CompensateProvisional
            .admits_finality_mode(SubmissionFinalityMode::Compensable)
    );
    assert!(
        !SubmissionOperationKind::CompensateProvisional
            .admits_finality_mode(SubmissionFinalityMode::Terminal)
    );
    assert!(
        SubmissionOperationKind::FinalizeProvisional
            .admits_finality_mode(SubmissionFinalityMode::Compensable)
    );
    assert!(
        !SubmissionOperationKind::FinalizeProvisional
            .admits_finality_mode(SubmissionFinalityMode::Resumable)
    );

    assert!(SubmissionSlotIdentifier::SignedIntent.is_single_use());
    assert!(!SubmissionSlotIdentifier::TlsProfile.is_single_use());
    assert!(!SubmissionSlotIdentifier::SponsorshipEnvelope.is_single_use());
    assert!(!SubmissionSlotIdentifier::QuotaAllowance.is_single_use());

    assert!(!SubmissionPaymentClassForm::ZeroPricedFreePath.is_nonzero_paid());
    assert!(!SubmissionPaymentClassForm::ZeroPricedFreePath.requires_self_funded_routing());
    assert_eq!(
        SubmissionPaymentClassForm::ZeroPricedFreePath.payment_asset_form(),
        None
    );
    assert!(SubmissionPaymentClassForm::NonzeroPaidNative.is_nonzero_paid());
    assert!(SubmissionPaymentClassForm::NonzeroPaidNative.requires_self_funded_routing());
    assert_eq!(
        SubmissionPaymentClassForm::NonzeroPaidNative.payment_asset_form(),
        Some(PaymentAssetIdFormDescriptor::Caip19Native)
    );
    assert_eq!(
        SubmissionPaymentClassForm::NonzeroPaidContractAsset.payment_asset_form(),
        Some(PaymentAssetIdFormDescriptor::Caip19ContractAsset)
    );
    assert_eq!(
        SubmissionPaymentClassForm::NonzeroPaidDigest.payment_asset_form(),
        Some(PaymentAssetIdFormDescriptor::Digest)
    );

    for (status, is_positive) in status_flags {
        assert_eq!(
            is_positive,
            status != SubmissionSettlementStatus::ObservedRefusal
        );
    }
} // policy_predicates_classify_funding_finality_slots_payments_and_status

/// Covers: LC07, RO-01, RO-02, X33, BRANCH-FORM-DESCRIPTOR-PROJECTIONS, BRANCH-STANDALONE-SLOT-AND-FREE-ACTION-HELPERS
/// Contract: form descriptor projections and standalone slot/free-path helpers match exact CAIP-2, principal, scheme, window/action, finality/status, single-use byte-length, and Lock-exclusion rules.
/// Arrange: all variants of SponsorshipEnvelopeFormDescriptor, QuotaAllowanceFormDescriptor, SubmissionReceiptFormDescriptor, SignedIntentFormDescriptor, and IntentActionKind.
/// Act: invoke every projection method and both standalone helpers.
/// Assert: every projection matches specification and IntentActionKind::Lock alone returns false from is_action_sponsorable_on_free_path.
#[test]
fn form_descriptor_projections_and_standalone_helpers_enforce_policy() {
    // Arrange
    let base_form = SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster;
    let pq_form = SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87;

    // Act
    let evm_slot = signed_intent_single_use_form_descriptor(SignedIntentFormDescriptor::EvmEip712);
    let pq_slot =
        signed_intent_single_use_form_descriptor(SignedIntentFormDescriptor::PqNativeMlDsa87);
    let action_flags: Vec<_> = IntentActionKind::ALL
        .into_iter()
        .map(|a| (a, is_action_sponsorable_on_free_path(a)))
        .collect();

    // Assert
    assert_eq!(base_form.caip2_namespace(), Caip2ChainNamespace::Eip155);
    assert_eq!(
        base_form.principal_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        base_form.signed_intent_form(),
        SignedIntentFormDescriptor::EvmEip712
    );
    assert!(base_form.admits_sponsor_scheme(SignatureSchemeId::Secp256k1));
    assert!(base_form.admits_sponsor_scheme(SignatureSchemeId::MlDsa87));

    assert_eq!(pq_form.caip2_namespace(), Caip2ChainNamespace::ChainPq);
    assert_eq!(
        pq_form.principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        pq_form.signed_intent_form(),
        SignedIntentFormDescriptor::PqNativeMlDsa87
    );
    assert!(pq_form.admits_sponsor_scheme(SignatureSchemeId::MlDsa87));
    assert!(!pq_form.admits_sponsor_scheme(SignatureSchemeId::Secp256k1));

    assert!(QuotaAllowanceFormDescriptor::PeriodicWindow.requires_periodic_window());
    assert!(!QuotaAllowanceFormDescriptor::PeriodicWindow.requires_allowed_actions());
    assert!(!QuotaAllowanceFormDescriptor::AllowedActions.requires_periodic_window());
    assert!(QuotaAllowanceFormDescriptor::AllowedActions.requires_allowed_actions());
    assert!(QuotaAllowanceFormDescriptor::PeriodicAllowedActions.requires_periodic_window());
    assert!(QuotaAllowanceFormDescriptor::PeriodicAllowedActions.requires_allowed_actions());

    assert_eq!(
        SubmissionReceiptFormDescriptor::ProvisionalReservation.finality_mode(),
        SubmissionFinalityMode::Compensable
    );
    assert!(
        SubmissionReceiptFormDescriptor::ProvisionalReservation
            .admits_settlement_status(SubmissionSettlementStatus::ProvisionalReserved)
    );
    assert!(
        SubmissionReceiptFormDescriptor::ProvisionalReservation
            .admits_settlement_status(SubmissionSettlementStatus::Compensated)
    );
    assert!(
        SubmissionReceiptFormDescriptor::ProvisionalReservation
            .admits_settlement_status(SubmissionSettlementStatus::Finalized)
    );
    assert!(
        !SubmissionReceiptFormDescriptor::ProvisionalReservation
            .admits_settlement_status(SubmissionSettlementStatus::ObservedRefusal)
    );
    assert_eq!(
        SubmissionReceiptFormDescriptor::OnChainCommit.finality_mode(),
        SubmissionFinalityMode::Terminal
    );
    assert!(
        SubmissionReceiptFormDescriptor::OnChainCommit
            .admits_settlement_status(SubmissionSettlementStatus::BroadcastCommitted)
    );
    assert!(
        SubmissionReceiptFormDescriptor::OnChainCommit
            .admits_settlement_status(SubmissionSettlementStatus::ConfirmedAtTier)
    );
    assert!(
        !SubmissionReceiptFormDescriptor::OnChainCommit
            .admits_settlement_status(SubmissionSettlementStatus::ProvisionalReserved)
    );
    assert_eq!(
        SubmissionReceiptFormDescriptor::ConfirmedSettlement.finality_mode(),
        SubmissionFinalityMode::Resumable
    );
    assert!(
        SubmissionReceiptFormDescriptor::ConfirmedSettlement
            .admits_settlement_status(SubmissionSettlementStatus::ConfirmedAtTier)
    );
    assert!(
        !SubmissionReceiptFormDescriptor::ConfirmedSettlement
            .admits_settlement_status(SubmissionSettlementStatus::BroadcastCommitted)
    );

    assert_eq!(
        evm_slot,
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: MAX_EVM_SIGNED_INTENT_ENCODED_BYTES,
        }
    );
    assert_eq!(
        pq_slot,
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: MAX_PQ_SIGNED_INTENT_ENCODED_BYTES,
        }
    );
    let mut sponsorable_count = 0_usize;
    for (action, allowed) in action_flags {
        assert_eq!(allowed, action != IntentActionKind::Lock);
        if allowed {
            sponsorable_count = sponsorable_count.checked_add(1).expect("bounded");
        }
    }
    assert_eq!(sponsorable_count, 25);
} // form_descriptor_projections_and_standalone_helpers_enforce_policy
