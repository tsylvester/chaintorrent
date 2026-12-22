//! Closed identifier and form-descriptor boundary admission (`ALL`, `name`, `wire_code`, `try_from_name`, `try_from_wire_code`, `TryFrom`) for [`super`].

use super::interface::{
    QuotaAllowanceFormDescriptor, QuotaAllowanceFormDescriptorAdmissionReturn,
    SponsorshipEnvelopeFormDescriptor, SponsorshipEnvelopeFormDescriptorAdmissionReturn,
    SubmissionCrashRepetitionPolicy, SubmissionCrashRepetitionPolicyAdmissionReturn,
    SubmissionDeclarationDomain, SubmissionDeclarationDomainAdmissionReturn,
    SubmissionDeclarationError, SubmissionDeclarationSetKind,
    SubmissionDeclarationSetKindAdmissionReturn, SubmissionEncodingVersion,
    SubmissionEncodingVersionAdmissionReturn, SubmissionFinalityMode,
    SubmissionFinalityModeAdmissionReturn, SubmissionFundingMode,
    SubmissionFundingModeAdmissionReturn, SubmissionIdentifier,
    SubmissionIdentifierAdmissionReturn, SubmissionInheritanceSource,
    SubmissionInheritanceSourceAdmissionReturn, SubmissionOperationKind,
    SubmissionOperationKindAdmissionReturn, SubmissionOutputProperty,
    SubmissionOutputPropertyAdmissionReturn, SubmissionPaymentClassForm,
    SubmissionPaymentClassFormAdmissionReturn, SubmissionReceiptFormDescriptor,
    SubmissionReceiptFormDescriptorAdmissionReturn, SubmissionSettlementStatus,
    SubmissionSettlementStatusAdmissionReturn, SubmissionSlotIdentifier,
    SubmissionSlotIdentifierAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: SubmissionDeclarationDomain,
    candidate: &str,
) -> Result<T, SubmissionDeclarationError> {
    for &variant in all {
        if name_of(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(SubmissionDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: SubmissionDeclarationDomain,
    wire_code: u8,
) -> Result<T, SubmissionDeclarationError> {
    for &variant in all {
        if code_of(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(SubmissionDeclarationError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_closed_wire_enum {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $count:expr,
        [ $( ($var:ident, $name:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// Complete ordered array of all closed variants in strictly ascending `Ord` and nonzero `wire_code` order.
            pub const ALL: [Self; $count] = [ $( Self::$var ),+ ];

            /// Total canonical lowercase snake-case spelling for this closed variant.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$var => $name, )+
                }
            }

            /// Distinct nonzero `u8` wire code (`0_u8` reserved and refused).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$var => $code, )+
                }
            }

            /// Admits boundary text into its owning closed variant, failing closed on unrecognized spellings.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a nonzero boundary `u8` wire code into its owning closed variant, failing closed otherwise.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = SubmissionDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = SubmissionDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_closed_wire_enum!(
    SubmissionDeclarationDomain,
    SubmissionDeclarationDomainAdmissionReturn,
    SubmissionDeclarationDomain::Domain,
    16,
    [
        (Domain, "domain", 1_u8),
        (EncodingVersion, "encoding_version", 2_u8),
        (SubmissionMember, "submission_member", 3_u8),
        (FundingMode, "funding_mode", 4_u8),
        (DeclarationSetKind, "declaration_set_kind", 5_u8),
        (FinalityMode, "finality_mode", 6_u8),
        (OperationKind, "operation_kind", 7_u8),
        (Slot, "slot", 8_u8),
        (PaymentClassForm, "payment_class_form", 9_u8),
        (CrashRepetitionPolicy, "crash_repetition_policy", 10_u8),
        (SponsorshipEnvelopeForm, "sponsorship_envelope_form", 11_u8),
        (QuotaAllowanceForm, "quota_allowance_form", 12_u8),
        (ReceiptForm, "receipt_form", 13_u8),
        (SettlementStatus, "settlement_status", 14_u8),
        (OutputProperty, "output_property", 15_u8),
        (InheritanceSource, "inheritance_source", 16_u8),
    ]
);

impl_closed_wire_enum!(
    SubmissionEncodingVersion,
    SubmissionEncodingVersionAdmissionReturn,
    SubmissionDeclarationDomain::EncodingVersion,
    1,
    [(V1, "v1", 1_u8)]
);

impl_closed_wire_enum!(
    SubmissionIdentifier,
    SubmissionIdentifierAdmissionReturn,
    SubmissionDeclarationDomain::SubmissionMember,
    3,
    [
        (SelfFunded, "self_funded", 1_u8),
        (Paymaster, "paymaster", 2_u8),
        (Relayer, "relayer", 3_u8),
    ]
);

impl_closed_wire_enum!(
    SubmissionFundingMode,
    SubmissionFundingModeAdmissionReturn,
    SubmissionDeclarationDomain::FundingMode,
    2,
    [
        (SelfFunded, "self_funded", 1_u8),
        (Sponsored, "sponsored", 2_u8)
    ]
);

impl_closed_wire_enum!(
    SubmissionDeclarationSetKind,
    SubmissionDeclarationSetKindAdmissionReturn,
    SubmissionDeclarationDomain::DeclarationSetKind,
    8,
    [
        (ChainNamespaces, "chain_namespaces", 1_u8),
        (SignedIntentForms, "signed_intent_forms", 2_u8),
        (TlsProfileForms, "tls_profile_forms", 3_u8),
        (PaymentClasses, "payment_classes", 4_u8),
        (AcceptedActions, "accepted_actions", 5_u8),
        (SupportedOperations, "supported_operations", 6_u8),
        (ConfirmationTiers, "confirmation_tiers", 7_u8),
        (OutcomeRecordVersions, "outcome_record_versions", 8_u8),
    ]
);

impl_closed_wire_enum!(
    SubmissionFinalityMode,
    SubmissionFinalityModeAdmissionReturn,
    SubmissionDeclarationDomain::FinalityMode,
    3,
    [
        (Compensable, "compensable", 1_u8),
        (Terminal, "terminal", 2_u8),
        (Resumable, "resumable", 3_u8),
    ]
);

impl_closed_wire_enum!(
    SubmissionOperationKind,
    SubmissionOperationKindAdmissionReturn,
    SubmissionDeclarationDomain::OperationKind,
    4,
    [
        (SubmitIntent, "submit_intent", 1_u8),
        (QueryReceipt, "query_receipt", 2_u8),
        (CompensateProvisional, "compensate_provisional", 3_u8),
        (FinalizeProvisional, "finalize_provisional", 4_u8),
    ]
);

impl_closed_wire_enum!(
    SubmissionSlotIdentifier,
    SubmissionSlotIdentifierAdmissionReturn,
    SubmissionDeclarationDomain::Slot,
    4,
    [
        (SignedIntent, "signed_intent", 1_u8),
        (TlsProfile, "tls_profile", 2_u8),
        (SponsorshipEnvelope, "sponsorship_envelope", 3_u8),
        (QuotaAllowance, "quota_allowance", 4_u8),
    ]
);

impl_closed_wire_enum!(
    SubmissionPaymentClassForm,
    SubmissionPaymentClassFormAdmissionReturn,
    SubmissionDeclarationDomain::PaymentClassForm,
    4,
    [
        (ZeroPricedFreePath, "zero_priced_free_path", 1_u8),
        (NonzeroPaidNative, "nonzero_paid_native", 2_u8),
        (
            NonzeroPaidContractAsset,
            "nonzero_paid_contract_asset",
            3_u8
        ),
        (NonzeroPaidDigest, "nonzero_paid_digest", 4_u8),
    ]
);

impl_closed_wire_enum!(
    SubmissionCrashRepetitionPolicy,
    SubmissionCrashRepetitionPolicyAdmissionReturn,
    SubmissionDeclarationDomain::CrashRepetitionPolicy,
    2,
    [
        (KeyedLeaseReconciliation, "keyed_lease_reconciliation", 1_u8),
        (DirectIdempotentRetry, "direct_idempotent_retry", 2_u8),
    ]
);

impl_closed_wire_enum!(
    SubmissionSettlementStatus,
    SubmissionSettlementStatusAdmissionReturn,
    SubmissionDeclarationDomain::SettlementStatus,
    6,
    [
        (ProvisionalReserved, "provisional_reserved", 1_u8),
        (BroadcastCommitted, "broadcast_committed", 2_u8),
        (ConfirmedAtTier, "confirmed_at_tier", 3_u8),
        (Compensated, "compensated", 4_u8),
        (Finalized, "finalized", 5_u8),
        (ObservedRefusal, "observed_refusal", 6_u8),
    ]
);

impl_closed_wire_enum!(
    SubmissionOutputProperty,
    SubmissionOutputPropertyAdmissionReturn,
    SubmissionDeclarationDomain::OutputProperty,
    8,
    [
        (ChainId, "chain_id", 1_u8),
        (ActingIdentity, "acting_identity", 2_u8),
        (IntentNonce, "intent_nonce", 3_u8),
        (UnsignedIntentDigest, "unsigned_intent_digest", 4_u8),
        (RouteIdentifier, "route_identifier", 5_u8),
        (FundingMode, "funding_mode", 6_u8),
        (FinalityMode, "finality_mode", 7_u8),
        (SettlementTier, "settlement_tier", 8_u8),
    ]
);

impl_closed_wire_enum!(
    SubmissionInheritanceSource,
    SubmissionInheritanceSourceAdmissionReturn,
    SubmissionDeclarationDomain::InheritanceSource,
    6,
    [
        (SignedIntentSlot, "signed_intent_slot", 1_u8),
        (TlsProfileSlot, "tls_profile_slot", 2_u8),
        (SponsorshipEnvelopeSlot, "sponsorship_envelope_slot", 3_u8),
        (QuotaAllowanceSlot, "quota_allowance_slot", 4_u8),
        (PlanParameter, "plan_parameter", 5_u8),
        (MemberSelection, "member_selection", 6_u8),
    ]
);

impl_closed_wire_enum!(
    SponsorshipEnvelopeFormDescriptor,
    SponsorshipEnvelopeFormDescriptorAdmissionReturn,
    SubmissionDeclarationDomain::SponsorshipEnvelopeForm,
    2,
    [
        (
            BaseErc4337Paymaster,
            "sponsorship_envelope_base_erc4337_paymaster",
            1_u8
        ),
        (
            ChainPqNativeMlDsa87,
            "sponsorship_envelope_chain_pq_native_ml_dsa_87",
            2_u8
        ),
    ]
);

impl_closed_wire_enum!(
    QuotaAllowanceFormDescriptor,
    QuotaAllowanceFormDescriptorAdmissionReturn,
    SubmissionDeclarationDomain::QuotaAllowanceForm,
    3,
    [
        (PeriodicWindow, "quota_allowance_periodic_window", 1_u8),
        (AllowedActions, "quota_allowance_allowed_actions", 2_u8),
        (
            PeriodicAllowedActions,
            "quota_allowance_periodic_allowed_actions",
            3_u8
        ),
    ]
);

impl_closed_wire_enum!(
    SubmissionReceiptFormDescriptor,
    SubmissionReceiptFormDescriptorAdmissionReturn,
    SubmissionDeclarationDomain::ReceiptForm,
    3,
    [
        (
            ProvisionalReservation,
            "submission_receipt_provisional_reservation",
            1_u8
        ),
        (OnChainCommit, "submission_receipt_on_chain_commit", 2_u8),
        (
            ConfirmedSettlement,
            "submission_receipt_confirmed_settlement",
            3_u8
        ),
    ]
);
