//! `ALL` slices, canonical spellings, nonzero `u8` wire codes, boundary admissions, capability inner-role mapping, and refusal-detail kind projection for capability, recovery-action, and refusal identifiers in [`super`].

use crate::declaration::DeliveryStageInnerFamilyRole;

use super::identifiers::admit_by_name;
use super::interface::{
    DeliveryStageCapabilityIdentifier, DeliveryStageCapabilityIdentifierAdmissionReturn,
    DeliveryStageErrorDomain, DeliveryStageErrorIdentifierError, DeliveryStageRecoveryAction,
    DeliveryStageRecoveryActionAdmissionReturn, DeliveryStageRefusalDetail,
    DeliveryStageRefusalKind, DeliveryStageRefusalKindAdmissionReturn,
};

macro_rules! impl_capability_identifier_try_from {
    ($ty:ty, $ret:ty) => {
        impl TryFrom<&str> for $ty {
            type Error = DeliveryStageErrorIdentifierError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = DeliveryStageErrorIdentifierError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl DeliveryStageCapabilityIdentifier {
    /// Complete ordered array of all `10` closed [`DeliveryStageCapabilityIdentifier`] variants.
    pub const ALL: [Self; 10] = [
        Self::StageDispatch,
        Self::ReceiptAcceptance,
        Self::CredentialKem,
        Self::RecipientEnvelope,
        Self::DeliveryProof,
        Self::LedgerChain,
        Self::PaymentSettlement,
        Self::IntentSubmission,
        Self::EnvelopeCustody,
        Self::IdempotencyCustody,
    ];

    /// Total canonical lowercase snake-case spelling for this capability identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StageDispatch => "stage_dispatch",
            Self::ReceiptAcceptance => "receipt_acceptance",
            Self::CredentialKem => "credential_kem",
            Self::RecipientEnvelope => "recipient_envelope",
            Self::DeliveryProof => "delivery_proof",
            Self::LedgerChain => "ledger_chain",
            Self::PaymentSettlement => "payment_settlement",
            Self::IntentSubmission => "intent_submission",
            Self::EnvelopeCustody => "envelope_custody",
            Self::IdempotencyCustody => "idempotency_custody",
        }
    }

    /// Admits boundary text into [`DeliveryStageCapabilityIdentifier`].
    pub fn try_from_name(name: &str) -> DeliveryStageCapabilityIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeliveryStageErrorDomain::Capability,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=10_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::StageDispatch => 1,
            Self::ReceiptAcceptance => 2,
            Self::CredentialKem => 3,
            Self::RecipientEnvelope => 4,
            Self::DeliveryProof => 5,
            Self::LedgerChain => 6,
            Self::PaymentSettlement => 7,
            Self::IntentSubmission => 8,
            Self::EnvelopeCustody => 9,
            Self::IdempotencyCustody => 10,
        }
    }

    /// Admits a boundary `u8` wire code into [`DeliveryStageCapabilityIdentifier`].
    pub fn try_from_wire_code(wire_code: u8) -> DeliveryStageCapabilityIdentifierAdmissionReturn {
        match wire_code {
            1 => Ok(Self::StageDispatch),
            2 => Ok(Self::ReceiptAcceptance),
            3 => Ok(Self::CredentialKem),
            4 => Ok(Self::RecipientEnvelope),
            5 => Ok(Self::DeliveryProof),
            6 => Ok(Self::LedgerChain),
            7 => Ok(Self::PaymentSettlement),
            8 => Ok(Self::IntentSubmission),
            9 => Ok(Self::EnvelopeCustody),
            10 => Ok(Self::IdempotencyCustody),
            _ => Err(DeliveryStageErrorIdentifierError::InvalidWireCode {
                domain: DeliveryStageErrorDomain::Capability,
                wire_code,
            }),
        }
    }

    /// Infallibly maps an inner family role from [`crate::declaration`] onto its matching [`DeliveryStageCapabilityIdentifier`].
    #[must_use]
    pub const fn from_inner_family_role(role: DeliveryStageInnerFamilyRole) -> Self {
        match role {
            DeliveryStageInnerFamilyRole::CredentialKem => Self::CredentialKem,
            DeliveryStageInnerFamilyRole::RecipientEnvelope => Self::RecipientEnvelope,
            DeliveryStageInnerFamilyRole::DeliveryProof => Self::DeliveryProof,
            DeliveryStageInnerFamilyRole::LedgerChain => Self::LedgerChain,
            DeliveryStageInnerFamilyRole::PaymentSettlement => Self::PaymentSettlement,
            DeliveryStageInnerFamilyRole::IntentSubmission => Self::IntentSubmission,
            DeliveryStageInnerFamilyRole::EnvelopeCustody => Self::EnvelopeCustody,
            DeliveryStageInnerFamilyRole::IdempotencyCustody => Self::IdempotencyCustody,
        }
    }

    /// Projects the corresponding [`DeliveryStageInnerFamilyRole`], returning `None` solely for `StageDispatch` and `ReceiptAcceptance`.
    #[must_use]
    pub const fn inner_family_role(self) -> Option<DeliveryStageInnerFamilyRole> {
        match self {
            Self::StageDispatch | Self::ReceiptAcceptance => None,
            Self::CredentialKem => Some(DeliveryStageInnerFamilyRole::CredentialKem),
            Self::RecipientEnvelope => Some(DeliveryStageInnerFamilyRole::RecipientEnvelope),
            Self::DeliveryProof => Some(DeliveryStageInnerFamilyRole::DeliveryProof),
            Self::LedgerChain => Some(DeliveryStageInnerFamilyRole::LedgerChain),
            Self::PaymentSettlement => Some(DeliveryStageInnerFamilyRole::PaymentSettlement),
            Self::IntentSubmission => Some(DeliveryStageInnerFamilyRole::IntentSubmission),
            Self::EnvelopeCustody => Some(DeliveryStageInnerFamilyRole::EnvelopeCustody),
            Self::IdempotencyCustody => Some(DeliveryStageInnerFamilyRole::IdempotencyCustody),
        }
    }
}

impl_capability_identifier_try_from!(
    DeliveryStageCapabilityIdentifier,
    DeliveryStageCapabilityIdentifierAdmissionReturn
);

impl DeliveryStageRecoveryAction {
    /// Complete ordered array of all `10` closed [`DeliveryStageRecoveryAction`] variants.
    pub const ALL: [Self; 10] = [
        Self::AlignAcceptedFormAndRetry,
        Self::UseIssuerMintOrAssetScopeSuite,
        Self::SelectDeclaredStageMember,
        Self::RetryAfterLeaseExpiryOrReconcile,
        Self::IssueFreshIdempotencyKey,
        Self::InspectSettledOutcomeWithoutReplay,
        Self::ReconcileInFlightLease,
        Self::VerifyRecipientKeysAndStatement,
        Self::RecoverEnvelopeFromChainArchive,
        Self::VerifyClaimVoucherAndLineageState,
    ];

    /// Total canonical lowercase snake-case spelling for this recovery action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AlignAcceptedFormAndRetry => "align_accepted_form_and_retry",
            Self::UseIssuerMintOrAssetScopeSuite => "use_issuer_mint_or_asset_scope_suite",
            Self::SelectDeclaredStageMember => "select_declared_stage_member",
            Self::RetryAfterLeaseExpiryOrReconcile => "retry_after_lease_expiry_or_reconcile",
            Self::IssueFreshIdempotencyKey => "issue_fresh_idempotency_key",
            Self::InspectSettledOutcomeWithoutReplay => "inspect_settled_outcome_without_replay",
            Self::ReconcileInFlightLease => "reconcile_in_flight_lease",
            Self::VerifyRecipientKeysAndStatement => "verify_recipient_keys_and_statement",
            Self::RecoverEnvelopeFromChainArchive => "recover_envelope_from_chain_archive",
            Self::VerifyClaimVoucherAndLineageState => "verify_claim_voucher_and_lineage_state",
        }
    }

    /// Admits boundary text into [`DeliveryStageRecoveryAction`].
    pub fn try_from_name(name: &str) -> DeliveryStageRecoveryActionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeliveryStageErrorDomain::RecoveryAction,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=10_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AlignAcceptedFormAndRetry => 1,
            Self::UseIssuerMintOrAssetScopeSuite => 2,
            Self::SelectDeclaredStageMember => 3,
            Self::RetryAfterLeaseExpiryOrReconcile => 4,
            Self::IssueFreshIdempotencyKey => 5,
            Self::InspectSettledOutcomeWithoutReplay => 6,
            Self::ReconcileInFlightLease => 7,
            Self::VerifyRecipientKeysAndStatement => 8,
            Self::RecoverEnvelopeFromChainArchive => 9,
            Self::VerifyClaimVoucherAndLineageState => 10,
        }
    }

    /// Admits a boundary `u8` wire code into [`DeliveryStageRecoveryAction`].
    pub fn try_from_wire_code(wire_code: u8) -> DeliveryStageRecoveryActionAdmissionReturn {
        match wire_code {
            1 => Ok(Self::AlignAcceptedFormAndRetry),
            2 => Ok(Self::UseIssuerMintOrAssetScopeSuite),
            3 => Ok(Self::SelectDeclaredStageMember),
            4 => Ok(Self::RetryAfterLeaseExpiryOrReconcile),
            5 => Ok(Self::IssueFreshIdempotencyKey),
            6 => Ok(Self::InspectSettledOutcomeWithoutReplay),
            7 => Ok(Self::ReconcileInFlightLease),
            8 => Ok(Self::VerifyRecipientKeysAndStatement),
            9 => Ok(Self::RecoverEnvelopeFromChainArchive),
            10 => Ok(Self::VerifyClaimVoucherAndLineageState),
            _ => Err(DeliveryStageErrorIdentifierError::InvalidWireCode {
                domain: DeliveryStageErrorDomain::RecoveryAction,
                wire_code,
            }),
        }
    }
}

impl_capability_identifier_try_from!(
    DeliveryStageRecoveryAction,
    DeliveryStageRecoveryActionAdmissionReturn
);

impl DeliveryStageRefusalKind {
    /// Complete ordered array of all `7` closed [`DeliveryStageRefusalKind`] variants.
    pub const ALL: [Self; 7] = [
        Self::ReceiptForm,
        Self::EntitlementScopeGrant,
        Self::UnselectedIdentifier,
        Self::ReplayedFailure,
        Self::LiveLeaseConflict,
        Self::KeyPayloadMismatch,
        Self::AlreadyClaimedSingleUseOutput,
    ];

    /// Total canonical lowercase snake-case spelling for this refusal kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReceiptForm => "receipt_form",
            Self::EntitlementScopeGrant => "entitlement_scope_grant",
            Self::UnselectedIdentifier => "unselected_identifier",
            Self::ReplayedFailure => "replayed_failure",
            Self::LiveLeaseConflict => "live_lease_conflict",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
        }
    }

    /// Admits boundary text into [`DeliveryStageRefusalKind`].
    pub fn try_from_name(name: &str) -> DeliveryStageRefusalKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeliveryStageErrorDomain::RefusalKind,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ReceiptForm => 1,
            Self::EntitlementScopeGrant => 2,
            Self::UnselectedIdentifier => 3,
            Self::ReplayedFailure => 4,
            Self::LiveLeaseConflict => 5,
            Self::KeyPayloadMismatch => 6,
            Self::AlreadyClaimedSingleUseOutput => 7,
        }
    }

    /// Admits a boundary `u8` wire code into [`DeliveryStageRefusalKind`].
    pub fn try_from_wire_code(wire_code: u8) -> DeliveryStageRefusalKindAdmissionReturn {
        match wire_code {
            1 => Ok(Self::ReceiptForm),
            2 => Ok(Self::EntitlementScopeGrant),
            3 => Ok(Self::UnselectedIdentifier),
            4 => Ok(Self::ReplayedFailure),
            5 => Ok(Self::LiveLeaseConflict),
            6 => Ok(Self::KeyPayloadMismatch),
            7 => Ok(Self::AlreadyClaimedSingleUseOutput),
            _ => Err(DeliveryStageErrorIdentifierError::InvalidWireCode {
                domain: DeliveryStageErrorDomain::RefusalKind,
                wire_code,
            }),
        }
    }
}

impl_capability_identifier_try_from!(
    DeliveryStageRefusalKind,
    DeliveryStageRefusalKindAdmissionReturn
);

impl DeliveryStageRefusalDetail {
    /// Projects this refusal detail onto its parameterless [`DeliveryStageRefusalKind`] for structured instrumentation (`XA-04`).
    #[must_use]
    pub const fn kind(&self) -> DeliveryStageRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => DeliveryStageRefusalKind::ReceiptForm,
            Self::HolderAssistedGrantEntitlementScopeRefusal { .. } => {
                DeliveryStageRefusalKind::EntitlementScopeGrant
            }
            Self::UnselectedIdentifier { .. } => DeliveryStageRefusalKind::UnselectedIdentifier,
            Self::ReplayedFailure { .. } => DeliveryStageRefusalKind::ReplayedFailure,
            Self::LiveLeaseConflict => DeliveryStageRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => DeliveryStageRefusalKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput { .. } => {
                DeliveryStageRefusalKind::AlreadyClaimedSingleUseOutput
            }
        }
    }
}
