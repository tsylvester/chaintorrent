//! Policy predicates, closed form-descriptor projections, and standalone helpers (`signed_intent_single_use_form_descriptor`, `is_action_sponsorable_on_free_path`) for [`super`].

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
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor,
    SubmissionCrashRepetitionPolicy, SubmissionFinalityMode, SubmissionFundingMode,
    SubmissionOperationKind, SubmissionPaymentClassForm, SubmissionReceiptFormDescriptor,
    SubmissionSettlementStatus, SubmissionSlotIdentifier,
};

impl SubmissionFundingMode {
    /// Returns `true` solely for [`Self::Sponsored`].
    #[must_use]
    pub const fn is_sponsored(self) -> bool {
        match self {
            Self::SelfFunded => false,
            Self::Sponsored => true,
        }
    }

    /// Returns `true` solely for [`Self::SelfFunded`] (`RO-02`).
    #[must_use]
    pub const fn admits_nonzero_paid(self) -> bool {
        match self {
            Self::SelfFunded => true,
            Self::Sponsored => false,
        }
    }
}

impl SubmissionFinalityMode {
    /// Returns `true` solely for [`Self::Compensable`].
    #[must_use]
    pub const fn requires_compensation_and_finalizer(self) -> bool {
        match self {
            Self::Compensable => true,
            Self::Terminal | Self::Resumable => false,
        }
    }

    /// Returns `true` solely for [`Self::Compensable`].
    #[must_use]
    pub const fn permits_refusal_after_own_effect(self) -> bool {
        match self {
            Self::Compensable => true,
            Self::Terminal | Self::Resumable => false,
        }
    }

    /// Returns the required [`SubmissionCrashRepetitionPolicy`] for this finality mode.
    #[must_use]
    pub const fn default_crash_repetition_policy(self) -> SubmissionCrashRepetitionPolicy {
        match self {
            Self::Compensable | Self::Terminal => {
                SubmissionCrashRepetitionPolicy::KeyedLeaseReconciliation
            }
            Self::Resumable => SubmissionCrashRepetitionPolicy::DirectIdempotentRetry,
        }
    }
}

impl SubmissionOperationKind {
    /// Returns `true` for irreversible mutations and `false` solely for read-only [`Self::QueryReceipt`].
    #[must_use]
    pub const fn performs_irreversible_effect(self) -> bool {
        match self {
            Self::SubmitIntent | Self::CompensateProvisional | Self::FinalizeProvisional => true,
            Self::QueryReceipt => false,
        }
    }

    /// Returns `true` when `mode` is admitted for this operation kind.
    #[must_use]
    pub const fn admits_finality_mode(self, mode: SubmissionFinalityMode) -> bool {
        match self {
            Self::SubmitIntent => match mode {
                SubmissionFinalityMode::Compensable | SubmissionFinalityMode::Terminal => true,
                SubmissionFinalityMode::Resumable => false,
            },
            Self::QueryReceipt => match mode {
                SubmissionFinalityMode::Resumable => true,
                SubmissionFinalityMode::Compensable | SubmissionFinalityMode::Terminal => false,
            },
            Self::CompensateProvisional | Self::FinalizeProvisional => match mode {
                SubmissionFinalityMode::Compensable => true,
                SubmissionFinalityMode::Terminal | SubmissionFinalityMode::Resumable => false,
            },
        }
    }
}

impl SubmissionSlotIdentifier {
    /// Returns `true` solely for [`Self::SignedIntent`] (`X33`).
    #[must_use]
    pub const fn is_single_use(self) -> bool {
        match self {
            Self::SignedIntent => true,
            Self::TlsProfile | Self::SponsorshipEnvelope | Self::QuotaAllowance => false,
        }
    }
}

impl SubmissionPaymentClassForm {
    /// Returns `false` solely for [`Self::ZeroPricedFreePath`].
    #[must_use]
    pub const fn is_nonzero_paid(self) -> bool {
        match self {
            Self::ZeroPricedFreePath => false,
            Self::NonzeroPaidNative | Self::NonzeroPaidContractAsset | Self::NonzeroPaidDigest => {
                true
            }
        }
    }

    /// Projects nonzero paid forms onto [`PaymentAssetIdFormDescriptor`].
    #[must_use]
    pub const fn payment_asset_form(self) -> Option<PaymentAssetIdFormDescriptor> {
        match self {
            Self::ZeroPricedFreePath => None,
            Self::NonzeroPaidNative => Some(PaymentAssetIdFormDescriptor::Caip19Native),
            Self::NonzeroPaidContractAsset => {
                Some(PaymentAssetIdFormDescriptor::Caip19ContractAsset)
            }
            Self::NonzeroPaidDigest => Some(PaymentAssetIdFormDescriptor::Digest),
        }
    }

    /// Returns `true` whenever `RO-02` requires direct `SelfFunded` routing.
    #[must_use]
    pub const fn requires_self_funded_routing(self) -> bool {
        self.is_nonzero_paid()
    }
}

impl SubmissionSettlementStatus {
    /// Returns `false` solely for [`Self::ObservedRefusal`].
    #[must_use]
    pub const fn is_positive_settlement(self) -> bool {
        match self {
            Self::ProvisionalReserved
            | Self::BroadcastCommitted
            | Self::ConfirmedAtTier
            | Self::Compensated
            | Self::Finalized => true,
            Self::ObservedRefusal => false,
        }
    }
}

impl SponsorshipEnvelopeFormDescriptor {
    /// Projects this form descriptor onto its owning [`Caip2ChainNamespace`].
    #[must_use]
    pub const fn caip2_namespace(self) -> Caip2ChainNamespace {
        match self {
            Self::BaseErc4337Paymaster => Caip2ChainNamespace::Eip155,
            Self::ChainPqNativeMlDsa87 => Caip2ChainNamespace::ChainPq,
        }
    }

    /// Projects this form descriptor onto its owning [`PrincipalIdFormDescriptor`].
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        match self {
            Self::BaseErc4337Paymaster => PrincipalIdFormDescriptor::EvmBytes20,
            Self::ChainPqNativeMlDsa87 => PrincipalIdFormDescriptor::ProtocolBytes64,
        }
    }

    /// Projects this form descriptor onto its paired [`SignedIntentFormDescriptor`].
    #[must_use]
    pub const fn signed_intent_form(self) -> SignedIntentFormDescriptor {
        match self {
            Self::BaseErc4337Paymaster => SignedIntentFormDescriptor::EvmEip712,
            Self::ChainPqNativeMlDsa87 => SignedIntentFormDescriptor::PqNativeMlDsa87,
        }
    }

    /// Returns `true` when `scheme_id` is admitted as a fee-sponsor signer on this form.
    #[must_use]
    pub const fn admits_sponsor_scheme(self, scheme_id: SignatureSchemeId) -> bool {
        match self {
            Self::BaseErc4337Paymaster => true,
            Self::ChainPqNativeMlDsa87 => match scheme_id {
                SignatureSchemeId::MlDsa87 => true,
                SignatureSchemeId::MlDsa65
                | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
                | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
                | SignatureSchemeId::Ed25519
                | SignatureSchemeId::Secp256k1
                | SignatureSchemeId::EcdsaP256
                | SignatureSchemeId::EcdsaP384 => false,
            },
        }
    }
}

impl QuotaAllowanceFormDescriptor {
    /// Returns `true` when this form requires a [`super::QuotaPeriodicWindow`].
    #[must_use]
    pub const fn requires_periodic_window(self) -> bool {
        match self {
            Self::PeriodicWindow | Self::PeriodicAllowedActions => true,
            Self::AllowedActions => false,
        }
    }

    /// Returns `true` when this form requires a non-empty `allowed_actions` set.
    #[must_use]
    pub const fn requires_allowed_actions(self) -> bool {
        match self {
            Self::AllowedActions | Self::PeriodicAllowedActions => true,
            Self::PeriodicWindow => false,
        }
    }
}

impl SubmissionReceiptFormDescriptor {
    /// Projects this receipt form descriptor onto its owning [`SubmissionFinalityMode`].
    #[must_use]
    pub const fn finality_mode(self) -> SubmissionFinalityMode {
        match self {
            Self::ProvisionalReservation => SubmissionFinalityMode::Compensable,
            Self::OnChainCommit => SubmissionFinalityMode::Terminal,
            Self::ConfirmedSettlement => SubmissionFinalityMode::Resumable,
        }
    }

    /// Returns `true` when `status` is an admitted positive settlement status for this receipt form.
    #[must_use]
    pub const fn admits_settlement_status(self, status: SubmissionSettlementStatus) -> bool {
        match self {
            Self::ProvisionalReservation => match status {
                SubmissionSettlementStatus::ProvisionalReserved
                | SubmissionSettlementStatus::Compensated
                | SubmissionSettlementStatus::Finalized => true,
                SubmissionSettlementStatus::BroadcastCommitted
                | SubmissionSettlementStatus::ConfirmedAtTier
                | SubmissionSettlementStatus::ObservedRefusal => false,
            },
            Self::OnChainCommit => match status {
                SubmissionSettlementStatus::BroadcastCommitted
                | SubmissionSettlementStatus::ConfirmedAtTier => true,
                SubmissionSettlementStatus::ProvisionalReserved
                | SubmissionSettlementStatus::Compensated
                | SubmissionSettlementStatus::Finalized
                | SubmissionSettlementStatus::ObservedRefusal => false,
            },
            Self::ConfirmedSettlement => match status {
                SubmissionSettlementStatus::ConfirmedAtTier => true,
                SubmissionSettlementStatus::ProvisionalReserved
                | SubmissionSettlementStatus::BroadcastCommitted
                | SubmissionSettlementStatus::Compensated
                | SubmissionSettlementStatus::Finalized
                | SubmissionSettlementStatus::ObservedRefusal => false,
            },
        }
    }
}

/// Projects [`SignedIntentFormDescriptor`] onto its bounded [`SingleUseFormDescriptor`] (`X33`).
#[must_use]
pub const fn signed_intent_single_use_form_descriptor(
    form_descriptor: SignedIntentFormDescriptor,
) -> SingleUseFormDescriptor {
    let declared_byte_length = match form_descriptor {
        SignedIntentFormDescriptor::EvmEip712 => MAX_EVM_SIGNED_INTENT_ENCODED_BYTES,
        SignedIntentFormDescriptor::PqNativeMlDsa87 => MAX_PQ_SIGNED_INTENT_ENCODED_BYTES,
    };
    SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length,
    }
}

/// Returns `true` for free-path sponsorable actions and `false` solely for paid-escrow [`IntentActionKind::Lock`] (`RO-01`, `RO-02`, `LC07`).
#[must_use]
pub const fn is_action_sponsorable_on_free_path(action_kind: IntentActionKind) -> bool {
    match action_kind {
        IntentActionKind::Lock => false,
        IntentActionKind::BindHandshakeKey
        | IntentActionKind::RotatePqKeyCommitment
        | IntentActionKind::AdmitDevice
        | IntentActionKind::RescopeDevice
        | IntentActionKind::RevokeDevice
        | IntentActionKind::RegisterEnvelopeKeys
        | IntentActionKind::RequestGrants
        | IntentActionKind::WithdrawGrantRequests
        | IntentActionKind::Grant
        | IntentActionKind::Mint
        | IntentActionKind::Deliver
        | IntentActionKind::WithdrawLapsedLock
        | IntentActionKind::Replace
        | IntentActionKind::RegisterAsset
        | IntentActionKind::RegisterDeployment
        | IntentActionKind::AddSidecar
        | IntentActionKind::RegisterParameterSet
        | IntentActionKind::RetireParameterSet
        | IntentActionKind::RegisterEscrow
        | IntentActionKind::ClaimEscrow
        | IntentActionKind::TransferAuthority
        | IntentActionKind::RotateSourceKey
        | IntentActionKind::RevokeSourceKey
        | IntentActionKind::RotateVerifierKey
        | IntentActionKind::RevokeVerifierKey => true,
    }
}
