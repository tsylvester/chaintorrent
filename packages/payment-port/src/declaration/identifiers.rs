//! Closed-set `ALL` tables, snake-case spellings, nonzero wire codes, boundary admissions, and identifier policy methods for `PaymentDeclarationDomain`, `PaymentIdentifier`, `PaymentOperationKind`, and `PaymentFinalityMode` in [`super`].

use protocol_products::deployment_identity::{
    PaymentAssetIdFormDescriptor, PaymentAssetKindIdentifier,
};
use protocol_products::intent_and_voucher_forms::IntentActionKind;

use super::interface::{
    InternalAdmissionReturn, PaymentDeclarationDomain, PaymentDeclarationDomainAdmissionReturn,
    PaymentDeclarationError, PaymentFinalityMode, PaymentFinalityModeAdmissionReturn,
    PaymentIdentifier, PaymentIdentifierAdmissionReturn, PaymentOperationKind,
    PaymentOperationKindAdmissionReturn,
};

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: PaymentDeclarationDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for &variant in all {
        if name_fn(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(PaymentDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    wire_code_fn: fn(T) -> u8,
    domain: PaymentDeclarationDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    if wire_code == 0 {
        return Err(PaymentDeclarationError::UnknownWireCode { domain, wire_code });
    }
    for &variant in all {
        if wire_code_fn(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(PaymentDeclarationError::UnknownWireCode { domain, wire_code })
}

impl PaymentDeclarationDomain {
    /// Complete ordered slice of all closed [`PaymentDeclarationDomain`] variants.
    pub const ALL: [Self; 12] = [
        Self::Domain,
        Self::PaymentIdentifier,
        Self::OperationKind,
        Self::FinalityMode,
        Self::FundingMode,
        Self::ExpiryRefundTrigger,
        Self::LockLifecycleState,
        Self::CrashRepetitionPolicy,
        Self::InputForm,
        Self::OutputForm,
        Self::ChainNamespace,
        Self::OutcomeRecordVersion,
    ];

    /// Total canonical lowercase snake-case spelling for this declaration domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::PaymentIdentifier => "payment_identifier",
            Self::OperationKind => "operation_kind",
            Self::FinalityMode => "finality_mode",
            Self::FundingMode => "funding_mode",
            Self::ExpiryRefundTrigger => "expiry_refund_trigger",
            Self::LockLifecycleState => "lock_lifecycle_state",
            Self::CrashRepetitionPolicy => "crash_repetition_policy",
            Self::InputForm => "input_form",
            Self::OutputForm => "output_form",
            Self::ChainNamespace => "chain_namespace",
            Self::OutcomeRecordVersion => "outcome_record_version",
        }
    }

    /// Admits canonical boundary text into [`PaymentDeclarationDomain`].
    pub fn try_from_name(name: &str) -> PaymentDeclarationDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=12_u8`) for this declaration domain.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::PaymentIdentifier => 2,
            Self::OperationKind => 3,
            Self::FinalityMode => 4,
            Self::FundingMode => 5,
            Self::ExpiryRefundTrigger => 6,
            Self::LockLifecycleState => 7,
            Self::CrashRepetitionPolicy => 8,
            Self::InputForm => 9,
            Self::OutputForm => 10,
            Self::ChainNamespace => 11,
            Self::OutcomeRecordVersion => 12,
        }
    }

    /// Admits a boundary nonzero `u8` wire code into [`PaymentDeclarationDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> PaymentDeclarationDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for PaymentDeclarationDomain {
    type Error = PaymentDeclarationError;

    fn try_from(value: &str) -> PaymentDeclarationDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PaymentDeclarationDomain {
    type Error = PaymentDeclarationError;

    fn try_from(value: u8) -> PaymentDeclarationDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PaymentIdentifier {
    /// Complete ordered slice of both closed [`PaymentIdentifier`] members.
    pub const ALL: [Self; 2] = [Self::Native, Self::ContractAsset];

    /// Total canonical lowercase snake-case spelling for this payment family member.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::ContractAsset => "contract_asset",
        }
    }

    /// Admits canonical boundary text into [`PaymentIdentifier`].
    pub fn try_from_name(name: &str) -> PaymentIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PaymentDeclarationDomain::PaymentIdentifier,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`) for this payment family member.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Native => 1,
            Self::ContractAsset => 2,
        }
    }

    /// Admits a boundary nonzero `u8` wire code into [`PaymentIdentifier`].
    pub fn try_from_wire_code(wire_code: u8) -> PaymentIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PaymentDeclarationDomain::PaymentIdentifier,
            wire_code,
        )
    }

    /// Projects this member identifier to its corresponding [`PaymentAssetKindIdentifier`].
    #[must_use]
    pub const fn asset_kind(self) -> PaymentAssetKindIdentifier {
        match self {
            Self::Native => PaymentAssetKindIdentifier::Native,
            Self::ContractAsset => PaymentAssetKindIdentifier::ContractAsset,
        }
    }

    /// Total bijection mapping [`PaymentAssetKindIdentifier`] into [`PaymentIdentifier`].
    #[must_use]
    pub const fn from_asset_kind(asset_kind: PaymentAssetKindIdentifier) -> Self {
        match asset_kind {
            PaymentAssetKindIdentifier::Native => Self::Native,
            PaymentAssetKindIdentifier::ContractAsset => Self::ContractAsset,
        }
    }

    /// Projects the canonical `CAIP-19` [`PaymentAssetIdFormDescriptor`] required by this member, refusing raw `Digest` locks (`BS28`, `LC-10`).
    #[must_use]
    pub const fn expected_payment_asset_form(self) -> PaymentAssetIdFormDescriptor {
        match self {
            Self::Native => PaymentAssetIdFormDescriptor::Caip19Native,
            Self::ContractAsset => PaymentAssetIdFormDescriptor::Caip19ContractAsset,
        }
    }
}

impl TryFrom<&str> for PaymentIdentifier {
    type Error = PaymentDeclarationError;

    fn try_from(value: &str) -> PaymentIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PaymentIdentifier {
    type Error = PaymentDeclarationError;

    fn try_from(value: u8) -> PaymentIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PaymentOperationKind {
    /// Complete ordered slice of all three closed [`PaymentOperationKind`] variants.
    pub const ALL: [Self; 3] = [
        Self::CreateLock,
        Self::ReleaseOnDelivery,
        Self::RefundOnExpiry,
    ];

    /// Total canonical lowercase snake-case spelling for this settlement operation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CreateLock => "create_lock",
            Self::ReleaseOnDelivery => "release_on_delivery",
            Self::RefundOnExpiry => "refund_on_expiry",
        }
    }

    /// Admits canonical boundary text into [`PaymentOperationKind`].
    pub fn try_from_name(name: &str) -> PaymentOperationKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PaymentDeclarationDomain::OperationKind,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`) for this settlement operation.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CreateLock => 1,
            Self::ReleaseOnDelivery => 2,
            Self::RefundOnExpiry => 3,
        }
    }

    /// Admits a boundary nonzero `u8` wire code into [`PaymentOperationKind`].
    pub fn try_from_wire_code(wire_code: u8) -> PaymentOperationKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PaymentDeclarationDomain::OperationKind,
            wire_code,
        )
    }

    /// Returns the architectural [`PaymentFinalityMode`] for this settlement operation.
    #[must_use]
    pub const fn finality_mode(self) -> PaymentFinalityMode {
        match self {
            Self::CreateLock => PaymentFinalityMode::Compensable,
            Self::ReleaseOnDelivery | Self::RefundOnExpiry => PaymentFinalityMode::Terminal,
        }
    }

    /// Returns `true` exclusively for the signed-intent actions admitted by this payment operation.
    #[must_use]
    pub const fn admits_intent_action(self, action: IntentActionKind) -> bool {
        match self {
            Self::CreateLock => match action {
                IntentActionKind::Lock => true,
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
                | IntentActionKind::RevokeVerifierKey => false,
            },
            Self::ReleaseOnDelivery => match action {
                IntentActionKind::Deliver | IntentActionKind::Mint => true,
                IntentActionKind::BindHandshakeKey
                | IntentActionKind::RotatePqKeyCommitment
                | IntentActionKind::AdmitDevice
                | IntentActionKind::RescopeDevice
                | IntentActionKind::RevokeDevice
                | IntentActionKind::RegisterEnvelopeKeys
                | IntentActionKind::RequestGrants
                | IntentActionKind::WithdrawGrantRequests
                | IntentActionKind::Grant
                | IntentActionKind::Lock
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
                | IntentActionKind::RevokeVerifierKey => false,
            },
            Self::RefundOnExpiry => match action {
                IntentActionKind::WithdrawLapsedLock => true,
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
                | IntentActionKind::Lock
                | IntentActionKind::Deliver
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
                | IntentActionKind::RevokeVerifierKey => false,
            },
        }
    }

    /// Returns `true` solely for [`Self::ReleaseOnDelivery`].
    #[must_use]
    pub const fn requires_delivery_proof(self) -> bool {
        match self {
            Self::ReleaseOnDelivery => true,
            Self::CreateLock | Self::RefundOnExpiry => false,
        }
    }

    /// Returns `true` solely for [`Self::RefundOnExpiry`].
    #[must_use]
    pub const fn requires_expiry_trigger(self) -> bool {
        match self {
            Self::RefundOnExpiry => true,
            Self::CreateLock | Self::ReleaseOnDelivery => false,
        }
    }
}

impl TryFrom<&str> for PaymentOperationKind {
    type Error = PaymentDeclarationError;

    fn try_from(value: &str) -> PaymentOperationKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PaymentOperationKind {
    type Error = PaymentDeclarationError;

    fn try_from(value: u8) -> PaymentOperationKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PaymentFinalityMode {
    /// Complete ordered slice of both closed [`PaymentFinalityMode`] variants.
    pub const ALL: [Self; 2] = [Self::Compensable, Self::Terminal];

    /// Total canonical lowercase snake-case spelling for this finality mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Compensable => "compensable",
            Self::Terminal => "terminal",
        }
    }

    /// Admits canonical boundary text into [`PaymentFinalityMode`].
    pub fn try_from_name(name: &str) -> PaymentFinalityModeAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PaymentDeclarationDomain::FinalityMode,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`) for this finality mode.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Compensable => 1,
            Self::Terminal => 2,
        }
    }

    /// Admits a boundary nonzero `u8` wire code into [`PaymentFinalityMode`].
    pub fn try_from_wire_code(wire_code: u8) -> PaymentFinalityModeAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PaymentDeclarationDomain::FinalityMode,
            wire_code,
        )
    }

    /// Returns `true` when this finality mode requires both finalizer and compensation wiring.
    #[must_use]
    pub const fn requires_finalizer_and_compensation(self) -> bool {
        match self {
            Self::Compensable => true,
            Self::Terminal => false,
        }
    }

    /// Returns `true` when this finality mode represents terminal settlement past compensation or refusal.
    #[must_use]
    pub const fn is_terminal_settlement(self) -> bool {
        match self {
            Self::Compensable => false,
            Self::Terminal => true,
        }
    }
}

impl TryFrom<&str> for PaymentFinalityMode {
    type Error = PaymentDeclarationError;

    fn try_from(value: &str) -> PaymentFinalityModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PaymentFinalityMode {
    type Error = PaymentDeclarationError;

    fn try_from(value: u8) -> PaymentFinalityModeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
