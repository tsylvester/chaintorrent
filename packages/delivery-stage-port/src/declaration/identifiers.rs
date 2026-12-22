//! `ALL` slices, canonical spellings, nonzero `u8` wire codes, boundary admissions, and semantic projections for domain, member, operation, lineage, archive, finality, and crash-repetition identifiers in [`super`].

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};

use super::interface::{
    ArchiveRecoveryChannel, ArchiveRecoveryChannelAdmissionReturn, ClaimLineageMode,
    ClaimLineageModeAdmissionReturn, DeliveryStageDeclarationDomain,
    DeliveryStageDeclarationDomainAdmissionReturn, DeliveryStageFinalityMode,
    DeliveryStageFinalityModeAdmissionReturn, DeliveryStageIdentifier,
    DeliveryStageIdentifierAdmissionReturn, DeliveryStageOperationKind,
    DeliveryStageOperationKindAdmissionReturn,
};
use super::interface_error::DeliveryStageDeclarationError;

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: DeliveryStageDeclarationDomain,
    name: &str,
) -> Result<T, DeliveryStageDeclarationError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(DeliveryStageDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_fn: fn(T) -> u8,
    domain: DeliveryStageDeclarationDomain,
    wire_code: u8,
) -> Result<T, DeliveryStageDeclarationError> {
    for &variant in all {
        if code_fn(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(DeliveryStageDeclarationError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_identifier_try_from {
    ($ty:ty, $ret:ty) => {
        impl TryFrom<&str> for $ty {
            type Error = DeliveryStageDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = DeliveryStageDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl DeliveryStageDeclarationDomain {
    /// Complete ordered array of all `12` closed [`DeliveryStageDeclarationDomain`] variants.
    pub const ALL: [Self; 12] = [
        Self::Domain,
        Self::MemberIdentifier,
        Self::OperationKind,
        Self::ClaimLineageMode,
        Self::ArchiveRecoveryChannel,
        Self::FinalityMode,
        Self::CrashRepetitionBehavior,
        Self::RefusalCapability,
        Self::InputSlot,
        Self::OutputSlot,
        Self::SlotRelation,
        Self::InnerFamilyRole,
    ];

    /// Total canonical lowercase snake-case spelling for this identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::MemberIdentifier => "member_identifier",
            Self::OperationKind => "operation_kind",
            Self::ClaimLineageMode => "claim_lineage_mode",
            Self::ArchiveRecoveryChannel => "archive_recovery_channel",
            Self::FinalityMode => "finality_mode",
            Self::CrashRepetitionBehavior => "crash_repetition_behavior",
            Self::RefusalCapability => "refusal_capability",
            Self::InputSlot => "input_slot",
            Self::OutputSlot => "output_slot",
            Self::SlotRelation => "slot_relation",
            Self::InnerFamilyRole => "inner_family_role",
        }
    }

    /// Admits boundary text into [`DeliveryStageDeclarationDomain`].
    pub fn try_from_name(name: &str) -> DeliveryStageDeclarationDomainAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeliveryStageDeclarationDomain::Domain,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=12_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::MemberIdentifier => 2,
            Self::OperationKind => 3,
            Self::ClaimLineageMode => 4,
            Self::ArchiveRecoveryChannel => 5,
            Self::FinalityMode => 6,
            Self::CrashRepetitionBehavior => 7,
            Self::RefusalCapability => 8,
            Self::InputSlot => 9,
            Self::OutputSlot => 10,
            Self::SlotRelation => 11,
            Self::InnerFamilyRole => 12,
        }
    }

    /// Admits a boundary `u8` wire code into [`DeliveryStageDeclarationDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> DeliveryStageDeclarationDomainAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeliveryStageDeclarationDomain::Domain,
            wire_code,
        )
    }
}

impl_identifier_try_from!(
    DeliveryStageDeclarationDomain,
    DeliveryStageDeclarationDomainAdmissionReturn
);

impl DeliveryStageIdentifier {
    /// Complete ordered array of all closed [`DeliveryStageIdentifier`] variants.
    pub const ALL: [Self; 1] = [Self::SettlementDelivery];

    /// Total canonical lowercase snake-case spelling (`"settlement_delivery"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettlementDelivery => "settlement_delivery",
        }
    }

    /// Admits boundary text into [`DeliveryStageIdentifier`].
    pub fn try_from_name(name: &str) -> DeliveryStageIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeliveryStageDeclarationDomain::MemberIdentifier,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SettlementDelivery => 1,
        }
    }

    /// Admits a boundary `u8` wire code into [`DeliveryStageIdentifier`].
    pub fn try_from_wire_code(wire_code: u8) -> DeliveryStageIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeliveryStageDeclarationDomain::MemberIdentifier,
            wire_code,
        )
    }
}

impl_identifier_try_from!(
    DeliveryStageIdentifier,
    DeliveryStageIdentifierAdmissionReturn
);

impl DeliveryStageOperationKind {
    /// Complete ordered array of all `5` closed [`DeliveryStageOperationKind`] variants.
    pub const ALL: [Self; 5] = [
        Self::Mint,
        Self::ResaleTransfer,
        Self::AssetScopeGrant,
        Self::ArchiveEnvelopePickup,
        Self::ClaimLineage,
    ];

    /// Total canonical lowercase snake-case spelling for this operation kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Mint => "mint",
            Self::ResaleTransfer => "resale_transfer",
            Self::AssetScopeGrant => "asset_scope_grant",
            Self::ArchiveEnvelopePickup => "archive_envelope_pickup",
            Self::ClaimLineage => "claim_lineage",
        }
    }

    /// Admits boundary text into [`DeliveryStageOperationKind`].
    pub fn try_from_name(name: &str) -> DeliveryStageOperationKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeliveryStageDeclarationDomain::OperationKind,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Mint => 1,
            Self::ResaleTransfer => 2,
            Self::AssetScopeGrant => 3,
            Self::ArchiveEnvelopePickup => 4,
            Self::ClaimLineage => 5,
        }
    }

    /// Admits a boundary `u8` wire code into [`DeliveryStageOperationKind`].
    pub fn try_from_wire_code(wire_code: u8) -> DeliveryStageOperationKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeliveryStageDeclarationDomain::OperationKind,
            wire_code,
        )
    }

    /// Projects the verifiable-delivery purpose carried directly by this operation kind (`None` for archive pickup and claim-lineage).
    #[must_use]
    pub const fn delivery_purpose(self) -> Option<DeliveryPurpose> {
        match self {
            Self::Mint => Some(DeliveryPurpose::Mint),
            Self::ResaleTransfer => Some(DeliveryPurpose::Resale),
            Self::AssetScopeGrant => Some(DeliveryPurpose::Grant),
            Self::ArchiveEnvelopePickup | Self::ClaimLineage => None,
        }
    }

    /// Returns `true` solely for [`Self::AssetScopeGrant`] (`CD-05`, `CD-08`).
    #[must_use]
    pub const fn requires_asset_identity_scope(self) -> bool {
        match self {
            Self::AssetScopeGrant => true,
            Self::Mint
            | Self::ResaleTransfer
            | Self::ArchiveEnvelopePickup
            | Self::ClaimLineage => false,
        }
    }

    /// Returns `true` for direct ownership-mutating operations (`Mint`, `ResaleTransfer`, `AssetScopeGrant`).
    #[must_use]
    pub const fn mutates_entitlement_ownership(self) -> bool {
        match self {
            Self::Mint | Self::ResaleTransfer | Self::AssetScopeGrant => true,
            Self::ArchiveEnvelopePickup | Self::ClaimLineage => false,
        }
    }
}

impl_identifier_try_from!(
    DeliveryStageOperationKind,
    DeliveryStageOperationKindAdmissionReturn
);

impl ClaimLineageMode {
    /// Complete ordered array of all `4` closed [`ClaimLineageMode`] variants.
    pub const ALL: [Self; 4] = [
        Self::SidecarAddition,
        Self::IssuanceSecretHandover,
        Self::VoluntaryReplacement,
        Self::ParameterSetRetirement,
    ];

    /// Total canonical lowercase snake-case spelling for this claim-lineage mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SidecarAddition => "sidecar_addition",
            Self::IssuanceSecretHandover => "issuance_secret_handover",
            Self::VoluntaryReplacement => "voluntary_replacement",
            Self::ParameterSetRetirement => "parameter_set_retirement",
        }
    }

    /// Admits boundary text into [`ClaimLineageMode`].
    pub fn try_from_name(name: &str) -> ClaimLineageModeAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeliveryStageDeclarationDomain::ClaimLineageMode,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SidecarAddition => 1,
            Self::IssuanceSecretHandover => 2,
            Self::VoluntaryReplacement => 3,
            Self::ParameterSetRetirement => 4,
        }
    }

    /// Admits a boundary `u8` wire code into [`ClaimLineageMode`].
    pub fn try_from_wire_code(wire_code: u8) -> ClaimLineageModeAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeliveryStageDeclarationDomain::ClaimLineageMode,
            wire_code,
        )
    }

    /// Projects `Some(DeliveryPurpose::Replacement)` solely for [`Self::VoluntaryReplacement`].
    #[must_use]
    pub const fn delivery_purpose(self) -> Option<DeliveryPurpose> {
        match self {
            Self::VoluntaryReplacement => Some(DeliveryPurpose::Replacement),
            Self::SidecarAddition | Self::IssuanceSecretHandover | Self::ParameterSetRetirement => {
                None
            }
        }
    }

    /// Returns `true` solely for [`Self::VoluntaryReplacement`].
    #[must_use]
    pub const fn requires_delivery_proof(self) -> bool {
        match self {
            Self::VoluntaryReplacement => true,
            Self::SidecarAddition | Self::IssuanceSecretHandover | Self::ParameterSetRetirement => {
                false
            }
        }
    }

    /// Returns `true` solely for [`Self::ParameterSetRetirement`].
    #[must_use]
    pub const fn requires_zero_live_entitlements(self) -> bool {
        match self {
            Self::ParameterSetRetirement => true,
            Self::SidecarAddition | Self::IssuanceSecretHandover | Self::VoluntaryReplacement => {
                false
            }
        }
    }

    /// Returns `true` solely for [`Self::VoluntaryReplacement`].
    #[must_use]
    pub const fn mutates_entitlement_ownership(self) -> bool {
        match self {
            Self::VoluntaryReplacement => true,
            Self::SidecarAddition | Self::IssuanceSecretHandover | Self::ParameterSetRetirement => {
                false
            }
        }
    }

    /// Returns `true` across all claim-lineage modes (`CD-06` zero-re-encryption invariant).
    #[must_use]
    pub const fn preserves_ciphertext_without_reencryption(self) -> bool {
        match self {
            Self::SidecarAddition
            | Self::IssuanceSecretHandover
            | Self::VoluntaryReplacement
            | Self::ParameterSetRetirement => true,
        }
    }
}

impl_identifier_try_from!(ClaimLineageMode, ClaimLineageModeAdmissionReturn);

impl ArchiveRecoveryChannel {
    /// Complete ordered array of both closed [`ArchiveRecoveryChannel`] variants.
    pub const ALL: [Self; 2] = [Self::BaseCalldataLogs, Self::ChainPqEnvelopeRoot];

    /// Total canonical lowercase snake-case spelling for this recovery channel.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BaseCalldataLogs => "base_calldata_logs",
            Self::ChainPqEnvelopeRoot => "chain_pq_envelope_root",
        }
    }

    /// Admits boundary text into [`ArchiveRecoveryChannel`].
    pub fn try_from_name(name: &str) -> ArchiveRecoveryChannelAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeliveryStageDeclarationDomain::ArchiveRecoveryChannel,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::BaseCalldataLogs => 1,
            Self::ChainPqEnvelopeRoot => 2,
        }
    }

    /// Admits a boundary `u8` wire code into [`ArchiveRecoveryChannel`].
    pub fn try_from_wire_code(wire_code: u8) -> ArchiveRecoveryChannelAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeliveryStageDeclarationDomain::ArchiveRecoveryChannel,
            wire_code,
        )
    }

    /// Projects the settlement chain-forms profile for this archive channel (`CD-04`).
    #[must_use]
    pub const fn chain_forms(self) -> SuiteChainFormsIdentifier {
        match self {
            Self::BaseCalldataLogs => SuiteChainFormsIdentifier::Evm,
            Self::ChainPqEnvelopeRoot => SuiteChainFormsIdentifier::ChainPq,
        }
    }

    /// Projects the principal-identifier form for this archive channel (`CD-04`).
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        self.chain_forms().principal_form()
    }

    /// Projects the entitlement-identifier form for this archive channel (`CD-04`).
    #[must_use]
    pub const fn entitlement_form(self) -> EntitlementIdFormDescriptor {
        self.chain_forms().entitlement_form()
    }
}

impl_identifier_try_from!(
    ArchiveRecoveryChannel,
    ArchiveRecoveryChannelAdmissionReturn
);

impl DeliveryStageFinalityMode {
    /// Complete ordered array of all `3` closed [`DeliveryStageFinalityMode`] variants.
    pub const ALL: [Self; 3] = [Self::Compensable, Self::Terminal, Self::Resumable];

    /// Total canonical lowercase snake-case spelling for this finality mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Compensable => "compensable",
            Self::Terminal => "terminal",
            Self::Resumable => "resumable",
        }
    }

    /// Admits boundary text into [`DeliveryStageFinalityMode`].
    pub fn try_from_name(name: &str) -> DeliveryStageFinalityModeAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeliveryStageDeclarationDomain::FinalityMode,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Compensable => 1,
            Self::Terminal => 2,
            Self::Resumable => 3,
        }
    }

    /// Admits a boundary `u8` wire code into [`DeliveryStageFinalityMode`].
    pub fn try_from_wire_code(wire_code: u8) -> DeliveryStageFinalityModeAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeliveryStageDeclarationDomain::FinalityMode,
            wire_code,
        )
    }

    /// Returns `true` solely for [`Self::Compensable`] (`LC-05`, `LC-11`).
    #[must_use]
    pub const fn requires_finalizer_and_compensation(self) -> bool {
        match self {
            Self::Compensable => true,
            Self::Terminal | Self::Resumable => false,
        }
    }

    /// Returns `true` solely for [`Self::Compensable`] (`LC-05`, `LC-11`).
    #[must_use]
    pub const fn permits_post_effect_refusal(self) -> bool {
        match self {
            Self::Compensable => true,
            Self::Terminal | Self::Resumable => false,
        }
    }

    /// Returns `true` for [`Self::Terminal`] and [`Self::Resumable`] (`LC-05`, `LC-11`).
    #[must_use]
    pub const fn must_stand_downstream_of_other_refusal_stages(self) -> bool {
        match self {
            Self::Compensable => false,
            Self::Terminal | Self::Resumable => true,
        }
    }
}

impl_identifier_try_from!(
    DeliveryStageFinalityMode,
    DeliveryStageFinalityModeAdmissionReturn
);
