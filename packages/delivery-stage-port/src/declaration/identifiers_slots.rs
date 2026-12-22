//! `ALL` slices, canonical spellings, nonzero `u8` wire codes, boundary admissions, and custody projections for refusal capability, input/output slots, cross-slot relations, and inner family roles in [`super`].

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};

use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface::{
    DeliveryStageCrashRepetitionBehavior, DeliveryStageCrashRepetitionBehaviorAdmissionReturn,
    DeliveryStageDeclarationDomain, DeliveryStageInnerFamilyRole,
    DeliveryStageInnerFamilyRoleAdmissionReturn, DeliveryStageInputSlot,
    DeliveryStageInputSlotAdmissionReturn, DeliveryStageOutputSlot,
    DeliveryStageOutputSlotAdmissionReturn, DeliveryStageRefusalCapability,
    DeliveryStageRefusalCapabilityAdmissionReturn, DeliveryStageSlotRelation,
    DeliveryStageSlotRelationAdmissionReturn,
};
use super::interface_error::DeliveryStageDeclarationError;

macro_rules! impl_slot_identifier_try_from {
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

impl DeliveryStageCrashRepetitionBehavior {
    /// Complete ordered array of all `3` closed [`DeliveryStageCrashRepetitionBehavior`] variants.
    pub const ALL: [Self; 3] = [
        Self::IdempotentUnderStageKey,
        Self::ReconcileLapsedLease,
        Self::SingleShotAtomicSettlement,
    ];

    /// Total canonical lowercase snake-case spelling for this crash-repetition behavior.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::IdempotentUnderStageKey => "idempotent_under_stage_key",
            Self::ReconcileLapsedLease => "reconcile_lapsed_lease",
            Self::SingleShotAtomicSettlement => "single_shot_atomic_settlement",
        }
    }

    /// Admits boundary text into [`DeliveryStageCrashRepetitionBehavior`].
    pub fn try_from_name(name: &str) -> DeliveryStageCrashRepetitionBehaviorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeliveryStageDeclarationDomain::CrashRepetitionBehavior,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::IdempotentUnderStageKey => 1,
            Self::ReconcileLapsedLease => 2,
            Self::SingleShotAtomicSettlement => 3,
        }
    }

    /// Admits a boundary `u8` wire code into [`DeliveryStageCrashRepetitionBehavior`].
    pub fn try_from_wire_code(
        wire_code: u8,
    ) -> DeliveryStageCrashRepetitionBehaviorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeliveryStageDeclarationDomain::CrashRepetitionBehavior,
            wire_code,
        )
    }
}

impl_slot_identifier_try_from!(
    DeliveryStageCrashRepetitionBehavior,
    DeliveryStageCrashRepetitionBehaviorAdmissionReturn
);

impl DeliveryStageRefusalCapability {
    /// Complete ordered array of all `3` closed [`DeliveryStageRefusalCapability`] variants.
    pub const ALL: [Self; 3] = [
        Self::NeverAfterAdmission,
        Self::PreEffectOnly,
        Self::MayFollowOwnEffect,
    ];

    /// Total canonical lowercase snake-case spelling for this refusal capability.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NeverAfterAdmission => "never_after_admission",
            Self::PreEffectOnly => "pre_effect_only",
            Self::MayFollowOwnEffect => "may_follow_own_effect",
        }
    }

    /// Admits boundary text into [`DeliveryStageRefusalCapability`].
    pub fn try_from_name(name: &str) -> DeliveryStageRefusalCapabilityAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeliveryStageDeclarationDomain::RefusalCapability,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::NeverAfterAdmission => 1,
            Self::PreEffectOnly => 2,
            Self::MayFollowOwnEffect => 3,
        }
    }

    /// Admits a boundary `u8` wire code into [`DeliveryStageRefusalCapability`].
    pub fn try_from_wire_code(wire_code: u8) -> DeliveryStageRefusalCapabilityAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeliveryStageDeclarationDomain::RefusalCapability,
            wire_code,
        )
    }

    /// Returns `true` for [`Self::PreEffectOnly`] and [`Self::MayFollowOwnEffect`].
    #[must_use]
    pub const fn can_raise_post_admission_refusal(self) -> bool {
        match self {
            Self::NeverAfterAdmission => false,
            Self::PreEffectOnly | Self::MayFollowOwnEffect => true,
        }
    }

    /// Returns `true` solely for [`Self::MayFollowOwnEffect`].
    #[must_use]
    pub const fn can_follow_own_effect(self) -> bool {
        match self {
            Self::MayFollowOwnEffect => true,
            Self::NeverAfterAdmission | Self::PreEffectOnly => false,
        }
    }
}

impl_slot_identifier_try_from!(
    DeliveryStageRefusalCapability,
    DeliveryStageRefusalCapabilityAdmissionReturn
);

impl DeliveryStageInputSlot {
    /// Complete ordered array of all `15` closed [`DeliveryStageInputSlot`] variants.
    pub const ALL: [Self; 15] = [
        Self::DeploymentHashCard,
        Self::ParameterSet,
        Self::IssuanceSecret,
        Self::HolderCredential,
        Self::ReissueWitness,
        Self::RecipientEnvelopeKey,
        Self::AuthorEnvelopeKey,
        Self::PreviousEnvelope,
        Self::WrapCoins,
        Self::DeliveryStatement,
        Self::SignedIntent,
        Self::PaymentAsset,
        Self::ClaimVoucher,
        Self::TargetInterval,
        Self::SidecarMerkleRoot,
    ];

    /// Total canonical lowercase snake-case spelling for this input slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeploymentHashCard => "deployment_hash_card",
            Self::ParameterSet => "parameter_set",
            Self::IssuanceSecret => "issuance_secret",
            Self::HolderCredential => "holder_credential",
            Self::ReissueWitness => "reissue_witness",
            Self::RecipientEnvelopeKey => "recipient_envelope_key",
            Self::AuthorEnvelopeKey => "author_envelope_key",
            Self::PreviousEnvelope => "previous_envelope",
            Self::WrapCoins => "wrap_coins",
            Self::DeliveryStatement => "delivery_statement",
            Self::SignedIntent => "signed_intent",
            Self::PaymentAsset => "payment_asset",
            Self::ClaimVoucher => "claim_voucher",
            Self::TargetInterval => "target_interval",
            Self::SidecarMerkleRoot => "sidecar_merkle_root",
        }
    }

    /// Admits boundary text into [`DeliveryStageInputSlot`].
    pub fn try_from_name(name: &str) -> DeliveryStageInputSlotAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeliveryStageDeclarationDomain::InputSlot,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=15_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DeploymentHashCard => 1,
            Self::ParameterSet => 2,
            Self::IssuanceSecret => 3,
            Self::HolderCredential => 4,
            Self::ReissueWitness => 5,
            Self::RecipientEnvelopeKey => 6,
            Self::AuthorEnvelopeKey => 7,
            Self::PreviousEnvelope => 8,
            Self::WrapCoins => 9,
            Self::DeliveryStatement => 10,
            Self::SignedIntent => 11,
            Self::PaymentAsset => 12,
            Self::ClaimVoucher => 13,
            Self::TargetInterval => 14,
            Self::SidecarMerkleRoot => 15,
        }
    }

    /// Admits a boundary `u8` wire code into [`DeliveryStageInputSlot`].
    pub fn try_from_wire_code(wire_code: u8) -> DeliveryStageInputSlotAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeliveryStageDeclarationDomain::InputSlot,
            wire_code,
        )
    }

    /// Returns `true` for move-only single-use input slots (`IssuanceSecret`, `HolderCredential`, `ReissueWitness`, `WrapCoins`, `SignedIntent`, `ClaimVoucher`).
    #[must_use]
    pub const fn is_single_use(self) -> bool {
        match self {
            Self::IssuanceSecret
            | Self::HolderCredential
            | Self::ReissueWitness
            | Self::WrapCoins
            | Self::SignedIntent
            | Self::ClaimVoucher => true,
            Self::DeploymentHashCard
            | Self::ParameterSet
            | Self::RecipientEnvelopeKey
            | Self::AuthorEnvelopeKey
            | Self::PreviousEnvelope
            | Self::DeliveryStatement
            | Self::PaymentAsset
            | Self::TargetInterval
            | Self::SidecarMerkleRoot => false,
        }
    }

    /// Projects the expected [`SecretCustodyClass`] for secret-bearing input slots (`None` for public slots).
    #[must_use]
    pub const fn expected_secret_custody_class(self) -> Option<SecretCustodyClass> {
        match self {
            Self::IssuanceSecret => Some(SecretCustodyClass::CustodyProtected),
            Self::HolderCredential | Self::ReissueWitness | Self::WrapCoins => {
                Some(SecretCustodyClass::MemoryOnly)
            }
            Self::DeploymentHashCard
            | Self::ParameterSet
            | Self::RecipientEnvelopeKey
            | Self::AuthorEnvelopeKey
            | Self::PreviousEnvelope
            | Self::DeliveryStatement
            | Self::SignedIntent
            | Self::PaymentAsset
            | Self::ClaimVoucher
            | Self::TargetInterval
            | Self::SidecarMerkleRoot => None,
        }
    }

    /// Projects the expected [`SecretMaterialKind`] for secret-bearing input slots (`None` for public slots).
    #[must_use]
    pub const fn expected_secret_material_kind(self) -> Option<SecretMaterialKind> {
        match self {
            Self::IssuanceSecret => Some(SecretMaterialKind::IssuanceSecret),
            Self::HolderCredential => Some(SecretMaterialKind::DecryptedCredential),
            Self::ReissueWitness | Self::WrapCoins => Some(SecretMaterialKind::ProtocolWitness),
            Self::DeploymentHashCard
            | Self::ParameterSet
            | Self::RecipientEnvelopeKey
            | Self::AuthorEnvelopeKey
            | Self::PreviousEnvelope
            | Self::DeliveryStatement
            | Self::SignedIntent
            | Self::PaymentAsset
            | Self::ClaimVoucher
            | Self::TargetInterval
            | Self::SidecarMerkleRoot => None,
        }
    }
}

impl_slot_identifier_try_from!(
    DeliveryStageInputSlot,
    DeliveryStageInputSlotAdmissionReturn
);

impl DeliveryStageOutputSlot {
    /// Complete ordered array of all `8` closed [`DeliveryStageOutputSlot`] variants.
    pub const ALL: [Self; 8] = [
        Self::DeliveredEnvelope,
        Self::DeliveryStatement,
        Self::DeliveryProof,
        Self::SettledInterval,
        Self::SettledPaymentAsset,
        Self::ClaimSidecarRoot,
        Self::HandedOverIssuanceSecret,
        Self::RetiredParameterSet,
    ];

    /// Total canonical lowercase snake-case spelling for this output slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeliveredEnvelope => "delivered_envelope",
            Self::DeliveryStatement => "delivery_statement",
            Self::DeliveryProof => "delivery_proof",
            Self::SettledInterval => "settled_interval",
            Self::SettledPaymentAsset => "settled_payment_asset",
            Self::ClaimSidecarRoot => "claim_sidecar_root",
            Self::HandedOverIssuanceSecret => "handed_over_issuance_secret",
            Self::RetiredParameterSet => "retired_parameter_set",
        }
    }

    /// Admits boundary text into [`DeliveryStageOutputSlot`].
    pub fn try_from_name(name: &str) -> DeliveryStageOutputSlotAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeliveryStageDeclarationDomain::OutputSlot,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=8_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DeliveredEnvelope => 1,
            Self::DeliveryStatement => 2,
            Self::DeliveryProof => 3,
            Self::SettledInterval => 4,
            Self::SettledPaymentAsset => 5,
            Self::ClaimSidecarRoot => 6,
            Self::HandedOverIssuanceSecret => 7,
            Self::RetiredParameterSet => 8,
        }
    }

    /// Admits a boundary `u8` wire code into [`DeliveryStageOutputSlot`].
    pub fn try_from_wire_code(wire_code: u8) -> DeliveryStageOutputSlotAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeliveryStageDeclarationDomain::OutputSlot,
            wire_code,
        )
    }

    /// Projects the durable settlement outcome custody mode for this output slot.
    #[must_use]
    pub const fn outcome_custody_mode(self) -> OutputSlotCustodyMode {
        match self {
            Self::HandedOverIssuanceSecret => OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
            Self::DeliveredEnvelope
            | Self::DeliveryStatement
            | Self::DeliveryProof
            | Self::SettledInterval
            | Self::SettledPaymentAsset
            | Self::ClaimSidecarRoot
            | Self::RetiredParameterSet => OutputSlotCustodyMode::PublicMultiUse,
        }
    }

    /// Returns `true` when this output slot is single-use claim-once (`HandedOverIssuanceSecret`).
    #[must_use]
    pub const fn is_single_use_output(self) -> bool {
        self.outcome_custody_mode().is_single_use()
    }
}

impl_slot_identifier_try_from!(
    DeliveryStageOutputSlot,
    DeliveryStageOutputSlotAdmissionReturn
);

impl DeliveryStageSlotRelation {
    /// Complete ordered array of all `10` closed [`DeliveryStageSlotRelation`] variants.
    pub const ALL: [Self; 10] = [
        Self::ParameterSetMatchesHashCardSuite,
        Self::WrapCoinsMatchesEnvelopeAndScope,
        Self::StatementBindsVerifierAndPurpose,
        Self::ChainedEnvelopeMatchesAuthorKey,
        Self::GrantRequiresAssetIdentityScope,
        Self::SignedIntentBindsChainAndReplayMode,
        Self::PaymentAssetMatchesPricedLock,
        Self::DeliveryOnlyOwnershipTransition,
        Self::ArchiveChannelMatchesChainForms,
        Self::ClaimVoucherMatchesClaimLineageSet,
    ];

    /// Total canonical lowercase snake-case spelling for this cross-slot relation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ParameterSetMatchesHashCardSuite => "parameter_set_matches_hash_card_suite",
            Self::WrapCoinsMatchesEnvelopeAndScope => "wrap_coins_matches_envelope_and_scope",
            Self::StatementBindsVerifierAndPurpose => "statement_binds_verifier_and_purpose",
            Self::ChainedEnvelopeMatchesAuthorKey => "chained_envelope_matches_author_key",
            Self::GrantRequiresAssetIdentityScope => "grant_requires_asset_identity_scope",
            Self::SignedIntentBindsChainAndReplayMode => {
                "signed_intent_binds_chain_and_replay_mode"
            }
            Self::PaymentAssetMatchesPricedLock => "payment_asset_matches_priced_lock",
            Self::DeliveryOnlyOwnershipTransition => "delivery_only_ownership_transition",
            Self::ArchiveChannelMatchesChainForms => "archive_channel_matches_chain_forms",
            Self::ClaimVoucherMatchesClaimLineageSet => "claim_voucher_matches_claim_lineage_set",
        }
    }

    /// Admits boundary text into [`DeliveryStageSlotRelation`].
    pub fn try_from_name(name: &str) -> DeliveryStageSlotRelationAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeliveryStageDeclarationDomain::SlotRelation,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=10_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ParameterSetMatchesHashCardSuite => 1,
            Self::WrapCoinsMatchesEnvelopeAndScope => 2,
            Self::StatementBindsVerifierAndPurpose => 3,
            Self::ChainedEnvelopeMatchesAuthorKey => 4,
            Self::GrantRequiresAssetIdentityScope => 5,
            Self::SignedIntentBindsChainAndReplayMode => 6,
            Self::PaymentAssetMatchesPricedLock => 7,
            Self::DeliveryOnlyOwnershipTransition => 8,
            Self::ArchiveChannelMatchesChainForms => 9,
            Self::ClaimVoucherMatchesClaimLineageSet => 10,
        }
    }

    /// Admits a boundary `u8` wire code into [`DeliveryStageSlotRelation`].
    pub fn try_from_wire_code(wire_code: u8) -> DeliveryStageSlotRelationAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeliveryStageDeclarationDomain::SlotRelation,
            wire_code,
        )
    }
}

impl_slot_identifier_try_from!(
    DeliveryStageSlotRelation,
    DeliveryStageSlotRelationAdmissionReturn
);

impl DeliveryStageInnerFamilyRole {
    /// Complete ordered array of all `8` closed [`DeliveryStageInnerFamilyRole`] variants.
    pub const ALL: [Self; 8] = [
        Self::CredentialKem,
        Self::RecipientEnvelope,
        Self::DeliveryProof,
        Self::LedgerChain,
        Self::PaymentSettlement,
        Self::IntentSubmission,
        Self::EnvelopeCustody,
        Self::IdempotencyCustody,
    ];

    /// Total canonical lowercase snake-case spelling for this inner family role.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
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

    /// Admits boundary text into [`DeliveryStageInnerFamilyRole`].
    pub fn try_from_name(name: &str) -> DeliveryStageInnerFamilyRoleAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeliveryStageDeclarationDomain::InnerFamilyRole,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=8_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CredentialKem => 1,
            Self::RecipientEnvelope => 2,
            Self::DeliveryProof => 3,
            Self::LedgerChain => 4,
            Self::PaymentSettlement => 5,
            Self::IntentSubmission => 6,
            Self::EnvelopeCustody => 7,
            Self::IdempotencyCustody => 8,
        }
    }

    /// Admits a boundary `u8` wire code into [`DeliveryStageInnerFamilyRole`].
    pub fn try_from_wire_code(wire_code: u8) -> DeliveryStageInnerFamilyRoleAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeliveryStageDeclarationDomain::InnerFamilyRole,
            wire_code,
        )
    }
}

impl_slot_identifier_try_from!(
    DeliveryStageInnerFamilyRole,
    DeliveryStageInnerFamilyRoleAdmissionReturn
);
