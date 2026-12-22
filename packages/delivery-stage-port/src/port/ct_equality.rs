//! `#[cfg(any(test, feature = "test-support"))]` constant-time `PartialEq` and `Eq` implementations across all move-only input, envelope, payload, and output types in [`super`].

use subtle::Choice;

use super::interface_inputs::{
    AssetScopeGrantInput, ClaimLineageInput, DeliveryStageFreshInput,
    DeliveryStageInvocationEnvelope, DeliveryStagePortPayload, IssuanceSecretHandoverInput,
    MintDeliveryInput, ParameterSetRetirementInput, ResaleTransferInput, SidecarAdditionInput,
    VoluntaryReplacementInput,
};
use super::interface_outputs::{
    ClaimLineageOutput, DeliveryStageOutput, IssuanceSecretHandoverOutput,
};

fn eq_choice<T: PartialEq>(left: &T, right: &T) -> Choice {
    Choice::from(u8::from(left == right))
}

impl PartialEq for MintDeliveryInput {
    fn eq(&self, other: &Self) -> bool {
        let choice = eq_choice(&self.deployment_hash_card, &other.deployment_hash_card)
            & eq_choice(&self.parameter_set, &other.parameter_set)
            & eq_choice(&self.issuance_secret, &other.issuance_secret)
            & eq_choice(&self.reissue_witness, &other.reissue_witness)
            & eq_choice(&self.recipient_envelope_key, &other.recipient_envelope_key)
            & eq_choice(&self.wrap_coins, &other.wrap_coins)
            & eq_choice(&self.delivery_statement, &other.delivery_statement)
            & eq_choice(&self.signed_intent, &other.signed_intent)
            & eq_choice(&self.payment_asset, &other.payment_asset);
        bool::from(choice)
    }
}

impl Eq for MintDeliveryInput {}

impl PartialEq for ResaleTransferInput {
    fn eq(&self, other: &Self) -> bool {
        let choice = eq_choice(&self.parameter_set, &other.parameter_set)
            & eq_choice(&self.holder_credential, &other.holder_credential)
            & eq_choice(&self.reissue_witness, &other.reissue_witness)
            & eq_choice(&self.recipient_envelope_key, &other.recipient_envelope_key)
            & eq_choice(&self.chained_envelope, &other.chained_envelope)
            & eq_choice(&self.wrap_coins, &other.wrap_coins)
            & eq_choice(&self.delivery_statement, &other.delivery_statement)
            & eq_choice(&self.signed_intent, &other.signed_intent)
            & eq_choice(&self.target_interval, &other.target_interval)
            & eq_choice(&self.payment_asset, &other.payment_asset);
        bool::from(choice)
    }
}

impl Eq for ResaleTransferInput {}

impl PartialEq for AssetScopeGrantInput {
    fn eq(&self, other: &Self) -> bool {
        let choice = eq_choice(&self.deployment_hash_card, &other.deployment_hash_card)
            & eq_choice(&self.parameter_set, &other.parameter_set)
            & eq_choice(&self.holder_credential, &other.holder_credential)
            & eq_choice(&self.reissue_witness, &other.reissue_witness)
            & eq_choice(&self.recipient_envelope_key, &other.recipient_envelope_key)
            & eq_choice(&self.chained_envelope, &other.chained_envelope)
            & eq_choice(&self.wrap_coins, &other.wrap_coins)
            & eq_choice(&self.delivery_statement, &other.delivery_statement)
            & eq_choice(&self.signed_intent, &other.signed_intent);
        bool::from(choice)
    }
}

impl Eq for AssetScopeGrantInput {}

impl PartialEq for SidecarAdditionInput {
    fn eq(&self, other: &Self) -> bool {
        let choice = eq_choice(&self.deployment_hash_card, &other.deployment_hash_card)
            & eq_choice(&self.claimant_parameter_set, &other.claimant_parameter_set)
            & eq_choice(&self.sidecar_merkle_root, &other.sidecar_merkle_root)
            & eq_choice(&self.claim_voucher, &other.claim_voucher)
            & eq_choice(&self.signed_intent, &other.signed_intent);
        bool::from(choice)
    }
}

impl Eq for SidecarAdditionInput {}

impl PartialEq for IssuanceSecretHandoverInput {
    fn eq(&self, other: &Self) -> bool {
        let choice = eq_choice(&self.source_parameter_set, &other.source_parameter_set)
            & eq_choice(&self.issuance_secret, &other.issuance_secret)
            & eq_choice(&self.recipient_envelope_key, &other.recipient_envelope_key)
            & eq_choice(&self.wrap_coins, &other.wrap_coins)
            & eq_choice(&self.claim_voucher, &other.claim_voucher)
            & eq_choice(&self.signed_intent, &other.signed_intent);
        bool::from(choice)
    }
}

impl Eq for IssuanceSecretHandoverInput {}

impl PartialEq for VoluntaryReplacementInput {
    fn eq(&self, other: &Self) -> bool {
        let choice = eq_choice(&self.claimant_parameter_set, &other.claimant_parameter_set)
            & eq_choice(&self.issuance_secret, &other.issuance_secret)
            & eq_choice(&self.reissue_witness, &other.reissue_witness)
            & eq_choice(&self.recipient_envelope_key, &other.recipient_envelope_key)
            & eq_choice(&self.wrap_coins, &other.wrap_coins)
            & eq_choice(&self.delivery_statement, &other.delivery_statement)
            & eq_choice(&self.target_interval, &other.target_interval)
            & eq_choice(&self.claim_voucher, &other.claim_voucher)
            & eq_choice(&self.signed_intent, &other.signed_intent);
        bool::from(choice)
    }
}

impl Eq for VoluntaryReplacementInput {}

impl PartialEq for ParameterSetRetirementInput {
    fn eq(&self, other: &Self) -> bool {
        let choice = eq_choice(&self.source_parameter_set, &other.source_parameter_set)
            & eq_choice(&self.claim_voucher, &other.claim_voucher)
            & eq_choice(&self.signed_intent, &other.signed_intent);
        bool::from(choice)
    }
}

impl Eq for ParameterSetRetirementInput {}

impl PartialEq for ClaimLineageInput {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::SidecarAddition(left), Self::SidecarAddition(right)) => left == right,
            (Self::IssuanceSecretHandover(left), Self::IssuanceSecretHandover(right)) => {
                left == right
            }
            (Self::VoluntaryReplacement(left), Self::VoluntaryReplacement(right)) => left == right,
            (Self::ParameterSetRetirement(left), Self::ParameterSetRetirement(right)) => {
                left == right
            }
            (
                Self::SidecarAddition(_),
                Self::IssuanceSecretHandover(_)
                | Self::VoluntaryReplacement(_)
                | Self::ParameterSetRetirement(_),
            )
            | (
                Self::IssuanceSecretHandover(_),
                Self::SidecarAddition(_)
                | Self::VoluntaryReplacement(_)
                | Self::ParameterSetRetirement(_),
            )
            | (
                Self::VoluntaryReplacement(_),
                Self::SidecarAddition(_)
                | Self::IssuanceSecretHandover(_)
                | Self::ParameterSetRetirement(_),
            )
            | (
                Self::ParameterSetRetirement(_),
                Self::SidecarAddition(_)
                | Self::IssuanceSecretHandover(_)
                | Self::VoluntaryReplacement(_),
            ) => false,
        }
    }
}

impl Eq for ClaimLineageInput {}

impl PartialEq for DeliveryStageFreshInput {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Mint(left), Self::Mint(right)) => left == right,
            (Self::ResaleTransfer(left), Self::ResaleTransfer(right)) => left == right,
            (Self::AssetScopeGrant(left), Self::AssetScopeGrant(right)) => left == right,
            (Self::ArchiveEnvelopePickup(left), Self::ArchiveEnvelopePickup(right)) => {
                left == right
            }
            (Self::ClaimLineage(left), Self::ClaimLineage(right)) => left == right,
            (
                Self::Mint(_),
                Self::ResaleTransfer(_)
                | Self::AssetScopeGrant(_)
                | Self::ArchiveEnvelopePickup(_)
                | Self::ClaimLineage(_),
            )
            | (
                Self::ResaleTransfer(_),
                Self::Mint(_)
                | Self::AssetScopeGrant(_)
                | Self::ArchiveEnvelopePickup(_)
                | Self::ClaimLineage(_),
            )
            | (
                Self::AssetScopeGrant(_),
                Self::Mint(_)
                | Self::ResaleTransfer(_)
                | Self::ArchiveEnvelopePickup(_)
                | Self::ClaimLineage(_),
            )
            | (
                Self::ArchiveEnvelopePickup(_),
                Self::Mint(_)
                | Self::ResaleTransfer(_)
                | Self::AssetScopeGrant(_)
                | Self::ClaimLineage(_),
            )
            | (
                Self::ClaimLineage(_),
                Self::Mint(_)
                | Self::ResaleTransfer(_)
                | Self::AssetScopeGrant(_)
                | Self::ArchiveEnvelopePickup(_),
            ) => false,
        }
    }
}

impl Eq for DeliveryStageFreshInput {}

impl PartialEq for DeliveryStageInvocationEnvelope {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Fresh(left), Self::Fresh(right)) => left == right,
            (Self::ResumeByKey(left), Self::ResumeByKey(right)) => left == right,
            (Self::Fresh(_), Self::ResumeByKey(_)) | (Self::ResumeByKey(_), Self::Fresh(_)) => {
                false
            }
        }
    }
}

impl Eq for DeliveryStageInvocationEnvelope {}

impl PartialEq for DeliveryStagePortPayload {
    fn eq(&self, other: &Self) -> bool {
        let choice = eq_choice(&self.idempotency_key, &other.idempotency_key)
            & eq_choice(&self.fencing_token, &other.fencing_token)
            & eq_choice(&self.input_fingerprint, &other.input_fingerprint)
            & eq_choice(&self.envelope, &other.envelope);
        bool::from(choice)
    }
}

impl Eq for DeliveryStagePortPayload {}

impl PartialEq for IssuanceSecretHandoverOutput {
    fn eq(&self, other: &Self) -> bool {
        let choice = eq_choice(
            &self.handed_over_issuance_secret,
            &other.handed_over_issuance_secret,
        ) & eq_choice(&self.observed_tier, &other.observed_tier)
            & eq_choice(
                &self.single_use_commit_receipts,
                &other.single_use_commit_receipts,
            )
            & eq_choice(&self.outcome_envelope, &other.outcome_envelope);
        bool::from(choice)
    }
}

impl Eq for IssuanceSecretHandoverOutput {}

impl PartialEq for ClaimLineageOutput {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::SidecarAddition(left), Self::SidecarAddition(right)) => left == right,
            (Self::IssuanceSecretHandover(left), Self::IssuanceSecretHandover(right)) => {
                left == right
            }
            (Self::VoluntaryReplacement(left), Self::VoluntaryReplacement(right)) => left == right,
            (Self::ParameterSetRetirement(left), Self::ParameterSetRetirement(right)) => {
                left == right
            }
            (
                Self::SidecarAddition(_),
                Self::IssuanceSecretHandover(_)
                | Self::VoluntaryReplacement(_)
                | Self::ParameterSetRetirement(_),
            )
            | (
                Self::IssuanceSecretHandover(_),
                Self::SidecarAddition(_)
                | Self::VoluntaryReplacement(_)
                | Self::ParameterSetRetirement(_),
            )
            | (
                Self::VoluntaryReplacement(_),
                Self::SidecarAddition(_)
                | Self::IssuanceSecretHandover(_)
                | Self::ParameterSetRetirement(_),
            )
            | (
                Self::ParameterSetRetirement(_),
                Self::SidecarAddition(_)
                | Self::IssuanceSecretHandover(_)
                | Self::VoluntaryReplacement(_),
            ) => false,
        }
    }
}

impl Eq for ClaimLineageOutput {}

impl PartialEq for DeliveryStageOutput {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Mint(left), Self::Mint(right)) => left == right,
            (Self::ResaleTransfer(left), Self::ResaleTransfer(right)) => left == right,
            (Self::AssetScopeGrant(left), Self::AssetScopeGrant(right)) => left == right,
            (Self::ArchiveEnvelopePickup(left), Self::ArchiveEnvelopePickup(right)) => {
                left == right
            }
            (Self::ClaimLineage(left), Self::ClaimLineage(right)) => left == right,
            (Self::Finalized(left), Self::Finalized(right)) => left == right,
            (Self::Compensated(left), Self::Compensated(right)) => left == right,
            (
                Self::Mint(_),
                Self::ResaleTransfer(_)
                | Self::AssetScopeGrant(_)
                | Self::ArchiveEnvelopePickup(_)
                | Self::ClaimLineage(_)
                | Self::Finalized(_)
                | Self::Compensated(_),
            )
            | (
                Self::ResaleTransfer(_),
                Self::Mint(_)
                | Self::AssetScopeGrant(_)
                | Self::ArchiveEnvelopePickup(_)
                | Self::ClaimLineage(_)
                | Self::Finalized(_)
                | Self::Compensated(_),
            )
            | (
                Self::AssetScopeGrant(_),
                Self::Mint(_)
                | Self::ResaleTransfer(_)
                | Self::ArchiveEnvelopePickup(_)
                | Self::ClaimLineage(_)
                | Self::Finalized(_)
                | Self::Compensated(_),
            )
            | (
                Self::ArchiveEnvelopePickup(_),
                Self::Mint(_)
                | Self::ResaleTransfer(_)
                | Self::AssetScopeGrant(_)
                | Self::ClaimLineage(_)
                | Self::Finalized(_)
                | Self::Compensated(_),
            )
            | (
                Self::ClaimLineage(_),
                Self::Mint(_)
                | Self::ResaleTransfer(_)
                | Self::AssetScopeGrant(_)
                | Self::ArchiveEnvelopePickup(_)
                | Self::Finalized(_)
                | Self::Compensated(_),
            )
            | (
                Self::Finalized(_),
                Self::Mint(_)
                | Self::ResaleTransfer(_)
                | Self::AssetScopeGrant(_)
                | Self::ArchiveEnvelopePickup(_)
                | Self::ClaimLineage(_)
                | Self::Compensated(_),
            )
            | (
                Self::Compensated(_),
                Self::Mint(_)
                | Self::ResaleTransfer(_)
                | Self::AssetScopeGrant(_)
                | Self::ArchiveEnvelopePickup(_)
                | Self::ClaimLineage(_)
                | Self::Finalized(_),
            ) => false,
        }
    }
}

impl Eq for DeliveryStageOutput {}
