//! Private form-flag extraction and per-operation slot, cross-slot relation, and inner-family role validation helpers for [`super::declarations`].

use std::collections::{BTreeMap, BTreeSet};

use super::interface::{
    ClaimLineageMode, DeliveryStageInnerFamilyRole, DeliveryStageInputSlot,
    DeliveryStageOperationKind, DeliveryStageOutputSlot, DeliveryStageSlotRelation,
};
use super::interface_error::DeliveryStageDeclarationError;
use super::interface_forms::DeliveryStageFormDescriptor;

pub(super) struct DeclaredFormFlags {
    pub(super) has_mint: bool,
    pub(super) has_priced_mint: bool,
    pub(super) has_resale: bool,
    pub(super) has_priced_resale: bool,
    pub(super) has_chained_resale: bool,
    pub(super) has_grant: bool,
    pub(super) has_chained_grant: bool,
    pub(super) has_archive: bool,
    pub(super) has_claim_lineage: bool,
    pub(super) has_sidecar_addition: bool,
    pub(super) has_handover: bool,
    pub(super) has_voluntary_replacement: bool,
    pub(super) has_retirement: bool,
    pub(super) has_statement_form: bool,
    pub(super) has_previous_envelope_chain: bool,
    pub(super) has_delivery_only_ownership: bool,
}

impl DeclaredFormFlags {
    pub(super) fn from_forms(forms: &BTreeSet<DeliveryStageFormDescriptor>) -> Self {
        let mut flags = Self {
            has_mint: false,
            has_priced_mint: false,
            has_resale: false,
            has_priced_resale: false,
            has_chained_resale: false,
            has_grant: false,
            has_chained_grant: false,
            has_archive: false,
            has_claim_lineage: false,
            has_sidecar_addition: false,
            has_handover: false,
            has_voluntary_replacement: false,
            has_retirement: false,
            has_statement_form: false,
            has_previous_envelope_chain: false,
            has_delivery_only_ownership: false,
        };
        for form in forms {
            if form.statement_form().is_some() {
                flags.has_statement_form = true;
            }
            if form.requires_previous_envelope_chain() {
                flags.has_previous_envelope_chain = true;
            }
            if form.requires_delivery_only_ownership_transition() {
                flags.has_delivery_only_ownership = true;
            }
            match form {
                DeliveryStageFormDescriptor::Mint(mint) => {
                    flags.has_mint = true;
                    if mint.is_priced() {
                        flags.has_priced_mint = true;
                    }
                }
                DeliveryStageFormDescriptor::ResaleTransfer(resale) => {
                    flags.has_resale = true;
                    if resale.is_priced() {
                        flags.has_priced_resale = true;
                    }
                    if resale.chains_previous_envelope() {
                        flags.has_chained_resale = true;
                    }
                }
                DeliveryStageFormDescriptor::AssetScopeGrant(grant) => {
                    flags.has_grant = true;
                    if grant.chains_previous_envelope() {
                        flags.has_chained_grant = true;
                    }
                }
                DeliveryStageFormDescriptor::ArchiveEnvelopePickup(_) => {
                    flags.has_archive = true;
                }
                DeliveryStageFormDescriptor::ClaimLineage(lineage) => {
                    flags.has_claim_lineage = true;
                    match lineage.lineage_mode() {
                        ClaimLineageMode::SidecarAddition => flags.has_sidecar_addition = true,
                        ClaimLineageMode::IssuanceSecretHandover => flags.has_handover = true,
                        ClaimLineageMode::VoluntaryReplacement => {
                            flags.has_voluntary_replacement = true;
                        }
                        ClaimLineageMode::ParameterSetRetirement => flags.has_retirement = true,
                    }
                }
            }
        }
        flags
    }

    const fn has_priced_settlement(&self) -> bool {
        self.has_priced_mint || self.has_priced_resale
    }
}

fn require_input_slots(
    operation_kind: DeliveryStageOperationKind,
    declared: &BTreeSet<DeliveryStageInputSlot>,
    required: &[DeliveryStageInputSlot],
) -> Result<(), DeliveryStageDeclarationError> {
    for &slot in required {
        if !declared.contains(&slot) {
            return Err(DeliveryStageDeclarationError::MissingRequiredInputSlot {
                operation_kind,
                slot,
            });
        }
    }
    Ok(())
}

fn require_output_slots(
    operation_kind: DeliveryStageOperationKind,
    declared: &BTreeSet<DeliveryStageOutputSlot>,
    required: &[DeliveryStageOutputSlot],
) -> Result<(), DeliveryStageDeclarationError> {
    for &slot in required {
        if !declared.contains(&slot) {
            return Err(DeliveryStageDeclarationError::MissingRequiredOutputSlot {
                operation_kind,
                slot,
            });
        }
    }
    Ok(())
}

pub(super) fn validate_per_operation_slots(
    flags: &DeclaredFormFlags,
    accepted_input_slots: &BTreeMap<DeliveryStageOperationKind, BTreeSet<DeliveryStageInputSlot>>,
    emitted_output_slots: &BTreeMap<DeliveryStageOperationKind, BTreeSet<DeliveryStageOutputSlot>>,
) -> Result<(), DeliveryStageDeclarationError> {
    for operation_kind in [
        DeliveryStageOperationKind::ResaleTransfer,
        DeliveryStageOperationKind::AssetScopeGrant,
    ] {
        if let Some(slots) = accepted_input_slots.get(&operation_kind)
            && slots.contains(&DeliveryStageInputSlot::IssuanceSecret)
        {
            return Err(
                DeliveryStageDeclarationError::ForbiddenIssuanceSecretInputSlot { operation_kind },
            );
        }
    }
    for operation_kind in DeliveryStageOperationKind::ALL {
        let Some(inputs) = accepted_input_slots.get(&operation_kind) else {
            continue;
        };
        match operation_kind {
            DeliveryStageOperationKind::Mint => {
                require_input_slots(
                    operation_kind,
                    inputs,
                    &[
                        DeliveryStageInputSlot::DeploymentHashCard,
                        DeliveryStageInputSlot::ParameterSet,
                        DeliveryStageInputSlot::IssuanceSecret,
                        DeliveryStageInputSlot::ReissueWitness,
                        DeliveryStageInputSlot::RecipientEnvelopeKey,
                        DeliveryStageInputSlot::WrapCoins,
                        DeliveryStageInputSlot::DeliveryStatement,
                        DeliveryStageInputSlot::SignedIntent,
                    ],
                )?;
                if flags.has_priced_mint {
                    require_input_slots(
                        operation_kind,
                        inputs,
                        &[DeliveryStageInputSlot::PaymentAsset],
                    )?;
                }
            }
            DeliveryStageOperationKind::ResaleTransfer => {
                require_input_slots(
                    operation_kind,
                    inputs,
                    &[
                        DeliveryStageInputSlot::ParameterSet,
                        DeliveryStageInputSlot::HolderCredential,
                        DeliveryStageInputSlot::ReissueWitness,
                        DeliveryStageInputSlot::RecipientEnvelopeKey,
                        DeliveryStageInputSlot::WrapCoins,
                        DeliveryStageInputSlot::DeliveryStatement,
                        DeliveryStageInputSlot::SignedIntent,
                        DeliveryStageInputSlot::TargetInterval,
                    ],
                )?;
                if flags.has_chained_resale {
                    require_input_slots(
                        operation_kind,
                        inputs,
                        &[
                            DeliveryStageInputSlot::AuthorEnvelopeKey,
                            DeliveryStageInputSlot::PreviousEnvelope,
                        ],
                    )?;
                }
                if flags.has_priced_resale {
                    require_input_slots(
                        operation_kind,
                        inputs,
                        &[DeliveryStageInputSlot::PaymentAsset],
                    )?;
                }
            }
            DeliveryStageOperationKind::AssetScopeGrant => {
                require_input_slots(
                    operation_kind,
                    inputs,
                    &[
                        DeliveryStageInputSlot::DeploymentHashCard,
                        DeliveryStageInputSlot::ParameterSet,
                        DeliveryStageInputSlot::HolderCredential,
                        DeliveryStageInputSlot::ReissueWitness,
                        DeliveryStageInputSlot::RecipientEnvelopeKey,
                        DeliveryStageInputSlot::WrapCoins,
                        DeliveryStageInputSlot::DeliveryStatement,
                        DeliveryStageInputSlot::SignedIntent,
                    ],
                )?;
                if flags.has_chained_grant {
                    require_input_slots(
                        operation_kind,
                        inputs,
                        &[
                            DeliveryStageInputSlot::AuthorEnvelopeKey,
                            DeliveryStageInputSlot::PreviousEnvelope,
                        ],
                    )?;
                }
            }
            DeliveryStageOperationKind::ArchiveEnvelopePickup => {
                require_input_slots(
                    operation_kind,
                    inputs,
                    &[
                        DeliveryStageInputSlot::ParameterSet,
                        DeliveryStageInputSlot::TargetInterval,
                    ],
                )?;
            }
            DeliveryStageOperationKind::ClaimLineage => {
                require_input_slots(
                    operation_kind,
                    inputs,
                    &[
                        DeliveryStageInputSlot::ParameterSet,
                        DeliveryStageInputSlot::SignedIntent,
                        DeliveryStageInputSlot::ClaimVoucher,
                    ],
                )?;
                if flags.has_sidecar_addition {
                    require_input_slots(
                        operation_kind,
                        inputs,
                        &[
                            DeliveryStageInputSlot::DeploymentHashCard,
                            DeliveryStageInputSlot::SidecarMerkleRoot,
                        ],
                    )?;
                }
                if flags.has_handover {
                    require_input_slots(
                        operation_kind,
                        inputs,
                        &[
                            DeliveryStageInputSlot::IssuanceSecret,
                            DeliveryStageInputSlot::RecipientEnvelopeKey,
                            DeliveryStageInputSlot::WrapCoins,
                        ],
                    )?;
                }
                if flags.has_voluntary_replacement {
                    require_input_slots(
                        operation_kind,
                        inputs,
                        &[
                            DeliveryStageInputSlot::IssuanceSecret,
                            DeliveryStageInputSlot::ReissueWitness,
                            DeliveryStageInputSlot::RecipientEnvelopeKey,
                            DeliveryStageInputSlot::WrapCoins,
                            DeliveryStageInputSlot::DeliveryStatement,
                            DeliveryStageInputSlot::TargetInterval,
                        ],
                    )?;
                }
            }
        }
    }
    for operation_kind in DeliveryStageOperationKind::ALL {
        let Some(outputs) = emitted_output_slots.get(&operation_kind) else {
            continue;
        };
        match operation_kind {
            DeliveryStageOperationKind::Mint => {
                require_output_slots(
                    operation_kind,
                    outputs,
                    &[
                        DeliveryStageOutputSlot::DeliveredEnvelope,
                        DeliveryStageOutputSlot::DeliveryStatement,
                        DeliveryStageOutputSlot::DeliveryProof,
                        DeliveryStageOutputSlot::SettledInterval,
                    ],
                )?;
                if flags.has_priced_mint {
                    require_output_slots(
                        operation_kind,
                        outputs,
                        &[DeliveryStageOutputSlot::SettledPaymentAsset],
                    )?;
                }
            }
            DeliveryStageOperationKind::ResaleTransfer => {
                require_output_slots(
                    operation_kind,
                    outputs,
                    &[
                        DeliveryStageOutputSlot::DeliveredEnvelope,
                        DeliveryStageOutputSlot::DeliveryStatement,
                        DeliveryStageOutputSlot::DeliveryProof,
                        DeliveryStageOutputSlot::SettledInterval,
                    ],
                )?;
                if flags.has_priced_resale {
                    require_output_slots(
                        operation_kind,
                        outputs,
                        &[DeliveryStageOutputSlot::SettledPaymentAsset],
                    )?;
                }
            }
            DeliveryStageOperationKind::AssetScopeGrant => {
                require_output_slots(
                    operation_kind,
                    outputs,
                    &[
                        DeliveryStageOutputSlot::DeliveredEnvelope,
                        DeliveryStageOutputSlot::DeliveryStatement,
                        DeliveryStageOutputSlot::DeliveryProof,
                        DeliveryStageOutputSlot::SettledInterval,
                    ],
                )?;
            }
            DeliveryStageOperationKind::ArchiveEnvelopePickup => {
                require_output_slots(
                    operation_kind,
                    outputs,
                    &[
                        DeliveryStageOutputSlot::DeliveredEnvelope,
                        DeliveryStageOutputSlot::SettledInterval,
                    ],
                )?;
            }
            DeliveryStageOperationKind::ClaimLineage => {
                if flags.has_sidecar_addition {
                    require_output_slots(
                        operation_kind,
                        outputs,
                        &[DeliveryStageOutputSlot::ClaimSidecarRoot],
                    )?;
                }
                if flags.has_handover {
                    require_output_slots(
                        operation_kind,
                        outputs,
                        &[DeliveryStageOutputSlot::HandedOverIssuanceSecret],
                    )?;
                }
                if flags.has_voluntary_replacement {
                    require_output_slots(
                        operation_kind,
                        outputs,
                        &[
                            DeliveryStageOutputSlot::DeliveredEnvelope,
                            DeliveryStageOutputSlot::DeliveryStatement,
                            DeliveryStageOutputSlot::DeliveryProof,
                            DeliveryStageOutputSlot::SettledInterval,
                        ],
                    )?;
                }
                if flags.has_retirement {
                    require_output_slots(
                        operation_kind,
                        outputs,
                        &[DeliveryStageOutputSlot::RetiredParameterSet],
                    )?;
                }
            }
        }
    }
    Ok(())
}

pub(super) fn validate_relations_and_roles(
    flags: &DeclaredFormFlags,
    slot_relations: &BTreeSet<DeliveryStageSlotRelation>,
    inner_family_roles: &BTreeSet<DeliveryStageInnerFamilyRole>,
) -> Result<(), DeliveryStageDeclarationError> {
    let required_relations = [
        (
            flags.has_mint || flags.has_grant || flags.has_sidecar_addition,
            DeliveryStageSlotRelation::ParameterSetMatchesHashCardSuite,
        ),
        (
            flags.has_mint
                || flags.has_resale
                || flags.has_grant
                || flags.has_handover
                || flags.has_voluntary_replacement,
            DeliveryStageSlotRelation::WrapCoinsMatchesEnvelopeAndScope,
        ),
        (
            flags.has_statement_form,
            DeliveryStageSlotRelation::StatementBindsVerifierAndPurpose,
        ),
        (
            flags.has_previous_envelope_chain,
            DeliveryStageSlotRelation::ChainedEnvelopeMatchesAuthorKey,
        ),
        (
            flags.has_grant,
            DeliveryStageSlotRelation::GrantRequiresAssetIdentityScope,
        ),
        (
            flags.has_mint || flags.has_resale || flags.has_grant || flags.has_claim_lineage,
            DeliveryStageSlotRelation::SignedIntentBindsChainAndReplayMode,
        ),
        (
            flags.has_priced_settlement(),
            DeliveryStageSlotRelation::PaymentAssetMatchesPricedLock,
        ),
        (
            flags.has_delivery_only_ownership,
            DeliveryStageSlotRelation::DeliveryOnlyOwnershipTransition,
        ),
        (
            flags.has_archive,
            DeliveryStageSlotRelation::ArchiveChannelMatchesChainForms,
        ),
        (
            flags.has_claim_lineage,
            DeliveryStageSlotRelation::ClaimVoucherMatchesClaimLineageSet,
        ),
    ];
    for (needed, relation) in required_relations {
        if needed && !slot_relations.contains(&relation) {
            return Err(DeliveryStageDeclarationError::MissingRequiredSlotRelation { relation });
        }
    }
    let required_roles = [
        (
            flags.has_mint
                || flags.has_resale
                || flags.has_grant
                || flags.has_voluntary_replacement,
            DeliveryStageInnerFamilyRole::CredentialKem,
        ),
        (
            flags.has_mint
                || flags.has_resale
                || flags.has_grant
                || flags.has_handover
                || flags.has_voluntary_replacement,
            DeliveryStageInnerFamilyRole::RecipientEnvelope,
        ),
        (
            flags.has_statement_form,
            DeliveryStageInnerFamilyRole::DeliveryProof,
        ),
        (true, DeliveryStageInnerFamilyRole::LedgerChain),
        (
            flags.has_priced_settlement(),
            DeliveryStageInnerFamilyRole::PaymentSettlement,
        ),
        (
            flags.has_mint || flags.has_resale || flags.has_grant || flags.has_claim_lineage,
            DeliveryStageInnerFamilyRole::IntentSubmission,
        ),
        (
            flags.has_mint
                || flags.has_archive
                || flags.has_handover
                || flags.has_voluntary_replacement
                || flags.has_previous_envelope_chain,
            DeliveryStageInnerFamilyRole::EnvelopeCustody,
        ),
        (true, DeliveryStageInnerFamilyRole::IdempotencyCustody),
    ];
    for (needed, role) in required_roles {
        if needed && !inner_family_roles.contains(&role) {
            return Err(DeliveryStageDeclarationError::MissingRequiredInnerFamilyRole { role });
        }
    }
    Ok(())
}
