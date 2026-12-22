//! Private per-operation predicate checks and exact input-slot form validation for [`super`].

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseScope};
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    IdentityScope, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
    ReissueWitnessFormDescriptor, WitnessOrigin,
};
use protocol_products::deployment_identity::IntervalIndexFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::MerkleObjectRole;

use crate::declaration::{ClaimLineageMode, DeliveryStageFormDescriptor, DeliveryStageInputSlot};

use super::interface::{DeliveryStageInputForms, DeliveryStageInputSlotForm};
use super::interface_error::DeliveryStageCompositionRefusal;

fn expected_exact_slot_form(
    selected_form: DeliveryStageFormDescriptor,
    slot: DeliveryStageInputSlot,
) -> Option<DeliveryStageInputSlotForm> {
    match selected_form {
        DeliveryStageFormDescriptor::Mint(mint) => {
            let scope = mint.identity_scope().to_single_use_scope();
            match slot {
                DeliveryStageInputSlot::DeploymentHashCard => Some(
                    DeliveryStageInputSlotForm::DeploymentHashCard(mint.hash_card_form()),
                ),
                DeliveryStageInputSlot::ParameterSet => Some(
                    DeliveryStageInputSlotForm::ParameterSet(mint.parameter_set_form()),
                ),
                DeliveryStageInputSlot::IssuanceSecret => {
                    Some(DeliveryStageInputSlotForm::IssuanceSecret {
                        form: mint.issuance_secret_form(),
                        single_use_scope: scope,
                        custody_class: SecretCustodyClass::CustodyProtected,
                        material_kind: SecretMaterialKind::IssuanceSecret,
                    })
                }
                DeliveryStageInputSlot::ReissueWitness => {
                    Some(DeliveryStageInputSlotForm::ReissueWitness {
                        form: mint.reissue_witness_form(),
                        single_use_scope: scope,
                        custody_class: SecretCustodyClass::MemoryOnly,
                        material_kind: SecretMaterialKind::ProtocolWitness,
                    })
                }
                DeliveryStageInputSlot::RecipientEnvelopeKey => {
                    Some(DeliveryStageInputSlotForm::RecipientEnvelopeKey(
                        mint.statement_form().recipient_public_key_form(),
                    ))
                }
                DeliveryStageInputSlot::WrapCoins => Some(DeliveryStageInputSlotForm::WrapCoins {
                    form: mint.wrap_coins_form(),
                    single_use_scope: scope,
                    custody_class: SecretCustodyClass::MemoryOnly,
                    material_kind: SecretMaterialKind::ProtocolWitness,
                }),
                DeliveryStageInputSlot::DeliveryStatement => Some(
                    DeliveryStageInputSlotForm::DeliveryStatement(mint.statement_form()),
                ),
                DeliveryStageInputSlot::SignedIntent => {
                    Some(DeliveryStageInputSlotForm::SignedIntent {
                        form: mint.signed_intent_form(),
                        single_use_scope: SingleUseScope::Unscoped,
                        payload_kind: SingleUsePayloadKind::Public,
                        replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                    })
                }
                DeliveryStageInputSlot::PaymentAsset
                | DeliveryStageInputSlot::HolderCredential
                | DeliveryStageInputSlot::AuthorEnvelopeKey
                | DeliveryStageInputSlot::PreviousEnvelope
                | DeliveryStageInputSlot::ClaimVoucher
                | DeliveryStageInputSlot::TargetInterval
                | DeliveryStageInputSlot::SidecarMerkleRoot => None,
            }
        }
        DeliveryStageFormDescriptor::ResaleTransfer(resale) => {
            let scope = resale.identity_scope().to_single_use_scope();
            match slot {
                DeliveryStageInputSlot::ParameterSet => Some(
                    DeliveryStageInputSlotForm::ParameterSet(resale.parameter_set_form()),
                ),
                DeliveryStageInputSlot::HolderCredential => {
                    Some(DeliveryStageInputSlotForm::HolderCredential {
                        form: resale.credential_product_form(),
                        custody_class: SecretCustodyClass::MemoryOnly,
                        material_kind: SecretMaterialKind::DecryptedCredential,
                    })
                }
                DeliveryStageInputSlot::ReissueWitness => {
                    Some(DeliveryStageInputSlotForm::ReissueWitness {
                        form: resale.reissue_witness_form(),
                        single_use_scope: scope,
                        custody_class: SecretCustodyClass::MemoryOnly,
                        material_kind: SecretMaterialKind::ProtocolWitness,
                    })
                }
                DeliveryStageInputSlot::RecipientEnvelopeKey => {
                    Some(DeliveryStageInputSlotForm::RecipientEnvelopeKey(
                        resale.statement_form().recipient_public_key_form(),
                    ))
                }
                DeliveryStageInputSlot::AuthorEnvelopeKey => {
                    Some(DeliveryStageInputSlotForm::AuthorEnvelopeKey(
                        resale.statement_form().recipient_public_key_form(),
                    ))
                }
                DeliveryStageInputSlot::PreviousEnvelope => Some(
                    DeliveryStageInputSlotForm::PreviousEnvelope(resale.envelope_form()),
                ),
                DeliveryStageInputSlot::WrapCoins => Some(DeliveryStageInputSlotForm::WrapCoins {
                    form: resale.wrap_coins_form(),
                    single_use_scope: scope,
                    custody_class: SecretCustodyClass::MemoryOnly,
                    material_kind: SecretMaterialKind::ProtocolWitness,
                }),
                DeliveryStageInputSlot::DeliveryStatement => Some(
                    DeliveryStageInputSlotForm::DeliveryStatement(resale.statement_form()),
                ),
                DeliveryStageInputSlot::SignedIntent => {
                    Some(DeliveryStageInputSlotForm::SignedIntent {
                        form: resale.signed_intent_form(),
                        single_use_scope: SingleUseScope::Unscoped,
                        payload_kind: SingleUsePayloadKind::Public,
                        replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                    })
                }
                DeliveryStageInputSlot::PaymentAsset => Some(
                    DeliveryStageInputSlotForm::PaymentAsset(resale.payment_asset_form()),
                ),
                DeliveryStageInputSlot::TargetInterval => Some(
                    DeliveryStageInputSlotForm::TargetInterval(resale.interval_form()),
                ),
                DeliveryStageInputSlot::DeploymentHashCard
                | DeliveryStageInputSlot::IssuanceSecret
                | DeliveryStageInputSlot::ClaimVoucher
                | DeliveryStageInputSlot::SidecarMerkleRoot => None,
            }
        }
        DeliveryStageFormDescriptor::AssetScopeGrant(grant) => match slot {
            DeliveryStageInputSlot::DeploymentHashCard => Some(
                DeliveryStageInputSlotForm::DeploymentHashCard(grant.hash_card_form()),
            ),
            DeliveryStageInputSlot::ParameterSet => Some(DeliveryStageInputSlotForm::ParameterSet(
                grant.parameter_set_form(),
            )),
            DeliveryStageInputSlot::HolderCredential => {
                Some(DeliveryStageInputSlotForm::HolderCredential {
                    form: grant.credential_product_form(),
                    custody_class: SecretCustodyClass::MemoryOnly,
                    material_kind: SecretMaterialKind::DecryptedCredential,
                })
            }
            DeliveryStageInputSlot::ReissueWitness => {
                Some(DeliveryStageInputSlotForm::ReissueWitness {
                    form: grant.reissue_witness_form(),
                    single_use_scope: SingleUseScope::AssetScope,
                    custody_class: SecretCustodyClass::MemoryOnly,
                    material_kind: SecretMaterialKind::ProtocolWitness,
                })
            }
            DeliveryStageInputSlot::RecipientEnvelopeKey => {
                Some(DeliveryStageInputSlotForm::RecipientEnvelopeKey(
                    grant.statement_form().recipient_public_key_form(),
                ))
            }
            DeliveryStageInputSlot::AuthorEnvelopeKey => {
                Some(DeliveryStageInputSlotForm::AuthorEnvelopeKey(
                    grant.statement_form().recipient_public_key_form(),
                ))
            }
            DeliveryStageInputSlot::PreviousEnvelope => Some(
                DeliveryStageInputSlotForm::PreviousEnvelope(grant.envelope_form()),
            ),
            DeliveryStageInputSlot::WrapCoins => Some(DeliveryStageInputSlotForm::WrapCoins {
                form: grant.wrap_coins_form(),
                single_use_scope: SingleUseScope::AssetScope,
                custody_class: SecretCustodyClass::MemoryOnly,
                material_kind: SecretMaterialKind::ProtocolWitness,
            }),
            DeliveryStageInputSlot::DeliveryStatement => Some(
                DeliveryStageInputSlotForm::DeliveryStatement(grant.statement_form()),
            ),
            DeliveryStageInputSlot::SignedIntent => {
                Some(DeliveryStageInputSlotForm::SignedIntent {
                    form: grant.signed_intent_form(),
                    single_use_scope: SingleUseScope::Unscoped,
                    payload_kind: SingleUsePayloadKind::Public,
                    replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                })
            }
            DeliveryStageInputSlot::IssuanceSecret
            | DeliveryStageInputSlot::PaymentAsset
            | DeliveryStageInputSlot::ClaimVoucher
            | DeliveryStageInputSlot::TargetInterval
            | DeliveryStageInputSlot::SidecarMerkleRoot => None,
        },
        DeliveryStageFormDescriptor::ArchiveEnvelopePickup(archive) => match slot {
            DeliveryStageInputSlot::ParameterSet => Some(DeliveryStageInputSlotForm::ParameterSet(
                ParameterSetFormDescriptor::from_credential_form(archive.credential_form()),
            )),
            DeliveryStageInputSlot::TargetInterval => Some(
                DeliveryStageInputSlotForm::TargetInterval(archive.interval_form()),
            ),
            DeliveryStageInputSlot::DeploymentHashCard
            | DeliveryStageInputSlot::IssuanceSecret
            | DeliveryStageInputSlot::HolderCredential
            | DeliveryStageInputSlot::ReissueWitness
            | DeliveryStageInputSlot::RecipientEnvelopeKey
            | DeliveryStageInputSlot::AuthorEnvelopeKey
            | DeliveryStageInputSlot::PreviousEnvelope
            | DeliveryStageInputSlot::WrapCoins
            | DeliveryStageInputSlot::DeliveryStatement
            | DeliveryStageInputSlot::SignedIntent
            | DeliveryStageInputSlot::PaymentAsset
            | DeliveryStageInputSlot::ClaimVoucher
            | DeliveryStageInputSlot::SidecarMerkleRoot => None,
        },
        DeliveryStageFormDescriptor::ClaimLineage(claim) => match slot {
            DeliveryStageInputSlot::SignedIntent => {
                Some(DeliveryStageInputSlotForm::SignedIntent {
                    form: claim.signed_intent_form(),
                    single_use_scope: SingleUseScope::Unscoped,
                    payload_kind: SingleUsePayloadKind::Public,
                    replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                })
            }
            DeliveryStageInputSlot::ClaimVoucher => {
                Some(DeliveryStageInputSlotForm::ClaimVoucher {
                    form: claim.claim_voucher_form(),
                    single_use_scope: SingleUseScope::Unscoped,
                    payload_kind: SingleUsePayloadKind::Public,
                    replay_keying_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                })
            }
            DeliveryStageInputSlot::ParameterSet => match claim.lineage_mode() {
                ClaimLineageMode::SidecarAddition | ClaimLineageMode::VoluntaryReplacement => Some(
                    DeliveryStageInputSlotForm::ParameterSet(claim.claimant_parameter_set_form()),
                ),
                ClaimLineageMode::IssuanceSecretHandover
                | ClaimLineageMode::ParameterSetRetirement => Some(
                    DeliveryStageInputSlotForm::ParameterSet(claim.source_parameter_set_form()),
                ),
            },
            DeliveryStageInputSlot::IssuanceSecret => match claim.lineage_mode() {
                ClaimLineageMode::IssuanceSecretHandover => {
                    let cred = claim.source_parameter_set_form().credential_form();
                    Some(DeliveryStageInputSlotForm::IssuanceSecret {
                        form: IssuanceSecretFormDescriptor::from_credential_form(cred),
                        single_use_scope: SingleUseScope::AssetScope,
                        custody_class: SecretCustodyClass::CustodyProtected,
                        material_kind: SecretMaterialKind::IssuanceSecret,
                    })
                }
                ClaimLineageMode::VoluntaryReplacement => {
                    let cred = claim.claimant_parameter_set_form().credential_form();
                    Some(DeliveryStageInputSlotForm::IssuanceSecret {
                        form: IssuanceSecretFormDescriptor::from_credential_form(cred),
                        single_use_scope: cred.identity_scope().to_single_use_scope(),
                        custody_class: SecretCustodyClass::CustodyProtected,
                        material_kind: SecretMaterialKind::IssuanceSecret,
                    })
                }
                ClaimLineageMode::SidecarAddition | ClaimLineageMode::ParameterSetRetirement => {
                    None
                }
            },
            DeliveryStageInputSlot::ReissueWitness => match claim.lineage_mode() {
                ClaimLineageMode::VoluntaryReplacement => {
                    let cred = claim.claimant_parameter_set_form().credential_form();
                    Some(DeliveryStageInputSlotForm::ReissueWitness {
                        form: ReissueWitnessFormDescriptor::resolve(
                            cred,
                            WitnessOrigin::MintIssuance,
                        ),
                        single_use_scope: cred.identity_scope().to_single_use_scope(),
                        custody_class: SecretCustodyClass::MemoryOnly,
                        material_kind: SecretMaterialKind::ProtocolWitness,
                    })
                }
                ClaimLineageMode::SidecarAddition
                | ClaimLineageMode::IssuanceSecretHandover
                | ClaimLineageMode::ParameterSetRetirement => None,
            },
            DeliveryStageInputSlot::RecipientEnvelopeKey => match claim.lineage_mode() {
                ClaimLineageMode::IssuanceSecretHandover => {
                    let cred = claim.source_parameter_set_form().credential_form();
                    Some(DeliveryStageInputSlotForm::RecipientEnvelopeKey(
                        EnvelopePublicKeyFormDescriptor::from_algebra(
                            EnvelopeAlgebraIdentifier::for_credential_form(cred),
                        ),
                    ))
                }
                ClaimLineageMode::VoluntaryReplacement => {
                    claim.replacement_statement_form().map(|stmt| {
                        DeliveryStageInputSlotForm::RecipientEnvelopeKey(
                            stmt.recipient_public_key_form(),
                        )
                    })
                }
                ClaimLineageMode::SidecarAddition | ClaimLineageMode::ParameterSetRetirement => {
                    None
                }
            },
            DeliveryStageInputSlot::WrapCoins => match claim.lineage_mode() {
                ClaimLineageMode::IssuanceSecretHandover => {
                    let cred = claim.source_parameter_set_form().credential_form();
                    let env = EnvelopeProductFormDescriptor::from_credential_form(cred);
                    Some(DeliveryStageInputSlotForm::WrapCoins {
                        form: WrapCoinsFormDescriptor::from_envelope_form(env),
                        single_use_scope: SingleUseScope::AssetScope,
                        custody_class: SecretCustodyClass::MemoryOnly,
                        material_kind: SecretMaterialKind::ProtocolWitness,
                    })
                }
                ClaimLineageMode::VoluntaryReplacement => {
                    let cred = claim.claimant_parameter_set_form().credential_form();
                    let env = EnvelopeProductFormDescriptor::from_credential_form(cred);
                    Some(DeliveryStageInputSlotForm::WrapCoins {
                        form: WrapCoinsFormDescriptor::from_envelope_form(env),
                        single_use_scope: cred.identity_scope().to_single_use_scope(),
                        custody_class: SecretCustodyClass::MemoryOnly,
                        material_kind: SecretMaterialKind::ProtocolWitness,
                    })
                }
                ClaimLineageMode::SidecarAddition | ClaimLineageMode::ParameterSetRetirement => {
                    None
                }
            },
            DeliveryStageInputSlot::DeliveryStatement => claim
                .replacement_statement_form()
                .map(DeliveryStageInputSlotForm::DeliveryStatement),
            DeliveryStageInputSlot::TargetInterval => match claim.lineage_mode() {
                ClaimLineageMode::VoluntaryReplacement => {
                    Some(DeliveryStageInputSlotForm::TargetInterval(
                        IntervalIndexFormDescriptor::PostGenesisPositive,
                    ))
                }
                ClaimLineageMode::SidecarAddition
                | ClaimLineageMode::IssuanceSecretHandover
                | ClaimLineageMode::ParameterSetRetirement => None,
            },
            DeliveryStageInputSlot::DeploymentHashCard
            | DeliveryStageInputSlot::HolderCredential
            | DeliveryStageInputSlot::AuthorEnvelopeKey
            | DeliveryStageInputSlot::PreviousEnvelope
            | DeliveryStageInputSlot::PaymentAsset
            | DeliveryStageInputSlot::SidecarMerkleRoot => None,
        },
    }
}

pub(super) fn validate_operation_slot_forms(
    selected_form: DeliveryStageFormDescriptor,
    input_forms: &DeliveryStageInputForms,
) -> Result<(), DeliveryStageCompositionRefusal> {
    match selected_form {
        DeliveryStageFormDescriptor::Mint(mint_form) if mint_form.is_priced() => {
            if let Some(&DeliveryStageInputSlotForm::PaymentAsset(payment_asset_form)) =
                input_forms.slots.get(&DeliveryStageInputSlot::PaymentAsset)
                && payment_asset_form.asset_kind().is_none()
            {
                return Err(
                    DeliveryStageCompositionRefusal::PricedMintRequiresCaip19PaymentAsset {
                        actual_form: payment_asset_form,
                    },
                );
            }
        }
        DeliveryStageFormDescriptor::ClaimLineage(claim_form)
            if claim_form.lineage_mode() == ClaimLineageMode::SidecarAddition =>
        {
            if let Some(&DeliveryStageInputSlotForm::DeploymentHashCard(hash_card_form)) =
                input_forms
                    .slots
                    .get(&DeliveryStageInputSlot::DeploymentHashCard)
            {
                let source_scope = claim_form.source_parameter_set_form().identity_scope();
                let claimant_cap = claim_form.claimant_parameter_set_form().capability_choice();
                let incompatible = match hash_card_form {
                    DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic => {
                        source_scope != IdentityScope::Asset
                    }
                    DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential => {
                        claim_form.chain_forms() != SuiteChainFormsIdentifier::ChainPq
                            || !claimant_cap.uses_lattice_algebra()
                    }
                    DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder
                    | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage => {
                        false
                    }
                };
                if incompatible {
                    return Err(
                        DeliveryStageCompositionRefusal::IncompatibleSidecarAdditionHashCard {
                            hash_card_form,
                            chain_forms: claim_form.chain_forms(),
                            source_identity_scope: source_scope,
                            claimant_capability: claimant_cap,
                        },
                    );
                }
            }
            if let Some(&DeliveryStageInputSlotForm::SidecarMerkleRoot(merkle_root_form)) =
                input_forms
                    .slots
                    .get(&DeliveryStageInputSlot::SidecarMerkleRoot)
                && (merkle_root_form.role() != MerkleObjectRole::Sidecar
                    || merkle_root_form.scheme_id() != Some(claim_form.sidecar_commitment_scheme()))
            {
                return Err(
                    DeliveryStageCompositionRefusal::SidecarMerkleRootFormRefused {
                        expected_scheme_id: claim_form.sidecar_commitment_scheme(),
                        actual_form: merkle_root_form,
                    },
                );
            }
        }
        DeliveryStageFormDescriptor::Mint(_)
        | DeliveryStageFormDescriptor::ResaleTransfer(_)
        | DeliveryStageFormDescriptor::AssetScopeGrant(_)
        | DeliveryStageFormDescriptor::ArchiveEnvelopePickup(_)
        | DeliveryStageFormDescriptor::ClaimLineage(_) => {}
    }

    let operation_kind = selected_form.operation_kind();
    for (&slot, &actual_form) in &input_forms.slots {
        if let Some(expected_form) = expected_exact_slot_form(selected_form, slot)
            && actual_form != expected_form
        {
            return Err(DeliveryStageCompositionRefusal::InputSlotFormMismatch {
                operation_kind,
                slot,
                expected_form,
                actual_form,
            });
        }
    }
    Ok(())
}
