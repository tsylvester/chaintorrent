//! Five-operation input-form, custody-slot, expected-outcome-form, and matching-output test fixture builders for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, OutputSlotCustodyMode,
    SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseScope,
};
use idempotency_store_port::declaration::{
    CustodyEligibleProtocolProduct, IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordForm,
    IdempotencyOutcomeRecordFormConstructorParams, MultiUseOutputCustodyMode,
    OutcomeOutputSlotDeclaration, OutcomeOutputSlotDeclarationConstructorParams,
    ProtocolProductCustodySlotParams, SingleUseCustodySlot, SingleUseCustodySlotForm,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
    SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardConstructorParamsOverrides, DeploymentHashCardFormDescriptor,
    SuiteChainFormsIdentifier, build_deployment_hash_card_product,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor,
    IssuanceSecretProductConstructorParamsOverrides, ParameterSetFormDescriptor,
    ReissueWitnessFormDescriptor, build_issuance_secret_product,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, EntitlementIdFormDescriptor,
    IntervalIndexFormDescriptor, ParameterSetDigestFormDescriptor, SettlementTierIdentifier,
    build_single_use_deployment_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor,
    IntentActionKind, SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    build_claim_voucher_product, build_signed_intent_product,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::acceptance::{
    ClaimStageInputForms, ClaimStageInputFormsOverrides, build_claim_stage_input_forms,
};
use crate::declaration::{
    ClaimStageInputFormDescriptor, ClaimStageInputSlot, ClaimStageOperation,
    ParameterSetLifecycleAction, SidecarMutationPolicy,
};
use crate::port::{
    AddedSidecarOutputConstructorParamsOverrides,
    ClaimAuthorityReceiptOutputConstructorParamsOverrides, ClaimEscrowOutputOverrides,
    ClaimStageOutput, MigratedCredentialOutputConstructorParamsOverrides,
    RetiredParameterSetOutputConstructorParamsOverrides,
    SuccessorHashCardOutputConstructorParamsOverrides, build_added_sidecar_output,
    build_claim_authority_receipt_output, build_claim_escrow_output,
    build_claim_handover_acceptance_output, build_migrated_credential_output,
    build_retired_parameter_set_output, build_successor_hash_card_output,
};

use super::interface::CLAIM_HANDOVER_OUTCOME_RECORD_BYTES;

pub(super) fn build_input_forms_for_operation(
    operation: ClaimStageOperation,
    with_handover: bool,
) -> ClaimStageInputForms {
    let geometry_form = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::TwoFiftySix,
    };
    let escrow_card = ClaimStageInputFormDescriptor::EscrowHashCard {
        hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        chain_forms: SuiteChainFormsIdentifier::ChainPq,
        authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        geometry_form,
        plaintext_disclosure: PlaintextRootDisclosureMode::Public,
    };
    let sidecar_locator = SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let ciphertext_locator = SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let make_intent = |action_kind: IntentActionKind| ClaimStageInputFormDescriptor::Intent {
        intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        caip2_namespace: Caip2ChainNamespace::ChainPq,
        action_kind,
        replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
        single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
    };

    match operation {
        ClaimStageOperation::ClaimEscrow => {
            let mut forms = build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default());
            if with_handover {
                forms.slots.insert(
                    ClaimStageInputSlot::HandoverSecret,
                    ClaimStageInputFormDescriptor::HandoverSecret {
                        issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                        secret_material_kind: SecretMaterialKind::IssuanceSecret,
                        secret_custody_class: SecretCustodyClass::CustodyProtected,
                        single_use_scope: SingleUseScope::AssetScope,
                        handover_envelope_form:
                            EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                    },
                );
                forms.slots.insert(
                    ClaimStageInputSlot::HandoverProof,
                    ClaimStageInputFormDescriptor::HandoverProof {
                        statement_form:
                            DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                        proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                        verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                    },
                );
            }
            forms
        }
        ClaimStageOperation::AddSidecar => {
            build_claim_stage_input_forms(ClaimStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    (
                        ClaimStageInputSlot::Intent,
                        make_intent(IntentActionKind::AddSidecar),
                    ),
                    (ClaimStageInputSlot::EscrowHashCard, escrow_card),
                    (
                        ClaimStageInputSlot::SidecarBundle,
                        ClaimStageInputFormDescriptor::SidecarBundle {
                            sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                            capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                            wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                            sidecar_root_form: MerkleRootForm::Sidecar {
                                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                                codec_kind: MerkleCodecKind::EvmAbi,
                            },
                            sidecar_locator_form: sidecar_locator,
                            mutation_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
                        },
                    ),
                ])),
            })
        }
        ClaimStageOperation::PublishSuccessor => {
            let deployment_id_form = DeploymentIdFormDescriptor::CanonicalBytes64;
            build_claim_stage_input_forms(ClaimStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    (
                        ClaimStageInputSlot::Intent,
                        make_intent(IntentActionKind::RegisterDeployment),
                    ),
                    (ClaimStageInputSlot::EscrowHashCard, escrow_card),
                    (
                        ClaimStageInputSlot::SidecarBundle,
                        ClaimStageInputFormDescriptor::SidecarBundle {
                            sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                            capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                            wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                            sidecar_root_form: MerkleRootForm::Sidecar {
                                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                                codec_kind: MerkleCodecKind::EvmAbi,
                            },
                            sidecar_locator_form: sidecar_locator,
                            mutation_policy: SidecarMutationPolicy::FullLiveSetCoverage,
                        },
                    ),
                    (
                        ClaimStageInputSlot::SuccessorDeployment,
                        ClaimStageInputFormDescriptor::SuccessorDeployment {
                            deployment_id_form,
                            deployment_id_single_use: deployment_id_form
                                .single_use_form_descriptor(),
                            piece_geometry_form: geometry_form,
                            piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
                            content_terms_form: ContentTermsFormDescriptor::RightsHolder,
                            ciphertext_locator_form: ciphertext_locator,
                            settlement_tier: SettlementTierIdentifier::Hard,
                        },
                    ),
                ])),
            })
        }
        ClaimStageOperation::ReplaceCredential => {
            build_claim_stage_input_forms(ClaimStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    (
                        ClaimStageInputSlot::Intent,
                        make_intent(IntentActionKind::Replace),
                    ),
                    (
                        ClaimStageInputSlot::ClaimantParameterSet,
                        ClaimStageInputFormDescriptor::ClaimantParameterSet {
                            parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                            digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                            lifecycle_action: ParameterSetLifecycleAction::PreserveLive,
                        },
                    ),
                    (ClaimStageInputSlot::EscrowHashCard, escrow_card),
                    (
                        ClaimStageInputSlot::ReplacementDelivery,
                        ClaimStageInputFormDescriptor::ReplacementDelivery {
                            statement_form:
                                DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                            proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                            envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                            wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
                            witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                            credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                            entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                            interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
                            purpose: DeliveryPurpose::Replacement,
                        },
                    ),
                ])),
            })
        }
        ClaimStageOperation::RetireParameterSet => {
            build_claim_stage_input_forms(ClaimStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    (
                        ClaimStageInputSlot::Intent,
                        make_intent(IntentActionKind::RetireParameterSet),
                    ),
                    (ClaimStageInputSlot::EscrowHashCard, escrow_card),
                ])),
            })
        }
    }
}

pub(super) fn build_custody_slots_for_operation(
    operation: ClaimStageOperation,
    with_handover: bool,
    execution_scope: ExecutionIdempotencyScopeKind,
) -> Vec<SingleUseCustodySlot> {
    if matches!(
        execution_scope,
        ExecutionIdempotencyScopeKind::SagaFinalizer
            | ExecutionIdempotencyScopeKind::SagaCompensation
    ) {
        return Vec::new();
    }
    let mut slots = Vec::new();
    let mut next_idx = 0_u16;
    if operation == ClaimStageOperation::ClaimEscrow {
        slots.push(SingleUseCustodySlot::from_protocol_product(
            ProtocolProductCustodySlotParams {
                slot_index: next_idx,
                product: CustodyEligibleProtocolProduct::ClaimVoucher(build_claim_voucher_product(
                    ClaimVoucherConstructorParamsOverrides {
                        form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                        view: None,
                    },
                )),
            },
        ));
        next_idx = next_idx.saturating_add(1);
    }
    slots.push(SingleUseCustodySlot::from_protocol_product(
        ProtocolProductCustodySlotParams {
            slot_index: next_idx,
            product: CustodyEligibleProtocolProduct::SignedIntent(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                    view: None,
                },
            )),
        },
    ));
    next_idx = next_idx.saturating_add(1);
    if operation == ClaimStageOperation::ClaimEscrow && with_handover {
        slots.push(SingleUseCustodySlot::from_protocol_product(
            ProtocolProductCustodySlotParams {
                slot_index: next_idx,
                product: CustodyEligibleProtocolProduct::IssuanceSecret(
                    build_issuance_secret_product(
                        IssuanceSecretProductConstructorParamsOverrides {
                            form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
                            view: None,
                        },
                    ),
                ),
            },
        ));
    }
    if operation == ClaimStageOperation::PublishSuccessor {
        slots.push(SingleUseCustodySlot::from_protocol_product(
            ProtocolProductCustodySlotParams {
                slot_index: next_idx,
                product: CustodyEligibleProtocolProduct::DeploymentAllocation(
                    build_single_use_deployment_id(Default::default()),
                ),
            },
        ));
    }
    slots
}

pub(super) fn build_expected_outcome_form(with_handover: bool) -> IdempotencyOutcomeRecordForm {
    let mut output_slots = vec![OutcomeOutputSlotDeclaration::from_valid_slot(
        ValidOutcomeOutputSlotParams {
            slot_index: 0,
            slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                MultiUseOutputCustodyMode::PublicCanonical,
            ),
        },
    )];
    if with_handover {
        let handover_slot =
            OutcomeOutputSlotDeclaration::try_new(OutcomeOutputSlotDeclarationConstructorParams {
                slot_index: 1,
                custody_mode: OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
                single_use_custody_form: Some(SingleUseCustodySlotForm::RawWrapper(
                    SingleUseFormDescriptor::AssetScoped {
                        secret_form: SecretFormDescriptor::IssuanceSecret {
                            declared_byte_length: CLAIM_HANDOVER_OUTCOME_RECORD_BYTES,
                        },
                    },
                )),
            })
            .expect("valid handover output slot declaration");
        output_slots.push(handover_slot);
    }
    IdempotencyOutcomeRecordForm::try_new(IdempotencyOutcomeRecordFormConstructorParams {
        minimum_record_version: SettlementOutcomeRecordVersion::V1,
        arm_form: IdempotencyOutcomeArmForm::OutputProducts { output_slots },
    })
    .expect("valid expected outcome form")
}

pub(super) fn build_matching_output_for_operation(
    operation: ClaimStageOperation,
    with_handover: bool,
    execution_scope: ExecutionIdempotencyScopeKind,
    fencing_token: FencingToken,
    settled_at_unix_millis: u64,
) -> ClaimStageOutput {
    match operation {
        ClaimStageOperation::ClaimEscrow => {
            let receipt = build_claim_authority_receipt_output(
                ClaimAuthorityReceiptOutputConstructorParamsOverrides {
                    execution_scope: Some(execution_scope),
                    fencing_token: Some(fencing_token),
                    settled_at_unix_millis: Some(settled_at_unix_millis),
                    ..Default::default()
                },
            );
            let handover = if with_handover {
                Some(build_claim_handover_acceptance_output(Default::default()))
            } else {
                None
            };
            ClaimStageOutput::ClaimEscrow(Box::new(build_claim_escrow_output(
                ClaimEscrowOutputOverrides {
                    authority_receipt: Some(receipt),
                    handover_acceptance: Some(handover),
                },
            )))
        }
        ClaimStageOperation::AddSidecar => ClaimStageOutput::AddSidecar(Box::new(
            build_added_sidecar_output(AddedSidecarOutputConstructorParamsOverrides {
                fencing_token: Some(fencing_token),
                settled_at_unix_millis: Some(settled_at_unix_millis),
                ..Default::default()
            }),
        )),
        ClaimStageOperation::PublishSuccessor => {
            let hash_card =
                build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
                    form_descriptor: Some(
                        DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
                    ),
                    ..Default::default()
                });
            ClaimStageOutput::PublishSuccessor(Box::new(build_successor_hash_card_output(
                SuccessorHashCardOutputConstructorParamsOverrides {
                    hash_card: Some(hash_card),
                    fencing_token: Some(fencing_token),
                    settled_at_unix_millis: Some(settled_at_unix_millis),
                    ..Default::default()
                },
            )))
        }
        ClaimStageOperation::ReplaceCredential => ClaimStageOutput::ReplaceCredential(Box::new(
            build_migrated_credential_output(MigratedCredentialOutputConstructorParamsOverrides {
                fencing_token: Some(fencing_token),
                settled_at_unix_millis: Some(settled_at_unix_millis),
                ..Default::default()
            }),
        )),
        ClaimStageOperation::RetireParameterSet => {
            ClaimStageOutput::RetireParameterSet(Box::new(build_retired_parameter_set_output(
                RetiredParameterSetOutputConstructorParamsOverrides {
                    execution_scope: Some(execution_scope),
                    fencing_token: Some(fencing_token),
                    settled_at_unix_millis: Some(settled_at_unix_millis),
                    ..Default::default()
                },
            )))
        }
    }
}
