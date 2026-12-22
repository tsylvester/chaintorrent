//! Unaccepted closed descriptor variant refusal probes across all 15 closed `ALL` descriptor sets and non-`MemoryOnly` / unaccepted `SingleUseFormDescriptor` variants for [`super::run_consumption_stage_consumer_contract`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::capsule_and_key_forms::{
    BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES, PIECE_GROUP_KEY_ENCODED_BYTES,
    SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{CredentialForm, ParameterSetFormDescriptor};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopeSecretKeyFormDescriptor,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleRootForm,
    MerkleVerifiedSliceForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{GroupIndexForm, PieceGeometryForm};
use protocol_products::swarm_locators::SwarmLocatorForm;

use crate::acceptance::{
    AuthorizeAttemptInputForms, ConsumptionStageCompositionRefusal, ConsumptionStageInputForms,
    EvaluateIntervalZeroizationInputForms, UnwrapAndDecryptGroupInputForms,
    UnwrapAndDecryptGroupInputFormsOverrides, admit_consumption_stage_composition,
    build_unwrap_and_decrypt_group_input_forms,
};
use crate::declaration::{
    AttemptContextFormSummary, ConsumptionInputSlot, ConsumptionOperationKind,
    ConsumptionStageMemberDeclaration, ConsumptionStagePlanParams,
    ConsumptionStagePlanParamsConstructorParams,
};

use super::interface_contract::{ConsumptionStageContractCheck, ConsumptionStageContractError};

fn checked_inc(count: &mut usize) {
    *count = count.checked_add(1_usize).unwrap_or(usize::MAX);
}

fn plan_for_operation(
    base: &ConsumptionStagePlanParams,
    operation: ConsumptionOperationKind,
) -> Option<ConsumptionStagePlanParams> {
    ConsumptionStagePlanParams::try_new(ConsumptionStagePlanParamsConstructorParams {
        operation,
        pre_decapsulation_form: base.pre_decapsulation_form(),
        acquisition_form: base.acquisition_form(),
        authorization_form: base.authorization_form(),
        decrypt_form: base.decrypt_form(),
        quorum_policy: base.quorum_policy(),
        pending_settlement_backoff: base.pending_settlement_backoff(),
        zeroization_policy: base.zeroization_policy().clone(),
        max_batch_size: base.max_batch_size(),
    })
    .ok()
}

fn input_forms_with_attempt_summary(
    operation: ConsumptionOperationKind,
    summary: AttemptContextFormSummary,
    baseline_unwrap_forms: Option<&UnwrapAndDecryptGroupInputForms>,
) -> ConsumptionStageInputForms {
    match operation {
        ConsumptionOperationKind::AuthorizeAttempt => {
            ConsumptionStageInputForms::AuthorizeAttempt(AuthorizeAttemptInputForms {
                attempt_context_forms: BTreeSet::from([summary]),
            })
        }
        ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup => {
            let mut probe = baseline_unwrap_forms.cloned().unwrap_or_else(|| {
                build_unwrap_and_decrypt_group_input_forms(
                    UnwrapAndDecryptGroupInputFormsOverrides::default(),
                )
            });
            probe.attempt_context_form = summary;
            ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(probe)
        }
        ConsumptionOperationKind::EvaluateIntervalZeroization => {
            ConsumptionStageInputForms::EvaluateIntervalZeroization(
                EvaluateIntervalZeroizationInputForms {
                    attempt_context_form: summary,
                    live_single_use_forms: BTreeSet::new(),
                },
            )
        }
    }
}

fn ensure_refused(
    declaration: &ConsumptionStageMemberDeclaration,
    plan_params: &ConsumptionStagePlanParams,
    input_forms: &ConsumptionStageInputForms,
    slot: ConsumptionInputSlot,
    refused_count: &mut usize,
) -> Result<(), ConsumptionStageContractError> {
    let Err(refusal) = admit_consumption_stage_composition(declaration, plan_params, input_forms)
    else {
        return Err(ConsumptionStageContractError::UnacceptedVariantAdmitted {
            check: ConsumptionStageContractCheck::ConsumerUnacceptedVariantRefusal,
            slot,
        });
    };
    match refusal {
        ConsumptionStageCompositionRefusal::OperationInputFormMismatch { .. } => {
            return Err(ConsumptionStageContractError::UnacceptedVariantAdmitted {
                check: ConsumptionStageContractCheck::ConsumerUnacceptedVariantRefusal,
                slot,
            });
        }
        ConsumptionStageCompositionRefusal::OperationNotAccepted { .. }
        | ConsumptionStageCompositionRefusal::RequiredInnerFamilyMissing { .. }
        | ConsumptionStageCompositionRefusal::RequiredCrossSlotRelationMissing { .. }
        | ConsumptionStageCompositionRefusal::QuorumConfiguredNodesBelowDeclarationMinimum {
            ..
        }
        | ConsumptionStageCompositionRefusal::QuorumRequiredAgreementsBelowDeclarationMinimum {
            ..
        }
        | ConsumptionStageCompositionRefusal::FreshnessWindowExceedsDeclarationMaximum { .. }
        | ConsumptionStageCompositionRefusal::PendingSettlementAttemptsExceedDeclarationMaximum {
            ..
        }
        | ConsumptionStageCompositionRefusal::BatchSizeExceedsDeclarationMaximum { .. }
        | ConsumptionStageCompositionRefusal::HashCardFormNotAccepted { .. }
        | ConsumptionStageCompositionRefusal::CompatibilityStatementFormNotAccepted { .. }
        | ConsumptionStageCompositionRefusal::ReleaseSetFormNotAccepted { .. }
        | ConsumptionStageCompositionRefusal::PieceGeometryFormNotAccepted { .. }
        | ConsumptionStageCompositionRefusal::GroupIndexFormNotAccepted { .. }
        | ConsumptionStageCompositionRefusal::CommitmentSchemeNotAccepted { .. }
        | ConsumptionStageCompositionRefusal::DisclosureModeNotAccepted { .. }
        | ConsumptionStageCompositionRefusal::PlaintextOutboardFormNotAccepted { .. }
        | ConsumptionStageCompositionRefusal::SwarmLocatorFormNotAccepted { .. }
        | ConsumptionStageCompositionRefusal::CredentialFormNotAccepted { .. }
        | ConsumptionStageCompositionRefusal::EnvelopeAlgebraNotAccepted { .. }
        | ConsumptionStageCompositionRefusal::WrapSuiteNotAccepted { .. }
        | ConsumptionStageCompositionRefusal::ChainFormsNotAccepted { .. }
        | ConsumptionStageCompositionRefusal::HandshakeKeyFormNotAccepted { .. }
        | ConsumptionStageCompositionRefusal::SingleUseDecryptFormNotAccepted { .. }
        | ConsumptionStageCompositionRefusal::EmptyAttemptContextFormSet
        | ConsumptionStageCompositionRefusal::AttemptContextAssetRootSchemeMismatch { .. }
        | ConsumptionStageCompositionRefusal::AttemptContextDeploymentIdFormMismatch { .. }
        | ConsumptionStageCompositionRefusal::AttemptContextParameterSetDigestFormMismatch {
            ..
        }
        | ConsumptionStageCompositionRefusal::AttemptContextPrincipalFormMismatch { .. }
        | ConsumptionStageCompositionRefusal::AttemptContextEntitlementFormMismatch { .. }
        | ConsumptionStageCompositionRefusal::AttemptContextHandshakeKeyFormMismatch { .. }
        | ConsumptionStageCompositionRefusal::AttemptContextDeviceKeyFormMismatch { .. }
        | ConsumptionStageCompositionRefusal::AttemptContextIntervalFormMismatch { .. }
        | ConsumptionStageCompositionRefusal::AttemptContextTierBelowMinimum { .. }
        | ConsumptionStageCompositionRefusal::PairwiseEnvelopeAlgebraRefused { .. }
        | ConsumptionStageCompositionRefusal::NonMemoryOnlySingleUseDecryptFormRefused { .. }
        | ConsumptionStageCompositionRefusal::InputSlotFormMismatch { .. } => {}
    }
    checked_inc(refused_count);
    Ok(())
}

fn find_sidecar_entry_for_wrap_suite(
    suite: SidecarWrapSuiteIdentifier,
) -> SidecarEntryFormDescriptor {
    for candidate in SidecarEntryFormDescriptor::ALL {
        if candidate.wrap_suite() == suite {
            return candidate;
        }
    }
    SidecarEntryFormDescriptor::C12MpCat5AssetKmac256
}

fn find_envelope_form_for_algebra(
    algebra: EnvelopeAlgebraIdentifier,
) -> EnvelopeProductFormDescriptor {
    for candidate in EnvelopeProductFormDescriptor::ALL {
        if candidate.envelope_algebra() == algebra {
            return candidate;
        }
    }
    EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync
}

fn find_parameter_set_for_credential_form(
    credential_form: CredentialForm,
) -> ParameterSetFormDescriptor {
    match credential_form {
        CredentialForm::C12MpCat5Asset => ParameterSetFormDescriptor::C12MpCat5Asset,
        CredentialForm::BonehBoyenBls12_381Asset => {
            ParameterSetFormDescriptor::BonehBoyenBls12_381Asset
        }
        CredentialForm::BonehBoyenBls12_381Entitlement => {
            ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement
        }
        CredentialForm::BonehBoyenBn254Asset => ParameterSetFormDescriptor::BonehBoyenBn254Asset,
        CredentialForm::BonehBoyenBn254Entitlement => {
            ParameterSetFormDescriptor::BonehBoyenBn254Entitlement
        }
        CredentialForm::AlternativeDDualEntitlement => {
            ParameterSetFormDescriptor::AlternativeDDualEntitlement
        }
        CredentialForm::C12MpCat3Asset => ParameterSetFormDescriptor::C12MpCat3Asset,
    }
}

pub(super) fn verify_unaccepted_variants_refused(
    declaration: &ConsumptionStageMemberDeclaration,
    baseline_plan: &ConsumptionStagePlanParams,
    baseline_attempt_summary: AttemptContextFormSummary,
    baseline_unwrap_forms: Option<&UnwrapAndDecryptGroupInputForms>,
) -> Result<usize, ConsumptionStageContractError> {
    let mut refused = 0_usize;

    for operation in ConsumptionOperationKind::ALL {
        if !declaration.accepted_operations().contains(&operation)
            && let Some(op_plan) = plan_for_operation(baseline_plan, operation)
        {
            let candidate_forms = input_forms_with_attempt_summary(
                operation,
                baseline_attempt_summary,
                baseline_unwrap_forms,
            );
            ensure_refused(
                declaration,
                &op_plan,
                &candidate_forms,
                ConsumptionInputSlot::AttemptContext,
                &mut refused,
            )?;
        }
    }

    if let Some(base_unwrap) = baseline_unwrap_forms {
        probe_unaccepted_unwrap_descriptors(declaration, baseline_plan, base_unwrap, &mut refused)?;
    }

    for chain_forms in SuiteChainFormsIdentifier::ALL {
        if !declaration.accepted_chain_forms().contains(&chain_forms) {
            let mut summary = baseline_attempt_summary;
            summary.entitlement_contract_form = chain_forms.principal_form();
            summary.holder_identity_form = chain_forms.principal_form();
            summary.entitlement_id_form = chain_forms.entitlement_form();
            let forms = input_forms_with_attempt_summary(
                baseline_plan.operation(),
                summary,
                baseline_unwrap_forms,
            );
            ensure_refused(
                declaration,
                baseline_plan,
                &forms,
                ConsumptionInputSlot::AttemptContext,
                &mut refused,
            )?;
        }
    }

    for handshake_form in HandshakeKeyCommitmentFormDescriptor::ALL {
        if !declaration
            .accepted_handshake_key_forms()
            .contains(&handshake_form)
        {
            let mut summary = baseline_attempt_summary;
            summary.bound_handshake_key_form = handshake_form;
            summary.device_key_commitment_form = handshake_form;
            let forms = input_forms_with_attempt_summary(
                baseline_plan.operation(),
                summary,
                baseline_unwrap_forms,
            );
            ensure_refused(
                declaration,
                baseline_plan,
                &forms,
                ConsumptionInputSlot::AttemptContext,
                &mut refused,
            )?;
        }
    }

    let zeroize_plan = if declaration
        .accepted_operations()
        .contains(&ConsumptionOperationKind::EvaluateIntervalZeroization)
    {
        plan_for_operation(
            baseline_plan,
            ConsumptionOperationKind::EvaluateIntervalZeroization,
        )
    } else {
        None
    };

    let candidate_single_use_forms = [
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 32,
        },
        SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: 256,
            },
        },
        SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
            },
        },
        SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES,
            },
        },
        SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: 32,
            },
        },
    ];
    for candidate_form in candidate_single_use_forms {
        if !declaration
            .accepted_single_use_decrypt_forms()
            .contains(&candidate_form)
        {
            if let Some(ref z_plan) = zeroize_plan {
                let forms = ConsumptionStageInputForms::EvaluateIntervalZeroization(
                    EvaluateIntervalZeroizationInputForms {
                        attempt_context_form: baseline_attempt_summary,
                        live_single_use_forms: BTreeSet::from([candidate_form]),
                    },
                );
                ensure_refused(
                    declaration,
                    z_plan,
                    &forms,
                    ConsumptionInputSlot::SingleUseDecryptInput,
                    &mut refused,
                )?;
            } else if let Some(base_unwrap) = baseline_unwrap_forms {
                let mut probe = base_unwrap.clone();
                probe.single_use_decrypt_forms = BTreeSet::from([candidate_form]);
                ensure_refused(
                    declaration,
                    baseline_plan,
                    &ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(probe),
                    ConsumptionInputSlot::SingleUseDecryptInput,
                    &mut refused,
                )?;
            }
        }
    }

    Ok(refused)
}

fn probe_unaccepted_unwrap_descriptors(
    declaration: &ConsumptionStageMemberDeclaration,
    baseline_plan: &ConsumptionStagePlanParams,
    base_unwrap: &UnwrapAndDecryptGroupInputForms,
    refused: &mut usize,
) -> Result<(), ConsumptionStageContractError> {
    for form in DeploymentHashCardFormDescriptor::ALL {
        if !declaration.accepted_hash_card_forms().contains(&form) {
            let mut probe = base_unwrap.clone();
            probe.hash_card_form = form;
            ensure_refused(
                declaration,
                baseline_plan,
                &ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(probe),
                ConsumptionInputSlot::HashCard,
                refused,
            )?;
        }
    }
    for form in CompatibilityStatementFormDescriptor::ALL {
        if !declaration.accepted_statement_forms().contains(&form) {
            let mut probe = base_unwrap.clone();
            probe.compatibility_statement_form = form;
            ensure_refused(
                declaration,
                baseline_plan,
                &ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(probe),
                ConsumptionInputSlot::CompatibilityStatement,
                refused,
            )?;
        }
    }
    for form in ReleaseCompatibilitySetFormDescriptor::ALL {
        if !declaration.accepted_release_set_forms().contains(&form) {
            let mut probe = base_unwrap.clone();
            probe.release_set_form = form;
            ensure_refused(
                declaration,
                baseline_plan,
                &ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(probe),
                ConsumptionInputSlot::ReleaseCompatibilitySet,
                refused,
            )?;
        }
    }
    for form in PieceGeometryForm::ALL {
        if !declaration.accepted_piece_geometry_forms().contains(&form) {
            let mut probe = base_unwrap.clone();
            probe.piece_geometry_form = form;
            ensure_refused(
                declaration,
                baseline_plan,
                &ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(probe),
                ConsumptionInputSlot::PieceGeometry,
                refused,
            )?;
        }
    }
    for form in GroupIndexForm::ALL {
        if !declaration.accepted_group_index_forms().contains(&form) {
            let mut probe = base_unwrap.clone();
            probe.group_index_form = form;
            ensure_refused(
                declaration,
                baseline_plan,
                &ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(probe),
                ConsumptionInputSlot::GroupIndex,
                refused,
            )?;
        }
    }
    for scheme_id in CommitmentSchemeId::ALL {
        if !declaration
            .accepted_commitment_schemes()
            .contains(&scheme_id)
        {
            let mut probe = base_unwrap.clone();
            probe.ciphertext_slice_form = MerkleVerifiedSliceForm::Ciphertext {
                scheme_id,
                codec_kind: MerkleCodecKind::EvmAbi,
            };
            probe.sidecar_slice_form = MerkleVerifiedSliceForm::Sidecar {
                scheme_id,
                codec_kind: MerkleCodecKind::EvmAbi,
            };
            probe.sidecar_root_form = MerkleRootForm::Sidecar {
                scheme_id,
                codec_kind: MerkleCodecKind::EvmAbi,
            };
            ensure_refused(
                declaration,
                baseline_plan,
                &ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(probe),
                ConsumptionInputSlot::MerkleRoot,
                refused,
            )?;
        }
    }
    for mode in PlaintextRootDisclosureMode::ALL {
        if !declaration.accepted_disclosure_modes().contains(&mode) {
            let mut probe = base_unwrap.clone();
            probe.plaintext_root_form = match mode {
                PlaintextRootDisclosureMode::Public => MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                PlaintextRootDisclosureMode::Keyed => MerkleRootForm::PlaintextKeyed {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                PlaintextRootDisclosureMode::Absent => MerkleRootForm::PlaintextAbsent {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            };
            ensure_refused(
                declaration,
                baseline_plan,
                &ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(probe),
                ConsumptionInputSlot::MerkleRoot,
                refused,
            )?;
        }
    }
    for form in MerkleOutboardForm::ALL {
        if !declaration
            .accepted_plaintext_outboard_forms()
            .contains(&form)
        {
            let mut probe = base_unwrap.clone();
            probe.plaintext_outboard_form = Some(form);
            ensure_refused(
                declaration,
                baseline_plan,
                &ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(probe),
                ConsumptionInputSlot::PlaintextOutboard,
                refused,
            )?;
        }
    }
    for form in SwarmLocatorForm::ALL {
        if !declaration.accepted_swarm_locator_forms().contains(&form) {
            let mut probe = base_unwrap.clone();
            probe.ciphertext_locator_form = form;
            ensure_refused(
                declaration,
                baseline_plan,
                &ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(probe),
                ConsumptionInputSlot::SwarmLocator,
                refused,
            )?;
        }
    }
    for cred_form in CredentialForm::ALL {
        if !declaration.accepted_credential_forms().contains(&cred_form) {
            let mut probe = base_unwrap.clone();
            probe.parameter_set_form = find_parameter_set_for_credential_form(cred_form);
            ensure_refused(
                declaration,
                baseline_plan,
                &ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(probe),
                ConsumptionInputSlot::Credential,
                refused,
            )?;
        }
    }
    for algebra in EnvelopeAlgebraIdentifier::ALL {
        if !declaration.accepted_envelope_algebras().contains(&algebra) {
            let mut probe = base_unwrap.clone();
            probe.envelope_form = find_envelope_form_for_algebra(algebra);
            probe.envelope_secret_key_form = EnvelopeSecretKeyFormDescriptor::from_algebra(algebra);
            ensure_refused(
                declaration,
                baseline_plan,
                &ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(probe),
                ConsumptionInputSlot::Envelope,
                refused,
            )?;
        }
    }
    for suite in SidecarWrapSuiteIdentifier::ALL {
        if !declaration.accepted_wrap_suites().contains(&suite) {
            let mut probe = base_unwrap.clone();
            probe.sidecar_entry_form = find_sidecar_entry_for_wrap_suite(suite);
            ensure_refused(
                declaration,
                baseline_plan,
                &ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(probe),
                ConsumptionInputSlot::SidecarEntry,
                refused,
            )?;
        }
    }
    Ok(())
}
