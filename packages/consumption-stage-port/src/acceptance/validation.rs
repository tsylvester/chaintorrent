//! Pure declaration-vs-plan, inner-family, cross-slot-relation, policy-ceiling, and plan-form validation helpers for [`super::admit_consumption_stage_composition`].

use crate::declaration::{
    ConsumptionCrossSlotRelation, ConsumptionInnerFamilyKind, ConsumptionInputSlot,
    ConsumptionOperationKind, ConsumptionStageMemberDeclaration, ConsumptionStagePlanParams,
};

use super::interface::{ConsumptionFreshnessWindowKind, ConsumptionStageCompositionRefusal};

const REQUIRED_AUTHORIZE_INNER_FAMILIES: [ConsumptionInnerFamilyKind; 4] = [
    ConsumptionInnerFamilyKind::ChainQuorumRead,
    ConsumptionInnerFamilyKind::ClockFreshness,
    ConsumptionInnerFamilyKind::DeviceSignature,
    ConsumptionInnerFamilyKind::CustodyRead,
];

const REQUIRED_UNWRAP_BASE_INNER_FAMILIES: [ConsumptionInnerFamilyKind; 7] = [
    ConsumptionInnerFamilyKind::SidecarPreDecapsulation,
    ConsumptionInnerFamilyKind::EnvelopeUnwrap,
    ConsumptionInnerFamilyKind::CredentialKem,
    ConsumptionInnerFamilyKind::KeyDerivation,
    ConsumptionInnerFamilyKind::PayloadCipher,
    ConsumptionInnerFamilyKind::MerkleHashing,
    ConsumptionInnerFamilyKind::CustodyRead,
];

const REQUIRED_ZEROIZE_INNER_FAMILIES: [ConsumptionInnerFamilyKind; 3] = [
    ConsumptionInnerFamilyKind::ChainQuorumRead,
    ConsumptionInnerFamilyKind::ClockFreshness,
    ConsumptionInnerFamilyKind::CustodyRead,
];

const REQUIRED_AUTHORIZE_RELATIONS: [ConsumptionCrossSlotRelation; 2] = [
    ConsumptionCrossSlotRelation::AttemptContextMatchesCredentialIntervalAndHandshakeKey,
    ConsumptionCrossSlotRelation::QuorumViewFreshWithinTauSoftAndDeviceWithinTauWallet,
];

const REQUIRED_UNWRAP_RELATIONS: [ConsumptionCrossSlotRelation; 10] = [
    ConsumptionCrossSlotRelation::HashCardMatchesSuiteAndReleaseSet,
    ConsumptionCrossSlotRelation::SidecarRootMatchesHashCardAndParameterSet,
    ConsumptionCrossSlotRelation::PieceGeometryMatchesCounterLayoutAndExtent,
    ConsumptionCrossSlotRelation::SwarmLocatorsShareAuthenticatedObjectRoot,
    ConsumptionCrossSlotRelation::AttemptContextMatchesCredentialIntervalAndHandshakeKey,
    ConsumptionCrossSlotRelation::EnvelopeAndRecipientKeyMatchCredentialFormAndPrincipal,
    ConsumptionCrossSlotRelation::CapsuleAndSidecarEntryMatchCredentialFormAndGroupIndex,
    ConsumptionCrossSlotRelation::PlaintextOutboardMatchesRootAndDisclosureMode,
    ConsumptionCrossSlotRelation::PlaintextMatchesOptionC1AssetRoot,
    ConsumptionCrossSlotRelation::DecryptMaterialMemoryOnlyAndZeroizedAtHardTier,
];

const REQUIRED_ZEROIZE_RELATIONS: [ConsumptionCrossSlotRelation; 3] = [
    ConsumptionCrossSlotRelation::AttemptContextMatchesCredentialIntervalAndHandshakeKey,
    ConsumptionCrossSlotRelation::QuorumViewFreshWithinTauSoftAndDeviceWithinTauWallet,
    ConsumptionCrossSlotRelation::DecryptMaterialMemoryOnlyAndZeroizedAtHardTier,
];

pub(super) fn validate_required_inner_families(
    declaration: &ConsumptionStageMemberDeclaration,
    plan_params: &ConsumptionStagePlanParams,
) -> Result<(), ConsumptionStageCompositionRefusal> {
    let operation = plan_params.operation();
    let fixed = declaration.fixed_inner_families();
    let base_required: &[ConsumptionInnerFamilyKind] = match operation {
        ConsumptionOperationKind::AuthorizeAttempt => &REQUIRED_AUTHORIZE_INNER_FAMILIES,
        ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup => {
            &REQUIRED_UNWRAP_BASE_INNER_FAMILIES
        }
        ConsumptionOperationKind::EvaluateIntervalZeroization => &REQUIRED_ZEROIZE_INNER_FAMILIES,
    };
    for &inner_family in base_required {
        if !fixed.contains(&inner_family) {
            return Err(
                ConsumptionStageCompositionRefusal::RequiredInnerFamilyMissing {
                    operation,
                    inner_family,
                },
            );
        }
    }
    if operation == ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup
        && plan_params
            .acquisition_form()
            .emitted_plaintext_output_form()
            .is_cas_committable()
        && !fixed.contains(&ConsumptionInnerFamilyKind::PlaintextCasCommit)
    {
        return Err(
            ConsumptionStageCompositionRefusal::RequiredInnerFamilyMissing {
                operation,
                inner_family: ConsumptionInnerFamilyKind::PlaintextCasCommit,
            },
        );
    }
    Ok(())
}

pub(super) fn validate_required_cross_slot_relations(
    declaration: &ConsumptionStageMemberDeclaration,
    plan_params: &ConsumptionStagePlanParams,
) -> Result<(), ConsumptionStageCompositionRefusal> {
    let operation = plan_params.operation();
    let declared = declaration.required_cross_slot_relations();
    let required: &[ConsumptionCrossSlotRelation] = match operation {
        ConsumptionOperationKind::AuthorizeAttempt => &REQUIRED_AUTHORIZE_RELATIONS,
        ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup => &REQUIRED_UNWRAP_RELATIONS,
        ConsumptionOperationKind::EvaluateIntervalZeroization => &REQUIRED_ZEROIZE_RELATIONS,
    };
    for &relation in required {
        if !declared.contains(&relation) {
            return Err(
                ConsumptionStageCompositionRefusal::RequiredCrossSlotRelationMissing {
                    operation,
                    relation,
                },
            );
        }
    }
    Ok(())
}

pub(super) fn validate_policy_ceilings(
    declaration: &ConsumptionStageMemberDeclaration,
    plan_params: &ConsumptionStagePlanParams,
) -> Result<(), ConsumptionStageCompositionRefusal> {
    let quorum = plan_params.quorum_policy();
    if quorum.configured_node_count() < declaration.min_quorum_configured_nodes() {
        return Err(
            ConsumptionStageCompositionRefusal::QuorumConfiguredNodesBelowDeclarationMinimum {
                configured_nodes: quorum.configured_node_count(),
                declaration_min_nodes: declaration.min_quorum_configured_nodes(),
            },
        );
    }
    if quorum.required_agreement_count() < declaration.min_quorum_required_agreements() {
        return Err(
            ConsumptionStageCompositionRefusal::QuorumRequiredAgreementsBelowDeclarationMinimum {
                required_agreements: quorum.required_agreement_count(),
                declaration_min_agreements: declaration.min_quorum_required_agreements(),
            },
        );
    }
    let max_freshness = declaration.max_freshness_window_seconds();
    if quorum.tau_soft_seconds() > max_freshness {
        return Err(
            ConsumptionStageCompositionRefusal::FreshnessWindowExceedsDeclarationMaximum {
                window_kind: ConsumptionFreshnessWindowKind::StateViewTauSoft,
                actual_seconds: quorum.tau_soft_seconds(),
                declaration_max_seconds: max_freshness,
            },
        );
    }
    if quorum.tau_wallet_seconds() > max_freshness {
        return Err(
            ConsumptionStageCompositionRefusal::FreshnessWindowExceedsDeclarationMaximum {
                window_kind: ConsumptionFreshnessWindowKind::WalletAssertionTauWallet,
                actual_seconds: quorum.tau_wallet_seconds(),
                declaration_max_seconds: max_freshness,
            },
        );
    }
    let max_attempts = plan_params.pending_settlement_backoff().max_attempts();
    if max_attempts > declaration.max_pending_settlement_attempts() {
        return Err(
            ConsumptionStageCompositionRefusal::PendingSettlementAttemptsExceedDeclarationMaximum {
                actual_attempts: max_attempts,
                declaration_max_attempts: declaration.max_pending_settlement_attempts(),
            },
        );
    }
    if plan_params.max_batch_size() > declaration.max_batch_size() {
        return Err(
            ConsumptionStageCompositionRefusal::BatchSizeExceedsDeclarationMaximum {
                actual_batch_size: plan_params.max_batch_size(),
                declaration_max_batch_size: declaration.max_batch_size(),
            },
        );
    }
    Ok(())
}

pub(super) fn validate_plan_forms(
    declaration: &ConsumptionStageMemberDeclaration,
    plan_params: &ConsumptionStagePlanParams,
) -> Result<(), ConsumptionStageCompositionRefusal> {
    validate_plan_pre_decapsulation_forms(declaration, plan_params)?;
    validate_plan_acquisition_forms(declaration, plan_params)?;
    validate_plan_crypto_and_authorization_forms(declaration, plan_params)
}

fn validate_plan_pre_decapsulation_forms(
    declaration: &ConsumptionStageMemberDeclaration,
    plan_params: &ConsumptionStagePlanParams,
) -> Result<(), ConsumptionStageCompositionRefusal> {
    let pre = plan_params.pre_decapsulation_form();
    if !declaration
        .accepted_hash_card_forms()
        .contains(&pre.hash_card_form())
    {
        return Err(
            ConsumptionStageCompositionRefusal::HashCardFormNotAccepted {
                form: pre.hash_card_form(),
            },
        );
    }
    if !declaration
        .accepted_statement_forms()
        .contains(&pre.statement_form())
    {
        return Err(
            ConsumptionStageCompositionRefusal::CompatibilityStatementFormNotAccepted {
                form: pre.statement_form(),
            },
        );
    }
    if !declaration
        .accepted_release_set_forms()
        .contains(&pre.release_set_form())
    {
        return Err(
            ConsumptionStageCompositionRefusal::ReleaseSetFormNotAccepted {
                form: pre.release_set_form(),
            },
        );
    }
    if !declaration
        .accepted_piece_geometry_forms()
        .contains(&pre.piece_geometry_form())
    {
        return Err(
            ConsumptionStageCompositionRefusal::PieceGeometryFormNotAccepted {
                form: pre.piece_geometry_form(),
            },
        );
    }
    if !declaration
        .accepted_group_index_forms()
        .contains(&pre.group_index_form())
    {
        return Err(
            ConsumptionStageCompositionRefusal::GroupIndexFormNotAccepted {
                form: pre.group_index_form(),
            },
        );
    }
    Ok(())
}

fn validate_plan_acquisition_forms(
    declaration: &ConsumptionStageMemberDeclaration,
    plan_params: &ConsumptionStagePlanParams,
) -> Result<(), ConsumptionStageCompositionRefusal> {
    let acq = plan_params.acquisition_form();
    if !declaration
        .accepted_commitment_schemes()
        .contains(&acq.commitment_scheme())
    {
        return Err(
            ConsumptionStageCompositionRefusal::CommitmentSchemeNotAccepted {
                scheme_id: acq.commitment_scheme(),
            },
        );
    }
    if !declaration
        .accepted_disclosure_modes()
        .contains(&acq.plaintext_disclosure_mode())
    {
        return Err(
            ConsumptionStageCompositionRefusal::DisclosureModeNotAccepted {
                disclosure_mode: acq.plaintext_disclosure_mode(),
            },
        );
    }
    if let Some(outboard_form) = acq.plaintext_outboard_form()
        && !declaration
            .accepted_plaintext_outboard_forms()
            .contains(&outboard_form)
    {
        return Err(
            ConsumptionStageCompositionRefusal::PlaintextOutboardFormNotAccepted {
                form: outboard_form,
            },
        );
    }
    if !declaration
        .accepted_swarm_locator_forms()
        .contains(&acq.ciphertext_locator_form())
    {
        return Err(
            ConsumptionStageCompositionRefusal::SwarmLocatorFormNotAccepted {
                slot: ConsumptionInputSlot::SwarmLocator,
                form: acq.ciphertext_locator_form(),
            },
        );
    }
    if !declaration
        .accepted_swarm_locator_forms()
        .contains(&acq.sidecar_locator_form())
    {
        return Err(
            ConsumptionStageCompositionRefusal::SwarmLocatorFormNotAccepted {
                slot: ConsumptionInputSlot::SwarmLocator,
                form: acq.sidecar_locator_form(),
            },
        );
    }
    Ok(())
}

fn validate_plan_crypto_and_authorization_forms(
    declaration: &ConsumptionStageMemberDeclaration,
    plan_params: &ConsumptionStagePlanParams,
) -> Result<(), ConsumptionStageCompositionRefusal> {
    let dec = plan_params.decrypt_form();
    let auth = plan_params.authorization_form();
    if !declaration
        .accepted_credential_forms()
        .contains(&dec.credential_form())
    {
        return Err(
            ConsumptionStageCompositionRefusal::CredentialFormNotAccepted {
                credential_form: dec.credential_form(),
            },
        );
    }
    let algebra = dec.envelope_form().envelope_algebra();
    if !declaration.accepted_envelope_algebras().contains(&algebra) {
        return Err(ConsumptionStageCompositionRefusal::EnvelopeAlgebraNotAccepted { algebra });
    }
    let wrap_suite = dec.wrapped_key_form().wrap_suite();
    if !declaration.accepted_wrap_suites().contains(&wrap_suite) {
        return Err(ConsumptionStageCompositionRefusal::WrapSuiteNotAccepted { wrap_suite });
    }
    if !declaration
        .accepted_chain_forms()
        .contains(&auth.chain_forms())
    {
        return Err(ConsumptionStageCompositionRefusal::ChainFormsNotAccepted {
            chain_forms: auth.chain_forms(),
        });
    }
    if !declaration
        .accepted_handshake_key_forms()
        .contains(&auth.handshake_key_form())
    {
        return Err(
            ConsumptionStageCompositionRefusal::HandshakeKeyFormNotAccepted {
                form: auth.handshake_key_form(),
            },
        );
    }
    if !declaration
        .accepted_handshake_key_forms()
        .contains(&auth.device_key_form())
    {
        return Err(
            ConsumptionStageCompositionRefusal::HandshakeKeyFormNotAccepted {
                form: auth.device_key_form(),
            },
        );
    }
    let single_use_form = dec.single_use_decrypt_input_form();
    if !declaration
        .accepted_single_use_decrypt_forms()
        .contains(&single_use_form)
    {
        return Err(
            ConsumptionStageCompositionRefusal::SingleUseDecryptFormNotAccepted {
                actual_form: single_use_form,
            },
        );
    }
    Ok(())
}
