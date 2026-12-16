//! Explicit-nonce unsigned intent, signed-intent assembly, and non-consuming transcript extraction validators for [`super::accept_chain_forms`].

use boundary_wrappers::single_use_wrapper::{
    MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind, SingleUseFormDescriptor,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
};
use protocol_products::intent_and_voucher_forms::{
    IntentActionKind, MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES,
    MAX_EVM_SIGNED_INTENT_ENCODED_BYTES, MAX_PQ_SIGNED_INTENT_ENCODED_BYTES,
    PQ_CLAIM_VOUCHER_ENCODED_BYTES,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::declaration::{
    ChainAssembleIntentInputForms, ChainExtractIntentInputForms, ChainFormsIdentifier,
    ChainFormsOperationKind, ChainFormsOperationOutputForms, ChainFormsPlanParams,
    ChainIntentSignerCommitmentForm, ChainIntentTranscriptFormDescriptor,
    ChainUnsignedIntentInputForms, DeploymentAllocationSlotExpectation,
};

use super::checks::validate_stage_metadata_expectations;
use super::interface::{
    ChainFormsAcceptanceReturn, ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal,
    ChainFormsSingleUseInspection, InternalAcceptanceUnitReturn,
};

fn validate_public_single_use_form(
    slot: ChainFormsAcceptanceSlot,
    expected_material: PublicSingleUseMaterialKind,
    min_bytes: usize,
    max_bytes: usize,
    single_use_form: SingleUseFormDescriptor,
) -> InternalAcceptanceUnitReturn {
    match single_use_form {
        SingleUseFormDescriptor::Unscoped { secret_form }
        | SingleUseFormDescriptor::AssetScoped { secret_form }
        | SingleUseFormDescriptor::EntitlementScoped { secret_form } => Err(
            ChainFormsCompositionRefusal::SecretMaterialOnPublicChainSlot {
                slot,
                material_kind: secret_form.material_kind(),
                custody_class: secret_form.custody_class(),
            },
        ),
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind,
            declared_byte_length,
        } => {
            if material_kind != expected_material
                || !(min_bytes..=max_bytes).contains(&declared_byte_length)
            {
                return Err(
                    ChainFormsCompositionRefusal::InadmissibleSingleUsePublicForm {
                        slot,
                        expected_material,
                        actual_form: single_use_form,
                        min_bytes,
                        max_bytes,
                    },
                );
            }
            Ok(())
        }
    }
}

pub(super) fn accept_unsigned_intent(
    chain_forms: ChainFormsIdentifier,
    plan_params: ChainFormsPlanParams,
    unsigned: ChainUnsignedIntentInputForms,
    single_use_inspection: ChainFormsSingleUseInspection,
) -> ChainFormsAcceptanceReturn {
    if unsigned.caip2_namespace != plan_params.expected_caip2_namespace {
        return Err(ChainFormsCompositionRefusal::Caip2NamespaceConflict {
            expected_namespace: plan_params.expected_caip2_namespace,
            actual_namespace: unsigned.caip2_namespace,
        });
    }
    if unsigned.word_layout != plan_params.expected_word_layout {
        return Err(ChainFormsCompositionRefusal::WordLayoutConflict {
            slot: ChainFormsAcceptanceSlot::WordLayout,
            expected_layout: plan_params.expected_word_layout,
            actual_layout: unsigned.word_layout,
        });
    }
    for actual_principal_form in [unsigned.target_contract_form, unsigned.acting_identity_form] {
        if actual_principal_form != plan_params.expected_principal_form {
            return Err(ChainFormsCompositionRefusal::PrincipalWidthConflict {
                slot: ChainFormsAcceptanceSlot::PrincipalAddress,
                expected_principal_form: plan_params.expected_principal_form,
                actual_principal_form,
            });
        }
    }
    if unsigned.replay_mode != ReplayKeyingModeIdentifier::IntentCounter {
        return Err(ChainFormsCompositionRefusal::InadmissibleReplayKeyingMode {
            expected_mode: ReplayKeyingModeIdentifier::IntentCounter,
            actual_mode: unsigned.replay_mode,
        });
    }
    let valid_allocation = match (unsigned.action_kind, unsigned.allocation_slot) {
        (
            IntentActionKind::RegisterDeployment,
            DeploymentAllocationSlotExpectation::SingleUseAllocation(
                DeploymentIdFormDescriptor::CanonicalBytes64,
            ),
        ) => true,
        (IntentActionKind::RegisterDeployment, DeploymentAllocationSlotExpectation::Absent) => {
            false
        }
        (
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
            | IntentActionKind::WithdrawLapsedLock
            | IntentActionKind::Replace
            | IntentActionKind::RegisterAsset
            | IntentActionKind::AddSidecar
            | IntentActionKind::RegisterParameterSet
            | IntentActionKind::RetireParameterSet
            | IntentActionKind::RegisterEscrow
            | IntentActionKind::ClaimEscrow
            | IntentActionKind::TransferAuthority
            | IntentActionKind::RotateSourceKey
            | IntentActionKind::RevokeSourceKey
            | IntentActionKind::RotateVerifierKey
            | IntentActionKind::RevokeVerifierKey,
            DeploymentAllocationSlotExpectation::Absent,
        ) => true,
        (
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
            | IntentActionKind::WithdrawLapsedLock
            | IntentActionKind::Replace
            | IntentActionKind::RegisterAsset
            | IntentActionKind::AddSidecar
            | IntentActionKind::RegisterParameterSet
            | IntentActionKind::RetireParameterSet
            | IntentActionKind::RegisterEscrow
            | IntentActionKind::ClaimEscrow
            | IntentActionKind::TransferAuthority
            | IntentActionKind::RotateSourceKey
            | IntentActionKind::RevokeSourceKey
            | IntentActionKind::RotateVerifierKey
            | IntentActionKind::RevokeVerifierKey,
            DeploymentAllocationSlotExpectation::SingleUseAllocation(
                DeploymentIdFormDescriptor::CanonicalBytes64,
            ),
        ) => false,
    };
    if !valid_allocation {
        return Err(
            ChainFormsCompositionRefusal::InvalidDeploymentAllocationSlot {
                action_kind: unsigned.action_kind,
                allocation_slot: unsigned.allocation_slot,
            },
        );
    }
    validate_stage_metadata_expectations(
        plan_params,
        unsigned.hash_card_form,
        unsigned.content_terms_form,
        unsigned.payment_asset_form,
        None,
    )?;
    if unsigned.claim_voucher_form != plan_params.expected_claim_voucher_form
        || unsigned.claim_voucher_form.principal_form() != plan_params.expected_principal_form
    {
        return Err(ChainFormsCompositionRefusal::PlanExpectationViolated {
            slot: ChainFormsAcceptanceSlot::ClaimVoucher,
        });
    }
    match single_use_inspection {
        ChainFormsSingleUseInspection::FoldDeclarationOnly => (),
        ChainFormsSingleUseInspection::ReceiptWrapper(single_use_form) => {
            match unsigned.action_kind {
                IntentActionKind::RegisterDeployment => {
                    let expected_dep =
                        DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor();
                    validate_public_single_use_form(
                        ChainFormsAcceptanceSlot::DeploymentAllocation,
                        PublicSingleUseMaterialKind::DeploymentId,
                        VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
                        expected_dep.declared_byte_length(),
                        single_use_form,
                    )?;
                }
                IntentActionKind::ClaimEscrow => {
                    let max_voucher_bytes = match chain_forms {
                        ChainFormsIdentifier::Evm => MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES,
                        ChainFormsIdentifier::Pq => PQ_CLAIM_VOUCHER_ENCODED_BYTES,
                    };
                    validate_public_single_use_form(
                        ChainFormsAcceptanceSlot::ClaimVoucher,
                        PublicSingleUseMaterialKind::ClaimVoucher,
                        MIN_SINGLE_USE_BYTE_LENGTH,
                        max_voucher_bytes,
                        single_use_form,
                    )?;
                }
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
                | IntentActionKind::WithdrawLapsedLock
                | IntentActionKind::Replace
                | IntentActionKind::RegisterAsset
                | IntentActionKind::AddSidecar
                | IntentActionKind::RegisterParameterSet
                | IntentActionKind::RetireParameterSet
                | IntentActionKind::RegisterEscrow
                | IntentActionKind::TransferAuthority
                | IntentActionKind::RotateSourceKey
                | IntentActionKind::RevokeSourceKey
                | IntentActionKind::RotateVerifierKey
                | IntentActionKind::RevokeVerifierKey => match single_use_form {
                    SingleUseFormDescriptor::Unscoped { secret_form }
                    | SingleUseFormDescriptor::AssetScoped { secret_form }
                    | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
                        return Err(
                            ChainFormsCompositionRefusal::SecretMaterialOnPublicChainSlot {
                                slot: ChainFormsAcceptanceSlot::SingleUseCustody,
                                material_kind: secret_form.material_kind(),
                                custody_class: secret_form.custody_class(),
                            },
                        );
                    }
                    SingleUseFormDescriptor::PublicUnscoped { .. } => {
                        return Err(ChainFormsCompositionRefusal::UnexpectedSingleUseWrapper {
                            operation: ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
                            slot: ChainFormsAcceptanceSlot::SingleUseCustody,
                        });
                    }
                },
            }
        }
    }
    Ok(ChainFormsOperationOutputForms::UnsignedIntentTranscript(
        ChainIntentTranscriptFormDescriptor::for_chain_forms(chain_forms),
    ))
}

const fn max_signed_intent_bytes(chain_forms: ChainFormsIdentifier) -> usize {
    match chain_forms {
        ChainFormsIdentifier::Evm => MAX_EVM_SIGNED_INTENT_ENCODED_BYTES,
        ChainFormsIdentifier::Pq => MAX_PQ_SIGNED_INTENT_ENCODED_BYTES,
    }
}

pub(super) fn accept_assemble_signed_intent(
    chain_forms: ChainFormsIdentifier,
    plan_params: ChainFormsPlanParams,
    assemble: ChainAssembleIntentInputForms,
    single_use_inspection: ChainFormsSingleUseInspection,
) -> ChainFormsAcceptanceReturn {
    let expected_transcript = chain_forms.intent_transcript_form();
    if assemble.intent_transcript_form != expected_transcript {
        return Err(
            ChainFormsCompositionRefusal::IntentTranscriptFormDisagreement {
                expected_form: expected_transcript,
                actual_form: assemble.intent_transcript_form,
            },
        );
    }
    if assemble.word_layout != plan_params.expected_word_layout {
        return Err(ChainFormsCompositionRefusal::WordLayoutConflict {
            slot: ChainFormsAcceptanceSlot::WordLayout,
            expected_layout: plan_params.expected_word_layout,
            actual_layout: assemble.word_layout,
        });
    }
    if assemble.caip2_namespace != plan_params.expected_caip2_namespace {
        return Err(ChainFormsCompositionRefusal::Caip2NamespaceConflict {
            expected_namespace: plan_params.expected_caip2_namespace,
            actual_namespace: assemble.caip2_namespace,
        });
    }
    for actual_principal_form in [assemble.target_contract_form, assemble.acting_identity_form] {
        if actual_principal_form != plan_params.expected_principal_form {
            return Err(ChainFormsCompositionRefusal::PrincipalWidthConflict {
                slot: ChainFormsAcceptanceSlot::PrincipalAddress,
                expected_principal_form: plan_params.expected_principal_form,
                actual_principal_form,
            });
        }
    }
    if !chain_forms.admits_intent_signer_scheme(assemble.signer_scheme, assemble.action_kind) {
        return Err(
            ChainFormsCompositionRefusal::UnauthorizedIntentSignerScheme {
                chain_forms,
                action_kind: assemble.action_kind,
                signer_scheme: assemble.signer_scheme,
            },
        );
    }
    let commitment_admitted = match (
        chain_forms,
        assemble.action_kind,
        assemble.signer_commitment_form,
    ) {
        (
            ChainFormsIdentifier::Pq,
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
            | IntentActionKind::RevokeVerifierKey,
            ChainIntentSignerCommitmentForm::Handshake(_),
        )
        | (
            ChainFormsIdentifier::Evm,
            IntentActionKind::RotatePqKeyCommitment,
            ChainIntentSignerCommitmentForm::Handshake(_),
        ) => false,
        (
            ChainFormsIdentifier::Pq,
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
            | IntentActionKind::RevokeVerifierKey,
            ChainIntentSignerCommitmentForm::PqAnchor(_),
        )
        | (
            ChainFormsIdentifier::Evm,
            IntentActionKind::RotatePqKeyCommitment,
            ChainIntentSignerCommitmentForm::PqAnchor(_),
        ) => assemble
            .signer_scheme
            .has_pq_rotation_and_migration_authority(),
        (
            ChainFormsIdentifier::Evm,
            IntentActionKind::BindHandshakeKey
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
            | IntentActionKind::RevokeVerifierKey,
            ChainIntentSignerCommitmentForm::Handshake(form),
        ) => form.admits_scheme(assemble.signer_scheme),
        (
            ChainFormsIdentifier::Evm,
            IntentActionKind::BindHandshakeKey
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
            | IntentActionKind::RevokeVerifierKey,
            ChainIntentSignerCommitmentForm::PqAnchor(_),
        ) => assemble
            .signer_scheme
            .has_pq_rotation_and_migration_authority(),
    };
    if !commitment_admitted {
        return Err(
            ChainFormsCompositionRefusal::IncompatibleSignerCommitmentForm {
                chain_forms,
                action_kind: assemble.action_kind,
                signer_scheme: assemble.signer_scheme,
                commitment_form: assemble.signer_commitment_form,
            },
        );
    }
    match single_use_inspection {
        ChainFormsSingleUseInspection::FoldDeclarationOnly => (),
        ChainFormsSingleUseInspection::ReceiptWrapper(single_use_form) => {
            validate_public_single_use_form(
                ChainFormsAcceptanceSlot::SignedIntent,
                PublicSingleUseMaterialKind::SignedIntent,
                MIN_SINGLE_USE_BYTE_LENGTH,
                max_signed_intent_bytes(chain_forms),
                single_use_form,
            )?;
        }
    }
    Ok(ChainFormsOperationOutputForms::AssembledSignedIntent(
        chain_forms.signed_intent_form(),
    ))
}

pub(super) fn accept_extract_signed_intent(
    chain_forms: ChainFormsIdentifier,
    plan_params: ChainFormsPlanParams,
    extract: ChainExtractIntentInputForms,
    single_use_inspection: ChainFormsSingleUseInspection,
) -> ChainFormsAcceptanceReturn {
    let expected_signed_form = chain_forms.signed_intent_form();
    if extract.signed_intent_form != expected_signed_form {
        return Err(ChainFormsCompositionRefusal::SignedIntentFormDisagreement {
            expected_form: expected_signed_form,
            actual_form: extract.signed_intent_form,
        });
    }
    if extract.word_layout != plan_params.expected_word_layout {
        return Err(ChainFormsCompositionRefusal::WordLayoutConflict {
            slot: ChainFormsAcceptanceSlot::WordLayout,
            expected_layout: plan_params.expected_word_layout,
            actual_layout: extract.word_layout,
        });
    }
    if extract.caip2_namespace != plan_params.expected_caip2_namespace {
        return Err(ChainFormsCompositionRefusal::Caip2NamespaceConflict {
            expected_namespace: plan_params.expected_caip2_namespace,
            actual_namespace: extract.caip2_namespace,
        });
    }
    if extract.principal_form != plan_params.expected_principal_form {
        return Err(ChainFormsCompositionRefusal::PrincipalWidthConflict {
            slot: ChainFormsAcceptanceSlot::PrincipalAddress,
            expected_principal_form: plan_params.expected_principal_form,
            actual_principal_form: extract.principal_form,
        });
    }
    match single_use_inspection {
        ChainFormsSingleUseInspection::FoldDeclarationOnly => (),
        ChainFormsSingleUseInspection::ReceiptWrapper(single_use_form) => {
            validate_public_single_use_form(
                ChainFormsAcceptanceSlot::SignedIntent,
                PublicSingleUseMaterialKind::SignedIntent,
                MIN_SINGLE_USE_BYTE_LENGTH,
                max_signed_intent_bytes(chain_forms),
                single_use_form,
            )?;
        }
    }
    Ok(ChainFormsOperationOutputForms::ExtractedIntentTranscript(
        ChainIntentTranscriptFormDescriptor::for_chain_forms(chain_forms),
    ))
}
