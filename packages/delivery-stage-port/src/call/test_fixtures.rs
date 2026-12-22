//! Shared coherent declaration, plan, payload, and error fixtures for [`super`] unit tests.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    OutputSlotCustodyMode, SettledOutputSlotConstructorParamsOverrides, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    build_execution_stage_idempotency_key, build_settled_output_slot,
    build_settlement_outcome_envelope,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardConstructorParamsOverrides,
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier, build_deployment_hash_card_product,
};
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, ParameterSetFormDescriptor,
    ParameterSetProductConstructorParamsOverrides, ReissueWitnessFormDescriptor,
    ReissueWitnessProductConstructorParamsOverrides,
    SingleUseCredentialProductConstructorParamsOverrides, build_parameter_set_product,
    build_reissue_witness_product, build_single_use_credential_product,
};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementCommonContextOverrides,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    DeliveryStatementProduct, DeliveryStatementView, UnchainedLnp22StatementViewOverrides,
    build_delivery_statement_common_context, build_delivery_statement_product,
    build_unchained_lnp22_statement_view,
};
use protocol_products::deployment_identity::{
    IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_interval_index,
    build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductConstructorParamsOverrides,
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides,
    build_envelope_public_key_product, build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, build_merkle_root_product,
};

use crate::acceptance::{
    DeliveryStageFinalityOrderingContextOverrides, DeliveryStagePlanParams,
    DeliveryStagePlanParamsOverrides, build_delivery_stage_finality_ordering_context,
    build_delivery_stage_plan_params,
};
use crate::declaration::{
    ArchiveEnvelopePickupFormOverrides, AssetScopeGrantFormOverrides, ClaimLineageFormOverrides,
    ClaimLineageMode, DeliveryStageCrashRepetitionBehavior, DeliveryStageFinalityDeclaration,
    DeliveryStageFinalityDeclarationOverrides, DeliveryStageFinalityMode,
    DeliveryStageFormDescriptor, DeliveryStageInputSlot, DeliveryStageMemberDeclaration,
    DeliveryStageMemberDeclarationOverrides, DeliveryStageOperationKind, DeliveryStageOutputSlot,
    DeliveryStageRefusalCapability, MintDeliveryFormOverrides, ResaleTransferFormOverrides,
    build_archive_envelope_pickup_form, build_asset_scope_grant_form, build_claim_lineage_form,
    build_delivery_stage_finality_declaration, build_delivery_stage_member_declaration,
    build_mint_delivery_form, build_resale_transfer_form,
};
use crate::error::{
    DeliveryStageCapabilityIdentifier, DeliveryStageError, DeliveryStageRecoveryAction,
    EntitlementScopeGrantRefusalErrorParams, PreEffectDeliveryDisposition,
    PreEffectMemberErrorParams, ReceiptFormRefusalErrorParams,
};
use crate::port::{
    ArchiveEnvelopePickupInputOverrides, AssetScopeGrantInputOverrides, ClaimLineageInput,
    DeliveryStageFreshInput, DeliveryStageInvocationEnvelope, DeliveryStagePortParamsOverrides,
    DeliveryStagePortPayload, DeliveryStagePortPayloadOverrides,
    DeliveryStageResumeByKeyRequestOverrides, IssuanceSecretHandoverInputOverrides,
    ParameterSetRetirementInputOverrides, ResaleTransferInputOverrides,
    SidecarAdditionInputOverrides, VoluntaryReplacementInputOverrides,
    build_archive_envelope_pickup_input, build_asset_scope_grant_input,
    build_delivery_stage_port_params, build_delivery_stage_port_payload,
    build_delivery_stage_resume_by_key_request, build_issuance_secret_handover_input,
    build_parameter_set_retirement_input, build_resale_transfer_input,
    build_sidecar_addition_input, build_voluntary_replacement_input,
};

use super::interface::DeliveryStageProducerCase;
use super::test::{SampleConcreteMemberError, recover_from_fresh};

/// Builds a `Compensable` finality declaration with finalizer and compensation declared.
pub(super) fn compensable_finality() -> DeliveryStageFinalityDeclaration {
    build_delivery_stage_finality_declaration(DeliveryStageFinalityDeclarationOverrides {
        finality_mode: Some(DeliveryStageFinalityMode::Compensable),
        crash_repetition: Some(DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey),
        refusal_capability: Some(DeliveryStageRefusalCapability::MayFollowOwnEffect),
        declares_idempotent_finalizer: Some(true),
        declares_idempotent_compensation: Some(true),
        execution_scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
        ..Default::default()
    })
}

/// Builds a `Resumable` finality declaration for `ArchiveEnvelopePickup`.
pub(super) fn resumable_finality() -> DeliveryStageFinalityDeclaration {
    build_delivery_stage_finality_declaration(DeliveryStageFinalityDeclarationOverrides {
        finality_mode: Some(DeliveryStageFinalityMode::Resumable),
        crash_repetition: Some(DeliveryStageCrashRepetitionBehavior::ReconcileLapsedLease),
        refusal_capability: Some(DeliveryStageRefusalCapability::PreEffectOnly),
        declares_idempotent_finalizer: Some(false),
        declares_idempotent_compensation: Some(false),
        execution_scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
        ..Default::default()
    })
}

/// Builds a conformant `SettlementOutcomeEnvelope` containing an `EncryptedSingleUseClaimOnce` slot for handover.
pub(super) fn handover_outcome_envelope() -> SettlementOutcomeEnvelope {
    build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
        payload: Some(SettlementOutcomePayload::OutputProducts {
            slots: vec![build_settled_output_slot(
                SettledOutputSlotConstructorParamsOverrides {
                    slot_index: Some(0),
                    custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
                    encoded_bytes: Some(b"ciphertext-claim-once-handover".to_vec()),
                },
            )],
        }),
        ..Default::default()
    })
}

/// Builds a member declaration covering all 5 operations and all 4 claim-lineage modes on `ChainPq`.
pub(super) fn full_member_declaration(compensable_resale: bool) -> DeliveryStageMemberDeclaration {
    let mint = build_mint_delivery_form(Default::default());
    let resale = build_resale_transfer_form(ResaleTransferFormOverrides::default());
    let grant = build_asset_scope_grant_form(AssetScopeGrantFormOverrides::default());
    let archive = build_archive_envelope_pickup_form(ArchiveEnvelopePickupFormOverrides::default());
    let sidecar = build_claim_lineage_form(ClaimLineageFormOverrides {
        lineage_mode: Some(ClaimLineageMode::SidecarAddition),
        replacement_statement_form: Some(None),
        ..Default::default()
    });
    let handover = build_claim_lineage_form(ClaimLineageFormOverrides {
        lineage_mode: Some(ClaimLineageMode::IssuanceSecretHandover),
        replacement_statement_form: Some(None),
        ..Default::default()
    });
    let replacement = build_claim_lineage_form(ClaimLineageFormOverrides::default());
    let retirement = build_claim_lineage_form(ClaimLineageFormOverrides {
        lineage_mode: Some(ClaimLineageMode::ParameterSetRetirement),
        replacement_statement_form: Some(None),
        ..Default::default()
    });
    let terminal = build_delivery_stage_finality_declaration(Default::default());
    let resumable = resumable_finality();
    let resale_finality = if compensable_resale {
        compensable_finality()
    } else {
        terminal
    };
    let mut input_slots = build_delivery_stage_member_declaration(Default::default())
        .accepted_input_slots()
        .clone();
    if let Some(claim_slots) = input_slots.get_mut(&DeliveryStageOperationKind::ClaimLineage) {
        claim_slots.insert(DeliveryStageInputSlot::DeploymentHashCard);
        claim_slots.insert(DeliveryStageInputSlot::SidecarMerkleRoot);
    }
    let mut output_slots = build_delivery_stage_member_declaration(Default::default())
        .emitted_output_slots()
        .clone();
    if let Some(claim_out) = output_slots.get_mut(&DeliveryStageOperationKind::ClaimLineage) {
        claim_out.insert(DeliveryStageOutputSlot::ClaimSidecarRoot);
        claim_out.insert(DeliveryStageOutputSlot::HandedOverIssuanceSecret);
        claim_out.insert(DeliveryStageOutputSlot::RetiredParameterSet);
    }
    build_delivery_stage_member_declaration(DeliveryStageMemberDeclarationOverrides {
        accepted_forms: Some(BTreeSet::from([
            DeliveryStageFormDescriptor::Mint(mint),
            DeliveryStageFormDescriptor::ResaleTransfer(resale),
            DeliveryStageFormDescriptor::AssetScopeGrant(grant),
            DeliveryStageFormDescriptor::ArchiveEnvelopePickup(archive),
            DeliveryStageFormDescriptor::ClaimLineage(sidecar),
            DeliveryStageFormDescriptor::ClaimLineage(handover),
            DeliveryStageFormDescriptor::ClaimLineage(replacement),
            DeliveryStageFormDescriptor::ClaimLineage(retirement),
        ])),
        accepted_input_slots: Some(input_slots),
        emitted_output_slots: Some(output_slots),
        finality_by_operation: Some(BTreeMap::from([
            (DeliveryStageOperationKind::Mint, terminal),
            (DeliveryStageOperationKind::ResaleTransfer, resale_finality),
            (DeliveryStageOperationKind::AssetScopeGrant, terminal),
            (DeliveryStageOperationKind::ArchiveEnvelopePickup, resumable),
            (DeliveryStageOperationKind::ClaimLineage, terminal),
        ])),
        ..Default::default()
    })
}

/// Builds a coherent `Fresh` [`DeliveryStageProducerCase`] for any declared form in `declaration`.
pub(super) fn coherent_fresh_case(
    declaration: &DeliveryStageMemberDeclaration,
    form: DeliveryStageFormDescriptor,
) -> DeliveryStageProducerCase {
    let op = form.operation_kind();
    let finality = declaration
        .finality_for_operation(op)
        .expect("form operation declared in finality_by_operation");
    let is_compensable = finality.finality_mode() == DeliveryStageFinalityMode::Compensable;
    let verifier = form.verifier_form();
    let plan_params = build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
        selected_form: Some(form),
        release_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
        compatibility_statement_form: Some(
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        ),
        expected_verifier_form: Some(verifier),
        finality_ordering: Some(build_delivery_stage_finality_ordering_context(
            DeliveryStageFinalityOrderingContextOverrides {
                finalizer_wired_in_plan: Some(is_compensable),
                compensation_wired_in_plan: Some(is_compensable),
                execution_scope_kind: Some(finality.execution_scope_kind()),
                enforces_delivery_only_ownership_guard: Some(true),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let port_params = build_delivery_stage_port_params(DeliveryStagePortParamsOverrides {
        selected_form: Some(form),
        release_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
        compatibility_statement_form: Some(
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        ),
        expected_verifier_form: Some(verifier),
        finality: Some(finality),
        enforces_delivery_only_ownership_guard: Some(true),
    });
    let fresh = match form {
        DeliveryStageFormDescriptor::Mint(_) => {
            return DeliveryStageProducerCase {
                plan_params,
                port_params,
                payload: build_delivery_stage_port_payload(Default::default()),
            };
        }
        DeliveryStageFormDescriptor::ResaleTransfer(_) => {
            DeliveryStageFreshInput::ResaleTransfer(Box::new(build_resale_transfer_input(
                ResaleTransferInputOverrides::default(),
            )))
        }
        DeliveryStageFormDescriptor::AssetScopeGrant(_) => {
            DeliveryStageFreshInput::AssetScopeGrant(Box::new(build_asset_scope_grant_input(
                AssetScopeGrantInputOverrides::default(),
            )))
        }
        DeliveryStageFormDescriptor::ArchiveEnvelopePickup(_) => {
            DeliveryStageFreshInput::ArchiveEnvelopePickup(Box::new(
                build_archive_envelope_pickup_input(ArchiveEnvelopePickupInputOverrides {
                    target_interval: Some(build_interval_index(
                        IntervalIndexConstructorParamsOverrides {
                            form_descriptor: Some(IntervalIndexFormDescriptor::UnconstrainedU64),
                            view: None,
                        },
                    )),
                    ..Default::default()
                }),
            ))
        }
        DeliveryStageFormDescriptor::ClaimLineage(claim) => match claim.lineage_mode() {
            ClaimLineageMode::SidecarAddition => {
                DeliveryStageFreshInput::ClaimLineage(Box::new(ClaimLineageInput::SidecarAddition(
                    build_sidecar_addition_input(SidecarAdditionInputOverrides {
                        sidecar_merkle_root: Some(build_merkle_root_product(
                            MerkleRootProductConstructorParamsOverrides {
                                form: Some(MerkleRootForm::Sidecar {
                                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                                    codec_kind: MerkleCodecKind::FieldFrame,
                                }),
                                view: None,
                            },
                        )),
                        ..Default::default()
                    }),
                )))
            }
            ClaimLineageMode::IssuanceSecretHandover => DeliveryStageFreshInput::ClaimLineage(
                Box::new(ClaimLineageInput::IssuanceSecretHandover(
                    build_issuance_secret_handover_input(
                        IssuanceSecretHandoverInputOverrides::default(),
                    ),
                )),
            ),
            ClaimLineageMode::VoluntaryReplacement => DeliveryStageFreshInput::ClaimLineage(
                Box::new(ClaimLineageInput::VoluntaryReplacement(
                    build_voluntary_replacement_input(VoluntaryReplacementInputOverrides::default()),
                )),
            ),
            ClaimLineageMode::ParameterSetRetirement => DeliveryStageFreshInput::ClaimLineage(
                Box::new(ClaimLineageInput::ParameterSetRetirement(
                    build_parameter_set_retirement_input(
                        ParameterSetRetirementInputOverrides::default(),
                    ),
                )),
            ),
        },
    };
    let payload = build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
        envelope: Some(DeliveryStageInvocationEnvelope::Fresh(fresh)),
        ..Default::default()
    });
    DeliveryStageProducerCase {
        plan_params,
        port_params,
        payload,
    }
}

/// Builds a coherent `ResumeByKey` [`DeliveryStageProducerCase`] for `form` and `scope_kind`.
pub(super) fn coherent_resume_case(
    declaration: &DeliveryStageMemberDeclaration,
    form: DeliveryStageFormDescriptor,
    scope_kind: ExecutionIdempotencyScopeKind,
) -> DeliveryStageProducerCase {
    let base = coherent_fresh_case(declaration, form);
    let key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(scope_kind),
            ..Default::default()
        },
    );
    let payload = build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
        idempotency_key: Some(key),
        envelope: Some(DeliveryStageInvocationEnvelope::ResumeByKey(
            build_delivery_stage_resume_by_key_request(DeliveryStageResumeByKeyRequestOverrides {
                operation_kind: Some(form.operation_kind()),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    DeliveryStageProducerCase {
        plan_params: base.plan_params,
        port_params: base.port_params,
        payload,
    }
}

/// Builds an entitlement-scoped `AssetScopeGrant` `Fresh` payload to test `CD-08` refusal with intact single-use recovery.
pub(super) fn entitlement_scoped_grant_payload() -> DeliveryStagePortPayload {
    let entitlement_statement =
        build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint,
            ),
            view: None,
        });
    let grant_input = build_asset_scope_grant_input(AssetScopeGrantInputOverrides {
        deployment_hash_card: Some(build_deployment_hash_card_product(
            DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: None,
            },
        )),
        parameter_set: Some(build_parameter_set_product(
            ParameterSetProductConstructorParamsOverrides {
                form_descriptor: Some(ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement),
                view: None,
            },
        )),
        holder_credential: Some(build_single_use_credential_product(
            SingleUseCredentialProductConstructorParamsOverrides {
                form_descriptor: Some(
                    CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement,
                ),
                view: None,
            },
        )),
        reissue_witness: Some(build_reissue_witness_product(
            ReissueWitnessProductConstructorParamsOverrides {
                form_descriptor: Some(
                    ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementTransfer,
                ),
                view: None,
            },
        )),
        recipient_envelope_key: Some(build_envelope_public_key_product(
            EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient),
                view: None,
            },
        )),
        wrap_coins: Some(build_wrap_coins_product(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(
                    WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
                ),
                view: None,
            },
        )),
        delivery_statement: Some(entitlement_statement),
        ..Default::default()
    });
    build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
        envelope: Some(DeliveryStageInvocationEnvelope::Fresh(
            DeliveryStageFreshInput::AssetScopeGrant(Box::new(grant_input)),
        )),
        ..Default::default()
    })
}

/// Builds a `ValueRefusal` error with recovered inputs for `RefusedForm` / `ValueRefusal` test ports.
pub(super) fn value_refusal_error_with_recovery(
    op: DeliveryStageOperationKind,
    payload: DeliveryStagePortPayload,
    entitlement_grant: bool,
) -> DeliveryStageError {
    let unconsumed_inputs = match payload.envelope {
        DeliveryStageInvocationEnvelope::Fresh(fresh) => recover_from_fresh(fresh),
        DeliveryStageInvocationEnvelope::ResumeByKey(_) => None,
    };
    if entitlement_grant {
        DeliveryStageError::from_entitlement_scope_grant_refusal(
            EntitlementScopeGrantRefusalErrorParams {
                credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
                unconsumed_inputs,
            },
        )
    } else {
        DeliveryStageError::from_receipt_form_refusal(ReceiptFormRefusalErrorParams {
            operation_kind: op,
            expected_slot: DeliveryStageInputSlot::DeliveryStatement,
            rejected_form: None,
            unconsumed_inputs,
        })
    }
}

/// Builds an opaque pre-effect `ValueRefusal` error carrying `detail` and moving single-use inputs back.
pub(super) fn opaque_value_refusal_with_recovery(
    op: DeliveryStageOperationKind,
    payload: DeliveryStagePortPayload,
    detail: String,
) -> DeliveryStageError {
    let unconsumed_inputs = match payload.envelope {
        DeliveryStageInvocationEnvelope::Fresh(fresh) => recover_from_fresh(fresh),
        DeliveryStageInvocationEnvelope::ResumeByKey(_) => None,
    };
    DeliveryStageError::from_pre_effect_member_source(PreEffectMemberErrorParams {
        disposition: PreEffectDeliveryDisposition::ValueRefusal,
        operation_kind: op,
        failed_capability: DeliveryStageCapabilityIdentifier::ReceiptAcceptance,
        recovery_action: DeliveryStageRecoveryAction::AlignAcceptedFormAndRetry,
        source: Box::new(SampleConcreteMemberError { detail }),
        unconsumed_inputs,
    })
}

/// Builds an unaccepted `Evm` `Mint` plan parameter fixture for refused-form probes.
pub(super) fn unaccepted_evm_mint_plan_params() -> DeliveryStagePlanParams {
    let evm_mint = build_mint_delivery_form(MintDeliveryFormOverrides {
        statement_form: Some(DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint),
        chain_forms: Some(SuiteChainFormsIdentifier::Evm),
        signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
        hash_card_form: Some(DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder),
        ..Default::default()
    });
    let statement_form = CompatibilityStatementFormDescriptor::from_capability_choice(
        evm_mint.statement_form().capability_choice(),
    );
    let verifier_form = evm_mint.verifier_form();
    build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
        selected_form: Some(DeliveryStageFormDescriptor::Mint(evm_mint)),
        release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
        compatibility_statement_form: Some(statement_form),
        expected_verifier_form: Some(Some(verifier_form)),
        ..Default::default()
    })
}

/// Builds an unchained `ChainPq` `DeliveryStatementProduct` for the given [`DeliveryPurpose`].
pub(super) fn unchained_statement_for_purpose(
    purpose: DeliveryPurpose,
) -> DeliveryStatementProduct {
    build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
        form_descriptor: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        view: Some(DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(
            build_unchained_lnp22_statement_view(UnchainedLnp22StatementViewOverrides {
                common: Some(build_delivery_statement_common_context(
                    DeliveryStatementCommonContextOverrides {
                        purpose: Some(purpose),
                        entitlement_contract: Some(build_principal_id(
                            PrincipalIdConstructorParamsOverrides {
                                form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                                view: None,
                            },
                        )),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
        )),
    })
}
