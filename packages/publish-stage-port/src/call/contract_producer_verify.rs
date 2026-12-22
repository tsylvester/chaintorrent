//! Per-operation `protocol-products` receipt-conformance verification helpers for [`super::contract_producer`].

use boundary_wrappers::idempotency_primitives::SettlementOutcomeEnvelope;
use protocol_products::capsule_and_key_forms::{
    CapsuleProductReceiptParams, SidecarEntryProductReceiptParams,
    SingleUseEncapsulatedKeyProductReceiptParams, SingleUsePieceGroupKeyProductReceiptParams,
    WrappedPieceGroupKeyProductReceiptParams,
};
use protocol_products::compatibility_suite::{
    DeploymentHashCardReceiptParams, ReleaseCompatibilitySetProduct,
};
use protocol_products::credential_forms::{
    IssuanceSecretProductReceiptParams, ParameterSetProductReceiptParams,
};
use protocol_products::delivery_statements::{
    DeliveryProofReceiptParams, DeliveryStatementReceiptParams,
};
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, EntitlementIdReceiptParams, IntervalIndexFormDescriptor,
    IntervalIndexReceiptParams,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductReceiptParams, WrapCoinsFormDescriptor, WrapCoinsProductReceiptParams,
};
use protocol_products::piece_geometry::DecodeGroupIndexReceiptParams;
use protocol_products::swarm_locators::DecodeSwarmLocatorParams;

use crate::declaration::{
    PublishStageInputForms, PublishStageOutputForms, PublishStageOutputSlotRole,
    PublishStagePlanParams,
};
use crate::port::{
    BootstrapDependencyClosureOutput, DerivePublisherKeysOutput, PublishDeploymentOutput,
    SetDynamicPricingAndMintOutput,
};

use super::interface_contract::PublishStageProducerContractErrorReturn;

fn receipt_err(
    case_index: usize,
    slot: PublishStageOutputSlotRole,
    detail: impl ToString,
) -> PublishStageProducerContractErrorReturn {
    PublishStageProducerContractErrorReturn::OutputReceiptConformanceFailed {
        case_index,
        slot,
        detail: detail.to_string(),
    }
}

fn check_settlement_envelope(
    case_index: usize,
    slot: PublishStageOutputSlotRole,
    expected_output_forms: &PublishStageOutputForms,
    envelope: Option<&SettlementOutcomeEnvelope>,
) -> Result<(), PublishStageProducerContractErrorReturn> {
    if let Some(env) = envelope {
        let actual = env.record_version();
        let expected = expected_output_forms.outcome_record_version();
        if actual != expected {
            return Err(receipt_err(
                case_index,
                slot,
                format!(
                    "settlement outcome record version mismatch: expected '{}', got '{}'",
                    expected.name(),
                    actual.name()
                ),
            ));
        }
    }
    Ok(())
}

pub(super) fn verify_derive_keys_output(
    case_index: usize,
    input_forms: &PublishStageInputForms,
    expected_output_forms: &PublishStageOutputForms,
    out: &DerivePublisherKeysOutput,
) -> Result<(), PublishStageProducerContractErrorReturn> {
    out.deployment_id
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: input_forms.deployment_id_form(),
        })
        .map_err(|err| {
            receipt_err(
                case_index,
                PublishStageOutputSlotRole::DeploymentHashCard,
                err,
            )
        })?;
    out.parameter_set
        .decode_receipt(ParameterSetProductReceiptParams {
            accepted_form: input_forms.parameter_set_form(),
        })
        .map_err(|err| {
            receipt_err(
                case_index,
                PublishStageOutputSlotRole::HeaderSidecarEntry,
                err,
            )
        })?;
    out.issuance_secret
        .decode_receipt(IssuanceSecretProductReceiptParams {
            accepted_form: input_forms.issuance_secret_form(),
        })
        .map_err(|err| {
            receipt_err(
                case_index,
                PublishStageOutputSlotRole::HeaderSidecarEntry,
                err,
            )
        })?;
    let expected_wrap_coins_form =
        WrapCoinsFormDescriptor::from_envelope_form(input_forms.envelope_product_form());
    for entry in &out.derived_group_keys {
        entry
            .group_index
            .decode_receipt(DecodeGroupIndexReceiptParams {
                accepted_form: input_forms.group_index_form(),
            })
            .map_err(|err| {
                receipt_err(
                    case_index,
                    PublishStageOutputSlotRole::HeaderSidecarEntry,
                    err,
                )
            })?;
        entry
            .capsule
            .decode_receipt(CapsuleProductReceiptParams {
                accepted_form: input_forms.capsule_form(),
            })
            .map_err(|err| {
                receipt_err(
                    case_index,
                    PublishStageOutputSlotRole::HeaderSidecarEntry,
                    err,
                )
            })?;
        entry
            .encapsulated_key
            .decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
                accepted_form: input_forms.encapsulated_key_form(),
            })
            .map_err(|err| {
                receipt_err(
                    case_index,
                    PublishStageOutputSlotRole::HeaderSidecarEntry,
                    err,
                )
            })?;
        entry
            .piece_group_key
            .decode_receipt(SingleUsePieceGroupKeyProductReceiptParams {
                accepted_form: input_forms.piece_group_key_form(),
            })
            .map_err(|err| {
                receipt_err(
                    case_index,
                    PublishStageOutputSlotRole::HeaderSidecarEntry,
                    err,
                )
            })?;
        entry
            .wrapped_piece_group_key
            .decode_receipt(WrappedPieceGroupKeyProductReceiptParams {
                accepted_form: input_forms.wrapped_piece_group_key_form(),
            })
            .map_err(|err| {
                receipt_err(
                    case_index,
                    PublishStageOutputSlotRole::HeaderSidecarEntry,
                    err,
                )
            })?;
        entry
            .sidecar_entry
            .decode_receipt(SidecarEntryProductReceiptParams {
                accepted_form: expected_output_forms.sidecar_entry_form(),
            })
            .map_err(|err| {
                receipt_err(
                    case_index,
                    PublishStageOutputSlotRole::HeaderSidecarEntry,
                    err,
                )
            })?;
        if let Some(wrap_coins) = &entry.wrap_coins {
            wrap_coins
                .decode_receipt(WrapCoinsProductReceiptParams {
                    accepted_form: expected_wrap_coins_form,
                })
                .map_err(|err| {
                    receipt_err(
                        case_index,
                        PublishStageOutputSlotRole::DeliveryStatementAndProof,
                        err,
                    )
                })?;
        }
    }
    check_settlement_envelope(
        case_index,
        PublishStageOutputSlotRole::HeaderSidecarEntry,
        expected_output_forms,
        out.settlement_outcome_envelope.as_ref(),
    )
}

pub(super) fn verify_publish_deployment_output(
    case_index: usize,
    input_forms: &PublishStageInputForms,
    expected_output_forms: &PublishStageOutputForms,
    admitted_release_set: Option<&ReleaseCompatibilitySetProduct>,
    out: &PublishDeploymentOutput,
) -> Result<(), PublishStageProducerContractErrorReturn> {
    out.deployment_hash_card
        .decode_receipt(DeploymentHashCardReceiptParams {
            accepted_form: expected_output_forms.hash_card_form(),
            admitted_release_set,
        })
        .map_err(|err| {
            receipt_err(
                case_index,
                PublishStageOutputSlotRole::DeploymentHashCard,
                err,
            )
        })?;
    for entry in &out.registered_sidecar_entries {
        entry
            .decode_receipt(SidecarEntryProductReceiptParams {
                accepted_form: expected_output_forms.sidecar_entry_form(),
            })
            .map_err(|err| {
                receipt_err(
                    case_index,
                    PublishStageOutputSlotRole::HeaderSidecarEntry,
                    err,
                )
            })?;
    }
    for locator in &out.seeded_ciphertext_locators {
        locator
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: expected_output_forms.ciphertext_locator_form(),
            })
            .map_err(|err| {
                receipt_err(
                    case_index,
                    PublishStageOutputSlotRole::CiphertextLocator,
                    err,
                )
            })?;
    }
    for locator in &out.seeded_sidecar_locators {
        locator
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: expected_output_forms.sidecar_locator_form(),
            })
            .map_err(|err| {
                receipt_err(case_index, PublishStageOutputSlotRole::SidecarLocator, err)
            })?;
    }
    for escrow_id in &out.closure_summary.bootstrapped_escrow_deployment_ids {
        escrow_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: input_forms.deployment_id_form(),
            })
            .map_err(|err| {
                receipt_err(
                    case_index,
                    PublishStageOutputSlotRole::DeploymentHashCard,
                    err,
                )
            })?;
    }
    check_settlement_envelope(
        case_index,
        PublishStageOutputSlotRole::DeploymentHashCard,
        expected_output_forms,
        out.settlement_outcome_envelope.as_ref(),
    )
}

pub(super) fn verify_bootstrap_closure_output(
    case_index: usize,
    input_forms: &PublishStageInputForms,
    expected_output_forms: &PublishStageOutputForms,
    admitted_release_set: Option<&ReleaseCompatibilitySetProduct>,
    out: &BootstrapDependencyClosureOutput,
) -> Result<(), PublishStageProducerContractErrorReturn> {
    out.parent_deployment_id
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: input_forms.deployment_id_form(),
        })
        .map_err(|err| {
            receipt_err(
                case_index,
                PublishStageOutputSlotRole::DeploymentHashCard,
                err,
            )
        })?;
    for present_id in &out.verified_present_deployments {
        present_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: input_forms.deployment_id_form(),
            })
            .map_err(|err| {
                receipt_err(
                    case_index,
                    PublishStageOutputSlotRole::DeploymentHashCard,
                    err,
                )
            })?;
    }
    for hash_card in &out.bootstrapped_escrow_hash_cards {
        hash_card
            .decode_receipt(DeploymentHashCardReceiptParams {
                accepted_form: expected_output_forms.hash_card_form(),
                admitted_release_set,
            })
            .map_err(|err| {
                receipt_err(
                    case_index,
                    PublishStageOutputSlotRole::DeploymentHashCard,
                    err,
                )
            })?;
    }
    for locator in &out.seeded_ciphertext_locators {
        locator
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: expected_output_forms.ciphertext_locator_form(),
            })
            .map_err(|err| {
                receipt_err(
                    case_index,
                    PublishStageOutputSlotRole::CiphertextLocator,
                    err,
                )
            })?;
    }
    for locator in &out.seeded_sidecar_locators {
        locator
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: expected_output_forms.sidecar_locator_form(),
            })
            .map_err(|err| {
                receipt_err(case_index, PublishStageOutputSlotRole::SidecarLocator, err)
            })?;
    }
    check_settlement_envelope(
        case_index,
        PublishStageOutputSlotRole::DeploymentHashCard,
        expected_output_forms,
        out.settlement_outcome_envelope.as_ref(),
    )
}

pub(super) fn verify_set_pricing_and_mint_output(
    case_index: usize,
    plan_params: &PublishStagePlanParams,
    input_forms: &PublishStageInputForms,
    expected_output_forms: &PublishStageOutputForms,
    out: &SetDynamicPricingAndMintOutput,
) -> Result<(), PublishStageProducerContractErrorReturn> {
    out.deployment_id
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: input_forms.deployment_id_form(),
        })
        .map_err(|err| {
            receipt_err(
                case_index,
                PublishStageOutputSlotRole::DeploymentHashCard,
                err,
            )
        })?;
    out.entitlement_id
        .decode_receipt(EntitlementIdReceiptParams {
            accepted_form: plan_params.expected_entitlement_form(),
        })
        .map_err(|err| {
            receipt_err(
                case_index,
                PublishStageOutputSlotRole::DeliveryStatementAndProof,
                err,
            )
        })?;
    let interval_form = out.interval_index.form_descriptor();
    match interval_form {
        IntervalIndexFormDescriptor::GenesisZero
        | IntervalIndexFormDescriptor::UnconstrainedU64 => {
            out.interval_index
                .decode_receipt(IntervalIndexReceiptParams {
                    accepted_form: interval_form,
                })
                .map_err(|err| {
                    receipt_err(
                        case_index,
                        PublishStageOutputSlotRole::DeliveryStatementAndProof,
                        err,
                    )
                })?;
        }
        IntervalIndexFormDescriptor::PostGenesisPositive => {
            return Err(receipt_err(
                case_index,
                PublishStageOutputSlotRole::DeliveryStatementAndProof,
                "mint issuance refuses PostGenesisPositive interval_index form",
            ));
        }
    }
    out.recipient_envelope
        .decode_receipt(EnvelopeProductReceiptParams {
            accepted_form: input_forms.envelope_product_form(),
        })
        .map_err(|err| {
            receipt_err(
                case_index,
                PublishStageOutputSlotRole::DeliveryStatementAndProof,
                err,
            )
        })?;
    out.delivery_statement
        .decode_receipt(DeliveryStatementReceiptParams {
            accepted_form: expected_output_forms.delivery_statement_form(),
        })
        .map_err(|err| {
            receipt_err(
                case_index,
                PublishStageOutputSlotRole::DeliveryStatementAndProof,
                err,
            )
        })?;
    out.delivery_proof
        .decode_receipt(DeliveryProofReceiptParams {
            accepted_form: expected_output_forms.delivery_proof_form(),
            expected_statement: Some(&out.delivery_statement),
        })
        .map_err(|err| {
            receipt_err(
                case_index,
                PublishStageOutputSlotRole::DeliveryStatementAndProof,
                err,
            )
        })?;
    check_settlement_envelope(
        case_index,
        PublishStageOutputSlotRole::DeliveryStatementAndProof,
        expected_output_forms,
        out.settlement_outcome_envelope.as_ref(),
    )
}
