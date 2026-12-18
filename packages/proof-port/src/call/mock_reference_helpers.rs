//! Pre-check, cross-slot receipt-decode alignment, fault-injection proof emission, and single-use `OutputEmission` commit helpers for [`super::DeliveryProofReferencePort`].

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use protocol_products::credential_forms::{
    ParameterSetProduct, ParameterSetProductReceiptParams, ParameterSetView, ReissueWitnessProduct,
    ReissueWitnessProductReceiptParams, ReissueWitnessView,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryProofProduct, DeliveryPurpose, DeliveryStatementProduct,
    DeliveryStatementReceiptParams, DeliveryStatementView,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, IntervalIndexFormDescriptor, ParameterSetDigest,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyView, WrapCoinsProduct, WrapCoinsProductReceiptParams, WrapCoinsView,
};

use crate::acceptance::{
    DeliveryProofAcceptanceDeps, DeliveryProofAcceptanceParams, DeliveryProofAcceptancePayload,
    DeliveryProofAcceptedForms, DeliveryProofCompositionRefusal, accept_delivery_proof_forms,
};
use crate::declaration::{
    DeliveryProofIdentifier, DeliveryProofInputFormSet, DeliveryProofInputSlot,
    DeliveryProofMemberDeclaration, DeliveryProofStagePlanParams,
};
use crate::error::{
    DeliveryProofError, DeliveryProofErrorConstructorParams, DeliveryProofErrorContext,
    DeliveryProofFailureEnvelope, DeliveryProofSampleMemberErrorOverrides,
    DeliveryProofUnconsumedInputs, build_delivery_proof_sample_member_error,
};

use super::interface::{
    CommitProvePairReturn, CommittedProveReceipts, DeliveryProofReferenceFaultMode,
    MismatchedProofFormTarget, ReferenceAcceptedReturn,
};
use super::mock_sample_products::build_proof_product_for_form_and_binding;
use super::mock_sample_source::SeedCursor;

const fn port_error_context(
    identifier: DeliveryProofIdentifier,
    plan_params: DeliveryProofStagePlanParams,
) -> DeliveryProofErrorContext {
    DeliveryProofErrorContext {
        member_identifier: Some(identifier),
        operation: Some(plan_params.operation),
        purpose: Some(plan_params.purpose),
        verifier_form: Some(plan_params.verifier_form),
    }
}

pub(super) fn value_refusal_member_error(
    identifier: DeliveryProofIdentifier,
    plan_params: DeliveryProofStagePlanParams,
    sequence: u32,
    unconsumed_inputs: DeliveryProofUnconsumedInputs,
) -> DeliveryProofError {
    DeliveryProofError::new(DeliveryProofErrorConstructorParams {
        context: port_error_context(identifier, plan_params),
        envelope: DeliveryProofFailureEnvelope::ValueRefusalWithMember {
            source: Box::new(build_delivery_proof_sample_member_error(
                DeliveryProofSampleMemberErrorOverrides {
                    member_identifier: Some(identifier),
                    operation: Some(plan_params.operation),
                    sample_sequence: Some(sequence),
                },
            )),
            unconsumed_inputs,
        },
    })
}

fn pre_effect_member_error(
    identifier: DeliveryProofIdentifier,
    plan_params: DeliveryProofStagePlanParams,
    unconsumed_inputs: DeliveryProofUnconsumedInputs,
) -> DeliveryProofError {
    DeliveryProofError::new(DeliveryProofErrorConstructorParams {
        context: port_error_context(identifier, plan_params),
        envelope: DeliveryProofFailureEnvelope::PreEffectWithMember {
            source: Box::new(build_delivery_proof_sample_member_error(
                DeliveryProofSampleMemberErrorOverrides {
                    member_identifier: Some(identifier),
                    operation: Some(plan_params.operation),
                    sample_sequence: Some(1_u32),
                },
            )),
            unconsumed_inputs,
        },
    })
}

const fn interval_descriptor_satisfies(
    expected: IntervalIndexFormDescriptor,
    actual: IntervalIndexFormDescriptor,
) -> bool {
    match (expected, actual) {
        (
            IntervalIndexFormDescriptor::UnconstrainedU64,
            IntervalIndexFormDescriptor::GenesisZero
            | IntervalIndexFormDescriptor::PostGenesisPositive
            | IntervalIndexFormDescriptor::UnconstrainedU64,
        )
        | (IntervalIndexFormDescriptor::GenesisZero, IntervalIndexFormDescriptor::GenesisZero)
        | (
            IntervalIndexFormDescriptor::PostGenesisPositive,
            IntervalIndexFormDescriptor::PostGenesisPositive,
        ) => true,
        (
            IntervalIndexFormDescriptor::GenesisZero,
            IntervalIndexFormDescriptor::PostGenesisPositive
            | IntervalIndexFormDescriptor::UnconstrainedU64,
        )
        | (
            IntervalIndexFormDescriptor::PostGenesisPositive,
            IntervalIndexFormDescriptor::GenesisZero
            | IntervalIndexFormDescriptor::UnconstrainedU64,
        ) => false,
    }
}

const fn parameter_set_digest_of(view: &ParameterSetView) -> &ParameterSetDigest {
    match view {
        ParameterSetView::C12MpCat5Asset(m) | ParameterSetView::C12MpCat3Asset(m) => {
            &m.parameter_set_digest
        }
        ParameterSetView::BonehBoyenBls12_381Asset(m)
        | ParameterSetView::BonehBoyenBls12_381Entitlement(m) => &m.parameter_set_digest,
        ParameterSetView::BonehBoyenBn254Asset(m)
        | ParameterSetView::BonehBoyenBn254Entitlement(m) => &m.parameter_set_digest,
        ParameterSetView::AlternativeDDualEntitlement(m) => &m.parameter_set_digest,
    }
}

const fn witness_digest_of(view: &ReissueWitnessView) -> &ParameterSetDigest {
    match view {
        ReissueWitnessView::C12MpCat5AssetMint(m) | ReissueWitnessView::C12MpCat3AssetMint(m) => {
            &m.parameter_set_digest
        }
        ReissueWitnessView::C12MpCat5AssetTransfer(m)
        | ReissueWitnessView::C12MpCat3AssetTransfer(m) => &m.parameter_set_digest,
        ReissueWitnessView::BonehBoyenBls12_381AssetMint(m)
        | ReissueWitnessView::BonehBoyenBls12_381EntitlementMint(m)
        | ReissueWitnessView::BonehBoyenBn254AssetMint(m)
        | ReissueWitnessView::BonehBoyenBn254EntitlementMint(m) => &m.parameter_set_digest,
        ReissueWitnessView::BonehBoyenBls12_381AssetTransfer(m)
        | ReissueWitnessView::BonehBoyenBls12_381EntitlementTransfer(m)
        | ReissueWitnessView::BonehBoyenBn254AssetTransfer(m)
        | ReissueWitnessView::BonehBoyenBn254EntitlementTransfer(m) => &m.parameter_set_digest,
        ReissueWitnessView::AlternativeDDualEntitlementMint(m) => &m.parameter_set_digest,
        ReissueWitnessView::AlternativeDDualEntitlementTransfer(m) => &m.parameter_set_digest,
    }
}

const fn wrap_coins_digest_of(view: &WrapCoinsView) -> Option<&ParameterSetDigest> {
    match view {
        WrapCoinsView::C12MpCat5AssetMlwe(m) | WrapCoinsView::C12MpCat3AssetMlwe(m) => {
            Some(&m.parameter_set_digest)
        }
        WrapCoinsView::BonehBoyenBls12_381AssetElGamal(m)
        | WrapCoinsView::BonehBoyenBls12_381EntitlementElGamal(m)
        | WrapCoinsView::BonehBoyenBn254AssetElGamal(m)
        | WrapCoinsView::BonehBoyenBn254EntitlementElGamal(m) => Some(&m.parameter_set_digest),
        WrapCoinsView::AlternativeDDualEntitlement(m) => Some(&m.parameter_set_digest),
        WrapCoinsView::MlKem1024PairwiseSecretSync(_)
        | WrapCoinsView::MlKem1024P384PairwiseSecretSync(_) => None,
    }
}

pub(super) const fn secret_key_suite_id_of(
    view: &EnvelopeSecretKeyView,
) -> Option<&CompatibilitySuiteId> {
    match view {
        EnvelopeSecretKeyView::ModuleLweCat5Recipient(m)
        | EnvelopeSecretKeyView::ModuleLweCat3Recipient(m) => Some(&m.suite_id),
        EnvelopeSecretKeyView::ElGamalBls12_381Recipient(m)
        | EnvelopeSecretKeyView::ElGamalBn254Recipient(m) => Some(&m.suite_id),
        EnvelopeSecretKeyView::AlternativeDDualRecipient(m) => Some(&m.suite_id),
        EnvelopeSecretKeyView::MlKem1024PairwiseEphemeral(_)
        | EnvelopeSecretKeyView::MlKem1024P384PairwiseEphemeral(_) => None,
    }
}

pub(super) const fn mismatched_proof_form(
    expected: DeliveryProofFormDescriptor,
) -> MismatchedProofFormTarget {
    match expected {
        DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB => MismatchedProofFormTarget {
            proof_form: DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB,
            purpose: DeliveryPurpose::Mint,
        },
        DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA
        | DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB
        | DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA
        | DeliveryProofFormDescriptor::SchnorrG2DirectMint
        | DeliveryProofFormDescriptor::SchnorrG2DirectTransfer
        | DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint
        | DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer
        | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint
        | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
        | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint
        | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer => {
            MismatchedProofFormTarget {
                proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                purpose: DeliveryPurpose::Mint,
            }
        }
    }
}

pub(super) fn emit_reference_proof(
    expected_form: DeliveryProofFormDescriptor,
    purpose: DeliveryPurpose,
    shared_t3: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    fault_mode: DeliveryProofReferenceFaultMode,
) -> DeliveryProofProduct {
    let mut cursor = SeedCursor::new(0xC0DE_u64);
    let target = match fault_mode {
        DeliveryProofReferenceFaultMode::MismatchedEmittedProofForm => {
            mismatched_proof_form(expected_form)
        }
        DeliveryProofReferenceFaultMode::Canonical
        | DeliveryProofReferenceFaultMode::PreEffectMemberFailure
        | DeliveryProofReferenceFaultMode::ValueRefusalMemberFailure
        | DeliveryProofReferenceFaultMode::MismatchedAuthorSecretUsage => {
            MismatchedProofFormTarget {
                proof_form: expected_form,
                purpose,
            }
        }
    };
    build_proof_product_for_form_and_binding(
        target.proof_form,
        target.purpose,
        shared_t3.unwrap_or([0xA5_u8; BYTES64_IDENTIFIER_BYTES]),
        0_u64,
        &mut cursor,
    )
}

const fn slot_for_refusal(refusal: &DeliveryProofCompositionRefusal) -> DeliveryProofInputSlot {
    match refusal {
        DeliveryProofCompositionRefusal::ParameterSetFormMismatch { .. }
        | DeliveryProofCompositionRefusal::CompanionKemMismatch { .. } => {
            DeliveryProofInputSlot::ParameterSet
        }
        DeliveryProofCompositionRefusal::StageDeclaration(_)
        | DeliveryProofCompositionRefusal::DeliveryStatementFormMismatch { .. }
        | DeliveryProofCompositionRefusal::PrincipalFormMismatch { .. }
        | DeliveryProofCompositionRefusal::EntitlementFormMismatch { .. }
        | DeliveryProofCompositionRefusal::IntervalSlotFormsMismatch { .. }
        | DeliveryProofCompositionRefusal::CompanionEnvelopeMismatch { .. }
        | DeliveryProofCompositionRefusal::CompanionChainOrVerifierMismatch { .. }
        | DeliveryProofCompositionRefusal::CompanionSuiteCollaboratorMismatch { .. } => {
            DeliveryProofInputSlot::DeliveryStatement
        }
        DeliveryProofCompositionRefusal::MissingRequiredInputSlot { slot, .. }
        | DeliveryProofCompositionRefusal::UnexpectedInputSlot { slot, .. }
        | DeliveryProofCompositionRefusal::NonRecipientEnvelopeAlgebra { slot, .. }
        | DeliveryProofCompositionRefusal::WrapperByteLengthOutOfBounds { slot, .. }
        | DeliveryProofCompositionRefusal::SingleUseWrapperDescriptorMismatch { slot, .. } => *slot,
        DeliveryProofCompositionRefusal::WitnessFormMismatch { .. } => {
            DeliveryProofInputSlot::SingleUseWitness
        }
        DeliveryProofCompositionRefusal::WrapCoinsFormMismatch { .. } => {
            DeliveryProofInputSlot::SingleUseWrapCoins
        }
        DeliveryProofCompositionRefusal::AuthorSecretKeyFormMismatch { .. }
        | DeliveryProofCompositionRefusal::AuthorSecretDescriptorMismatch { .. } => {
            DeliveryProofInputSlot::AuthorEnvelopeSecretKey
        }
        DeliveryProofCompositionRefusal::DeliveryProofFormMismatch { .. } => {
            DeliveryProofInputSlot::DeliveryProof
        }
    }
}

pub(super) struct ReferencePrecheckParams {
    pub(super) identifier: DeliveryProofIdentifier,
    pub(super) declaration: DeliveryProofMemberDeclaration,
    pub(super) fault_mode: DeliveryProofReferenceFaultMode,
    pub(super) plan_params: DeliveryProofStagePlanParams,
    pub(super) matches_expected_operation: bool,
    pub(super) operation_mismatch_slot: DeliveryProofInputSlot,
    pub(super) input_forms: DeliveryProofInputFormSet,
}

pub(super) fn precheck_and_accept_forms(
    precheck: ReferencePrecheckParams,
    recover_unconsumed: impl FnOnce() -> DeliveryProofUnconsumedInputs,
) -> ReferenceAcceptedReturn {
    if !precheck.matches_expected_operation {
        return Err(Box::new(DeliveryProofError::new(
            DeliveryProofErrorConstructorParams {
                context: port_error_context(precheck.identifier, precheck.plan_params),
                envelope: DeliveryProofFailureEnvelope::ReceiptForm {
                    expected_slot: precheck.operation_mismatch_slot,
                    violated_relation: None,
                    expected_form: None,
                    actual_form: None,
                    unconsumed_inputs: recover_unconsumed(),
                },
            },
        )));
    }
    match precheck.fault_mode {
        DeliveryProofReferenceFaultMode::PreEffectMemberFailure => {
            return Err(Box::new(pre_effect_member_error(
                precheck.identifier,
                precheck.plan_params,
                recover_unconsumed(),
            )));
        }
        DeliveryProofReferenceFaultMode::ValueRefusalMemberFailure => {
            return Err(Box::new(value_refusal_member_error(
                precheck.identifier,
                precheck.plan_params,
                2_u32,
                recover_unconsumed(),
            )));
        }
        DeliveryProofReferenceFaultMode::Canonical
        | DeliveryProofReferenceFaultMode::MismatchedEmittedProofForm
        | DeliveryProofReferenceFaultMode::MismatchedAuthorSecretUsage => {}
    }
    accept_delivery_proof_forms(
        &DeliveryProofAcceptanceDeps,
        DeliveryProofAcceptanceParams {
            declaration: precheck.declaration,
            plan_params: precheck.plan_params,
        },
        DeliveryProofAcceptancePayload {
            input_forms: precheck.input_forms,
            companion_forms: None,
        },
    )
    .map_err(|refusal| {
        Box::new(DeliveryProofError::new(
            DeliveryProofErrorConstructorParams {
                context: port_error_context(precheck.identifier, precheck.plan_params),
                envelope: DeliveryProofFailureEnvelope::ReceiptForm {
                    expected_slot: slot_for_refusal(&refusal),
                    violated_relation: None,
                    expected_form: None,
                    actual_form: None,
                    unconsumed_inputs: recover_unconsumed(),
                },
            },
        ))
    })
}

pub(super) fn decode_aligned_public_statement(
    plan_params: DeliveryProofStagePlanParams,
    accepted: &DeliveryProofAcceptedForms,
    parameter_set: &ParameterSetProduct,
    statement: &DeliveryStatementProduct,
) -> Option<DeliveryStatementView> {
    let param_view = parameter_set
        .decode_receipt(ParameterSetProductReceiptParams {
            accepted_form: accepted.slot_profile().parameter_set_form,
        })
        .ok()?;
    let stmt_view = statement
        .decode_receipt(DeliveryStatementReceiptParams {
            accepted_form: accepted.statement_form(),
        })
        .ok()?;
    let common = stmt_view.common();
    if stmt_view.purpose() != plan_params.purpose
        || common.entitlement_contract.form_descriptor() != accepted.principal_form()
        || common.source_entitlement.form_descriptor() != accepted.entitlement_form()
        || !interval_descriptor_satisfies(
            accepted.interval_forms().old_interval_form,
            common.old_interval.form_descriptor(),
        )
        || !interval_descriptor_satisfies(
            accepted.interval_forms().new_interval_form,
            common.new_interval.form_descriptor(),
        )
        || parameter_set_digest_of(&param_view) != &common.parameter_set_digest
    {
        return None;
    }
    Some(stmt_view)
}

pub(super) fn decode_aligned_prove_single_use_slots(
    accepted: &DeliveryProofAcceptedForms,
    expected_digest: &ParameterSetDigest,
    witness: &ReissueWitnessProduct,
    wrap_coins: &WrapCoinsProduct,
) -> Option<()> {
    let witness_slot = accepted.slot_profile().witness_slot?;
    let wrap_slot = accepted.slot_profile().wrap_coins_slot?;
    let witness_view = witness
        .decode_receipt(ReissueWitnessProductReceiptParams {
            accepted_form: witness_slot.witness_form,
        })
        .ok()?;
    let wrap_view = wrap_coins
        .decode_receipt(WrapCoinsProductReceiptParams {
            accepted_form: wrap_slot.wrap_coins_form,
        })
        .ok()?;
    if witness_digest_of(&witness_view) != expected_digest
        || wrap_coins_digest_of(&wrap_view) != Some(expected_digest)
    {
        return None;
    }
    Some(())
}

pub(super) fn commit_prove_pair(
    identifier: DeliveryProofIdentifier,
    plan_params: DeliveryProofStagePlanParams,
    witness: ReissueWitnessProduct,
    wrap_coins: WrapCoinsProduct,
) -> CommitProvePairReturn {
    let witness_commit_receipt = match witness.commit(SingleUseCommitParams {
        mode: SingleUseCommitMode::OutputEmission,
    }) {
        Ok(receipt) => receipt,
        Err(commit_err) => {
            return Err(Box::new(value_refusal_member_error(
                identifier,
                plan_params,
                5_u32,
                DeliveryProofUnconsumedInputs {
                    witness: Some(commit_err.into_unconsumed()),
                    credential: None,
                    wrap_coins: Some(wrap_coins),
                    single_use_wrapper: None,
                },
            )));
        }
    };
    let wrap_coins_commit_receipt = match wrap_coins.commit(SingleUseCommitParams {
        mode: SingleUseCommitMode::OutputEmission,
    }) {
        Ok(receipt) => receipt,
        Err(commit_err) => {
            return Err(Box::new(value_refusal_member_error(
                identifier,
                plan_params,
                6_u32,
                DeliveryProofUnconsumedInputs {
                    witness: None,
                    credential: None,
                    wrap_coins: Some(commit_err.into_unconsumed()),
                    single_use_wrapper: None,
                },
            )));
        }
    };
    Ok(CommittedProveReceipts {
        witness_commit_receipt,
        wrap_coins_commit_receipt,
    })
}
