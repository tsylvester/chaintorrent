//! Voluntary credential replacement (`CD-06`) delivery checks for [`super::admit_claim_stage_composition`].

use std::collections::BTreeMap;

use protocol_products::credential_forms::ReissueWitnessFormDescriptor;
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::IntervalIndexFormDescriptor;
use protocol_products::envelope_and_pop_forms::WrapCoinsFormDescriptor;

use crate::declaration::{
    ClaimStageInputFormDescriptor, ClaimStageInputSlot, ClaimStageOperation,
    ClaimStageOutputFormDescriptor, ClaimStageOutputSlot,
};

use super::claim_escrow_checks::validate_claimant_parameter_set;
use super::interface::{ClaimStageAcceptancePlanParams, ClaimStageInputForms};
use super::interface_error::ClaimStageCompositionRefusal;
use super::plan_checks::ValidatedSharedContext;

pub(super) fn validate_replace_credential(
    plan_params: &ClaimStageAcceptancePlanParams,
    shared: ValidatedSharedContext,
    input_forms: &ClaimStageInputForms,
) -> Result<
    BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor>,
    ClaimStageCompositionRefusal,
> {
    let (parameter_set_form, _) =
        validate_claimant_parameter_set(plan_params, shared.chain_forms, input_forms)?;
    let expected_credential_form = parameter_set_form.credential_form();

    let replace_desc = input_forms
        .slots
        .get(&ClaimStageInputSlot::ReplacementDelivery)
        .ok_or(ClaimStageCompositionRefusal::MissingRequiredInputSlot {
            operation: ClaimStageOperation::ReplaceCredential,
            slot: ClaimStageInputSlot::ReplacementDelivery,
        })?;
    let ClaimStageInputFormDescriptor::ReplacementDelivery {
        statement_form,
        proof_form,
        envelope_form,
        wrap_coins_form,
        witness_form,
        credential_form,
        entitlement_form,
        interval_form,
        purpose,
    } = *replace_desc
    else {
        return Err(ClaimStageCompositionRefusal::InputSlotKeyMismatch {
            map_slot: ClaimStageInputSlot::ReplacementDelivery,
            descriptor_slot: replace_desc.input_slot(),
        });
    };

    if purpose != DeliveryPurpose::Replacement {
        return Err(
            ClaimStageCompositionRefusal::InvalidReplacementDeliveryPurpose {
                actual_purpose: purpose,
            },
        );
    }

    if interval_form != IntervalIndexFormDescriptor::PostGenesisPositive {
        return Err(
            ClaimStageCompositionRefusal::InvalidReplacementIntervalForm {
                actual_form: interval_form,
            },
        );
    }

    let expected_entitlement_form = shared.chain_forms.entitlement_form();
    if entitlement_form != expected_entitlement_form {
        return Err(
            ClaimStageCompositionRefusal::ReplacementEntitlementFormMismatch {
                chain_forms: shared.chain_forms,
                expected_entitlement_form,
                actual_entitlement_form: entitlement_form,
            },
        );
    }

    if credential_form.credential_form() != expected_credential_form {
        return Err(
            ClaimStageCompositionRefusal::ReplacementCredentialFormMismatch {
                expected_credential_form,
                actual_credential_form: credential_form.credential_form(),
            },
        );
    }

    if statement_form.credential_form() != expected_credential_form
        || !statement_form.admits_purpose(DeliveryPurpose::Replacement)
    {
        return Err(
            ClaimStageCompositionRefusal::ReplacementStatementFormMismatch {
                expected_credential_form,
                actual_statement_form: statement_form,
            },
        );
    }

    let expected_proof_form = statement_form.expected_proof_form();
    if proof_form != expected_proof_form {
        return Err(ClaimStageCompositionRefusal::ReplacementProofFormMismatch {
            statement_form,
            expected_proof_form,
            actual_proof_form: proof_form,
        });
    }

    let expected_envelope_form = statement_form.envelope_form();
    if envelope_form != expected_envelope_form {
        return Err(
            ClaimStageCompositionRefusal::ReplacementEnvelopeFormMismatch {
                statement_form,
                expected_envelope_form,
                actual_envelope_form: envelope_form,
            },
        );
    }

    let expected_wrap_coins_form = WrapCoinsFormDescriptor::from_envelope_form(envelope_form);
    if wrap_coins_form != expected_wrap_coins_form {
        return Err(
            ClaimStageCompositionRefusal::ReplacementWrapCoinsFormMismatch {
                envelope_form,
                expected_wrap_coins_form,
                actual_wrap_coins_form: wrap_coins_form,
            },
        );
    }

    let expected_witness_form = ReissueWitnessFormDescriptor::resolve(
        expected_credential_form,
        DeliveryPurpose::Replacement.witness_origin(),
    );
    if witness_form != expected_witness_form {
        return Err(
            ClaimStageCompositionRefusal::ReplacementWitnessFormMismatch {
                expected_witness_form,
                actual_witness_form: witness_form,
            },
        );
    }

    Ok(BTreeMap::from([(
        ClaimStageOutputSlot::MigratedCredential,
        ClaimStageOutputFormDescriptor::MigratedCredential {
            statement_form,
            proof_form,
            envelope_form,
            entitlement_form,
            interval_form,
            purpose: DeliveryPurpose::Replacement,
        },
    )]))
}
