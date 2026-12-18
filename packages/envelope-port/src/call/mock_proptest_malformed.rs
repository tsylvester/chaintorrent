//! Shrinking malformed-encoding `proptest` generator (`arb_malformed_envelope_call_case`) substituting upstream `arb_malformed_*` products into one [`EnvelopeInputSlot`] at a time under accepted outer descriptors.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use proptest::prelude::Strategy;
use proptest::strategy::Union;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, arb_malformed_compatibility_suite_id,
    arb_malformed_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
    arb_malformed_envelope_public_key_product, arb_malformed_pop_statement_product,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, arb_malformed_handshake_key_commitment,
    arb_malformed_pq_key_commitment,
};

use crate::declaration::{
    EnvelopeChannelRole, EnvelopeIdentifier, EnvelopeInputSlot, EnvelopeMemberDeclaration,
    EnvelopeStagePlanParams,
};
use crate::port::{EnvelopeGenerateKeysInput, EnvelopeVerifyPopInput};

use super::interface::{
    EnvelopeCallInput, EnvelopeMalformedCallCase, EnvelopeMalformedCallCaseStrategy,
};
use super::mock_proptest_accepted::build_valid_call_input_for_plan;
use super::mock_proptest_malformed_wrap_unwrap::{
    add_pairwise_unwrap_malformed_slots, add_pairwise_wrap_malformed_slots,
    add_recipient_unwrap_malformed_slots, add_recipient_wrap_malformed_slots,
};

pub(super) fn build_malformed_case(
    plan_params: EnvelopeStagePlanParams,
    target_slot: EnvelopeInputSlot,
    input: EnvelopeCallInput,
) -> EnvelopeMalformedCallCase {
    EnvelopeMalformedCallCase {
        plan_params,
        target_slot,
        idempotency_key: build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides::default(),
        ),
        input,
    }
}

/// Builds one shrinking malformed-encoding strategy per product [`EnvelopeInputSlot`] of `(declaration, plan_params)`.
pub(super) fn per_slot_malformed_strategies(
    declaration: &EnvelopeMemberDeclaration,
    plan_params: EnvelopeStagePlanParams,
) -> Vec<EnvelopeMalformedCallCaseStrategy> {
    let decl_for_recipient = if declaration.channel_role() == EnvelopeChannelRole::RecipientDelivery
    {
        declaration.clone()
    } else {
        EnvelopeMemberDeclaration::try_new(EnvelopeIdentifier::MlweCat5.declaration_params())
            .expect("canonical MlweCat5 declaration succeeds")
    };
    let mut slots: Vec<EnvelopeMalformedCallCaseStrategy> = Vec::new();

    match plan_params {
        EnvelopeStagePlanParams::RecipientGenerateKeys(plan) => {
            let d1 = decl_for_recipient.clone();
            slots.push(
                arb_malformed_compatibility_suite_id(
                    CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                )
                .prop_map(move |bad_suite| {
                    let mut input = build_valid_call_input_for_plan(&d1, plan_params);
                    if let EnvelopeCallInput::GenerateKeys(
                        EnvelopeGenerateKeysInput::RecipientDelivery(rec),
                    ) = &mut input
                    {
                        rec.compatibility_suite = bad_suite;
                    }
                    build_malformed_case(plan_params, EnvelopeInputSlot::CompatibilitySuite, input)
                })
                .boxed(),
            );
            let d2 = decl_for_recipient.clone();
            slots.push(
                arb_malformed_principal_id(plan.chain_forms.principal_form())
                    .prop_map(move |bad_principal| {
                        let mut input = build_valid_call_input_for_plan(&d2, plan_params);
                        if let EnvelopeCallInput::GenerateKeys(
                            EnvelopeGenerateKeysInput::RecipientDelivery(rec),
                        ) = &mut input
                        {
                            rec.recipient_principal = bad_principal;
                        }
                        build_malformed_case(
                            plan_params,
                            EnvelopeInputSlot::RecipientPrincipal,
                            input,
                        )
                    })
                    .boxed(),
            );
            let d3 = decl_for_recipient;
            slots.push(
                arb_malformed_handshake_key_commitment(plan.signer_commitment_form)
                    .prop_map(move |bad_signer| {
                        let mut input = build_valid_call_input_for_plan(&d3, plan_params);
                        if let EnvelopeCallInput::GenerateKeys(
                            EnvelopeGenerateKeysInput::RecipientDelivery(rec),
                        ) = &mut input
                        {
                            rec.signer_key_commitment = bad_signer;
                        }
                        build_malformed_case(
                            plan_params,
                            EnvelopeInputSlot::SignerKeyCommitment,
                            input,
                        )
                    })
                    .boxed(),
            );
        }
        EnvelopeStagePlanParams::PairwiseGenerateKeys(_plan) => {
            let d1 = declaration.clone();
            slots.push(
                arb_malformed_pq_key_commitment(
                    PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                )
                .prop_map(move |bad_anchor| {
                    let mut input = build_valid_call_input_for_plan(&d1, plan_params);
                    if let EnvelopeCallInput::GenerateKeys(
                        EnvelopeGenerateKeysInput::PairwiseDevicePairing(pw),
                    ) = &mut input
                    {
                        pw.reader_pq_anchor = bad_anchor;
                    }
                    build_malformed_case(plan_params, EnvelopeInputSlot::ReaderPqAnchor, input)
                })
                .boxed(),
            );
        }
        EnvelopeStagePlanParams::RecipientVerifyPop(plan) => {
            let pk_form = decl_for_recipient.public_key_form();
            let pop_form = decl_for_recipient.pop_statement_form();

            let d1 = decl_for_recipient.clone();
            slots.push(
                arb_malformed_envelope_public_key_product(pk_form)
                    .prop_map(move |bad_pk| {
                        let mut input = build_valid_call_input_for_plan(&d1, plan_params);
                        if let EnvelopeCallInput::VerifyPop(
                            EnvelopeVerifyPopInput::RecipientDelivery(rec),
                        ) = &mut input
                        {
                            rec.recipient_public_key = bad_pk;
                        }
                        build_malformed_case(
                            plan_params,
                            EnvelopeInputSlot::RecipientPublicKey,
                            input,
                        )
                    })
                    .boxed(),
            );
            let d2 = decl_for_recipient.clone();
            slots.push(
                arb_malformed_pop_statement_product(pop_form)
                    .prop_map(move |bad_pop| {
                        let mut input = build_valid_call_input_for_plan(&d2, plan_params);
                        if let EnvelopeCallInput::VerifyPop(
                            EnvelopeVerifyPopInput::RecipientDelivery(rec),
                        ) = &mut input
                        {
                            rec.pop_statement = bad_pop;
                        }
                        build_malformed_case(plan_params, EnvelopeInputSlot::PopStatement, input)
                    })
                    .boxed(),
            );
            let d3 = decl_for_recipient.clone();
            slots.push(
                arb_malformed_compatibility_suite_id(
                    CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                )
                .prop_map(move |bad_suite| {
                    let mut input = build_valid_call_input_for_plan(&d3, plan_params);
                    if let EnvelopeCallInput::VerifyPop(
                        EnvelopeVerifyPopInput::RecipientDelivery(rec),
                    ) = &mut input
                    {
                        rec.compatibility_suite = bad_suite;
                    }
                    build_malformed_case(plan_params, EnvelopeInputSlot::CompatibilitySuite, input)
                })
                .boxed(),
            );
            let d4 = decl_for_recipient.clone();
            slots.push(
                arb_malformed_principal_id(plan.chain_forms.principal_form())
                    .prop_map(move |bad_principal| {
                        let mut input = build_valid_call_input_for_plan(&d4, plan_params);
                        if let EnvelopeCallInput::VerifyPop(
                            EnvelopeVerifyPopInput::RecipientDelivery(rec),
                        ) = &mut input
                        {
                            rec.recipient_principal = bad_principal;
                        }
                        build_malformed_case(
                            plan_params,
                            EnvelopeInputSlot::RecipientPrincipal,
                            input,
                        )
                    })
                    .boxed(),
            );
            let d5 = decl_for_recipient;
            slots.push(
                arb_malformed_handshake_key_commitment(plan.signer_commitment_form)
                    .prop_map(move |bad_signer| {
                        let mut input = build_valid_call_input_for_plan(&d5, plan_params);
                        if let EnvelopeCallInput::VerifyPop(
                            EnvelopeVerifyPopInput::RecipientDelivery(rec),
                        ) = &mut input
                        {
                            rec.signer_key_commitment = bad_signer;
                        }
                        build_malformed_case(
                            plan_params,
                            EnvelopeInputSlot::SignerKeyCommitment,
                            input,
                        )
                    })
                    .boxed(),
            );
        }
        EnvelopeStagePlanParams::PairwiseVerifyPop(plan) => {
            let algebra = plan.hpke_kem_id.envelope_algebra();
            let d1 = declaration.clone();
            slots.push(
                arb_malformed_envelope_public_key_product(
                    EnvelopePublicKeyFormDescriptor::from_algebra(algebra),
                )
                .prop_map(move |bad_pk| {
                    let mut input = build_valid_call_input_for_plan(&d1, plan_params);
                    if let EnvelopeCallInput::VerifyPop(
                        EnvelopeVerifyPopInput::PairwiseDevicePairing(pw),
                    ) = &mut input
                    {
                        pw.recipient_public_key = bad_pk;
                    }
                    build_malformed_case(plan_params, EnvelopeInputSlot::RecipientPublicKey, input)
                })
                .boxed(),
            );
            let d2 = declaration.clone();
            slots.push(
                arb_malformed_pop_statement_product(PopStatementFormDescriptor::from_algebra(
                    algebra,
                ))
                .prop_map(move |bad_pop| {
                    let mut input = build_valid_call_input_for_plan(&d2, plan_params);
                    if let EnvelopeCallInput::VerifyPop(
                        EnvelopeVerifyPopInput::PairwiseDevicePairing(pw),
                    ) = &mut input
                    {
                        pw.pop_statement = bad_pop;
                    }
                    build_malformed_case(plan_params, EnvelopeInputSlot::PopStatement, input)
                })
                .boxed(),
            );
            let d3 = declaration.clone();
            slots.push(
                arb_malformed_pq_key_commitment(
                    PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                )
                .prop_map(move |bad_anchor| {
                    let mut input = build_valid_call_input_for_plan(&d3, plan_params);
                    if let EnvelopeCallInput::VerifyPop(
                        EnvelopeVerifyPopInput::PairwiseDevicePairing(pw),
                    ) = &mut input
                    {
                        pw.reader_pq_anchor = bad_anchor;
                    }
                    build_malformed_case(plan_params, EnvelopeInputSlot::ReaderPqAnchor, input)
                })
                .boxed(),
            );
        }
        EnvelopeStagePlanParams::RecipientWrap(plan) => add_recipient_wrap_malformed_slots(
            &mut slots,
            &decl_for_recipient,
            plan_params,
            plan.credential_form,
        ),
        EnvelopeStagePlanParams::PairwiseWrap(plan) => add_pairwise_wrap_malformed_slots(
            &mut slots,
            declaration,
            plan_params,
            plan.hpke_kem_id,
        ),
        EnvelopeStagePlanParams::RecipientUnwrap(plan) => add_recipient_unwrap_malformed_slots(
            &mut slots,
            &decl_for_recipient,
            plan_params,
            plan.credential_form,
        ),
        EnvelopeStagePlanParams::PairwiseUnwrap(plan) => add_pairwise_unwrap_malformed_slots(
            &mut slots,
            declaration,
            plan_params,
            plan.hpke_kem_id,
        ),
    }

    slots
}

/// Shrinking malformed-encoding `proptest` generator substituting upstream `arb_malformed_*` products into one [`EnvelopeInputSlot`] at a time under accepted outer descriptors.
pub fn arb_malformed_envelope_call_case(
    declaration: &EnvelopeMemberDeclaration,
    plan_params: EnvelopeStagePlanParams,
) -> EnvelopeMalformedCallCaseStrategy {
    Union::new(per_slot_malformed_strategies(declaration, plan_params)).boxed()
}
