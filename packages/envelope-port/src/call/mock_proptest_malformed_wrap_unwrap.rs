//! `Wrap` and `Unwrap` per-slot malformed-encoding `proptest` strategy builders for [`super::mock_proptest_malformed`].

use proptest::prelude::Strategy;
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, arb_malformed_credential_product,
};
use protocol_products::deployment_identity::{
    ParameterSetDigestFormDescriptor, arb_malformed_parameter_set_digest,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, WrapCoinsFormDescriptor, arb_malformed_envelope_product,
    arb_malformed_envelope_public_key_product, arb_malformed_envelope_secret_key_product,
    arb_malformed_wrap_coins_product,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, arb_malformed_pq_key_commitment,
};

use crate::declaration::{
    EnvelopeInputSlot, EnvelopeMemberDeclaration, EnvelopeStagePlanParams, PairwiseHpkeKemId,
};
use crate::port::{EnvelopeUnwrapInput, EnvelopeWrapInput};

use super::interface::{EnvelopeCallInput, EnvelopeMalformedCallCaseStrategy};
use super::mock_proptest_accepted::{
    build_valid_call_input_for_plan, pairwise_envelope_form_for_kem,
};
use super::mock_proptest_malformed::build_malformed_case;

pub(super) fn add_recipient_wrap_malformed_slots(
    slots: &mut Vec<EnvelopeMalformedCallCaseStrategy>,
    declaration: &EnvelopeMemberDeclaration,
    plan_params: EnvelopeStagePlanParams,
    credential_form: CredentialForm,
) {
    let env_form = EnvelopeProductFormDescriptor::from_credential_form(credential_form);
    let coins_form = WrapCoinsFormDescriptor::from_envelope_form(env_form);
    let pk_form = EnvelopePublicKeyFormDescriptor::from_algebra(env_form.envelope_algebra());
    let cred_form = CredentialProductFormDescriptor::from_credential_form(credential_form);

    let d1 = declaration.clone();
    slots.push(
        arb_malformed_envelope_public_key_product(pk_form)
            .prop_map(move |bad_pk| {
                let mut input = build_valid_call_input_for_plan(&d1, plan_params);
                if let EnvelopeCallInput::Wrap(boxed) = &mut input
                    && let EnvelopeWrapInput::RecipientDelivery(rec) = &mut **boxed
                {
                    rec.recipient_public_key = bad_pk;
                }
                build_malformed_case(plan_params, EnvelopeInputSlot::RecipientPublicKey, input)
            })
            .boxed(),
    );
    let d2 = declaration.clone();
    slots.push(
        arb_malformed_parameter_set_digest(ParameterSetDigestFormDescriptor::CanonicalBytes64)
            .prop_map(move |bad_digest| {
                let mut input = build_valid_call_input_for_plan(&d2, plan_params);
                if let EnvelopeCallInput::Wrap(boxed) = &mut input
                    && let EnvelopeWrapInput::RecipientDelivery(rec) = &mut **boxed
                {
                    rec.parameter_set_digest = bad_digest;
                }
                build_malformed_case(plan_params, EnvelopeInputSlot::ParameterSetDigest, input)
            })
            .boxed(),
    );
    let d3 = declaration.clone();
    slots.push(
        arb_malformed_credential_product(cred_form)
            .prop_map(move |bad_cred| {
                let mut input = build_valid_call_input_for_plan(&d3, plan_params);
                if let EnvelopeCallInput::Wrap(boxed) = &mut input
                    && let EnvelopeWrapInput::RecipientDelivery(rec) = &mut **boxed
                {
                    rec.credential_payload = bad_cred;
                }
                build_malformed_case(plan_params, EnvelopeInputSlot::CredentialPayload, input)
            })
            .boxed(),
    );
    let d4 = declaration.clone();
    slots.push(
        arb_malformed_wrap_coins_product(coins_form)
            .prop_map(move |bad_coins| {
                let mut input = build_valid_call_input_for_plan(&d4, plan_params);
                if let EnvelopeCallInput::Wrap(boxed) = &mut input
                    && let EnvelopeWrapInput::RecipientDelivery(rec) = &mut **boxed
                {
                    rec.wrap_coins = bad_coins;
                }
                build_malformed_case(plan_params, EnvelopeInputSlot::WrapCoins, input)
            })
            .boxed(),
    );
}

pub(super) fn add_pairwise_wrap_malformed_slots(
    slots: &mut Vec<EnvelopeMalformedCallCaseStrategy>,
    declaration: &EnvelopeMemberDeclaration,
    plan_params: EnvelopeStagePlanParams,
    hpke_kem_id: PairwiseHpkeKemId,
) {
    let env_form = pairwise_envelope_form_for_kem(hpke_kem_id);
    let coins_form = WrapCoinsFormDescriptor::from_envelope_form(env_form);
    let pk_form = EnvelopePublicKeyFormDescriptor::from_algebra(hpke_kem_id.envelope_algebra());

    let d1 = declaration.clone();
    slots.push(
        arb_malformed_envelope_public_key_product(pk_form)
            .prop_map(move |bad_pk| {
                let mut input = build_valid_call_input_for_plan(&d1, plan_params);
                if let EnvelopeCallInput::Wrap(boxed) = &mut input
                    && let EnvelopeWrapInput::PairwiseDevicePairing(pw) = &mut **boxed
                {
                    pw.recipient_public_key = bad_pk;
                }
                build_malformed_case(plan_params, EnvelopeInputSlot::RecipientPublicKey, input)
            })
            .boxed(),
    );
    let d2 = declaration.clone();
    slots.push(
        arb_malformed_pq_key_commitment(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor)
            .prop_map(move |bad_root| {
                let mut input = build_valid_call_input_for_plan(&d2, plan_params);
                if let EnvelopeCallInput::Wrap(boxed) = &mut input
                    && let EnvelopeWrapInput::PairwiseDevicePairing(pw) = &mut **boxed
                {
                    pw.root_pq_anchor = bad_root;
                }
                build_malformed_case(plan_params, EnvelopeInputSlot::RootPqAnchor, input)
            })
            .boxed(),
    );
    let d3 = declaration.clone();
    slots.push(
        arb_malformed_pq_key_commitment(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor)
            .prop_map(move |bad_reader| {
                let mut input = build_valid_call_input_for_plan(&d3, plan_params);
                if let EnvelopeCallInput::Wrap(boxed) = &mut input
                    && let EnvelopeWrapInput::PairwiseDevicePairing(pw) = &mut **boxed
                {
                    pw.reader_pq_anchor = bad_reader;
                }
                build_malformed_case(plan_params, EnvelopeInputSlot::ReaderPqAnchor, input)
            })
            .boxed(),
    );
    let d4 = declaration.clone();
    slots.push(
        arb_malformed_wrap_coins_product(coins_form)
            .prop_map(move |bad_coins| {
                let mut input = build_valid_call_input_for_plan(&d4, plan_params);
                if let EnvelopeCallInput::Wrap(boxed) = &mut input
                    && let EnvelopeWrapInput::PairwiseDevicePairing(pw) = &mut **boxed
                {
                    pw.wrap_coins = bad_coins;
                }
                build_malformed_case(plan_params, EnvelopeInputSlot::WrapCoins, input)
            })
            .boxed(),
    );
}

pub(super) fn add_recipient_unwrap_malformed_slots(
    slots: &mut Vec<EnvelopeMalformedCallCaseStrategy>,
    declaration: &EnvelopeMemberDeclaration,
    plan_params: EnvelopeStagePlanParams,
    credential_form: CredentialForm,
) {
    let env_form = EnvelopeProductFormDescriptor::from_credential_form(credential_form);
    let algebra = env_form.envelope_algebra();
    let sk_form = EnvelopeSecretKeyFormDescriptor::from_algebra(algebra);
    let pk_form = EnvelopePublicKeyFormDescriptor::from_algebra(algebra);

    let d1 = declaration.clone();
    slots.push(
        arb_malformed_envelope_secret_key_product(sk_form)
            .prop_map(move |bad_sk| {
                let mut input = build_valid_call_input_for_plan(&d1, plan_params);
                if let EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::RecipientDelivery(rec)) =
                    &mut input
                {
                    rec.recipient_secret_key = bad_sk;
                }
                build_malformed_case(plan_params, EnvelopeInputSlot::RecipientSecretKey, input)
            })
            .boxed(),
    );
    let d2 = declaration.clone();
    slots.push(
        arb_malformed_envelope_public_key_product(pk_form)
            .prop_map(move |bad_pk| {
                let mut input = build_valid_call_input_for_plan(&d2, plan_params);
                if let EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::RecipientDelivery(rec)) =
                    &mut input
                {
                    rec.recipient_public_key = bad_pk;
                }
                build_malformed_case(plan_params, EnvelopeInputSlot::RecipientPublicKey, input)
            })
            .boxed(),
    );
    let d3 = declaration.clone();
    slots.push(
        arb_malformed_parameter_set_digest(ParameterSetDigestFormDescriptor::CanonicalBytes64)
            .prop_map(move |bad_digest| {
                let mut input = build_valid_call_input_for_plan(&d3, plan_params);
                if let EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::RecipientDelivery(rec)) =
                    &mut input
                {
                    rec.parameter_set_digest = bad_digest;
                }
                build_malformed_case(plan_params, EnvelopeInputSlot::ParameterSetDigest, input)
            })
            .boxed(),
    );
    let d4 = declaration.clone();
    slots.push(
        arb_malformed_envelope_product(env_form)
            .prop_map(move |bad_env| {
                let mut input = build_valid_call_input_for_plan(&d4, plan_params);
                if let EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::RecipientDelivery(rec)) =
                    &mut input
                {
                    rec.wrapped_envelope = bad_env;
                }
                build_malformed_case(plan_params, EnvelopeInputSlot::WrappedEnvelope, input)
            })
            .boxed(),
    );
}

pub(super) fn add_pairwise_unwrap_malformed_slots(
    slots: &mut Vec<EnvelopeMalformedCallCaseStrategy>,
    declaration: &EnvelopeMemberDeclaration,
    plan_params: EnvelopeStagePlanParams,
    hpke_kem_id: PairwiseHpkeKemId,
) {
    let env_form = pairwise_envelope_form_for_kem(hpke_kem_id);
    let algebra = hpke_kem_id.envelope_algebra();
    let sk_form = EnvelopeSecretKeyFormDescriptor::from_algebra(algebra);
    let pk_form = EnvelopePublicKeyFormDescriptor::from_algebra(algebra);

    let d1 = declaration.clone();
    slots.push(
        arb_malformed_envelope_secret_key_product(sk_form)
            .prop_map(move |bad_sk| {
                let mut input = build_valid_call_input_for_plan(&d1, plan_params);
                if let EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::PairwiseDevicePairing(pw)) =
                    &mut input
                {
                    pw.recipient_secret_key = bad_sk;
                }
                build_malformed_case(plan_params, EnvelopeInputSlot::RecipientSecretKey, input)
            })
            .boxed(),
    );
    let d2 = declaration.clone();
    slots.push(
        arb_malformed_envelope_public_key_product(pk_form)
            .prop_map(move |bad_pk| {
                let mut input = build_valid_call_input_for_plan(&d2, plan_params);
                if let EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::PairwiseDevicePairing(pw)) =
                    &mut input
                {
                    pw.recipient_public_key = bad_pk;
                }
                build_malformed_case(plan_params, EnvelopeInputSlot::RecipientPublicKey, input)
            })
            .boxed(),
    );
    let d3 = declaration.clone();
    slots.push(
        arb_malformed_pq_key_commitment(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor)
            .prop_map(move |bad_root| {
                let mut input = build_valid_call_input_for_plan(&d3, plan_params);
                if let EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::PairwiseDevicePairing(pw)) =
                    &mut input
                {
                    pw.root_pq_anchor = bad_root;
                }
                build_malformed_case(plan_params, EnvelopeInputSlot::RootPqAnchor, input)
            })
            .boxed(),
    );
    let d4 = declaration.clone();
    slots.push(
        arb_malformed_pq_key_commitment(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor)
            .prop_map(move |bad_reader| {
                let mut input = build_valid_call_input_for_plan(&d4, plan_params);
                if let EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::PairwiseDevicePairing(pw)) =
                    &mut input
                {
                    pw.reader_pq_anchor = bad_reader;
                }
                build_malformed_case(plan_params, EnvelopeInputSlot::ReaderPqAnchor, input)
            })
            .boxed(),
    );
    let d5 = declaration.clone();
    slots.push(
        arb_malformed_envelope_product(env_form)
            .prop_map(move |bad_env| {
                let mut input = build_valid_call_input_for_plan(&d5, plan_params);
                if let EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::PairwiseDevicePairing(pw)) =
                    &mut input
                {
                    pw.wrapped_envelope = bad_env;
                }
                build_malformed_case(plan_params, EnvelopeInputSlot::WrappedEnvelope, input)
            })
            .boxed(),
    );
}
