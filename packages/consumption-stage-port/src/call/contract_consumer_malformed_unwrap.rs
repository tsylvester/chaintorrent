//! Synchronous seeded `proptest` unwrap-slot malformed-encoding probe generator for [`super::contract_consumer_malformed`].

use protocol_products::capsule_and_key_forms::{
    arb_malformed_sidecar_entry_product, arb_malformed_single_use_encapsulated_key_product,
    arb_malformed_single_use_piece_group_key_product,
};
use protocol_products::compatibility_suite::{
    arb_malformed_compatibility_statement_product, arb_malformed_deployment_hash_card_product,
    arb_malformed_release_compatibility_set_product,
};
use protocol_products::credential_forms::arb_malformed_parameter_set_product;
use protocol_products::envelope_and_pop_forms::{
    arb_malformed_envelope_product, arb_malformed_envelope_secret_key_product,
};
use protocol_products::merkle_commitment::{
    arb_malformed_merkle_outboard_product, arb_malformed_merkle_root_product,
    arb_malformed_merkle_verification_secret_product, arb_malformed_merkle_verified_slice_product,
};
use protocol_products::piece_geometry::{
    MalformedGroupIndexStrategyParams, MalformedPieceGeometryStrategyParams,
    arb_malformed_group_index_product, arb_malformed_piece_geometry_product,
};
use protocol_products::swarm_locators::arb_malformed_swarm_locator_product_for_form;

use crate::declaration::{
    ConsumptionDecryptSingleUseInputs, ConsumptionInputSlot, ConsumptionStageInput,
    ConsumptionStagePayload, UnwrapAndDecryptGroupInput,
};

use super::contract_consumer_malformed::{
    OwnedMalformedProbe, build_unwrap_input_from_baseline, next_pair_sample, next_sample,
    seeded_test_runner,
};
use super::contract_forms::{make_seeded_single_use_pair, mix_u64};
use super::interface_contract::ConsumptionStageConsumerBaselineUnwrap;

fn push_unwrap_probe(
    probes: &mut Vec<OwnedMalformedProbe>,
    base: &ConsumptionStageConsumerBaselineUnwrap,
    slot: ConsumptionInputSlot,
    sample_index: u16,
    pair_seed: u64,
    mutate: impl FnOnce(&mut UnwrapAndDecryptGroupInput),
) {
    let pair = make_seeded_single_use_pair(base, &base.plan_params, pair_seed);
    let mut unwrap_in = build_unwrap_input_from_baseline(base, pair.probe);
    mutate(&mut unwrap_in);
    probes.push(OwnedMalformedProbe {
        plan_params: base.plan_params.clone(),
        payload: ConsumptionStagePayload {
            execution_context: base.execution_context,
            input: ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(Box::new(unwrap_in)),
        },
        slot,
        sample_index,
        control_single_use: pair.control,
        secret_canaries: pair.secret_canaries,
    });
}

pub(super) fn generate_unwrap_probes_for_sample(
    base: &ConsumptionStageConsumerBaselineUnwrap,
    seed: u64,
    sample_index: u16,
) -> Vec<OwnedMalformedProbe> {
    let sample_seed = mix_u64(seed ^ 0x4D41_4C46_u64 ^ u64::from(sample_index));
    let mut runner = seeded_test_runner(sample_seed);
    let mut probes = Vec::with_capacity(18);
    let mut nonce = sample_seed;
    let mut next_seed = |tag: u64| {
        nonce = mix_u64(nonce ^ tag);
        nonce
    };

    let hc = next_sample(
        &mut runner,
        &arb_malformed_deployment_hash_card_product(base.hash_card.form_descriptor()),
    );
    push_unwrap_probe(
        &mut probes,
        base,
        ConsumptionInputSlot::HashCard,
        sample_index,
        next_seed(1),
        |u| u.hash_card = hc,
    );

    let st = next_sample(
        &mut runner,
        &arb_malformed_compatibility_statement_product(
            base.compatibility_statement.form_descriptor(),
        ),
    );
    push_unwrap_probe(
        &mut probes,
        base,
        ConsumptionInputSlot::CompatibilityStatement,
        sample_index,
        next_seed(2),
        |u| u.compatibility_statement = st,
    );

    let rs = next_sample(
        &mut runner,
        &arb_malformed_release_compatibility_set_product(
            base.release_compatibility_set.form_descriptor(),
        ),
    );
    push_unwrap_probe(
        &mut probes,
        base,
        ConsumptionInputSlot::ReleaseCompatibilitySet,
        sample_index,
        next_seed(3),
        |u| u.release_compatibility_set = rs,
    );

    let gm = next_sample(
        &mut runner,
        &arb_malformed_piece_geometry_product(MalformedPieceGeometryStrategyParams {
            form: base.piece_geometry.form(),
        }),
    );
    push_unwrap_probe(
        &mut probes,
        base,
        ConsumptionInputSlot::PieceGeometry,
        sample_index,
        next_seed(4),
        |u| u.piece_geometry = gm,
    );

    let gi = next_sample(
        &mut runner,
        &arb_malformed_group_index_product(MalformedGroupIndexStrategyParams {
            form: base.group_index.form(),
        }),
    );
    push_unwrap_probe(
        &mut probes,
        base,
        ConsumptionInputSlot::GroupIndex,
        sample_index,
        next_seed(5),
        |u| u.group_index = gi,
    );

    let cs = next_sample(
        &mut runner,
        &arb_malformed_merkle_verified_slice_product(base.ciphertext_slice.form()),
    );
    push_unwrap_probe(
        &mut probes,
        base,
        ConsumptionInputSlot::CiphertextSlice,
        sample_index,
        next_seed(6),
        |u| u.ciphertext_slice = cs,
    );

    let ss = next_sample(
        &mut runner,
        &arb_malformed_merkle_verified_slice_product(base.sidecar_slice.form()),
    );
    push_unwrap_probe(
        &mut probes,
        base,
        ConsumptionInputSlot::SidecarSlice,
        sample_index,
        next_seed(7),
        |u| u.sidecar_slice = ss,
    );

    let rt = next_sample(
        &mut runner,
        &arb_malformed_merkle_root_product(base.plaintext_root.form()),
    );
    push_unwrap_probe(
        &mut probes,
        base,
        ConsumptionInputSlot::MerkleRoot,
        sample_index,
        next_seed(8),
        |u| u.plaintext_root = rt,
    );

    if let Some(ob_prod) = &base.plaintext_outboard {
        let ob = next_sample(
            &mut runner,
            &arb_malformed_merkle_outboard_product(ob_prod.form()),
        );
        push_unwrap_probe(
            &mut probes,
            base,
            ConsumptionInputSlot::PlaintextOutboard,
            sample_index,
            next_seed(9),
            |u| u.plaintext_outboard = Some(ob),
        );
    }
    if let Some(vs_prod) = &base.verification_secret {
        let vs = next_sample(
            &mut runner,
            &arb_malformed_merkle_verification_secret_product(vs_prod.form()),
        );
        push_unwrap_probe(
            &mut probes,
            base,
            ConsumptionInputSlot::VerificationSecret,
            sample_index,
            next_seed(10),
            |u| u.verification_secret = Some(vs),
        );
    }

    let cl = next_sample(
        &mut runner,
        &arb_malformed_swarm_locator_product_for_form(base.ciphertext_locator.form()),
    );
    push_unwrap_probe(
        &mut probes,
        base,
        ConsumptionInputSlot::SwarmLocator,
        sample_index,
        next_seed(11),
        |u| u.ciphertext_locator = cl,
    );

    let sl = next_sample(
        &mut runner,
        &arb_malformed_swarm_locator_product_for_form(base.sidecar_locator.form()),
    );
    push_unwrap_probe(
        &mut probes,
        base,
        ConsumptionInputSlot::SwarmLocator,
        sample_index,
        next_seed(12),
        |u| u.sidecar_locator = sl,
    );

    let ps = next_sample(
        &mut runner,
        &arb_malformed_parameter_set_product(base.parameter_set.form_descriptor()),
    );
    push_unwrap_probe(
        &mut probes,
        base,
        ConsumptionInputSlot::ParameterSet,
        sample_index,
        next_seed(13),
        |u| u.parameter_set = ps,
    );

    let en = next_sample(
        &mut runner,
        &arb_malformed_envelope_product(base.envelope.form_descriptor()),
    );
    push_unwrap_probe(
        &mut probes,
        base,
        ConsumptionInputSlot::Envelope,
        sample_index,
        next_seed(14),
        |u| u.envelope = en,
    );

    let ek = next_sample(
        &mut runner,
        &arb_malformed_envelope_secret_key_product(base.envelope_secret_key.form_descriptor()),
    );
    push_unwrap_probe(
        &mut probes,
        base,
        ConsumptionInputSlot::EnvelopeSecretKey,
        sample_index,
        next_seed(15),
        |u| u.envelope_secret_key = ek,
    );

    let se = next_sample(
        &mut runner,
        &arb_malformed_sidecar_entry_product(base.sidecar_entry.form_descriptor()),
    );
    push_unwrap_probe(
        &mut probes,
        base,
        ConsumptionInputSlot::SidecarEntry,
        sample_index,
        next_seed(16),
        |u| u.sidecar_entry = se,
    );

    let s_su_enc = arb_malformed_single_use_encapsulated_key_product(
        base.plan_params.decrypt_form().encapsulated_key_form(),
    );
    let (enc_ctrl, enc_probe) = next_pair_sample(&mut runner, &s_su_enc);
    probes.push(OwnedMalformedProbe {
        plan_params: base.plan_params.clone(),
        payload: ConsumptionStagePayload {
            execution_context: base.execution_context,
            input: ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(Box::new(
                build_unwrap_input_from_baseline(
                    base,
                    vec![ConsumptionDecryptSingleUseInputs::EncapsulatedKey(
                        enc_probe,
                    )],
                ),
            )),
        },
        slot: ConsumptionInputSlot::SingleUseDecryptInput,
        sample_index,
        control_single_use: vec![ConsumptionDecryptSingleUseInputs::EncapsulatedKey(enc_ctrl)],
        secret_canaries: Vec::new(),
    });

    let s_su_pgk = arb_malformed_single_use_piece_group_key_product(
        base.plan_params.decrypt_form().piece_group_key_form(),
    );
    let (pgk_ctrl, pgk_probe) = next_pair_sample(&mut runner, &s_su_pgk);
    probes.push(OwnedMalformedProbe {
        plan_params: base.plan_params.clone(),
        payload: ConsumptionStagePayload {
            execution_context: base.execution_context,
            input: ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(Box::new(
                build_unwrap_input_from_baseline(
                    base,
                    vec![ConsumptionDecryptSingleUseInputs::PieceGroupKey(pgk_probe)],
                ),
            )),
        },
        slot: ConsumptionInputSlot::SingleUseDecryptInput,
        sample_index,
        control_single_use: vec![ConsumptionDecryptSingleUseInputs::PieceGroupKey(pgk_ctrl)],
        secret_canaries: Vec::new(),
    });

    probes
}
