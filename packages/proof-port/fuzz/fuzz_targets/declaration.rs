//! Coverage-guided `libfuzzer-sys` fuzz target for `proof_port::declaration` untrusted boundary intakes (`CD-01`, `CD-02`, `CR-09`, `S32`, `X31`).

#![no_main]

use std::collections::BTreeSet;

use libfuzzer_sys::fuzz_target;
use proof_port::declaration::{
    DeliveryProofChainingMode, DeliveryProofCollaboratorRole, DeliveryProofCrashRepetitionPolicy,
    DeliveryProofCrossSlotRelation, DeliveryProofDeclarationDomain, DeliveryProofFinalityPosture,
    DeliveryProofIdentifier, DeliveryProofInheritedProperty, DeliveryProofInputSlot,
    DeliveryProofMemberDeclaration, DeliveryProofMemberDeclarationParamsOverrides,
    DeliveryProofOperationKind, DeliveryProofSoundnessMode, DeliveryProofStagePlanParams,
    Lnp22QromSoundnessProfile, Lnp22QromSoundnessProfileParams, arb_delivery_proof_identifier,
    arb_delivery_proof_stage_plan_params_for_member,
    build_delivery_proof_member_declaration_params,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x9F_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn select_from_slice<T: Copy>(all: &[T], selector: u8, fallback: T) -> T {
    let idx = usize::from(selector).checked_rem(all.len()).unwrap_or(0);
    all.get(idx).copied().unwrap_or(fallback)
}

macro_rules! check_closed_wire_codes {
    ($b:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_wire_code($b) {
                assert_eq!(v.wire_code(), $b);
                assert_eq!($ty::try_from($b), Ok(v));
            }
        )*
    };
}

macro_rules! check_closed_names {
    ($t:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_name($t) {
                assert_eq!(v.name(), $t);
                assert_eq!($ty::try_from($t), Ok(v));
            }
        )*
    };
}

fn exercise_boundary_identifiers(data: &[u8]) {
    for &b in data.iter().take(16) {
        check_closed_wire_codes!(
            b,
            [
                DeliveryProofDeclarationDomain,
                DeliveryProofIdentifier,
                DeliveryProofOperationKind,
                DeliveryProofChainingMode,
                DeliveryProofSoundnessMode,
                DeliveryProofFinalityPosture,
                DeliveryProofCrashRepetitionPolicy,
                DeliveryProofInputSlot,
                DeliveryProofCrossSlotRelation,
                DeliveryProofInheritedProperty,
                DeliveryProofCollaboratorRole,
            ]
        );
    }

    if let Ok(t) = std::str::from_utf8(data) {
        check_closed_names!(
            t,
            [
                DeliveryProofDeclarationDomain,
                DeliveryProofIdentifier,
                DeliveryProofOperationKind,
                DeliveryProofChainingMode,
                DeliveryProofSoundnessMode,
                DeliveryProofFinalityPosture,
                DeliveryProofCrashRepetitionPolicy,
                DeliveryProofInputSlot,
                DeliveryProofCrossSlotRelation,
                DeliveryProofInheritedProperty,
                DeliveryProofCollaboratorRole,
            ]
        );
    }
}

fn exercise_soundness_and_declarations(data: &[u8]) {
    let b0 = data.first().copied().unwrap_or(1);
    let b1 = data.get(1).copied().unwrap_or(1);
    let b2 = data.get(2).copied().unwrap_or(4);
    let b3 = data.get(3).copied().unwrap_or(2);
    let b4 = data.get(4).copied().unwrap_or(0);
    let b5 = data.get(5).copied().unwrap_or(0);
    let digest_bits = u16::from_be_bytes([b3, b4]);

    let soundness_params = Lnp22QromSoundnessProfileParams {
        norm_relaxation_c_bar: b0,
        norm_slack_alpha: b1,
        fiat_shamir_rounds: b2,
        challenge_digest_bits: digest_bits,
        outer_parallel_repetitions: b5,
    };
    if let Ok(profile) = Lnp22QromSoundnessProfile::try_new(soundness_params) {
        assert_eq!(profile.norm_relaxation_c_bar(), 1);
        assert_eq!(profile.norm_slack_alpha(), 1);
        assert_eq!(profile.fiat_shamir_rounds(), 4);
        assert_eq!(profile.challenge_digest_bits(), 512);
        assert_eq!(profile.outer_parallel_repetitions(), 0);
    }

    let member = select_from_slice(
        &DeliveryProofIdentifier::ALL,
        b0,
        DeliveryProofIdentifier::Lnp22VeCat5,
    );
    let capability = select_from_slice(
        &AlgebraicCapabilityChoice::ALL,
        b1,
        member.capability_choice(),
    );
    let algebra = select_from_slice(
        &EnvelopeAlgebraIdentifier::ALL,
        b2,
        member.envelope_algebra(),
    );
    let mutated_params = build_delivery_proof_member_declaration_params(
        DeliveryProofMemberDeclarationParamsOverrides {
            identifier: Some(member),
            capability_choice: Some(capability),
            envelope_algebra: Some(algebra),
            admitted_verifier_forms: if b5 == 0xFF {
                Some(BTreeSet::new())
            } else {
                None
            },
            ..Default::default()
        },
    );
    let _ = DeliveryProofMemberDeclaration::try_new(mutated_params);

    if let Ok(canonical_params) = member.declaration_params()
        && let Ok(canonical_decl) = DeliveryProofMemberDeclaration::try_new(canonical_params)
    {
        let arbitrary_plan = DeliveryProofStagePlanParams {
            operation: select_from_slice(
                &DeliveryProofOperationKind::ALL,
                b1,
                DeliveryProofOperationKind::ProveMint,
            ),
            purpose: select_from_slice(&DeliveryPurpose::ALL, b2, DeliveryPurpose::Mint),
            verifier_form: select_from_slice(
                &VerifierForm::ALL,
                b3,
                VerifierForm::Lnp22VeCat5RegimeB,
            ),
            credential_form: select_from_slice(
                &CredentialForm::ALL,
                b4,
                CredentialForm::C12MpCat5Asset,
            ),
            chain_forms: select_from_slice(
                &SuiteChainFormsIdentifier::ALL,
                b5,
                SuiteChainFormsIdentifier::Evm,
            ),
        };
        if let Ok(profile) = canonical_decl.resolve_slot_profile(arbitrary_plan) {
            assert_eq!(profile.member_identifier, member);
            assert_eq!(profile.plan_params, arbitrary_plan);
        }
    }
}

fn exercise_seeded_stage_plans(seed: &[u8; 32]) {
    let config = Config {
        cases: 1,
        failure_persistence: None,
        ..Config::default()
    };
    let mut runner =
        TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, seed));
    if let Ok(member_tree) = arb_delivery_proof_identifier().new_tree(&mut runner) {
        let member = member_tree.current();
        if let Ok(plan_tree) =
            arb_delivery_proof_stage_plan_params_for_member(member).new_tree(&mut runner)
        {
            let plan = plan_tree.current();
            if let Ok(params) = member.declaration_params()
                && let Ok(decl) = DeliveryProofMemberDeclaration::try_new(params)
            {
                let resolved = decl.resolve_slot_profile(plan);
                assert!(resolved.is_ok());
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let seed = derive_seed_32(data);
    exercise_boundary_identifiers(data);
    exercise_soundness_and_declarations(data);
    exercise_seeded_stage_plans(&seed);
});
