//! Pairwise unaccepted-descriptor cases, exact out-of-bounds (`31`/`65` B seed and `15`/`262_129` B pairwise-secret) cases, and seeded [`arb_unaccepted_envelope_call_case`] assembly for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use proptest::prelude::Strategy;
use proptest::strategy::Union;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductConstructorParamsOverrides,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductConstructorParamsOverrides,
    PopStatementFormDescriptor, PopStatementProductConstructorParamsOverrides,
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, build_envelope_product,
    build_envelope_public_key_product, build_envelope_secret_key_product,
    build_pop_statement_product, build_wrap_coins_product,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_pq_key_commitment,
};

use crate::declaration::{
    EnvelopeChannelRole, EnvelopeMemberDeclaration, EnvelopeOperation, EnvelopeStagePlanParams,
    MAX_KEY_GENERATION_SEED_BYTES, MAX_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
    MIN_KEY_GENERATION_SEED_BYTES, MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
    PairwiseGenerateKeysPlanParams, PairwiseHpkeKemId, PairwiseWrapPlanParams,
};
use crate::port::{
    EnvelopeGenerateKeysInput, EnvelopeUnwrapInput, EnvelopeVerifyPopInput, EnvelopeWrapInput,
};

use super::interface::{
    EnvelopeCallInput, EnvelopeUnacceptedCallCase, EnvelopeUnacceptedCallCaseStrategy,
};
use super::mock_proptest_accepted::{
    build_valid_call_input_for_plan, pairwise_envelope_form_for_kem, required_accepted_stage_plans,
    wrap_secret_with_fill,
};
use super::mock_proptest_strategies::{
    arb_out_of_bounds_key_generation_seed_secret, arb_out_of_bounds_pairwise_secrets_payload_secret,
};
use super::mock_proptest_unaccepted::{
    deterministic_unaccepted_descriptor_cases, into_verified_unaccepted_case,
};

pub(super) fn add_pairwise_unaccepted_cases(
    cases: &mut Vec<EnvelopeUnacceptedCallCase>,
    declaration: &EnvelopeMemberDeclaration,
    verify_plan: EnvelopeStagePlanParams,
    wrap_plan: EnvelopeStagePlanParams,
    unwrap_plan: EnvelopeStagePlanParams,
) {
    let declared_kem = declaration
        .pairwise_hpke_kem_id()
        .unwrap_or(PairwiseHpkeKemId::PureMlKem1024);
    for kem in PairwiseHpkeKemId::ALL {
        if kem != declared_kem {
            let bad_kem_gen =
                EnvelopeStagePlanParams::PairwiseGenerateKeys(PairwiseGenerateKeysPlanParams {
                    hpke_kem_id: kem,
                });
            let gen_input = build_valid_call_input_for_plan(declaration, bad_kem_gen);
            cases.push(into_verified_unaccepted_case(
                declaration,
                bad_kem_gen,
                gen_input,
            ));

            let bad_kem_wrap = EnvelopeStagePlanParams::PairwiseWrap(PairwiseWrapPlanParams {
                hpke_kem_id: kem,
                commit_mode: SingleUseCommitMode::OutputEmission,
            });
            let wrap_input = build_valid_call_input_for_plan(declaration, bad_kem_wrap);
            cases.push(into_verified_unaccepted_case(
                declaration,
                bad_kem_wrap,
                wrap_input,
            ));
        }
    }

    for mode in SingleUseCommitMode::ALL {
        if mode != SingleUseCommitMode::OutputEmission {
            let bad_mode_plan = EnvelopeStagePlanParams::PairwiseWrap(PairwiseWrapPlanParams {
                hpke_kem_id: declared_kem,
                commit_mode: mode,
            });
            let input = build_valid_call_input_for_plan(declaration, bad_mode_plan);
            cases.push(into_verified_unaccepted_case(
                declaration,
                bad_mode_plan,
                input,
            ));
        }
    }

    let rotated_anchor = build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
        view: None,
    });
    let mut bad_root_wrap = build_valid_call_input_for_plan(declaration, wrap_plan);
    if let EnvelopeCallInput::Wrap(boxed) = &mut bad_root_wrap
        && let EnvelopeWrapInput::PairwiseDevicePairing(pw) = &mut **boxed
    {
        pw.root_pq_anchor = rotated_anchor.clone();
    }
    cases.push(into_verified_unaccepted_case(
        declaration,
        wrap_plan,
        bad_root_wrap,
    ));

    let mut bad_reader_wrap = build_valid_call_input_for_plan(declaration, wrap_plan);
    if let EnvelopeCallInput::Wrap(boxed) = &mut bad_reader_wrap
        && let EnvelopeWrapInput::PairwiseDevicePairing(pw) = &mut **boxed
    {
        pw.reader_pq_anchor = rotated_anchor;
    }
    cases.push(into_verified_unaccepted_case(
        declaration,
        wrap_plan,
        bad_reader_wrap,
    ));

    for material_kind in SecretMaterialKind::ALL {
        if material_kind == SecretMaterialKind::RecipientEnvelopeSecret {
            continue;
        }
        let bad_secrets =
            wrap_secret_with_fill(material_kind, MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES, 0xB2);
        let mut input = build_valid_call_input_for_plan(declaration, wrap_plan);
        if let EnvelopeCallInput::Wrap(boxed) = &mut input
            && let EnvelopeWrapInput::PairwiseDevicePairing(pw) = &mut **boxed
        {
            pw.pairwise_secrets_payload = bad_secrets;
        }
        cases.push(into_verified_unaccepted_case(declaration, wrap_plan, input));
    }

    for pk_form in EnvelopePublicKeyFormDescriptor::ALL {
        if pk_form != declaration.public_key_form() {
            let mut input = build_valid_call_input_for_plan(declaration, wrap_plan);
            if let EnvelopeCallInput::Wrap(boxed) = &mut input
                && let EnvelopeWrapInput::PairwiseDevicePairing(pw) = &mut **boxed
            {
                pw.recipient_public_key = build_envelope_public_key_product(
                    EnvelopePublicKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(pk_form),
                        view: None,
                    },
                );
            }
            cases.push(into_verified_unaccepted_case(declaration, wrap_plan, input));
        }
    }

    for pop_form in PopStatementFormDescriptor::ALL {
        if pop_form != declaration.pop_statement_form() {
            let mut input = build_valid_call_input_for_plan(declaration, verify_plan);
            if let EnvelopeCallInput::VerifyPop(EnvelopeVerifyPopInput::PairwiseDevicePairing(pw)) =
                &mut input
            {
                pw.pop_statement =
                    build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
                        form_descriptor: Some(pop_form),
                        view: None,
                    });
            }
            cases.push(into_verified_unaccepted_case(
                declaration,
                verify_plan,
                input,
            ));
        }
    }

    let expected_env = pairwise_envelope_form_for_kem(declared_kem);
    let expected_coins = WrapCoinsFormDescriptor::from_envelope_form(expected_env);
    for coins_form in WrapCoinsFormDescriptor::ALL {
        if coins_form != expected_coins {
            let mut input = build_valid_call_input_for_plan(declaration, wrap_plan);
            if let EnvelopeCallInput::Wrap(boxed) = &mut input
                && let EnvelopeWrapInput::PairwiseDevicePairing(pw) = &mut **boxed
            {
                pw.wrap_coins =
                    build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(coins_form),
                        view: None,
                    });
            }
            cases.push(into_verified_unaccepted_case(declaration, wrap_plan, input));
        }
    }

    for sk_form in EnvelopeSecretKeyFormDescriptor::ALL {
        if sk_form != declaration.secret_key_form() {
            let mut input = build_valid_call_input_for_plan(declaration, unwrap_plan);
            if let EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::PairwiseDevicePairing(pw)) =
                &mut input
            {
                pw.recipient_secret_key = build_envelope_secret_key_product(
                    EnvelopeSecretKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(sk_form),
                        view: None,
                    },
                );
            }
            cases.push(into_verified_unaccepted_case(
                declaration,
                unwrap_plan,
                input,
            ));
        }
    }

    for env_form in EnvelopeProductFormDescriptor::ALL {
        if env_form != expected_env {
            let mut input = build_valid_call_input_for_plan(declaration, unwrap_plan);
            if let EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::PairwiseDevicePairing(pw)) =
                &mut input
            {
                pw.wrapped_envelope =
                    build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                        form_descriptor: Some(env_form),
                        view: None,
                    });
            }
            cases.push(into_verified_unaccepted_case(
                declaration,
                unwrap_plan,
                input,
            ));
        }
    }
}

/// Enumerates exact just-outside-bound (`31`/`65` B seed and, on pairwise members, `15`/`262_129` B pairwise-secret) cases for `declaration`.
pub(super) fn deterministic_out_of_bounds_cases(
    declaration: &EnvelopeMemberDeclaration,
) -> Vec<EnvelopeUnacceptedCallCase> {
    let plans = required_accepted_stage_plans(declaration);
    let gen_plan = plans
        .iter()
        .copied()
        .find(|p| p.operation() == EnvelopeOperation::GenerateKeys)
        .expect("member admits GenerateKeys");

    let mut cases = Vec::new();
    for material_kind in [
        SecretMaterialKind::DerivedKeyMaterial,
        SecretMaterialKind::EntropyDraw,
    ] {
        for bad_len in [
            MIN_KEY_GENERATION_SEED_BYTES - 1,
            MAX_KEY_GENERATION_SEED_BYTES + 1,
        ] {
            let bad_seed = wrap_secret_with_fill(material_kind, bad_len, 0xC3);
            let mut input = build_valid_call_input_for_plan(declaration, gen_plan);
            match &mut input {
                EnvelopeCallInput::GenerateKeys(EnvelopeGenerateKeysInput::RecipientDelivery(
                    rec,
                )) => {
                    rec.key_generation_seed = bad_seed;
                }
                EnvelopeCallInput::GenerateKeys(
                    EnvelopeGenerateKeysInput::PairwiseDevicePairing(pw),
                ) => {
                    pw.key_generation_seed = bad_seed;
                }
                EnvelopeCallInput::VerifyPop(_)
                | EnvelopeCallInput::Wrap(_)
                | EnvelopeCallInput::Unwrap(_) => {}
            }
            cases.push(into_verified_unaccepted_case(declaration, gen_plan, input));
        }
    }

    if declaration.channel_role() == EnvelopeChannelRole::PairwiseDevicePairing {
        let wrap_plan = plans
            .iter()
            .copied()
            .find(|p| p.operation() == EnvelopeOperation::Wrap)
            .expect("pairwise member admits PairwiseWrap");
        for bad_len in [
            MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES - 1,
            MAX_PAIRWISE_PLAINTEXT_SECRETS_BYTES + 1,
        ] {
            let bad_secrets =
                wrap_secret_with_fill(SecretMaterialKind::RecipientEnvelopeSecret, bad_len, 0xD4);
            let mut input = build_valid_call_input_for_plan(declaration, wrap_plan);
            if let EnvelopeCallInput::Wrap(boxed) = &mut input
                && let EnvelopeWrapInput::PairwiseDevicePairing(pw) = &mut **boxed
            {
                pw.pairwise_secrets_payload = bad_secrets;
            }
            cases.push(into_verified_unaccepted_case(declaration, wrap_plan, input));
        }
    }

    cases
}

/// Seeded `proptest` strategy generating out-of-bounds seed (and pairwise-secret) [`EnvelopeUnacceptedCallCase`] records for `declaration`.
pub(super) fn arb_out_of_bounds_call_case_for_declaration(
    declaration: &EnvelopeMemberDeclaration,
) -> EnvelopeUnacceptedCallCaseStrategy {
    let plans = required_accepted_stage_plans(declaration);
    let gen_plan = plans
        .iter()
        .copied()
        .find(|p| p.operation() == EnvelopeOperation::GenerateKeys)
        .expect("member admits GenerateKeys");
    let decl_seed = declaration.clone();
    let seed_arm: EnvelopeUnacceptedCallCaseStrategy =
        arb_out_of_bounds_key_generation_seed_secret()
            .prop_map(move |bad_seed| {
                let mut input = build_valid_call_input_for_plan(&decl_seed, gen_plan);
                match &mut input {
                    EnvelopeCallInput::GenerateKeys(
                        EnvelopeGenerateKeysInput::RecipientDelivery(rec),
                    ) => {
                        rec.key_generation_seed = bad_seed;
                    }
                    EnvelopeCallInput::GenerateKeys(
                        EnvelopeGenerateKeysInput::PairwiseDevicePairing(pw),
                    ) => {
                        pw.key_generation_seed = bad_seed;
                    }
                    EnvelopeCallInput::VerifyPop(_)
                    | EnvelopeCallInput::Wrap(_)
                    | EnvelopeCallInput::Unwrap(_) => {}
                }
                into_verified_unaccepted_case(&decl_seed, gen_plan, input)
            })
            .boxed();

    if declaration.channel_role() != EnvelopeChannelRole::PairwiseDevicePairing {
        return seed_arm;
    }

    let wrap_plan = plans
        .iter()
        .copied()
        .find(|p| p.operation() == EnvelopeOperation::Wrap)
        .expect("pairwise member admits PairwiseWrap");
    let decl_pw = declaration.clone();
    let pw_arm: EnvelopeUnacceptedCallCaseStrategy =
        arb_out_of_bounds_pairwise_secrets_payload_secret()
            .prop_map(move |bad_secrets| {
                let mut input = build_valid_call_input_for_plan(&decl_pw, wrap_plan);
                if let EnvelopeCallInput::Wrap(boxed) = &mut input
                    && let EnvelopeWrapInput::PairwiseDevicePairing(pw) = &mut **boxed
                {
                    pw.pairwise_secrets_payload = bad_secrets;
                }
                into_verified_unaccepted_case(&decl_pw, wrap_plan, input)
            })
            .boxed();

    Union::new(vec![seed_arm, pw_arm]).boxed()
}

/// Multi-sample seeded `proptest` strategy covering every unaccepted descriptor variant, disallowed plan parameter, disallowed `SecretMaterialKind` (`HolderSeed` included), cross-role stage bundle, and just-outside-bound width for `declaration`.
pub fn arb_unaccepted_envelope_call_case(
    declaration: &EnvelopeMemberDeclaration,
) -> EnvelopeUnacceptedCallCaseStrategy {
    let decl_desc = declaration.clone();
    let count = deterministic_unaccepted_descriptor_cases(&decl_desc).len();
    let descriptor_arm: EnvelopeUnacceptedCallCaseStrategy = (0_usize..count)
        .prop_map(move |idx| {
            deterministic_unaccepted_descriptor_cases(&decl_desc)
                .into_iter()
                .nth(idx)
                .expect("index lies within deterministic_unaccepted_descriptor_cases")
        })
        .boxed();
    let bounds_arm = arb_out_of_bounds_call_case_for_declaration(declaration);
    Union::new(vec![descriptor_arm, bounds_arm]).boxed()
}
