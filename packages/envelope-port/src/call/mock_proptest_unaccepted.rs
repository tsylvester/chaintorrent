//! Deterministic and seeded `proptest` unaccepted-descriptor and out-of-bounds generators (`arb_unaccepted_envelope_call_case`) for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductConstructorParamsOverrides, CredentialProductFormDescriptor,
    build_credential_product,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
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
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    build_handshake_key_commitment,
};

use crate::acceptance::{
    EnvelopeAcceptanceDeps, EnvelopeAcceptanceParams, EnvelopeAcceptancePayload, accept_envelope,
};
use crate::declaration::{
    EnvelopeChannelRole, EnvelopeIdentifier, EnvelopeMemberDeclaration, EnvelopeOperation,
    EnvelopeStagePlanParams, MIN_KEY_GENERATION_SEED_BYTES, PairwiseGenerateKeysPlanParams,
    PairwiseHpkeKemId, PairwiseWrapPlanParams, RecipientGenerateKeysPlanParams,
    RecipientUnwrapPlanParams, RecipientWrapPlanParams,
};
use crate::port::{
    EnvelopeGenerateKeysInput, EnvelopeUnwrapInput, EnvelopeVerifyPopInput, EnvelopeWrapInput,
};

use super::interface::{EnvelopeCallInput, EnvelopeUnacceptedCallCase};
use super::mock_proptest_accepted::{
    build_principal_for_form, build_valid_call_input_for_plan, required_accepted_stage_plans,
    wrap_secret_with_fill,
};

pub(super) fn into_verified_unaccepted_case(
    declaration: &EnvelopeMemberDeclaration,
    plan_params: EnvelopeStagePlanParams,
    input: EnvelopeCallInput,
) -> EnvelopeUnacceptedCallCase {
    let refusal = accept_envelope(
        &EnvelopeAcceptanceDeps,
        EnvelopeAcceptanceParams {
            declaration: declaration.clone(),
            plan_params,
        },
        EnvelopeAcceptancePayload {
            input_forms: input.input_forms(),
        },
    )
    .expect_err("unaccepted call case must be refused by accept_envelope");
    EnvelopeUnacceptedCallCase {
        plan_params,
        idempotency_key: build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides::default(),
        ),
        input,
        expected_composition_refusal: refusal,
    }
}

fn add_seed_material_and_cross_role_cases(
    cases: &mut Vec<EnvelopeUnacceptedCallCase>,
    declaration: &EnvelopeMemberDeclaration,
    gen_plan: EnvelopeStagePlanParams,
    wrap_plan: EnvelopeStagePlanParams,
) {
    for material_kind in SecretMaterialKind::ALL {
        if declaration
            .accepted_seed_material_kinds()
            .contains(&material_kind)
        {
            continue;
        }
        let bad_seed = wrap_secret_with_fill(material_kind, MIN_KEY_GENERATION_SEED_BYTES, 0xA1);
        let mut input = build_valid_call_input_for_plan(declaration, gen_plan);
        match &mut input {
            EnvelopeCallInput::GenerateKeys(EnvelopeGenerateKeysInput::RecipientDelivery(rec)) => {
                rec.key_generation_seed = bad_seed;
            }
            EnvelopeCallInput::GenerateKeys(EnvelopeGenerateKeysInput::PairwiseDevicePairing(
                pw,
            )) => {
                pw.key_generation_seed = bad_seed;
            }
            EnvelopeCallInput::VerifyPop(_)
            | EnvelopeCallInput::Wrap(_)
            | EnvelopeCallInput::Unwrap(_) => {}
        }
        cases.push(into_verified_unaccepted_case(declaration, gen_plan, input));
    }

    match declaration.channel_role() {
        EnvelopeChannelRole::RecipientDelivery => {
            let pw_gen_plan =
                EnvelopeStagePlanParams::PairwiseGenerateKeys(PairwiseGenerateKeysPlanParams {
                    hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
                });
            let pw_gen_input = build_valid_call_input_for_plan(declaration, pw_gen_plan);
            cases.push(into_verified_unaccepted_case(
                declaration,
                pw_gen_plan,
                pw_gen_input,
            ));

            let pw_wrap_plan = EnvelopeStagePlanParams::PairwiseWrap(PairwiseWrapPlanParams {
                hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
                commit_mode: SingleUseCommitMode::OutputEmission,
            });
            let pw_wrap_input = build_valid_call_input_for_plan(declaration, pw_wrap_plan);
            cases.push(into_verified_unaccepted_case(
                declaration,
                pw_wrap_plan,
                pw_wrap_input,
            ));

            let cross_bundle_gen = build_valid_call_input_for_plan(declaration, pw_gen_plan);
            cases.push(into_verified_unaccepted_case(
                declaration,
                gen_plan,
                cross_bundle_gen,
            ));

            let cross_bundle_wrap = build_valid_call_input_for_plan(declaration, pw_wrap_plan);
            cases.push(into_verified_unaccepted_case(
                declaration,
                wrap_plan,
                cross_bundle_wrap,
            ));
        }
        EnvelopeChannelRole::PairwiseDevicePairing => {
            let rec_decl = EnvelopeMemberDeclaration::try_new(
                EnvelopeIdentifier::MlweCat5.declaration_params(),
            )
            .expect("canonical MlweCat5 declaration succeeds");
            let rec_gen_plan =
                EnvelopeStagePlanParams::RecipientGenerateKeys(RecipientGenerateKeysPlanParams {
                    chain_forms: SuiteChainFormsIdentifier::Evm,
                    signer_commitment_form:
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                });
            let rec_gen_input = build_valid_call_input_for_plan(&rec_decl, rec_gen_plan);
            cases.push(into_verified_unaccepted_case(
                declaration,
                rec_gen_plan,
                rec_gen_input,
            ));

            let rec_wrap_plan = EnvelopeStagePlanParams::RecipientWrap(RecipientWrapPlanParams {
                credential_form: CredentialForm::C12MpCat5Asset,
                commit_mode: SingleUseCommitMode::OutputEmission,
            });
            let rec_wrap_input = build_valid_call_input_for_plan(&rec_decl, rec_wrap_plan);
            cases.push(into_verified_unaccepted_case(
                declaration,
                rec_wrap_plan,
                rec_wrap_input,
            ));

            let cross_bundle_gen = build_valid_call_input_for_plan(&rec_decl, rec_gen_plan);
            cases.push(into_verified_unaccepted_case(
                declaration,
                gen_plan,
                cross_bundle_gen,
            ));

            let cross_bundle_wrap = build_valid_call_input_for_plan(&rec_decl, rec_wrap_plan);
            cases.push(into_verified_unaccepted_case(
                declaration,
                wrap_plan,
                cross_bundle_wrap,
            ));
        }
    }
}

fn add_recipient_unaccepted_cases(
    cases: &mut Vec<EnvelopeUnacceptedCallCase>,
    declaration: &EnvelopeMemberDeclaration,
    gen_plan: EnvelopeStagePlanParams,
    verify_plan: EnvelopeStagePlanParams,
    wrap_plan: EnvelopeStagePlanParams,
    unwrap_plan: EnvelopeStagePlanParams,
) {
    if !declaration
        .admitted_chain_forms()
        .contains(&SuiteChainFormsIdentifier::ChainPq)
    {
        let disallowed_chain_plan =
            EnvelopeStagePlanParams::RecipientGenerateKeys(RecipientGenerateKeysPlanParams {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                signer_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            });
        let input = build_valid_call_input_for_plan(declaration, disallowed_chain_plan);
        cases.push(into_verified_unaccepted_case(
            declaration,
            disallowed_chain_plan,
            input,
        ));
    } else {
        for classical_signer in [
            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
        ] {
            let classical_on_pq =
                EnvelopeStagePlanParams::RecipientGenerateKeys(RecipientGenerateKeysPlanParams {
                    chain_forms: SuiteChainFormsIdentifier::ChainPq,
                    signer_commitment_form: classical_signer,
                });
            let input = build_valid_call_input_for_plan(declaration, classical_on_pq);
            cases.push(into_verified_unaccepted_case(
                declaration,
                classical_on_pq,
                input,
            ));
        }
    }

    for cf in CredentialForm::ALL {
        if !declaration.accepted_credential_forms().contains(&cf) {
            let bad_wrap_plan = EnvelopeStagePlanParams::RecipientWrap(RecipientWrapPlanParams {
                credential_form: cf,
                commit_mode: SingleUseCommitMode::OutputEmission,
            });
            let bad_wrap_input = build_valid_call_input_for_plan(declaration, bad_wrap_plan);
            cases.push(into_verified_unaccepted_case(
                declaration,
                bad_wrap_plan,
                bad_wrap_input,
            ));

            let bad_unwrap_plan =
                EnvelopeStagePlanParams::RecipientUnwrap(RecipientUnwrapPlanParams {
                    credential_form: cf,
                });
            let bad_unwrap_input = build_valid_call_input_for_plan(declaration, bad_unwrap_plan);
            cases.push(into_verified_unaccepted_case(
                declaration,
                bad_unwrap_plan,
                bad_unwrap_input,
            ));
        } else {
            let scope = cf.identity_scope().to_single_use_scope();
            for mode in SingleUseCommitMode::ALL {
                let mode_admitted = declaration.accepted_wrap_commit_modes().contains(&mode)
                    && (mode != SingleUseCommitMode::HolderAssistedGrantEmission
                        || scope.admits_holder_assisted_grant());
                if !mode_admitted {
                    let bad_mode_plan =
                        EnvelopeStagePlanParams::RecipientWrap(RecipientWrapPlanParams {
                            credential_form: cf,
                            commit_mode: mode,
                        });
                    let bad_mode_input =
                        build_valid_call_input_for_plan(declaration, bad_mode_plan);
                    cases.push(into_verified_unaccepted_case(
                        declaration,
                        bad_mode_plan,
                        bad_mode_input,
                    ));
                }
            }
        }
    }

    if let EnvelopeStagePlanParams::RecipientGenerateKeys(rg) = gen_plan {
        for pf in PrincipalIdFormDescriptor::ALL {
            if pf != rg.chain_forms.principal_form() {
                let mut input = build_valid_call_input_for_plan(declaration, gen_plan);
                if let EnvelopeCallInput::GenerateKeys(
                    EnvelopeGenerateKeysInput::RecipientDelivery(rec),
                ) = &mut input
                {
                    rec.recipient_principal = build_principal_for_form(pf);
                }
                cases.push(into_verified_unaccepted_case(declaration, gen_plan, input));
            }
        }
        for sf in HandshakeKeyCommitmentFormDescriptor::ALL {
            if sf != rg.signer_commitment_form {
                let mut input = build_valid_call_input_for_plan(declaration, gen_plan);
                if let EnvelopeCallInput::GenerateKeys(
                    EnvelopeGenerateKeysInput::RecipientDelivery(rec),
                ) = &mut input
                {
                    rec.signer_key_commitment = build_handshake_key_commitment(
                        HandshakeKeyCommitmentConstructorParamsOverrides {
                            form_descriptor: Some(sf),
                            view: None,
                        },
                    );
                }
                cases.push(into_verified_unaccepted_case(declaration, gen_plan, input));
            }
        }
    }

    for pk_form in EnvelopePublicKeyFormDescriptor::ALL {
        if pk_form != declaration.public_key_form() {
            let mut input = build_valid_call_input_for_plan(declaration, wrap_plan);
            if let EnvelopeCallInput::Wrap(boxed) = &mut input
                && let EnvelopeWrapInput::RecipientDelivery(rec) = &mut **boxed
            {
                rec.recipient_public_key = build_envelope_public_key_product(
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
            if let EnvelopeCallInput::VerifyPop(EnvelopeVerifyPopInput::RecipientDelivery(rec)) =
                &mut input
            {
                rec.pop_statement =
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

    if let EnvelopeStagePlanParams::RecipientWrap(rw) = wrap_plan {
        let expected_cred =
            CredentialProductFormDescriptor::from_credential_form(rw.credential_form);
        for cred_form in CredentialProductFormDescriptor::ALL {
            if cred_form != expected_cred {
                let mut input = build_valid_call_input_for_plan(declaration, wrap_plan);
                if let EnvelopeCallInput::Wrap(boxed) = &mut input
                    && let EnvelopeWrapInput::RecipientDelivery(rec) = &mut **boxed
                {
                    rec.credential_payload =
                        build_credential_product(CredentialProductConstructorParamsOverrides {
                            form_descriptor: Some(cred_form),
                            view: None,
                        });
                }
                cases.push(into_verified_unaccepted_case(declaration, wrap_plan, input));
            }
        }
        let expected_coins = WrapCoinsFormDescriptor::from_envelope_form(
            EnvelopeProductFormDescriptor::from_credential_form(rw.credential_form),
        );
        for coins_form in WrapCoinsFormDescriptor::ALL {
            if coins_form != expected_coins {
                let mut input = build_valid_call_input_for_plan(declaration, wrap_plan);
                if let EnvelopeCallInput::Wrap(boxed) = &mut input
                    && let EnvelopeWrapInput::RecipientDelivery(rec) = &mut **boxed
                {
                    rec.wrap_coins =
                        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                            form_descriptor: Some(coins_form),
                            view: None,
                        });
                }
                cases.push(into_verified_unaccepted_case(declaration, wrap_plan, input));
            }
        }
    }

    for sk_form in EnvelopeSecretKeyFormDescriptor::ALL {
        if sk_form != declaration.secret_key_form() {
            let mut input = build_valid_call_input_for_plan(declaration, unwrap_plan);
            if let EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::RecipientDelivery(rec)) =
                &mut input
            {
                rec.recipient_secret_key = build_envelope_secret_key_product(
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

    if let EnvelopeStagePlanParams::RecipientUnwrap(ru) = unwrap_plan {
        let expected_env = EnvelopeProductFormDescriptor::from_credential_form(ru.credential_form);
        for env_form in EnvelopeProductFormDescriptor::ALL {
            if env_form != expected_env {
                let mut input = build_valid_call_input_for_plan(declaration, unwrap_plan);
                if let EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::RecipientDelivery(rec)) =
                    &mut input
                {
                    rec.wrapped_envelope =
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
}

/// Enumerates every deterministic unaccepted closed descriptor, plan-parameter, material, and cross-role stage case for `declaration`.
pub(super) fn deterministic_unaccepted_descriptor_cases(
    declaration: &EnvelopeMemberDeclaration,
) -> Vec<EnvelopeUnacceptedCallCase> {
    let plans = required_accepted_stage_plans(declaration);
    let gen_plan = plans
        .iter()
        .copied()
        .find(|p| p.operation() == EnvelopeOperation::GenerateKeys)
        .expect("member admits GenerateKeys");
    let verify_plan = plans
        .iter()
        .copied()
        .find(|p| p.operation() == EnvelopeOperation::VerifyPop)
        .expect("member admits VerifyPop");
    let wrap_plan = plans
        .iter()
        .copied()
        .find(|p| p.operation() == EnvelopeOperation::Wrap)
        .expect("member admits Wrap");
    let unwrap_plan = plans
        .iter()
        .copied()
        .find(|p| p.operation() == EnvelopeOperation::Unwrap)
        .expect("member admits Unwrap");

    let mut cases = Vec::new();
    add_seed_material_and_cross_role_cases(&mut cases, declaration, gen_plan, wrap_plan);
    match declaration.channel_role() {
        EnvelopeChannelRole::RecipientDelivery => add_recipient_unaccepted_cases(
            &mut cases,
            declaration,
            gen_plan,
            verify_plan,
            wrap_plan,
            unwrap_plan,
        ),
        EnvelopeChannelRole::PairwiseDevicePairing => {
            super::mock_proptest_unaccepted_bounds::add_pairwise_unaccepted_cases(
                &mut cases,
                declaration,
                verify_plan,
                wrap_plan,
                unwrap_plan,
            );
        }
    }
    cases
}
