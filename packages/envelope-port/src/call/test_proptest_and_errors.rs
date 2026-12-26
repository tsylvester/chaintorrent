//! Unit tests for `arb_*` accepted, unaccepted/out-of-bounds, and shrinking malformed-encoding `proptest` generators.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;

use crate::acceptance::{
    EnvelopeAcceptanceDeps, EnvelopeAcceptanceParams, EnvelopeAcceptancePayload, accept_envelope,
};
use crate::declaration::{
    EnvelopeIdentifier, EnvelopeMemberDeclarationConstructorParamsOverrides,
    EnvelopeStagePlanParams, MAX_KEY_GENERATION_SEED_BYTES, MAX_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
    MIN_KEY_GENERATION_SEED_BYTES, MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES, PairwiseHpkeKemId,
    PairwiseWrapPlanParams, RecipientGenerateKeysPlanParams, build_envelope_member_declaration,
};
use crate::error::EnvelopeDisposition;

use super::mock_runner_common::poll_call_future_bounded;
use super::test_support_port::{TestConcreteEnvelopePort, TestPortFaultMode};
use super::{
    EnvelopeCallInvocation, EnvelopeCallParams, EnvelopeCallPayload,
    arb_accepted_envelope_call_input_for_plan, arb_accepted_envelope_stage_plan_params,
    arb_accepted_generate_keys_stage_fixture, arb_key_generation_seed_secret,
    arb_key_generation_seed_secret_for_material, arb_malformed_envelope_call_case,
    arb_out_of_bounds_key_generation_seed_secret,
    arb_out_of_bounds_pairwise_secrets_payload_secret, arb_pairwise_secrets_payload_secret,
    arb_unaccepted_envelope_call_case, build_envelope_malformed_call_case,
    build_envelope_unaccepted_call_case, call_envelope,
};

const GENERATOR_SEED: [u8; 32] = [0x9A_u8; 32];

fn make_runner(cases: u32) -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &GENERATOR_SEED),
    )
}

/// Covers: CR-04@v3, IW-05@v3, BRANCH-PROPTEST-ACCEPTED-CALL-GENERATORS
/// Contract: arb_key_generation_seed_secret_for_material, arb_key_generation_seed_secret, arb_pairwise_secrets_payload_secret, arb_accepted_envelope_stage_plan_params, arb_accepted_generate_keys_stage_fixture, and arb_accepted_envelope_call_input_for_plan emit stage plans and inputs within declared bounds that all pass accept_envelope across recipient and Q17g pairwise declarations.
/// Arrange: validated MlweCat5, ElgamalBls12_381Arkworks, and MlKem1024 declarations and deterministic TestRunner instances.
/// Act: run seeded proptest trials over seed/pairwise-secret strategies and accepted stage-plan/fixture/input strategies across all three declarations.
/// Assert: all seed and pairwise-secret samples lie within 32..=64 B and 16..=262_128 B under their declared material kinds, and every emitted stage plan, GenerateKeys fixture, and call input passes accept_envelope.
#[test]
fn arb_accepted_call_generators_emit_stage_plans_and_inputs_admitted_by_accept_envelope() {
    // Arrange
    let cat5_decl = build_envelope_member_declaration(
        EnvelopeMemberDeclarationConstructorParamsOverrides::default(),
    );
    let bls_decl =
        build_envelope_member_declaration(EnvelopeMemberDeclarationConstructorParamsOverrides {
            identifier: Some(EnvelopeIdentifier::ElgamalBls12_381Arkworks),
            ..EnvelopeMemberDeclarationConstructorParamsOverrides::default()
        });
    let pairwise_decl =
        build_envelope_member_declaration(EnvelopeMemberDeclarationConstructorParamsOverrides {
            identifier: Some(EnvelopeIdentifier::MlKem1024),
            ..EnvelopeMemberDeclarationConstructorParamsOverrides::default()
        });

    // Act
    let derived_seed_res = make_runner(6).run(
        &arb_key_generation_seed_secret_for_material(SecretMaterialKind::DerivedKeyMaterial),
        |seed| {
            let desc = seed.form_descriptor();
            if desc.material_kind() != SecretMaterialKind::DerivedKeyMaterial
                || !(MIN_KEY_GENERATION_SEED_BYTES..=MAX_KEY_GENERATION_SEED_BYTES)
                    .contains(&desc.declared_byte_length())
            {
                return Err(TestCaseError::fail("unexpected derived seed bounds"));
            }
            Ok(())
        },
    );
    let any_seed_res = make_runner(6).run(&arb_key_generation_seed_secret(), |seed| {
        let desc = seed.form_descriptor();
        if !matches!(
            desc.material_kind(),
            SecretMaterialKind::DerivedKeyMaterial | SecretMaterialKind::EntropyDraw
        ) || !(MIN_KEY_GENERATION_SEED_BYTES..=MAX_KEY_GENERATION_SEED_BYTES)
            .contains(&desc.declared_byte_length())
        {
            return Err(TestCaseError::fail("unexpected seed material or bounds"));
        }
        Ok(())
    });
    let pairwise_secret_res =
        make_runner(6).run(&arb_pairwise_secrets_payload_secret(), |secrets| {
            let desc = secrets.form_descriptor();
            if desc.material_kind() != SecretMaterialKind::RecipientEnvelopeSecret
                || !(MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES..=MAX_PAIRWISE_PLAINTEXT_SECRETS_BYTES)
                    .contains(&desc.declared_byte_length())
            {
                return Err(TestCaseError::fail("unexpected pairwise secret bounds"));
            }
            Ok(())
        });

    for decl in [&cat5_decl, &bls_decl, &pairwise_decl] {
        let plan_and_input_res =
            make_runner(6).run(&arb_accepted_envelope_stage_plan_params(decl), |plan| {
                let mut inner_runner = make_runner(2);
                inner_runner
                    .run(
                        &arb_accepted_envelope_call_input_for_plan(decl, plan),
                        |input| {
                            accept_envelope(
                                &EnvelopeAcceptanceDeps,
                                EnvelopeAcceptanceParams {
                                    declaration: decl.clone(),
                                    plan_params: plan,
                                },
                                EnvelopeAcceptancePayload {
                                    input_forms: input.input_forms(),
                                },
                            )
                            .map(|_| ())
                            .map_err(|e| TestCaseError::fail(e.to_string()))
                        },
                    )
                    .map_err(|e| TestCaseError::fail(format!("{e:?}")))
            });
        let gen_fixture_res =
            make_runner(4).run(&arb_accepted_generate_keys_stage_fixture(decl), |fixture| {
                accept_envelope(
                    &EnvelopeAcceptanceDeps,
                    EnvelopeAcceptanceParams {
                        declaration: decl.clone(),
                        plan_params: fixture.plan_params,
                    },
                    EnvelopeAcceptancePayload {
                        input_forms: fixture.input.input_forms(),
                    },
                )
                .map(|_| ())
                .map_err(|e| TestCaseError::fail(e.to_string()))
            });
        assert_eq!(plan_and_input_res, Ok(()));
        assert_eq!(gen_fixture_res, Ok(()));
    }

    // Assert
    assert_eq!(derived_seed_res, Ok(()));
    assert_eq!(any_seed_res, Ok(()));
    assert_eq!(pairwise_secret_res, Ok(()));
} // arb_accepted_call_generators_emit_stage_plans_and_inputs_admitted_by_accept_envelope

/// Covers: CR-04@v3, IW-05@v3, BRANCH-PROPTEST-UNACCEPTED-AND-OUT-OF-BOUNDS-GENERATORS, BRANCH-PROPTEST-MALFORMED-CALL-GENERATORS
/// Contract: arb_out_of_bounds_key_generation_seed_secret, arb_out_of_bounds_pairwise_secrets_payload_secret, and arb_unaccepted_envelope_call_case emit cases all refused by accept_envelope with expected_composition_refusal, while arb_malformed_envelope_call_case emits cases admitted by accept_envelope on outer descriptors and refused with MemberSource ValueRefusal on decode_receipt.
/// Arrange: validated MlweCat5, ElgamalBn254Arkworks, and MlKem1024 declarations, compliant MlweCat5 and MlKem1024 test ports, and built unaccepted/malformed default cases.
/// Act: run seeded proptest trials over out-of-bounds, unaccepted, and malformed strategies across declarations and evaluate malformed cases through call_envelope.
/// Assert: every out-of-bounds and unaccepted sample fails accept_envelope with exact expected_composition_refusal, and every malformed sample passes accept_envelope while failing call_envelope with ValueRefusal and refusal_kind == None.
#[test]
fn arb_unaccepted_out_of_bounds_and_malformed_generators_enforce_acceptance_and_decode_boundaries()
{
    // Arrange
    let cat5_decl = build_envelope_member_declaration(
        EnvelopeMemberDeclarationConstructorParamsOverrides::default(),
    );
    let bn254_decl =
        build_envelope_member_declaration(EnvelopeMemberDeclarationConstructorParamsOverrides {
            identifier: Some(EnvelopeIdentifier::ElgamalBn254Arkworks),
            ..EnvelopeMemberDeclarationConstructorParamsOverrides::default()
        });
    let pairwise_decl =
        build_envelope_member_declaration(EnvelopeMemberDeclarationConstructorParamsOverrides {
            identifier: Some(EnvelopeIdentifier::MlKem1024),
            ..EnvelopeMemberDeclarationConstructorParamsOverrides::default()
        });
    let cat5_deps = TestConcreteEnvelopePort::build_deps_for(
        EnvelopeIdentifier::MlweCat5,
        TestPortFaultMode::Compliant,
    );
    let pairwise_deps = TestConcreteEnvelopePort::build_deps_for(
        EnvelopeIdentifier::MlKem1024,
        TestPortFaultMode::Compliant,
    );
    let default_unaccepted = build_envelope_unaccepted_call_case(Default::default());
    let default_malformed = build_envelope_malformed_call_case(Default::default());

    // Act
    let oob_seed_res =
        make_runner(8).run(&arb_out_of_bounds_key_generation_seed_secret(), |seed| {
            let len = seed.form_descriptor().declared_byte_length();
            if (MIN_KEY_GENERATION_SEED_BYTES..=MAX_KEY_GENERATION_SEED_BYTES).contains(&len) {
                return Err(TestCaseError::fail("expected out-of-bounds seed width"));
            }
            Ok(())
        });
    let oob_pw_res = make_runner(8).run(
        &arb_out_of_bounds_pairwise_secrets_payload_secret(),
        |sec| {
            let len = sec.form_descriptor().declared_byte_length();
            if (MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES..=MAX_PAIRWISE_PLAINTEXT_SECRETS_BYTES)
                .contains(&len)
            {
                return Err(TestCaseError::fail(
                    "expected out-of-bounds pairwise secret width",
                ));
            }
            Ok(())
        },
    );

    for decl in [&cat5_decl, &bn254_decl, &pairwise_decl] {
        let unaccepted_res =
            make_runner(12).run(&arb_unaccepted_envelope_call_case(decl), |case| {
                let actual_refusal = accept_envelope(
                    &EnvelopeAcceptanceDeps,
                    EnvelopeAcceptanceParams {
                        declaration: decl.clone(),
                        plan_params: case.plan_params,
                    },
                    EnvelopeAcceptancePayload {
                        input_forms: case.input.input_forms(),
                    },
                )
                .expect_err("unaccepted case must fail accept_envelope");
                if actual_refusal != case.expected_composition_refusal {
                    return Err(TestCaseError::fail("mismatched composition refusal"));
                }
                Ok(())
            });
        assert_eq!(unaccepted_res, Ok(()));
    }

    let rec_gen_plan =
        EnvelopeStagePlanParams::RecipientGenerateKeys(RecipientGenerateKeysPlanParams {
            chain_forms: SuiteChainFormsIdentifier::Evm,
            signer_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        });
    let rec_malformed_res = make_runner(6).run(
        &arb_malformed_envelope_call_case(&cat5_decl, rec_gen_plan),
        |case| {
            accept_envelope(
                &EnvelopeAcceptanceDeps,
                EnvelopeAcceptanceParams {
                    declaration: cat5_decl.clone(),
                    plan_params: case.plan_params,
                },
                EnvelopeAcceptancePayload {
                    input_forms: case.input.input_forms(),
                },
            )
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let err = poll_call_future_bounded(call_envelope(
                &cat5_deps,
                EnvelopeCallParams {
                    identifier: EnvelopeIdentifier::MlweCat5,
                    plan_params: case.plan_params,
                },
                EnvelopeCallPayload {
                    idempotency_key: case.idempotency_key,
                    invocation: EnvelopeCallInvocation::Fresh(Box::new(case.input)),
                },
            ))
            .expect("ready")
            .expect_err("malformed input must fail decode_receipt");
            if err.disposition() != EnvelopeDisposition::ValueRefusal
                || err.refusal_kind().is_some()
            {
                return Err(TestCaseError::fail("expected MemberSource ValueRefusal"));
            }
            Ok(())
        },
    );

    let pw_wrap_plan = EnvelopeStagePlanParams::PairwiseWrap(PairwiseWrapPlanParams {
        hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
        commit_mode: SingleUseCommitMode::OutputEmission,
    });
    let pw_malformed_res = make_runner(6).run(
        &arb_malformed_envelope_call_case(&pairwise_decl, pw_wrap_plan),
        |case| {
            accept_envelope(
                &EnvelopeAcceptanceDeps,
                EnvelopeAcceptanceParams {
                    declaration: pairwise_decl.clone(),
                    plan_params: case.plan_params,
                },
                EnvelopeAcceptancePayload {
                    input_forms: case.input.input_forms(),
                },
            )
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let err = poll_call_future_bounded(call_envelope(
                &pairwise_deps,
                EnvelopeCallParams {
                    identifier: EnvelopeIdentifier::MlKem1024,
                    plan_params: case.plan_params,
                },
                EnvelopeCallPayload {
                    idempotency_key: case.idempotency_key,
                    invocation: EnvelopeCallInvocation::Fresh(Box::new(case.input)),
                },
            ))
            .expect("ready")
            .expect_err("malformed pairwise wrap must fail decode_receipt");
            if err.disposition() != EnvelopeDisposition::ValueRefusal
                || err.refusal_kind().is_some()
                || err.into_unconsumed_wrap_coins().is_none()
            {
                return Err(TestCaseError::fail(
                    "expected MemberSource ValueRefusal with unconsumed wrap coins",
                ));
            }
            Ok(())
        },
    );

    // Assert
    assert_eq!(oob_seed_res, Ok(()));
    assert_eq!(oob_pw_res, Ok(()));
    assert_eq!(rec_malformed_res, Ok(()));
    assert_eq!(pw_malformed_res, Ok(()));
    assert_eq!(
        accept_envelope(
            &EnvelopeAcceptanceDeps,
            EnvelopeAcceptanceParams {
                declaration: cat5_decl.clone(),
                plan_params: default_unaccepted.plan_params,
            },
            EnvelopeAcceptancePayload {
                input_forms: default_unaccepted.input.input_forms(),
            },
        ),
        Err(default_unaccepted.expected_composition_refusal)
    );
    assert!(
        accept_envelope(
            &EnvelopeAcceptanceDeps,
            EnvelopeAcceptanceParams {
                declaration: cat5_decl,
                plan_params: default_malformed.plan_params,
            },
            EnvelopeAcceptancePayload {
                input_forms: default_malformed.input.input_forms(),
            },
        )
        .is_ok()
    );
} // arb_unaccepted_out_of_bounds_and_malformed_generators_enforce_acceptance_and_decode_boundaries
