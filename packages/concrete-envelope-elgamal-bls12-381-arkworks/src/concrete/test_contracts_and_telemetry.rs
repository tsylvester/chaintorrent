//! Contract-runner integration tests (`run_envelope_producer_contract` and `run_envelope_consumer_contract`) and direct `tracing` telemetry-capture tests via `telemetry_capture::capture::arm` for [`super::ElgamalBls12_381ArkworksConcrete`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use envelope_port::acceptance::EnvelopeAcceptanceDeps;
use envelope_port::call::{
    EnvelopeAcceptedStageFixture, EnvelopeCallDeps, EnvelopeCallInput,
    EnvelopeConsumerContractDeps, EnvelopeConsumerContractParams, EnvelopeConsumerContractPayload,
    EnvelopeMemberMap, EnvelopeProducerContractDeps, EnvelopeProducerContractParams,
    EnvelopeProducerContractPayload, run_envelope_consumer_contract,
    run_envelope_producer_contract,
};
use envelope_port::declaration::{
    EnvelopeIdentifier, EnvelopeOperation, EnvelopeStagePlanParams, MAX_KEY_GENERATION_SEED_BYTES,
    MIN_KEY_GENERATION_SEED_BYTES, RecipientGenerateKeysPlanParams, RecipientUnwrapPlanParams,
    RecipientVerifyPopPlanParams, RecipientWrapPlanParams,
};
use envelope_port::port::{
    EnvelopeGenerateKeysInput, EnvelopeGenerateKeysInvocation, EnvelopeGenerateKeysOutput,
    EnvelopeGenerateKeysParams, EnvelopeGenerateKeysPayload, EnvelopeGenerateKeysPlanParams,
    EnvelopeUnwrapInput, EnvelopeUnwrapParams, EnvelopeUnwrapPayload, EnvelopeUnwrapPlanParams,
    EnvelopeVerifyPopInput, EnvelopeWrapInput, EnvelopeWrapInvocation, EnvelopeWrapOutput,
    EnvelopeWrapParams, EnvelopeWrapPayload, EnvelopeWrapPlanParams, IEnvelopePort,
    RecipientGenerateKeysInput, RecipientUnwrapInput, RecipientVerifyPopInput, RecipientWrapInput,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{CredentialForm, PAIRING_SCALAR_BYTES};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdConstructorParamsOverrides, ParameterSetDigestConstructorParamsOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_compatibility_suite_id,
    build_parameter_set_digest, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    ElGamalWrapCoinsView, EnvelopePublicKeyFormDescriptor, EnvelopeSecretKeyFormDescriptor,
    PopStatementFormDescriptor, WrapCoinsFormDescriptor,
    WrapCoinsProductConstructorParamsOverrides, WrapCoinsView, build_wrap_coins_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    build_handshake_key_commitment,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use super::test_harness::{
    make_valid_bls12_381_credential, poll_future_bounded, wire_healthy_entropy_deps,
    wire_real_hashing_deps,
};
use super::{
    ELGAMAL_BLS12_381_CONCRETE_SPAN_NAME, ElgamalBls12_381ArkworksConcrete,
    ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides,
    build_elgamal_bls12_381_arkworks_concrete,
};

fn build_all_accepted_stage_fixtures(
    concrete: &ElgamalBls12_381ArkworksConcrete,
) -> Vec<EnvelopeAcceptedStageFixture> {
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let suite =
        build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default());
    let principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        ..PrincipalIdConstructorParamsOverrides::default()
    });
    let digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let mut fixtures = Vec::new();

    // 1. GenerateKeys across all three signer commitment forms and all 4 required seed bounds (32/64 DerivedKeyMaterial and 32/64 EntropyDraw)
    let seed_specs = [
        (
            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
            },
            0x21_u8,
        ),
        (
            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: MAX_KEY_GENERATION_SEED_BYTES,
            },
            0x22_u8,
        ),
        (
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            SecretFormDescriptor::EntropyDraw {
                declared_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
            },
            0x23_u8,
        ),
        (
            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            SecretFormDescriptor::EntropyDraw {
                declared_byte_length: MAX_KEY_GENERATION_SEED_BYTES,
            },
            0x24_u8,
        ),
    ];
    for (signer_form, seed_form, fill) in seed_specs {
        let signer =
            build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(signer_form),
                ..HandshakeKeyCommitmentConstructorParamsOverrides::default()
            });
        fixtures.push(EnvelopeAcceptedStageFixture {
            plan_params: EnvelopeStagePlanParams::RecipientGenerateKeys(
                RecipientGenerateKeysPlanParams {
                    chain_forms: SuiteChainFormsIdentifier::Evm,
                    signer_commitment_form: signer_form,
                },
            ),
            idempotency_key: key,
            input: EnvelopeCallInput::GenerateKeys(EnvelopeGenerateKeysInput::RecipientDelivery(
                RecipientGenerateKeysInput {
                    key_generation_seed: build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(seed_form),
                            secret_bytes: Some(vec![fill; seed_form.declared_byte_length()]),
                        },
                    ),
                    compatibility_suite: suite.clone(),
                    recipient_principal: principal.clone(),
                    signer_key_commitment: signer,
                },
            )),
        });
    }

    // 2. VerifyPop across all three signer commitment forms
    let mut primary_keypair = None;
    for (idx, signer_form) in [
        HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
    ]
    .into_iter()
    .enumerate()
    {
        let signer =
            build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(signer_form),
                ..HandshakeKeyCommitmentConstructorParamsOverrides::default()
            });
        let generated = poll_future_bounded(concrete.generate_keys(
            EnvelopeGenerateKeysParams {
                plan_params: EnvelopeGenerateKeysPlanParams::RecipientDelivery(
                    RecipientGenerateKeysPlanParams {
                        chain_forms: SuiteChainFormsIdentifier::Evm,
                        signer_commitment_form: signer_form,
                    },
                ),
            },
            EnvelopeGenerateKeysPayload {
                idempotency_key: key,
                invocation: EnvelopeGenerateKeysInvocation::Fresh(
                    EnvelopeGenerateKeysInput::RecipientDelivery(RecipientGenerateKeysInput {
                        key_generation_seed: build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                                    declared_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
                                }),
                                secret_bytes: Some(vec![
                                    0x31_u8.wrapping_add(
                                        u8::try_from(idx).expect("small idx")
                                    );
                                    MIN_KEY_GENERATION_SEED_BYTES
                                ]),
                            },
                        ),
                        compatibility_suite: suite.clone(),
                        recipient_principal: principal.clone(),
                        signer_key_commitment: signer.clone(),
                    }),
                ),
            },
        ))
        .expect("generate_keys for contract fixture succeeds");
        let EnvelopeGenerateKeysOutput::RecipientDelivery(out) = generated else {
            panic!("expected RecipientDelivery");
        };
        fixtures.push(EnvelopeAcceptedStageFixture {
            plan_params: EnvelopeStagePlanParams::RecipientVerifyPop(
                RecipientVerifyPopPlanParams {
                    chain_forms: SuiteChainFormsIdentifier::Evm,
                    signer_commitment_form: signer_form,
                },
            ),
            idempotency_key: key,
            input: EnvelopeCallInput::VerifyPop(EnvelopeVerifyPopInput::RecipientDelivery(
                RecipientVerifyPopInput {
                    recipient_public_key: out.generated_public_key.clone(),
                    pop_statement: out.registration_pop.clone(),
                    compatibility_suite: suite.clone(),
                    recipient_principal: principal.clone(),
                    signer_key_commitment: signer,
                },
            )),
        });
        if primary_keypair.is_none() {
            primary_keypair = Some(out);
        }
    }
    let keypair = primary_keypair.expect("primary keypair generated");

    // 3. Wrap across all 3 accepted (CredentialForm, SingleUseCommitMode) plans + 4. Unwrap across Asset & Entitlement
    let wrap_specs = [
        (
            CredentialForm::BonehBoyenBls12_381Asset,
            SingleUseCommitMode::OutputEmission,
            11_u8,
            13_u8,
        ),
        (
            CredentialForm::BonehBoyenBls12_381Asset,
            SingleUseCommitMode::HolderAssistedGrantEmission,
            17_u8,
            19_u8,
        ),
        (
            CredentialForm::BonehBoyenBls12_381Entitlement,
            SingleUseCommitMode::OutputEmission,
            23_u8,
            29_u8,
        ),
    ];
    for (credential_form, commit_mode, rho_b, sigma_b) in wrap_specs {
        let cred = make_valid_bls12_381_credential(credential_form, digest.clone(), 5, 7);
        let mut rho = [0_u8; PAIRING_SCALAR_BYTES];
        rho[PAIRING_SCALAR_BYTES.saturating_sub(1)] = rho_b;
        let mut sigma = [0_u8; PAIRING_SCALAR_BYTES];
        sigma[PAIRING_SCALAR_BYTES.saturating_sub(1)] = sigma_b;
        let make_coins = || {
            let inner = ElGamalWrapCoinsView {
                credential_form,
                parameter_set_digest: digest.clone(),
                coin_rho: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                        declared_byte_length: PAIRING_SCALAR_BYTES,
                    }),
                    secret_bytes: Some(rho.to_vec()),
                }),
                coin_sigma: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                        declared_byte_length: PAIRING_SCALAR_BYTES,
                    }),
                    secret_bytes: Some(sigma.to_vec()),
                }),
            };
            match credential_form {
                CredentialForm::BonehBoyenBls12_381Asset => {
                    build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                        ),
                        view: Some(WrapCoinsView::BonehBoyenBls12_381AssetElGamal(inner)),
                    })
                }
                CredentialForm::BonehBoyenBls12_381Entitlement => {
                    build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
                        ),
                        view: Some(WrapCoinsView::BonehBoyenBls12_381EntitlementElGamal(inner)),
                    })
                }
                other @ (CredentialForm::C12MpCat5Asset
                | CredentialForm::C12MpCat3Asset
                | CredentialForm::BonehBoyenBn254Asset
                | CredentialForm::BonehBoyenBn254Entitlement
                | CredentialForm::AlternativeDDualEntitlement) => {
                    panic!("unexpected form {other:?}")
                }
            }
        };
        fixtures.push(EnvelopeAcceptedStageFixture {
            plan_params: EnvelopeStagePlanParams::RecipientWrap(RecipientWrapPlanParams {
                credential_form,
                commit_mode,
            }),
            idempotency_key: key,
            input: EnvelopeCallInput::Wrap(Box::new(EnvelopeWrapInput::RecipientDelivery(
                RecipientWrapInput {
                    recipient_public_key: keypair.generated_public_key.clone(),
                    parameter_set_digest: digest.clone(),
                    credential_payload: cred.clone(),
                    wrap_coins: make_coins(),
                },
            ))),
        });

        if commit_mode == SingleUseCommitMode::OutputEmission {
            let wrapped = poll_future_bounded(concrete.wrap(
                EnvelopeWrapParams {
                    plan_params: EnvelopeWrapPlanParams::RecipientDelivery(
                        RecipientWrapPlanParams {
                            credential_form,
                            commit_mode,
                        },
                    ),
                },
                EnvelopeWrapPayload {
                    idempotency_key: key,
                    invocation: EnvelopeWrapInvocation::Fresh(Box::new(
                        EnvelopeWrapInput::RecipientDelivery(RecipientWrapInput {
                            recipient_public_key: keypair.generated_public_key.clone(),
                            parameter_set_digest: digest.clone(),
                            credential_payload: cred,
                            wrap_coins: make_coins(),
                        }),
                    )),
                },
            ))
            .expect("wrap for unwrap contract fixture succeeds");
            let EnvelopeWrapOutput::RecipientDelivery(wrap_out) = wrapped else {
                panic!("expected RecipientDelivery");
            };
            fixtures.push(EnvelopeAcceptedStageFixture {
                plan_params: EnvelopeStagePlanParams::RecipientUnwrap(RecipientUnwrapPlanParams {
                    credential_form,
                }),
                idempotency_key: key,
                input: EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::RecipientDelivery(
                    RecipientUnwrapInput {
                        recipient_secret_key: keypair.generated_secret_key.clone(),
                        recipient_public_key: keypair.generated_public_key.clone(),
                        parameter_set_digest: digest.clone(),
                        wrapped_envelope: wrap_out.wrapped_envelope,
                    },
                )),
            });
        }
    }

    fixtures
}

// Covers: CR-04, CR-07, LC-08, E93
// Contract: ElgamalBls12_381ArkworksConcrete passes both run_envelope_producer_contract and run_envelope_consumer_contract from envelope_port::call over all accepted stage plans, exact seed bounds, unaccepted descriptors, malformed wire encodings, and WrapCoinsProduct move recovery.
// Arrange: concrete registered under EnvelopeIdentifier::ElgamalBls12_381Arkworks in EnvelopeCallDeps plus complete accepted stage fixtures covering every accepted plan and exact 32/64-byte DerivedKeyMaterial and EntropyDraw seed bounds.
// Act: invoke run_envelope_producer_contract and run_envelope_consumer_contract with bounded generated cases per plan/slot.
// Assert: both contract runners return Ok with member == ElgamalBls12_381Arkworks and full check counts (6 producer checks, 8 consumer checks).
#[test]
fn concrete_passes_envelope_port_producer_and_consumer_contracts() {
    // Arrange
    let (entropy_deps, _sub) = wire_healthy_entropy_deps(501);
    let concrete = Arc::new(build_elgamal_bls12_381_arkworks_concrete(
        entropy_deps,
        wire_real_hashing_deps(),
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    ));
    let declaration = concrete.member_declaration().clone();
    let producer_fixtures = build_all_accepted_stage_fixtures(&concrete);
    let consumer_fixtures = build_all_accepted_stage_fixtures(&concrete);
    let mut members: EnvelopeMemberMap = BTreeMap::new();
    members.insert(EnvelopeIdentifier::ElgamalBls12_381Arkworks, concrete);
    let call_deps = EnvelopeCallDeps { members };

    // Act
    let producer_outcome = run_envelope_producer_contract(
        &EnvelopeProducerContractDeps {
            call_deps: call_deps.clone(),
            acceptance_deps: EnvelopeAcceptanceDeps,
        },
        EnvelopeProducerContractParams {
            declaration: declaration.clone(),
            generated_cases_per_plan: 2,
        },
        EnvelopeProducerContractPayload {
            persisted_regressions: Vec::new(),
            accepted_stage_fixtures: producer_fixtures,
        },
    )
    .expect("producer contract must pass");
    let consumer_outcome = run_envelope_consumer_contract(
        &EnvelopeConsumerContractDeps {
            call_deps,
            acceptance_deps: EnvelopeAcceptanceDeps,
        },
        EnvelopeConsumerContractParams {
            declaration,
            generated_cases_per_slot: 2,
        },
        EnvelopeConsumerContractPayload {
            persisted_regressions: Vec::new(),
            accepted_stage_fixtures: consumer_fixtures,
        },
    )
    .expect("consumer contract must pass");

    // Assert
    assert_eq!(
        producer_outcome.member,
        EnvelopeIdentifier::ElgamalBls12_381Arkworks
    );
    assert_eq!(producer_outcome.verified_checks_count, 6);
    assert!(producer_outcome.verified_cases_count >= 12);
    assert_eq!(
        consumer_outcome.member,
        EnvelopeIdentifier::ElgamalBls12_381Arkworks
    );
    assert_eq!(consumer_outcome.verified_checks_count, 8);
    assert!(consumer_outcome.verified_cases_count >= 20);
} // concrete_passes_envelope_port_producer_and_consumer_contracts

// Covers: CR-04, CR-07, LC-08
// Contract: every IEnvelopePort operation emits a secret-free ELGAMAL_BLS12_381_CONCRETE_SPAN_NAME tracing span carrying run_key, stage_id, member_id, and operation plus structured INFO (Ok) and WARN (Err) outcome events carrying duration_micros, canonical classification fields, and zero secret marker bytes.
// Arrange: armed telemetry_capture::capture guard targeting concrete_envelope_elgamal_bls12_381_arkworks::concrete, healthy concrete, ASCII sentinel seed bytes "BLS12_381_TELEMETRY_SECRET_SEED!", and one Ok generate_keys plus one Err ResumeByKey unwrap.
// Act: poll generate_keys (Ok) and unwrap ResumeByKey (Err) while capture is armed, then finish capture.
// Assert: captured telemetry holds two ELGAMAL_BLS12_381_CONCRETE_SPAN_NAME spans with run_key/stage_id/member_id/operation, one INFO Ok event carrying duration_micros and output form descriptors, one WARN Err event carrying duration_micros/disposition/cause_kind/refusal_kind/unconsumed_single_use_count, and zero occurrences of the secret sentinel across all span and event fields.
#[test]
fn concrete_emits_secret_free_tracing_spans_and_outcome_events() {
    // Arrange
    let (entropy_deps, _sub) = wire_healthy_entropy_deps(502);
    let concrete = build_elgamal_bls12_381_arkworks_concrete(
        entropy_deps,
        wire_real_hashing_deps(),
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let sentinel = "BLS12_381_TELEMETRY_SECRET_SEED!";
    let guard = arm(ArmCaptureParams {
        targets: vec![String::from(
            "concrete_envelope_elgamal_bls12_381_arkworks::concrete",
        )],
        max_records: 64,
    });

    // Act
    let ok_res = poll_future_bounded(concrete.generate_keys(
        EnvelopeGenerateKeysParams {
            plan_params: EnvelopeGenerateKeysPlanParams::RecipientDelivery(
                RecipientGenerateKeysPlanParams {
                    chain_forms: SuiteChainFormsIdentifier::Evm,
                    signer_commitment_form:
                        HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                },
            ),
        },
        EnvelopeGenerateKeysPayload {
            idempotency_key: key,
            invocation: EnvelopeGenerateKeysInvocation::Fresh(
                EnvelopeGenerateKeysInput::RecipientDelivery(RecipientGenerateKeysInput {
                    key_generation_seed: build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                                declared_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
                            }),
                            secret_bytes: Some(sentinel.as_bytes().to_vec()),
                        },
                    ),
                    compatibility_suite: build_compatibility_suite_id(
                        CompatibilitySuiteIdConstructorParamsOverrides::default(),
                    ),
                    recipient_principal: build_principal_id(
                        PrincipalIdConstructorParamsOverrides {
                            form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                            ..PrincipalIdConstructorParamsOverrides::default()
                        },
                    ),
                    signer_key_commitment: build_handshake_key_commitment(
                        HandshakeKeyCommitmentConstructorParamsOverrides {
                            form_descriptor: Some(
                                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                            ),
                            ..HandshakeKeyCommitmentConstructorParamsOverrides::default()
                        },
                    ),
                }),
            ),
        },
    ));
    let err_res = poll_future_bounded(concrete.unwrap(
        EnvelopeUnwrapParams {
            plan_params: EnvelopeUnwrapPlanParams::RecipientDelivery(RecipientUnwrapPlanParams {
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            }),
        },
        EnvelopeUnwrapPayload {
            idempotency_key: key,
            invocation: envelope_port::port::EnvelopeUnwrapInvocation::ResumeByKey,
        },
    ));
    let captured = guard.finish();

    // Assert
    assert!(ok_res.is_ok());
    assert!(err_res.is_err());
    assert_eq!(captured.spans.len(), 2);
    assert_eq!(captured.spans[0].name, ELGAMAL_BLS12_381_CONCRETE_SPAN_NAME);
    assert_eq!(
        captured.spans[0].field("member_id"),
        Some(EnvelopeIdentifier::ElgamalBls12_381Arkworks.name())
    );
    assert_eq!(
        captured.spans[0].field("operation"),
        Some(EnvelopeOperation::GenerateKeys.name())
    );
    assert!(captured.spans[0].field("run_key").is_some());
    assert!(captured.spans[0].field("stage_id").is_some());
    assert_eq!(captured.spans[1].name, ELGAMAL_BLS12_381_CONCRETE_SPAN_NAME);
    assert_eq!(
        captured.spans[1].field("member_id"),
        Some(EnvelopeIdentifier::ElgamalBls12_381Arkworks.name())
    );
    assert_eq!(
        captured.spans[1].field("operation"),
        Some(EnvelopeOperation::Unwrap.name())
    );
    assert!(captured.spans[1].field("run_key").is_some());
    assert!(captured.spans[1].field("stage_id").is_some());
    assert_eq!(captured.events.len(), 2);
    assert_eq!(captured.events[0].level, tracing::Level::INFO);
    assert_eq!(captured.events[0].field("outcome"), Some("ok"));
    assert!(captured.events[0].field("duration_micros").is_some());
    assert_eq!(
        captured.events[0].field("generated_public_key_form"),
        Some(EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient.name())
    );
    assert_eq!(
        captured.events[0].field("generated_secret_key_form"),
        Some(EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient.name())
    );
    assert_eq!(
        captured.events[0].field("registration_pop_form"),
        Some(PopStatementFormDescriptor::SchnorrBls12_381Pop.name())
    );
    assert_eq!(
        captured.events[0].parent_span_id,
        Some(captured.spans[0].id)
    );
    assert_eq!(captured.events[1].level, tracing::Level::WARN);
    assert_eq!(captured.events[1].field("outcome"), Some("err"));
    assert!(captured.events[1].field("duration_micros").is_some());
    assert_eq!(
        captured.events[1].field("disposition"),
        Some("value_refusal")
    );
    assert_eq!(
        captured.events[1].field("cause_kind"),
        Some("family_refusal")
    );
    assert_eq!(
        captured.events[1].field("refusal_kind"),
        Some("receipt_form_refusal")
    );
    assert_eq!(
        captured.events[1].field("unconsumed_single_use_count"),
        Some("0")
    );
    assert_eq!(
        captured.events[1].parent_span_id,
        Some(captured.spans[1].id)
    );
    let telemetry_debug = format!("{captured:?}");
    assert!(!telemetry_debug.contains(sentinel));
} // concrete_emits_secret_free_tracing_spans_and_outcome_events
