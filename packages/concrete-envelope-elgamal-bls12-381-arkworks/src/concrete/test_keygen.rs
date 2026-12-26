//! Unit tests covering `IEnvelopePort::generate_keys` success, `ResumeByKey`, unaccepted forms, malformed input receipts, and seed-width bounds for [`super::ElgamalBls12_381ArkworksConcrete`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use envelope_port::declaration::{
    EnvelopeChannelRole, EnvelopeIdentifier, EnvelopeInputSlot, EnvelopeOperation,
    MAX_KEY_GENERATION_SEED_BYTES, MIN_KEY_GENERATION_SEED_BYTES, PairwiseGenerateKeysPlanParams,
    PairwiseHpkeKemId, RecipientGenerateKeysPlanParams,
};
use envelope_port::error::{
    EnvelopeError, EnvelopeInfallibleErrorCause, EnvelopeInfallibleErrorParams,
    EnvelopeReceiptRefusalReason, EnvelopeSlotFormMismatch, EnvelopeUnconsumedSingleUseInputs,
};
use envelope_port::port::{
    EnvelopeGenerateKeysInput, EnvelopeGenerateKeysInvocation, EnvelopeGenerateKeysOutput,
    EnvelopeGenerateKeysParams, EnvelopeGenerateKeysPayload, EnvelopeGenerateKeysPlanParams,
    IEnvelopePort, PairwiseGenerateKeysInput, RecipientGenerateKeysInput,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdConstructorParamsOverrides, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, arb_malformed_compatibility_suite_id, arb_malformed_principal_id,
    build_compatibility_suite_id, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentConstructorParamsOverrides, arb_malformed_handshake_key_commitment,
    build_handshake_key_commitment, build_pq_key_commitment,
};

use crate::error::{
    ElgamalBls12_381ArkworksError, ElgamalBls12_381ArkworksErrorCause,
    ElgamalBls12_381ArkworksErrorConstructorParams, ElgamalBls12_381RefusalDetail,
};

use super::test_harness::{
    assert_member_concrete_refusal, draw_seeded_sample, poll_future_bounded,
    wire_healthy_entropy_deps, wire_real_hashing_deps,
};
use super::{
    ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides,
    build_elgamal_bls12_381_arkworks_concrete,
};

// Covers: CR-04@v2, CR-07@v2, LC-08@v2, E93@v2, BRANCH-GENERATE-KEYS-SUCCESS@v2
// Contract: generate_keys deterministically derives identical BLS12-381 keypairs from identical (suite, seed) across 32-byte and 64-byte DerivedKeyMaterial and EntropyDraw seeds while drawing fresh 64-byte Schnorr PoP nonces per registration and emitting CustodyProtected recipient secret keys.
// Arrange: healthy concrete over seeded EntropyPortSubstitute and real CtMerkleHashingConcrete, plus 32-byte DerivedKeyMaterial and 64-byte EntropyDraw seeds.
// Act: invoke generate_keys twice on the identical 32-byte seed and once on a 64-byte EntropyDraw seed.
// Assert: both 32-byte runs emit identical public/secret keys with distinct Schnorr PoP statements, each run draws exactly 2 64-byte entropy nonces, secret keys admit expose_for_custody(), and the 64-byte EntropyDraw run succeeds cleanly.
#[test]
fn generate_keys_succeeds_deterministically_with_fresh_pop_nonces() {
    // Arrange
    let (entropy_deps, entropy_sub) = wire_healthy_entropy_deps(101);
    let concrete = build_elgamal_bls12_381_arkworks_concrete(
        entropy_deps,
        wire_real_hashing_deps(),
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );
    let params = EnvelopeGenerateKeysParams {
        plan_params: EnvelopeGenerateKeysPlanParams::RecipientDelivery(
            RecipientGenerateKeysPlanParams {
                chain_forms: SuiteChainFormsIdentifier::Evm,
                signer_commitment_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
        ),
    };
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let suite =
        build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default());
    let principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        ..PrincipalIdConstructorParamsOverrides::default()
    });
    let signer = build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake),
        ..HandshakeKeyCommitmentConstructorParamsOverrides::default()
    });
    let seed_32 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
        }),
        secret_bytes: Some(vec![0x3A_u8; MIN_KEY_GENERATION_SEED_BYTES]),
    });
    let seed_64 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: MAX_KEY_GENERATION_SEED_BYTES,
        }),
        secret_bytes: Some(vec![0x7C_u8; MAX_KEY_GENERATION_SEED_BYTES]),
    });

    // Act
    let first = poll_future_bounded(concrete.generate_keys(
        params,
        EnvelopeGenerateKeysPayload {
            idempotency_key: key,
            invocation: EnvelopeGenerateKeysInvocation::Fresh(
                EnvelopeGenerateKeysInput::RecipientDelivery(RecipientGenerateKeysInput {
                    key_generation_seed: seed_32.clone(),
                    compatibility_suite: suite.clone(),
                    recipient_principal: principal.clone(),
                    signer_key_commitment: signer.clone(),
                }),
            ),
        },
    ))
    .expect("first 32-byte keygen succeeds");
    let second = poll_future_bounded(concrete.generate_keys(
        params,
        EnvelopeGenerateKeysPayload {
            idempotency_key: key,
            invocation: EnvelopeGenerateKeysInvocation::Fresh(
                EnvelopeGenerateKeysInput::RecipientDelivery(RecipientGenerateKeysInput {
                    key_generation_seed: seed_32,
                    compatibility_suite: suite.clone(),
                    recipient_principal: principal.clone(),
                    signer_key_commitment: signer.clone(),
                }),
            ),
        },
    ))
    .expect("second 32-byte keygen succeeds");
    let wide = poll_future_bounded(concrete.generate_keys(
        params,
        EnvelopeGenerateKeysPayload {
            idempotency_key: key,
            invocation: EnvelopeGenerateKeysInvocation::Fresh(
                EnvelopeGenerateKeysInput::RecipientDelivery(RecipientGenerateKeysInput {
                    key_generation_seed: seed_64,
                    compatibility_suite: suite,
                    recipient_principal: principal,
                    signer_key_commitment: signer,
                }),
            ),
        },
    ))
    .expect("64-byte EntropyDraw keygen succeeds");

    // Assert
    let EnvelopeGenerateKeysOutput::RecipientDelivery(first_out) = first else {
        panic!("expected RecipientDelivery output");
    };
    let EnvelopeGenerateKeysOutput::RecipientDelivery(second_out) = second else {
        panic!("expected RecipientDelivery output");
    };
    let EnvelopeGenerateKeysOutput::RecipientDelivery(wide_out) = wide else {
        panic!("expected RecipientDelivery output");
    };
    assert_eq!(
        first_out.generated_public_key,
        second_out.generated_public_key
    );
    assert_eq!(
        first_out.generated_secret_key,
        second_out.generated_secret_key
    );
    assert_ne!(first_out.registration_pop, second_out.registration_pop);
    assert_eq!(
        first_out.generated_public_key.form_descriptor(),
        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient
    );
    assert_eq!(
        first_out.generated_secret_key.form_descriptor(),
        EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient
    );
    assert_eq!(
        first_out.registration_pop.form_descriptor(),
        PopStatementFormDescriptor::SchnorrBls12_381Pop
    );
    assert!(first_out.generated_secret_key.expose_for_custody().is_ok());
    assert_ne!(
        wide_out.generated_public_key,
        first_out.generated_public_key
    );
    let snapshot = entropy_sub.snapshot().expect("entropy substitute snapshot");
    assert_eq!(snapshot.emitted_draw_count, 6);
} // generate_keys_succeeds_deterministically_with_fresh_pop_nonces

// Covers: CR-04@v2, LC-08@v2, BRANCH-GENERATE-KEYS-REFUSE-RESUME-BY-KEY@v2, BRANCH-GENERATE-KEYS-REFUSE-UNACCEPTED-FORM@v2
// Contract: generate_keys refuses ResumeByKey, PairwiseDevicePairing role mismatch, ChainPq chain forms, and HolderSeed material with exact whole outer EnvelopeError ReceiptFormRefusal equality and zero inner entropy draws.
// Arrange: healthy concrete plus ResumeByKey, PairwiseDevicePairing, ChainPq, and HolderSeed payloads.
// Act: invoke generate_keys on all four refused payloads.
// Assert: each call equals its exact expected ValueRefusal ReceiptFormRefusal EnvelopeError and performs zero entropy draws.
#[test]
fn generate_keys_refuses_resume_by_key_and_unaccepted_forms() {
    // Arrange
    let (entropy_deps, entropy_sub) = wire_healthy_entropy_deps(102);
    let concrete = build_elgamal_bls12_381_arkworks_concrete(
        entropy_deps,
        wire_real_hashing_deps(),
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let valid_params = EnvelopeGenerateKeysParams {
        plan_params: EnvelopeGenerateKeysPlanParams::RecipientDelivery(
            RecipientGenerateKeysPlanParams {
                chain_forms: SuiteChainFormsIdentifier::Evm,
                signer_commitment_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
        ),
    };
    let holder_seed_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
    };

    // Act
    let resume_err = poll_future_bounded(concrete.generate_keys(
        valid_params,
        EnvelopeGenerateKeysPayload {
            idempotency_key: key,
            invocation: EnvelopeGenerateKeysInvocation::ResumeByKey,
        },
    ))
    .expect_err("ResumeByKey must be refused");
    let pairwise_err = poll_future_bounded(concrete.generate_keys(
        EnvelopeGenerateKeysParams {
            plan_params: EnvelopeGenerateKeysPlanParams::PairwiseDevicePairing(
                PairwiseGenerateKeysPlanParams {
                    hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
                },
            ),
        },
        EnvelopeGenerateKeysPayload {
            idempotency_key: key,
            invocation: EnvelopeGenerateKeysInvocation::Fresh(
                EnvelopeGenerateKeysInput::PairwiseDevicePairing(PairwiseGenerateKeysInput {
                    key_generation_seed: build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                                declared_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
                            }),
                            secret_bytes: Some(vec![0x11_u8; MIN_KEY_GENERATION_SEED_BYTES]),
                        },
                    ),
                    reader_pq_anchor: build_pq_key_commitment(
                        PqKeyCommitmentConstructorParamsOverrides::default(),
                    ),
                }),
            ),
        },
    ))
    .expect_err("PairwiseDevicePairing must be refused");
    let chain_pq_err = poll_future_bounded(concrete.generate_keys(
        EnvelopeGenerateKeysParams {
            plan_params: EnvelopeGenerateKeysPlanParams::RecipientDelivery(
                RecipientGenerateKeysPlanParams {
                    chain_forms: SuiteChainFormsIdentifier::ChainPq,
                    signer_commitment_form:
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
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
                            secret_bytes: Some(vec![0x22_u8; MIN_KEY_GENERATION_SEED_BYTES]),
                        },
                    ),
                    compatibility_suite: build_compatibility_suite_id(
                        CompatibilitySuiteIdConstructorParamsOverrides::default(),
                    ),
                    recipient_principal: build_principal_id(
                        PrincipalIdConstructorParamsOverrides {
                            form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                            ..PrincipalIdConstructorParamsOverrides::default()
                        },
                    ),
                    signer_key_commitment: build_handshake_key_commitment(
                        HandshakeKeyCommitmentConstructorParamsOverrides {
                            form_descriptor: Some(
                                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                            ),
                            ..HandshakeKeyCommitmentConstructorParamsOverrides::default()
                        },
                    ),
                }),
            ),
        },
    ))
    .expect_err("ChainPq must be refused");
    let holder_seed_err = poll_future_bounded(concrete.generate_keys(
        valid_params,
        EnvelopeGenerateKeysPayload {
            idempotency_key: key,
            invocation: EnvelopeGenerateKeysInvocation::Fresh(
                EnvelopeGenerateKeysInput::RecipientDelivery(RecipientGenerateKeysInput {
                    key_generation_seed: build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(holder_seed_form),
                            secret_bytes: Some(vec![0x33_u8; MIN_KEY_GENERATION_SEED_BYTES]),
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
    ))
    .expect_err("HolderSeed must be refused");

    // Assert
    assert_eq!(
        resume_err,
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                    operation: EnvelopeOperation::GenerateKeys,
                },
            },
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    );
    assert_eq!(
        pairwise_err,
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                reason: EnvelopeReceiptRefusalReason::ChannelRoleMismatch {
                    member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                    expected_role: EnvelopeChannelRole::RecipientDelivery,
                    received_role: EnvelopeChannelRole::PairwiseDevicePairing,
                },
            },
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    );
    assert_eq!(
        chain_pq_err,
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                reason: EnvelopeReceiptRefusalReason::DisallowedChainForms {
                    member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                    chain_forms: SuiteChainFormsIdentifier::ChainPq,
                },
            },
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    );
    assert_eq!(
        holder_seed_err,
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                reason: EnvelopeReceiptRefusalReason::SlotFormMismatch {
                    mismatch: EnvelopeSlotFormMismatch::KeyGenerationSeed(holder_seed_form),
                    violated_relation: None,
                },
            },
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    );
    assert_eq!(
        entropy_sub.snapshot().expect("snapshot").emitted_draw_count,
        0
    );
} // generate_keys_refuses_resume_by_key_and_unaccepted_forms

// Covers: CR-04@v2, CR-07@v2, BRANCH-GENERATE-KEYS-REFUSE-INPUT-RECEIPT-OR-SEED-BOUNDS@v2
// Contract: generate_keys refuses malformed compatibility_suite, recipient_principal, and signer_key_commitment receipts with InputReceiptDecode { slot } and refuses out-of-bounds seed widths with SeedWidthOutOfBounds via downcast ElgamalBls12_381ArkworksError equality.
// Arrange: healthy concrete plus malformed CompatibilitySuiteId, PrincipalId(EvmBytes20), HandshakeKeyCommitment(LaunchStageHandshake), and private validate_keygen_seed_bounds helper on width 16.
// Act: invoke generate_keys on each malformed input receipt and validate_keygen_seed_bounds on length 16.
// Assert: each error matches whole outer EnvelopeError equality and downcasts to the exact expected ElgamalBls12_381ArkworksError.
#[test]
fn generate_keys_refuses_malformed_input_receipts_and_seed_bounds() {
    // Arrange
    let (entropy_deps, _sub) = wire_healthy_entropy_deps(103);
    let concrete = build_elgamal_bls12_381_arkworks_concrete(
        entropy_deps,
        wire_real_hashing_deps(),
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let params = EnvelopeGenerateKeysParams {
        plan_params: EnvelopeGenerateKeysPlanParams::RecipientDelivery(
            RecipientGenerateKeysPlanParams {
                chain_forms: SuiteChainFormsIdentifier::Evm,
                signer_commitment_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
        ),
    };
    let good_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
        }),
        secret_bytes: Some(vec![0x41_u8; MIN_KEY_GENERATION_SEED_BYTES]),
    });
    let good_suite =
        build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default());
    let good_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        ..PrincipalIdConstructorParamsOverrides::default()
    });
    let good_signer =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake),
            ..HandshakeKeyCommitmentConstructorParamsOverrides::default()
        });
    let bad_suite = draw_seeded_sample(
        arb_malformed_compatibility_suite_id(good_suite.form_descriptor()),
        0x11,
    );
    let bad_principal = draw_seeded_sample(
        arb_malformed_principal_id(PrincipalIdFormDescriptor::EvmBytes20),
        0x12,
    );
    let bad_signer = draw_seeded_sample(
        arb_malformed_handshake_key_commitment(
            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        ),
        0x13,
    );
    let cases = [
        (
            EnvelopeInputSlot::CompatibilitySuite,
            RecipientGenerateKeysInput {
                key_generation_seed: good_seed.clone(),
                compatibility_suite: bad_suite,
                recipient_principal: good_principal.clone(),
                signer_key_commitment: good_signer.clone(),
            },
        ),
        (
            EnvelopeInputSlot::RecipientPrincipal,
            RecipientGenerateKeysInput {
                key_generation_seed: good_seed.clone(),
                compatibility_suite: good_suite.clone(),
                recipient_principal: bad_principal,
                signer_key_commitment: good_signer,
            },
        ),
        (
            EnvelopeInputSlot::SignerKeyCommitment,
            RecipientGenerateKeysInput {
                key_generation_seed: good_seed,
                compatibility_suite: good_suite,
                recipient_principal: good_principal,
                signer_key_commitment: bad_signer,
            },
        ),
    ];

    // Act
    let results: Vec<(EnvelopeInputSlot, EnvelopeError)> = cases
        .into_iter()
        .map(|(slot, input)| {
            let err = poll_future_bounded(concrete.generate_keys(
                params,
                EnvelopeGenerateKeysPayload {
                    idempotency_key: key,
                    invocation: EnvelopeGenerateKeysInvocation::Fresh(
                        EnvelopeGenerateKeysInput::RecipientDelivery(input),
                    ),
                },
            ))
            .expect_err("malformed input receipt must fail");
            (slot, err)
        })
        .collect();
    let width_err = super::op_keygen_and_pop::validate_keygen_seed_bounds(16)
        .expect_err("16-byte seed width must be refused");

    // Assert
    for (slot, err) in results {
        assert_member_concrete_refusal(
            &err,
            EnvelopeOperation::GenerateKeys,
            ElgamalBls12_381RefusalDetail::InputReceiptDecode { slot },
            None,
        );
    }
    assert_eq!(
        width_err,
        ElgamalBls12_381ArkworksError::new(ElgamalBls12_381ArkworksErrorConstructorParams {
            operation: EnvelopeOperation::GenerateKeys,
            cause: ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
                ElgamalBls12_381RefusalDetail::SeedWidthOutOfBounds {
                    actual_byte_length: 16,
                    min_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
                    max_byte_length: MAX_KEY_GENERATION_SEED_BYTES,
                },
            ),
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    );
} // generate_keys_refuses_malformed_input_receipts_and_seed_bounds
