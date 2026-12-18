//! Seeded `proptest` seed/pairwise-secret boundary strategies and accepted stage-plan / `EnvelopeCallInput` strategies for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    MIN_SECRET_BYTE_LENGTH, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
};
use proptest::collection;
use proptest::prelude::{Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, arb_credential_product_for_form,
};
use protocol_products::deployment_identity::{
    arb_compatibility_suite_id, arb_parameter_set_digest, arb_principal_id_for_form,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, WrapCoinsFormDescriptor, arb_envelope_product_for_form,
    arb_envelope_public_key_product_for_form, arb_envelope_secret_key_product_for_form,
    arb_pop_statement_product_for_form, arb_wrap_coins_product_for_form,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, arb_handshake_key_commitment_for_form,
    arb_pq_key_commitment_for_form,
};

use crate::declaration::{
    EnvelopeMemberDeclaration, EnvelopeOperation, EnvelopeStagePlanParams,
    MAX_KEY_GENERATION_SEED_BYTES, MAX_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
    MIN_KEY_GENERATION_SEED_BYTES, MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
};
use crate::port::{
    EnvelopeGenerateKeysInput, EnvelopeUnwrapInput, EnvelopeVerifyPopInput, EnvelopeWrapInput,
    PairwiseGenerateKeysInput, PairwiseUnwrapInput, PairwiseVerifyPopInput, PairwiseWrapInput,
    RecipientGenerateKeysInput, RecipientUnwrapInput, RecipientVerifyPopInput, RecipientWrapInput,
};

use super::interface::{
    EnvelopeAcceptedGenerateKeysFixtureStrategy, EnvelopeAcceptedStageFixture, EnvelopeCallInput,
    EnvelopeCallInputStrategy, EnvelopeStagePlanParamsStrategy, SecretWrapperStrategy,
};
use super::mock_proptest_accepted::{
    build_initial_anchor_with_byte, make_secret_form_descriptor, pairwise_envelope_form_for_kem,
    required_accepted_stage_plans,
};

fn arb_tiled_secret_for_lengths(
    material_kind: SecretMaterialKind,
    length_strategy: super::interface_contract::SecretByteLengthStrategy,
) -> SecretWrapperStrategy {
    (
        length_strategy,
        1_u8..=u8::MAX,
        collection::vec(any::<u8>(), 32),
    )
        .prop_map(move |(declared_byte_length, first_byte, tile)| {
            let mut secret_bytes = Vec::with_capacity(declared_byte_length);
            for idx in 0..declared_byte_length {
                secret_bytes.push(tile[idx % tile.len()]);
            }
            if let Some(first) = secret_bytes.first_mut() {
                *first = first_byte;
            }
            SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: make_secret_form_descriptor(material_kind, declared_byte_length),
                secret_bytes,
            })
            .expect("tiled non-zero secret buffer matches declared_byte_length")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for key-generation seeds of `material_kind` covering exact `32` B, exact `64` B, and `33..=63` B widths.
pub fn arb_key_generation_seed_secret_for_material(
    material_kind: SecretMaterialKind,
) -> SecretWrapperStrategy {
    let lengths = prop_oneof![
        Just(MIN_KEY_GENERATION_SEED_BYTES),
        Just(MAX_KEY_GENERATION_SEED_BYTES),
        (MIN_KEY_GENERATION_SEED_BYTES + 1)..=(MAX_KEY_GENERATION_SEED_BYTES - 1),
    ]
    .boxed();
    arb_tiled_secret_for_lengths(material_kind, lengths)
}

/// Multi-sample seeded `proptest` strategy for admitted key-generation seeds across `DerivedKeyMaterial` and `EntropyDraw` (`32..=64` B).
pub fn arb_key_generation_seed_secret() -> SecretWrapperStrategy {
    prop_oneof![
        arb_key_generation_seed_secret_for_material(SecretMaterialKind::DerivedKeyMaterial),
        arb_key_generation_seed_secret_for_material(SecretMaterialKind::EntropyDraw),
    ]
    .boxed()
}

/// Multi-sample seeded `proptest` strategy for out-of-bounds key-generation seeds (`31` B, `1..31` B, `65` B, and `66..=128` B) under admitted seed material kinds.
pub fn arb_out_of_bounds_key_generation_seed_secret() -> SecretWrapperStrategy {
    let just_below = MIN_KEY_GENERATION_SEED_BYTES - 1;
    let just_above = MAX_KEY_GENERATION_SEED_BYTES + 1;
    let lengths = prop_oneof![
        Just(just_below),
        MIN_SECRET_BYTE_LENGTH..just_below,
        Just(just_above),
        (just_above + 1)..=128_usize,
    ]
    .boxed();
    prop_oneof![
        arb_tiled_secret_for_lengths(SecretMaterialKind::DerivedKeyMaterial, lengths.clone()),
        arb_tiled_secret_for_lengths(SecretMaterialKind::EntropyDraw, lengths),
    ]
    .boxed()
}

/// Multi-sample seeded `proptest` strategy for `Q17g` pairwise `RecipientEnvelopeSecret` bundles covering exact `16` B, exact `262_128` B, and interior widths.
pub fn arb_pairwise_secrets_payload_secret() -> SecretWrapperStrategy {
    let lengths = prop_oneof![
        Just(MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES),
        Just(MAX_PAIRWISE_PLAINTEXT_SECRETS_BYTES),
        (MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES + 1)..=512_usize,
        513_usize..MAX_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
    ]
    .boxed();
    arb_tiled_secret_for_lengths(SecretMaterialKind::RecipientEnvelopeSecret, lengths)
}

/// Multi-sample seeded `proptest` strategy for out-of-bounds `Q17g` pairwise `RecipientEnvelopeSecret` bundles (`15` B / `1..=15` B and `262_129` B / `262_129..=262_272` B).
pub fn arb_out_of_bounds_pairwise_secrets_payload_secret() -> SecretWrapperStrategy {
    let just_below = MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES - 1;
    let just_above = MAX_PAIRWISE_PLAINTEXT_SECRETS_BYTES + 1;
    let lengths = prop_oneof![
        Just(just_below),
        MIN_SECRET_BYTE_LENGTH..=just_below,
        Just(just_above),
        just_above..=262_272_usize,
    ]
    .boxed();
    arb_tiled_secret_for_lengths(SecretMaterialKind::RecipientEnvelopeSecret, lengths)
}

/// Multi-sample seeded `proptest` strategy selecting uniformly across every [`EnvelopeStagePlanParams`] accepted by `declaration`.
pub fn arb_accepted_envelope_stage_plan_params(
    declaration: &EnvelopeMemberDeclaration,
) -> EnvelopeStagePlanParamsStrategy {
    let arms: Vec<EnvelopeStagePlanParamsStrategy> = required_accepted_stage_plans(declaration)
        .into_iter()
        .map(|plan| Just(plan).boxed())
        .collect();
    Union::new(arms).boxed()
}

/// Multi-sample seeded `proptest` strategy generating accepted [`EnvelopeCallInput`] tuples for `(declaration, plan_params)`.
pub fn arb_accepted_envelope_call_input_for_plan(
    declaration: &EnvelopeMemberDeclaration,
    plan_params: EnvelopeStagePlanParams,
) -> EnvelopeCallInputStrategy {
    let pk_form = declaration.public_key_form();
    let sk_form = declaration.secret_key_form();
    let pop_form = declaration.pop_statement_form();

    match plan_params {
        EnvelopeStagePlanParams::RecipientGenerateKeys(plan) => (
            arb_key_generation_seed_secret(),
            arb_compatibility_suite_id(),
            arb_principal_id_for_form(plan.chain_forms.principal_form()),
            arb_handshake_key_commitment_for_form(plan.signer_commitment_form),
        )
            .prop_map(
                |(
                    key_generation_seed,
                    compatibility_suite,
                    recipient_principal,
                    signer_key_commitment,
                )| {
                    EnvelopeCallInput::GenerateKeys(EnvelopeGenerateKeysInput::RecipientDelivery(
                        RecipientGenerateKeysInput {
                            key_generation_seed,
                            compatibility_suite,
                            recipient_principal,
                            signer_key_commitment,
                        },
                    ))
                },
            )
            .boxed(),
        EnvelopeStagePlanParams::PairwiseGenerateKeys(_plan) => (
            arb_key_generation_seed_secret(),
            arb_pq_key_commitment_for_form(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        )
            .prop_map(|(key_generation_seed, reader_pq_anchor)| {
                EnvelopeCallInput::GenerateKeys(EnvelopeGenerateKeysInput::PairwiseDevicePairing(
                    PairwiseGenerateKeysInput {
                        key_generation_seed,
                        reader_pq_anchor,
                    },
                ))
            })
            .boxed(),
        EnvelopeStagePlanParams::RecipientVerifyPop(plan) => (
            arb_envelope_public_key_product_for_form(pk_form),
            arb_pop_statement_product_for_form(pop_form),
            arb_compatibility_suite_id(),
            arb_principal_id_for_form(plan.chain_forms.principal_form()),
            arb_handshake_key_commitment_for_form(plan.signer_commitment_form),
        )
            .prop_map(
                |(
                    recipient_public_key,
                    pop_statement,
                    compatibility_suite,
                    recipient_principal,
                    signer_key_commitment,
                )| {
                    EnvelopeCallInput::VerifyPop(EnvelopeVerifyPopInput::RecipientDelivery(
                        RecipientVerifyPopInput {
                            recipient_public_key,
                            pop_statement,
                            compatibility_suite,
                            recipient_principal,
                            signer_key_commitment,
                        },
                    ))
                },
            )
            .boxed(),
        EnvelopeStagePlanParams::PairwiseVerifyPop(_plan) => (
            arb_envelope_public_key_product_for_form(pk_form),
            arb_pop_statement_product_for_form(pop_form),
            arb_pq_key_commitment_for_form(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        )
            .prop_map(|(recipient_public_key, pop_statement, reader_pq_anchor)| {
                EnvelopeCallInput::VerifyPop(EnvelopeVerifyPopInput::PairwiseDevicePairing(
                    PairwiseVerifyPopInput {
                        recipient_public_key,
                        pop_statement,
                        reader_pq_anchor,
                    },
                ))
            })
            .boxed(),
        EnvelopeStagePlanParams::RecipientWrap(plan) => {
            let cred_form =
                CredentialProductFormDescriptor::from_credential_form(plan.credential_form);
            let env_form =
                EnvelopeProductFormDescriptor::from_credential_form(plan.credential_form);
            let coins_form = WrapCoinsFormDescriptor::from_envelope_form(env_form);
            (
                arb_envelope_public_key_product_for_form(pk_form),
                arb_parameter_set_digest(),
                arb_credential_product_for_form(cred_form),
                arb_wrap_coins_product_for_form(coins_form),
            )
                .prop_map(
                    |(
                        recipient_public_key,
                        parameter_set_digest,
                        credential_payload,
                        wrap_coins,
                    )| {
                        EnvelopeCallInput::Wrap(Box::new(EnvelopeWrapInput::RecipientDelivery(
                            RecipientWrapInput {
                                recipient_public_key,
                                parameter_set_digest,
                                credential_payload,
                                wrap_coins,
                            },
                        )))
                    },
                )
                .boxed()
        }
        EnvelopeStagePlanParams::PairwiseWrap(plan) => {
            let env_form = pairwise_envelope_form_for_kem(plan.hpke_kem_id);
            let coins_form = WrapCoinsFormDescriptor::from_envelope_form(env_form);
            (
                arb_envelope_public_key_product_for_form(pk_form),
                arb_pq_key_commitment_for_form(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                arb_pq_key_commitment_for_form(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                arb_pairwise_secrets_payload_secret(),
                arb_wrap_coins_product_for_form(coins_form),
            )
                .prop_map(
                    |(
                        recipient_public_key,
                        root_pq_anchor,
                        candidate_reader_anchor,
                        pairwise_secrets_payload,
                        wrap_coins,
                    )| {
                        let reader_pq_anchor = if candidate_reader_anchor == root_pq_anchor {
                            let alt = build_initial_anchor_with_byte(0xAC);
                            if alt == root_pq_anchor {
                                build_initial_anchor_with_byte(0xBD)
                            } else {
                                alt
                            }
                        } else {
                            candidate_reader_anchor
                        };
                        EnvelopeCallInput::Wrap(Box::new(EnvelopeWrapInput::PairwiseDevicePairing(
                            PairwiseWrapInput {
                                recipient_public_key,
                                root_pq_anchor,
                                reader_pq_anchor,
                                pairwise_secrets_payload,
                                wrap_coins,
                            },
                        )))
                    },
                )
                .boxed()
        }
        EnvelopeStagePlanParams::RecipientUnwrap(plan) => {
            let env_form =
                EnvelopeProductFormDescriptor::from_credential_form(plan.credential_form);
            (
                arb_envelope_secret_key_product_for_form(sk_form),
                arb_envelope_public_key_product_for_form(pk_form),
                arb_parameter_set_digest(),
                arb_envelope_product_for_form(env_form),
            )
                .prop_map(
                    |(
                        recipient_secret_key,
                        recipient_public_key,
                        parameter_set_digest,
                        wrapped_envelope,
                    )| {
                        EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::RecipientDelivery(
                            RecipientUnwrapInput {
                                recipient_secret_key,
                                recipient_public_key,
                                parameter_set_digest,
                                wrapped_envelope,
                            },
                        ))
                    },
                )
                .boxed()
        }
        EnvelopeStagePlanParams::PairwiseUnwrap(plan) => {
            let env_form = pairwise_envelope_form_for_kem(plan.hpke_kem_id);
            (
                arb_envelope_secret_key_product_for_form(sk_form),
                arb_envelope_public_key_product_for_form(pk_form),
                arb_pq_key_commitment_for_form(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                arb_pq_key_commitment_for_form(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                arb_envelope_product_for_form(env_form),
            )
                .prop_map(
                    |(
                        recipient_secret_key,
                        recipient_public_key,
                        root_pq_anchor,
                        candidate_reader_anchor,
                        wrapped_envelope,
                    )| {
                        let reader_pq_anchor = if candidate_reader_anchor == root_pq_anchor {
                            let alt = build_initial_anchor_with_byte(0xAC);
                            if alt == root_pq_anchor {
                                build_initial_anchor_with_byte(0xBD)
                            } else {
                                alt
                            }
                        } else {
                            candidate_reader_anchor
                        };
                        EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::PairwiseDevicePairing(
                            PairwiseUnwrapInput {
                                recipient_secret_key,
                                recipient_public_key,
                                root_pq_anchor,
                                reader_pq_anchor,
                                wrapped_envelope,
                            },
                        ))
                    },
                )
                .boxed()
        }
    }
}

/// Multi-sample seeded `proptest` strategy generating accepted `GenerateKeys` [`EnvelopeAcceptedStageFixture`] records for `declaration`.
pub fn arb_accepted_generate_keys_stage_fixture(
    declaration: &EnvelopeMemberDeclaration,
) -> EnvelopeAcceptedGenerateKeysFixtureStrategy {
    let gen_plans: Vec<EnvelopeStagePlanParams> = required_accepted_stage_plans(declaration)
        .into_iter()
        .filter(|plan| plan.operation() == EnvelopeOperation::GenerateKeys)
        .collect();
    let arms: Vec<EnvelopeAcceptedGenerateKeysFixtureStrategy> = gen_plans
        .into_iter()
        .map(|plan_params| {
            (
                1_u8..=u8::MAX,
                arb_accepted_envelope_call_input_for_plan(declaration, plan_params),
            )
                .prop_map(move |(corr_byte, input)| {
                    let idempotency_key = build_stage_idempotency_key(
                        StageIdempotencyKeyConstructorParamsOverrides {
                            scope_kind: Some(IdempotencyScopeKind::StageExecution),
                            correlation_id: Some([corr_byte; CORRELATION_ID_BYTE_LENGTH]),
                            stage_identity_digest: Some(
                                [corr_byte; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
                            ),
                            issued_at_unix_millis: None,
                        },
                    );
                    EnvelopeAcceptedStageFixture {
                        plan_params,
                        idempotency_key,
                        input,
                    }
                })
                .boxed()
        })
        .collect();
    Union::new(arms).boxed()
}
