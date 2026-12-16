//! Unit tests for channel-partitioned `IEnvelopePort` plan-parameter closed-set ordering and secret-free form-descriptor-only `Debug` diagnostics.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::credential_forms::{
    C12MpCredentialMaterialViewOverrides, CredentialForm,
    CredentialProductConstructorParamsOverrides, CredentialProductFormDescriptor, CredentialView,
    MIN_C12_MP_CREDENTIAL_E_REST_BYTES, build_c12_mp_credential_material_view,
    build_credential_product,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductConstructorParamsOverrides,
    EnvelopeSecretKeyView, FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES, MIN_MLWE_SECRET_KEY_BYTES,
    MIN_MLWE_WRAP_COINS_BYTES, MlKem1024PairwiseWrapCoinsViewOverrides,
    MlweEnvelopeSecretKeyViewOverrides, MlweWrapCoinsViewOverrides, WrapCoinsFormDescriptor,
    WrapCoinsProductConstructorParamsOverrides, WrapCoinsView, build_envelope_secret_key_product,
    build_ml_kem_1024_pairwise_wrap_coins_view, build_mlwe_envelope_secret_key_view,
    build_mlwe_wrap_coins_view, build_wrap_coins_product,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;

use crate::declaration::{
    EnvelopeIdentifier, MIN_KEY_GENERATION_SEED_BYTES, MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
    PairwiseGenerateKeysPlanParamsOverrides, PairwiseHpkeKemId, PairwiseUnwrapPlanParamsOverrides,
    PairwiseVerifyPopPlanParamsOverrides, PairwiseWrapPlanParamsOverrides,
    RecipientGenerateKeysPlanParamsOverrides, RecipientUnwrapPlanParamsOverrides,
    RecipientVerifyPopPlanParamsOverrides, RecipientWrapPlanParamsOverrides,
    build_pairwise_generate_keys_plan_params, build_pairwise_unwrap_plan_params,
    build_pairwise_verify_pop_plan_params, build_pairwise_wrap_plan_params,
    build_recipient_generate_keys_plan_params, build_recipient_unwrap_plan_params,
    build_recipient_verify_pop_plan_params, build_recipient_wrap_plan_params,
};

use super::{
    EnvelopeGenerateKeysInput, EnvelopeGenerateKeysInvocation, EnvelopeGenerateKeysOutput,
    EnvelopeGenerateKeysParams, EnvelopeGenerateKeysParamsOverrides,
    EnvelopeGenerateKeysPayloadOverrides, EnvelopeGenerateKeysPlanParams, EnvelopeUnwrapInput,
    EnvelopeUnwrapInvocation, EnvelopeUnwrapOutput, EnvelopeUnwrapParams,
    EnvelopeUnwrapParamsOverrides, EnvelopeUnwrapPayloadOverrides, EnvelopeUnwrapPlanParams,
    EnvelopeVerifyPopParams, EnvelopeVerifyPopParamsOverrides, EnvelopeVerifyPopPlanParams,
    EnvelopeWrapInput, EnvelopeWrapInvocation, EnvelopeWrapParams, EnvelopeWrapParamsOverrides,
    EnvelopeWrapPayloadOverrides, EnvelopeWrapPlanParams, PairwiseGenerateKeysInputOverrides,
    PairwiseUnwrapOutputOverrides, PairwiseWrapInputOverrides, RecipientGenerateKeysInputOverrides,
    RecipientGenerateKeysOutputOverrides, RecipientUnwrapInputOverrides,
    RecipientUnwrapOutputOverrides, RecipientWrapInputOverrides,
    build_envelope_generate_keys_params, build_envelope_generate_keys_payload,
    build_envelope_unwrap_params, build_envelope_unwrap_payload, build_envelope_verify_pop_params,
    build_envelope_wrap_params, build_envelope_wrap_payload, build_pairwise_generate_keys_input,
    build_pairwise_unwrap_output, build_pairwise_wrap_input, build_recipient_generate_keys_input,
    build_recipient_generate_keys_output, build_recipient_unwrap_input,
    build_recipient_unwrap_output, build_recipient_wrap_input,
};

fn assert_strictly_ascending_and_btreeset_canonical<T: Copy + Ord + std::fmt::Debug>(
    expected_ascending: &[T],
    label: &str,
) {
    for pair in expected_ascending.windows(2) {
        if let [left, right] = pair {
            assert!(left < right, "{label}: expected {left:?} < {right:?}");
        }
    }
    let collected: Vec<T> = expected_ascending
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(
        collected.as_slice(),
        expected_ascending,
        "{label}: BTreeSet canonical order"
    );
}

/// Covers: CR-04, LC-08, IW-05
/// Contract: derived Ord on EnvelopeGenerateKeysPlanParams, EnvelopeVerifyPopPlanParams, EnvelopeWrapPlanParams, EnvelopeUnwrapPlanParams, and their *Params wrappers orders RecipientDelivery strictly ahead of PairwiseDevicePairing and orders intra-variant pairs by their declared fields.
/// Arrange: ordered RecipientDelivery and PairwiseDevicePairing instances across all four *PlanParams enums differing in outer variant and in each individual inner field.
/// Act: compare adjacent pairs under Ord and collect reversed slices into BTreeSet across all four *PlanParams enums and their *Params wrappers.
/// Assert: every sequence is strictly ascending under Ord, reversed BTreeSet collection reproduces canonical variant-then-field order, and *Params wrappers preserve identical ordering.
#[test]
fn plan_params_closed_sets_order_variants_and_fields_canonically() {
    // Arrange
    let admitted_chain_forms = EnvelopeIdentifier::MlweCat5.admitted_chain_forms();
    let evm_chain_forms = admitted_chain_forms[0];
    let pq_chain_forms = admitted_chain_forms[1];

    let keygen_order = [
        EnvelopeGenerateKeysPlanParams::RecipientDelivery(
            build_recipient_generate_keys_plan_params(RecipientGenerateKeysPlanParamsOverrides {
                chain_forms: Some(evm_chain_forms),
                signer_commitment_form: Some(
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                ),
            }),
        ),
        EnvelopeGenerateKeysPlanParams::RecipientDelivery(
            build_recipient_generate_keys_plan_params(RecipientGenerateKeysPlanParamsOverrides {
                chain_forms: Some(evm_chain_forms),
                signer_commitment_form: Some(
                    HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                ),
            }),
        ),
        EnvelopeGenerateKeysPlanParams::RecipientDelivery(
            build_recipient_generate_keys_plan_params(RecipientGenerateKeysPlanParamsOverrides {
                chain_forms: Some(pq_chain_forms),
                signer_commitment_form: Some(
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                ),
            }),
        ),
        EnvelopeGenerateKeysPlanParams::PairwiseDevicePairing(
            build_pairwise_generate_keys_plan_params(PairwiseGenerateKeysPlanParamsOverrides {
                hpke_kem_id: Some(PairwiseHpkeKemId::PureMlKem1024),
            }),
        ),
        EnvelopeGenerateKeysPlanParams::PairwiseDevicePairing(
            build_pairwise_generate_keys_plan_params(PairwiseGenerateKeysPlanParamsOverrides {
                hpke_kem_id: Some(PairwiseHpkeKemId::HybridMlKem1024P384),
            }),
        ),
    ];

    let verify_pop_order = [
        EnvelopeVerifyPopPlanParams::RecipientDelivery(build_recipient_verify_pop_plan_params(
            RecipientVerifyPopPlanParamsOverrides {
                chain_forms: Some(evm_chain_forms),
                signer_commitment_form: Some(
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                ),
            },
        )),
        EnvelopeVerifyPopPlanParams::RecipientDelivery(build_recipient_verify_pop_plan_params(
            RecipientVerifyPopPlanParamsOverrides {
                chain_forms: Some(evm_chain_forms),
                signer_commitment_form: Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner),
            },
        )),
        EnvelopeVerifyPopPlanParams::RecipientDelivery(build_recipient_verify_pop_plan_params(
            RecipientVerifyPopPlanParamsOverrides {
                chain_forms: Some(pq_chain_forms),
                signer_commitment_form: Some(
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                ),
            },
        )),
        EnvelopeVerifyPopPlanParams::PairwiseDevicePairing(build_pairwise_verify_pop_plan_params(
            PairwiseVerifyPopPlanParamsOverrides {
                hpke_kem_id: Some(PairwiseHpkeKemId::PureMlKem1024),
            },
        )),
        EnvelopeVerifyPopPlanParams::PairwiseDevicePairing(build_pairwise_verify_pop_plan_params(
            PairwiseVerifyPopPlanParamsOverrides {
                hpke_kem_id: Some(PairwiseHpkeKemId::HybridMlKem1024P384),
            },
        )),
    ];

    let wrap_order = [
        EnvelopeWrapPlanParams::RecipientDelivery(build_recipient_wrap_plan_params(
            RecipientWrapPlanParamsOverrides {
                credential_form: Some(CredentialForm::C12MpCat5Asset),
                commit_mode: Some(SingleUseCommitMode::OutputEmission),
            },
        )),
        EnvelopeWrapPlanParams::RecipientDelivery(build_recipient_wrap_plan_params(
            RecipientWrapPlanParamsOverrides {
                credential_form: Some(CredentialForm::C12MpCat5Asset),
                commit_mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            },
        )),
        EnvelopeWrapPlanParams::RecipientDelivery(build_recipient_wrap_plan_params(
            RecipientWrapPlanParamsOverrides {
                credential_form: Some(CredentialForm::C12MpCat3Asset),
                commit_mode: Some(SingleUseCommitMode::OutputEmission),
            },
        )),
        EnvelopeWrapPlanParams::PairwiseDevicePairing(build_pairwise_wrap_plan_params(
            PairwiseWrapPlanParamsOverrides {
                hpke_kem_id: Some(PairwiseHpkeKemId::PureMlKem1024),
                commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
            },
        )),
        EnvelopeWrapPlanParams::PairwiseDevicePairing(build_pairwise_wrap_plan_params(
            PairwiseWrapPlanParamsOverrides {
                hpke_kem_id: Some(PairwiseHpkeKemId::PureMlKem1024),
                commit_mode: Some(SingleUseCommitMode::OutputEmission),
            },
        )),
        EnvelopeWrapPlanParams::PairwiseDevicePairing(build_pairwise_wrap_plan_params(
            PairwiseWrapPlanParamsOverrides {
                hpke_kem_id: Some(PairwiseHpkeKemId::HybridMlKem1024P384),
                commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
            },
        )),
    ];

    let unwrap_order = [
        EnvelopeUnwrapPlanParams::RecipientDelivery(build_recipient_unwrap_plan_params(
            RecipientUnwrapPlanParamsOverrides {
                credential_form: Some(CredentialForm::C12MpCat5Asset),
            },
        )),
        EnvelopeUnwrapPlanParams::RecipientDelivery(build_recipient_unwrap_plan_params(
            RecipientUnwrapPlanParamsOverrides {
                credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
            },
        )),
        EnvelopeUnwrapPlanParams::RecipientDelivery(build_recipient_unwrap_plan_params(
            RecipientUnwrapPlanParamsOverrides {
                credential_form: Some(CredentialForm::C12MpCat3Asset),
            },
        )),
        EnvelopeUnwrapPlanParams::PairwiseDevicePairing(build_pairwise_unwrap_plan_params(
            PairwiseUnwrapPlanParamsOverrides {
                hpke_kem_id: Some(PairwiseHpkeKemId::PureMlKem1024),
            },
        )),
        EnvelopeUnwrapPlanParams::PairwiseDevicePairing(build_pairwise_unwrap_plan_params(
            PairwiseUnwrapPlanParamsOverrides {
                hpke_kem_id: Some(PairwiseHpkeKemId::HybridMlKem1024P384),
            },
        )),
    ];

    // Act
    let keygen_params_order: Vec<EnvelopeGenerateKeysParams> = keygen_order
        .into_iter()
        .map(|plan_params| {
            build_envelope_generate_keys_params(EnvelopeGenerateKeysParamsOverrides {
                plan_params: Some(plan_params),
            })
        })
        .collect();
    let verify_params_order: Vec<EnvelopeVerifyPopParams> = verify_pop_order
        .into_iter()
        .map(|plan_params| {
            build_envelope_verify_pop_params(EnvelopeVerifyPopParamsOverrides {
                plan_params: Some(plan_params),
            })
        })
        .collect();
    let wrap_params_order: Vec<EnvelopeWrapParams> = wrap_order
        .into_iter()
        .map(|plan_params| {
            build_envelope_wrap_params(EnvelopeWrapParamsOverrides {
                plan_params: Some(plan_params),
            })
        })
        .collect();
    let unwrap_params_order: Vec<EnvelopeUnwrapParams> = unwrap_order
        .into_iter()
        .map(|plan_params| {
            build_envelope_unwrap_params(EnvelopeUnwrapParamsOverrides {
                plan_params: Some(plan_params),
            })
        })
        .collect();

    // Assert
    assert_strictly_ascending_and_btreeset_canonical(
        &keygen_order,
        "EnvelopeGenerateKeysPlanParams",
    );
    assert_strictly_ascending_and_btreeset_canonical(
        &verify_pop_order,
        "EnvelopeVerifyPopPlanParams",
    );
    assert_strictly_ascending_and_btreeset_canonical(&wrap_order, "EnvelopeWrapPlanParams");
    assert_strictly_ascending_and_btreeset_canonical(&unwrap_order, "EnvelopeUnwrapPlanParams");
    assert_strictly_ascending_and_btreeset_canonical(
        &keygen_params_order,
        "EnvelopeGenerateKeysParams",
    );
    assert_strictly_ascending_and_btreeset_canonical(
        &verify_params_order,
        "EnvelopeVerifyPopParams",
    );
    assert_strictly_ascending_and_btreeset_canonical(&wrap_params_order, "EnvelopeWrapParams");
    assert_strictly_ascending_and_btreeset_canonical(&unwrap_params_order, "EnvelopeUnwrapParams");
} // plan_params_closed_sets_order_variants_and_fields_canonically

/// Covers: CR-04, IW-05
/// Contract: Debug formatting on every secret- and single-use-bearing boundary input, invocation, payload, and output renders closed form descriptors without leaking embedded secret or single-use bytes.
/// Arrange: distinct ASCII secret markers embedded in key_generation_seed, generated_secret_key, credential_payload, pairwise_secrets_payload, wrap_coins, recipient_secret_key, decrypted_credential, and synced_envelope_secrets across RecipientDelivery and PairwiseDevicePairing boundaries.
/// Act: format Debug text on all secret- and single-use-bearing payloads and outputs.
/// Assert: every Debug string includes its closed form-descriptor identifier and omits every embedded ASCII secret marker.
#[test]
fn secret_and_single_use_boundary_types_render_form_descriptors_without_leaking_secret_bytes() {
    // Arrange
    let seed_marker = "KEYGEN_SEED_SECRET_MARKER_32_BY!";
    let sk_marker = "MLWE_SHORT_SECRET_KEY_MARKER_16B";
    let cred_marker = "DECRYPTED_CRED_E_REST_MARKER_16B";
    let sync_marker = "PAIRWISE_SYNC_SECRET_MARKER_16B!";
    let mlwe_coin_marker = "MLWE_WRAP_COINS_SECRET_MARKER16B";
    let pair_coin_marker = "PAIRWISE_HEDGED_COIN_M_SECRET32!";

    let marked_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
        }),
        secret_bytes: Some(seed_marker.as_bytes().to_vec()),
    });
    let marked_sk =
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient),
            view: Some(EnvelopeSecretKeyView::ModuleLweCat5Recipient(
                build_mlwe_envelope_secret_key_view(MlweEnvelopeSecretKeyViewOverrides {
                    suite_id: None,
                    short_secret_s_b: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::RecipientEnvelopeSecret {
                                declared_byte_length: MIN_MLWE_SECRET_KEY_BYTES,
                            }),
                            secret_bytes: Some(
                                sk_marker
                                    .as_bytes()
                                    .repeat(MIN_MLWE_SECRET_KEY_BYTES / sk_marker.len()),
                            ),
                        },
                    )),
                }),
            )),
        });
    let marked_cred = build_credential_product(CredentialProductConstructorParamsOverrides {
        form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat5Asset),
        view: Some(CredentialView::C12MpCat5Asset(
            build_c12_mp_credential_material_view(C12MpCredentialMaterialViewOverrides {
                parameter_set_digest: None,
                e_rest: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                            declared_byte_length: MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                        }),
                        secret_bytes: Some(
                            cred_marker
                                .as_bytes()
                                .repeat(MIN_C12_MP_CREDENTIAL_E_REST_BYTES / cred_marker.len()),
                        ),
                    },
                )),
            }),
        )),
    });
    let marked_sync_secrets = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES * 2,
        }),
        secret_bytes: Some(sync_marker.as_bytes().to_vec()),
    });
    let marked_mlwe_coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
        view: Some(WrapCoinsView::C12MpCat5AssetMlwe(
            build_mlwe_wrap_coins_view(MlweWrapCoinsViewOverrides {
                parameter_set_digest: None,
                lattice_wrap_coins: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                            declared_byte_length: MIN_MLWE_WRAP_COINS_BYTES,
                        }),
                        secret_bytes: Some(
                            mlwe_coin_marker
                                .as_bytes()
                                .repeat(MIN_MLWE_WRAP_COINS_BYTES / mlwe_coin_marker.len()),
                        ),
                    },
                )),
            }),
        )),
    });
    let marked_pairwise_coins =
        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
            view: Some(WrapCoinsView::MlKem1024PairwiseSecretSync(
                build_ml_kem_1024_pairwise_wrap_coins_view(
                    MlKem1024PairwiseWrapCoinsViewOverrides {
                        transcript_digest: None,
                        hedged_mlkem_coin_m: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(
                                    SecretFormDescriptor::EphemeralPairingSecret {
                                        declared_byte_length:
                                            FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
                                    },
                                ),
                                secret_bytes: Some(pair_coin_marker.as_bytes().to_vec()),
                            },
                        )),
                    },
                ),
            )),
        });

    let recipient_keygen_payload =
        build_envelope_generate_keys_payload(EnvelopeGenerateKeysPayloadOverrides {
            idempotency_key: None,
            invocation: Some(EnvelopeGenerateKeysInvocation::Fresh(
                EnvelopeGenerateKeysInput::RecipientDelivery(build_recipient_generate_keys_input(
                    RecipientGenerateKeysInputOverrides {
                        key_generation_seed: Some(marked_seed.clone()),
                        ..RecipientGenerateKeysInputOverrides::default()
                    },
                )),
            )),
        });
    let pairwise_keygen_payload =
        build_envelope_generate_keys_payload(EnvelopeGenerateKeysPayloadOverrides {
            idempotency_key: None,
            invocation: Some(EnvelopeGenerateKeysInvocation::Fresh(
                EnvelopeGenerateKeysInput::PairwiseDevicePairing(
                    build_pairwise_generate_keys_input(PairwiseGenerateKeysInputOverrides {
                        key_generation_seed: Some(marked_seed),
                        reader_pq_anchor: None,
                    }),
                ),
            )),
        });
    let keygen_out = EnvelopeGenerateKeysOutput::RecipientDelivery(
        build_recipient_generate_keys_output(RecipientGenerateKeysOutputOverrides {
            generated_secret_key: Some(marked_sk.clone()),
            ..RecipientGenerateKeysOutputOverrides::default()
        }),
    );
    let recipient_wrap_payload = build_envelope_wrap_payload(EnvelopeWrapPayloadOverrides {
        idempotency_key: None,
        invocation: Some(EnvelopeWrapInvocation::Fresh(Box::new(
            EnvelopeWrapInput::RecipientDelivery(build_recipient_wrap_input(
                RecipientWrapInputOverrides {
                    credential_payload: Some(marked_cred.clone()),
                    wrap_coins: Some(marked_mlwe_coins),
                    ..RecipientWrapInputOverrides::default()
                },
            )),
        ))),
    });
    let pairwise_wrap_payload = build_envelope_wrap_payload(EnvelopeWrapPayloadOverrides {
        idempotency_key: None,
        invocation: Some(EnvelopeWrapInvocation::Fresh(Box::new(
            EnvelopeWrapInput::PairwiseDevicePairing(build_pairwise_wrap_input(
                PairwiseWrapInputOverrides {
                    pairwise_secrets_payload: Some(marked_sync_secrets.clone()),
                    wrap_coins: Some(marked_pairwise_coins),
                    ..PairwiseWrapInputOverrides::default()
                },
            )),
        ))),
    });
    let recipient_unwrap_payload = build_envelope_unwrap_payload(EnvelopeUnwrapPayloadOverrides {
        idempotency_key: None,
        invocation: Some(EnvelopeUnwrapInvocation::Fresh(
            EnvelopeUnwrapInput::RecipientDelivery(build_recipient_unwrap_input(
                RecipientUnwrapInputOverrides {
                    recipient_secret_key: Some(marked_sk),
                    ..RecipientUnwrapInputOverrides::default()
                },
            )),
        )),
    });
    let recipient_unwrap_out = EnvelopeUnwrapOutput::RecipientDelivery(
        build_recipient_unwrap_output(RecipientUnwrapOutputOverrides {
            decrypted_credential: Some(marked_cred),
        }),
    );
    let pairwise_unwrap_out = EnvelopeUnwrapOutput::PairwiseDevicePairing(
        build_pairwise_unwrap_output(PairwiseUnwrapOutputOverrides {
            synced_secrets_form: None,
            synced_envelope_secrets: Some(marked_sync_secrets),
        }),
    );

    // Act
    let rendered = [
        (
            "recipient_keygen_payload",
            format!("{recipient_keygen_payload:?}"),
            "DerivedKeyMaterial",
        ),
        (
            "pairwise_keygen_payload",
            format!("{pairwise_keygen_payload:?}"),
            "DerivedKeyMaterial",
        ),
        (
            "keygen_out",
            format!("{keygen_out:?}"),
            "ModuleLweCat5Recipient",
        ),
        (
            "recipient_wrap_payload",
            format!("{recipient_wrap_payload:?}"),
            "C12MpCat5Asset",
        ),
        (
            "pairwise_wrap_payload",
            format!("{pairwise_wrap_payload:?}"),
            "MlKem1024PairwiseSecretSync",
        ),
        (
            "recipient_unwrap_payload",
            format!("{recipient_unwrap_payload:?}"),
            "ModuleLweCat5Recipient",
        ),
        (
            "recipient_unwrap_out",
            format!("{recipient_unwrap_out:?}"),
            "C12MpCat5Asset",
        ),
        (
            "pairwise_unwrap_out",
            format!("{pairwise_unwrap_out:?}"),
            "RecipientEnvelopeSecret",
        ),
    ];

    // Assert
    let forbidden_markers = [
        seed_marker,
        sk_marker,
        cred_marker,
        sync_marker,
        mlwe_coin_marker,
        pair_coin_marker,
    ];
    for (label, debug_text, expected_descriptor_token) in &rendered {
        assert!(
            debug_text.contains(expected_descriptor_token),
            "{label}: expected descriptor token `{expected_descriptor_token}` in `{debug_text}`"
        );
        for marker in forbidden_markers {
            assert!(
                !debug_text.contains(marker),
                "{label}: Debug leaked secret marker `{marker}`"
            );
        }
    }
} // secret_and_single_use_boundary_types_render_form_descriptors_without_leaking_secret_bytes
