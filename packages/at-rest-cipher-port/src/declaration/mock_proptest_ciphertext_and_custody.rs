//! Multi-sample seeded `proptest` valid-form builders for [`super::AtRestCiphertextProduct`] and move-only [`super::AtRestCustodySubject`].

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use proptest::prelude::{Just, Strategy};
use proptest::prop_oneof;
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, arb_issuance_secret_product_for_form,
};
use protocol_products::deployment_identity::arb_single_use_deployment_id;
use protocol_products::envelope_and_pop_forms::{
    AES_256_GCM_TAG_BYTES, EnvelopeSecretKeyFormDescriptor,
    arb_envelope_secret_key_product_for_form,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor, arb_claim_voucher_product_for_form,
    arb_signed_intent_product_for_form,
};

use super::interface::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherSuiteIdentifier, AtRestCiphertextFormDescriptor,
    AtRestCiphertextStrategy, AtRestContextFormDescriptor, AtRestCustodyPurpose,
    AtRestCustodySubject, AtRestCustodySubjectStrategy, AtRestPlaintextFormDescriptor,
    DeviceCustodyRole, InternalCustodyStrategyVec, MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
    MIN_AT_REST_PLAINTEXT_BYTES, MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES, PlaintextByteBounds,
};
use super::mock_products::{
    AtRestCiphertextConstructorParamsOverrides, AtRestCiphertextViewOverrides,
    build_at_rest_ciphertext_product, build_at_rest_ciphertext_view,
    default_plaintext_form_for_context,
};
use super::mock_proptest::{arb_nonzero_bytes64, arb_nonzero_nonce};

/// Emits valid [`super::AtRestCiphertextProduct`] instances for a single [`AtRestCiphertextFormDescriptor`].
pub fn arb_at_rest_ciphertext_product_for_form(
    form_descriptor: AtRestCiphertextFormDescriptor,
) -> AtRestCiphertextStrategy {
    let bounds = form_descriptor
        .ciphertext_and_tag_byte_bounds()
        .unwrap_or(PlaintextByteBounds {
            min_bytes: MIN_AT_REST_PLAINTEXT_BYTES.saturating_add(AES_256_GCM_TAG_BYTES),
            max_bytes: AT_REST_AES_256_KEY_BYTES.saturating_add(AES_256_GCM_TAG_BYTES),
        });
    let len_strategy = if bounds.min_bytes == bounds.max_bytes {
        Just(bounds.min_bytes).boxed()
    } else {
        let mid_hi = bounds.min_bytes.saturating_add(256).min(bounds.max_bytes);
        prop_oneof![
            Just(bounds.min_bytes),
            bounds.min_bytes..=mid_hi,
            Just(bounds.max_bytes),
        ]
        .boxed()
    };
    (
        arb_nonzero_bytes64(),
        arb_nonzero_bytes64(),
        arb_nonzero_bytes64(),
        arb_nonzero_nonce(),
        len_strategy,
        1_u8..=u8::MAX,
    )
        .prop_map(
            move |(custody_id, key_slot_id, aad_digest, nonce, payload_len, fill_byte)| {
                build_at_rest_ciphertext_product(AtRestCiphertextConstructorParamsOverrides {
                    form_descriptor: Some(form_descriptor),
                    view: Some(build_at_rest_ciphertext_view(
                        AtRestCiphertextViewOverrides {
                            form_descriptor: Some(form_descriptor),
                            ciphertext_custody_id: Some(custody_id),
                            key_slot_id: Some(key_slot_id),
                            aad_commitment_digest: Some(aad_digest),
                            nonce: Some(nonce),
                            ciphertext_and_tag: Some(vec![fill_byte; payload_len]),
                        },
                    )),
                })
            },
        )
        .boxed()
}

/// Emits valid [`super::AtRestCiphertextProduct`] instances across all four outer ciphertext form kinds and all `14` context forms.
pub fn arb_at_rest_ciphertext_product() -> AtRestCiphertextStrategy {
    let suite = AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag;
    let mut forms = Vec::new();
    for context_form in AtRestContextFormDescriptor::ALL {
        let default_pt = default_plaintext_form_for_context(context_form);
        if let Ok(resolved) =
            AtRestCiphertextFormDescriptor::resolve(suite, context_form, default_pt)
        {
            forms.push(resolved);
        }
    }
    if let Ok(min_one) = AtRestCiphertextFormDescriptor::resolve(
        suite,
        AtRestContextFormDescriptor::HolderKeyringRootEvm,
        AtRestPlaintextFormDescriptor::SecretBuffer {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: MIN_AT_REST_PLAINTEXT_BYTES,
            },
        },
    ) {
        forms.push(min_one);
    }
    if let Ok(pairwise_min) = AtRestCiphertextFormDescriptor::resolve(
        suite,
        AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
        AtRestPlaintextFormDescriptor::SecretBuffer {
            secret_form: SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
            },
        },
    ) {
        forms.push(pairwise_min);
    }
    if let Ok(pairwise_max) = AtRestCiphertextFormDescriptor::resolve(
        suite,
        AtRestContextFormDescriptor::PairwiseMlKem1024P384ReaderPq,
        AtRestPlaintextFormDescriptor::SecretBuffer {
            secret_form: SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
            },
        },
    ) {
        forms.push(pairwise_max);
    }
    let strategies: Vec<AtRestCiphertextStrategy> = forms
        .into_iter()
        .map(arb_at_rest_ciphertext_product_for_form)
        .collect();
    proptest::strategy::Union::new(strategies).boxed()
}

fn arb_single_use_subject_strategies() -> InternalCustodyStrategyVec {
    let secret_single_use = (
        prop_oneof![
            Just(MIN_AT_REST_PLAINTEXT_BYTES),
            Just(MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES),
            2_usize..=128_usize,
            Just(MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES),
        ],
        1_u8..=u8::MAX,
    )
        .prop_map(|(len, fill)| {
            let secret_form = SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: len,
            };
            let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
            let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![fill; len]),
            });
            AtRestCustodySubject::SingleUseBuffer(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(single_use_form),
                    material: Some(SingleUseMaterial::Secret(secret)),
                },
            ))
        })
        .boxed();
    let public_single_use = (
        prop_oneof![
            Just(MIN_AT_REST_PLAINTEXT_BYTES),
            2_usize..=128_usize,
            Just(AT_REST_AES_256_KEY_BYTES),
        ],
        1_u8..=u8::MAX,
    )
        .prop_map(|(len, fill)| {
            let single_use_form = SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: len,
            };
            AtRestCustodySubject::SingleUseBuffer(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(single_use_form),
                    material: Some(SingleUseMaterial::Public(vec![fill; len])),
                },
            ))
        })
        .boxed();
    vec![
        secret_single_use,
        public_single_use,
        arb_single_use_deployment_id()
            .prop_map(AtRestCustodySubject::AllocatedDeploymentId)
            .boxed(),
        arb_issuance_secret_product_for_form(IssuanceSecretFormDescriptor::BonehBoyenBn254Asset)
            .prop_map(AtRestCustodySubject::IssuanceSecret)
            .boxed(),
        arb_signed_intent_product_for_form(SignedIntentFormDescriptor::EvmEip712)
            .prop_map(AtRestCustodySubject::SignedIntent)
            .boxed(),
        arb_claim_voucher_product_for_form(ClaimVoucherFormDescriptor::PqPureMlDsa87)
            .prop_map(AtRestCustodySubject::ClaimVoucher)
            .boxed(),
    ]
}

/// Emits policy-admitted move-only [`AtRestCustodySubject`] samples for `context_form` covering bound extremes and interior ranges.
pub fn arb_admitted_custody_subject_for_context_form(
    context_form: AtRestContextFormDescriptor,
) -> AtRestCustodySubjectStrategy {
    match context_form.purpose() {
        AtRestCustodyPurpose::HolderKeyring => {
            let role = context_form
                .device_role()
                .unwrap_or(DeviceCustodyRole::Root);
            let mut arms: InternalCustodyStrategyVec = vec![
                (
                    prop_oneof![
                        Just(MIN_AT_REST_PLAINTEXT_BYTES),
                        Just(MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES),
                        2_usize..=128_usize,
                        Just(MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES),
                    ],
                    1_u8..=u8::MAX,
                )
                    .prop_map(|(len, fill)| {
                        AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
                                    declared_byte_length: len,
                                }),
                                secret_bytes: Some(vec![fill; len]),
                            },
                        ))
                    })
                    .boxed(),
                arb_envelope_secret_key_product_for_form(
                    EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient,
                )
                .prop_map(AtRestCustodySubject::EnvelopeSecretKey)
                .boxed(),
            ];
            if role == DeviceCustodyRole::Root {
                arms.push(
                    (1_usize..=64_usize, 1_u8..=u8::MAX)
                        .prop_map(|(len, fill)| {
                            AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                                        declared_byte_length: len,
                                    }),
                                    secret_bytes: Some(vec![fill; len]),
                                },
                            ))
                        })
                        .boxed(),
                );
                arms.push(
                    arb_issuance_secret_product_for_form(
                        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
                    )
                    .prop_map(AtRestCustodySubject::IssuanceSecret)
                    .boxed(),
                );
            }
            proptest::strategy::Union::new(arms).boxed()
        }
        AtRestCustodyPurpose::InFlightLease => {
            proptest::strategy::Union::new(arb_single_use_subject_strategies()).boxed()
        }
        AtRestCustodyPurpose::SettledOutcomeSlot => match context_form.outcome_custody_mode() {
            Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce) => {
                proptest::strategy::Union::new(arb_single_use_subject_strategies()).boxed()
            }
            Some(
                OutputSlotCustodyMode::EncryptedMultiUse
                | OutputSlotCustodyMode::PublicMultiUse
                | OutputSlotCustodyMode::PublicSingleUseClaimOnce,
            )
            | None => prop_oneof![
                (
                    prop_oneof![
                        Just(MIN_AT_REST_PLAINTEXT_BYTES),
                        Just(MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES),
                        2_usize..=128_usize,
                        Just(MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES),
                    ],
                    1_u8..=u8::MAX,
                )
                    .prop_map(|(len, fill)| {
                        AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                                    declared_byte_length: len,
                                }),
                                secret_bytes: Some(vec![fill; len]),
                            },
                        ))
                    }),
                arb_envelope_secret_key_product_for_form(
                    EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient,
                )
                .prop_map(AtRestCustodySubject::EnvelopeSecretKey),
            ]
            .boxed(),
        },
        AtRestCustodyPurpose::PairwiseReaderSync => prop_oneof![
            (
                prop_oneof![
                    Just(MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES),
                    17_usize..=256_usize,
                    Just(MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES),
                ],
                1_u8..=u8::MAX,
            )
                .prop_map(|(len, fill)| {
                    AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::RecipientEnvelopeSecret {
                                declared_byte_length: len,
                            }),
                            secret_bytes: Some(vec![fill; len]),
                        },
                    ))
                }),
            arb_envelope_secret_key_product_for_form(
                EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient,
            )
            .prop_map(AtRestCustodySubject::EnvelopeSecretKey),
        ]
        .boxed(),
    }
}
