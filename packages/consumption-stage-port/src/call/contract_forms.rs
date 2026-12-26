//! Private borrow-only input-form extraction, diagnostic secret-leak scanning, and constant-time `subtle::ConstantTimeEq` move-recovery helpers for [`super`] contract runners.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, EncapsulatedKeyFormDescriptor, EncapsulatedKeyView,
    PieceGroupKeyFormDescriptor, PieceGroupKeyView, SingleUseEncapsulatedKeyProduct,
    SingleUseEncapsulatedKeyProductConstructorParams, SingleUseEncapsulatedKeyProductReceiptParams,
    SingleUsePieceGroupKeyProduct, SingleUsePieceGroupKeyProductConstructorParams,
    SingleUsePieceGroupKeyProductReceiptParams,
};
use protocol_products::merkle_commitment::{
    DecodeMerkleVerificationSecretParams, MerkleRootForm, MerkleVerifiedSliceForm,
};
use subtle::{Choice, ConstantTimeEq};

use crate::acceptance::{
    AuthorizeAttemptInputForms, ConsumptionStageInputForms, EvaluateIntervalZeroizationInputForms,
    UnwrapAndDecryptGroupInputForms,
};
use crate::declaration::{
    ConsumptionDecryptSingleUseInputs, ConsumptionInputSlot, ConsumptionStageInput,
    ConsumptionStageOutput, ConsumptionStagePlanParams, IntervalZeroizationOutput,
    MemoryOnlySingleUseDecryptSecret, MemoryOnlySingleUseDecryptSecretParams,
};

use super::interface_contract::{
    ConsumptionStageConsumerBaselineUnwrap, ConsumptionStageContractError,
};

const LOWER_HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let high = usize::from(byte >> 4);
        let low = usize::from(byte & 0x0F);
        encoded.push(char::from(LOWER_HEX_DIGITS[high]));
        encoded.push(char::from(LOWER_HEX_DIGITS[low]));
    }
    encoded
}

const SPLITMIX_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15_u64;
const SPLITMIX_MUL_A: u64 = 0xBF58_476D_1CE4_E5B9_u64;
const SPLITMIX_MUL_B: u64 = 0x94D0_49BB_1331_11EB_u64;

const fn map_sidecar_slice_to_root_form(slice_form: MerkleVerifiedSliceForm) -> MerkleRootForm {
    match slice_form {
        MerkleVerifiedSliceForm::Sidecar {
            scheme_id,
            codec_kind,
        } => MerkleRootForm::Sidecar {
            scheme_id,
            codec_kind,
        },
        MerkleVerifiedSliceForm::Ciphertext {
            scheme_id,
            codec_kind,
        } => MerkleRootForm::Ciphertext {
            scheme_id,
            codec_kind,
        },
        MerkleVerifiedSliceForm::PlaintextPublic { codec_kind } => {
            MerkleRootForm::PlaintextPublic { codec_kind }
        }
        MerkleVerifiedSliceForm::PlaintextKeyed {
            scheme_id,
            codec_kind,
        } => MerkleRootForm::PlaintextKeyed {
            scheme_id,
            codec_kind,
        },
    }
}

pub(super) fn extract_consumption_stage_input_forms(
    input: &ConsumptionStageInput,
) -> ConsumptionStageInputForms {
    match input {
        ConsumptionStageInput::AuthorizeAttempt(authorize_input) => {
            let attempt_context_forms = authorize_input
                .attempt_contexts
                .iter()
                .map(|ctx| ctx.form_summary())
                .collect();
            ConsumptionStageInputForms::AuthorizeAttempt(AuthorizeAttemptInputForms {
                attempt_context_forms,
            })
        }
        ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(unwrap_input) => {
            let single_use_decrypt_forms = unwrap_input
                .single_use_decrypt_inputs
                .iter()
                .map(ConsumptionDecryptSingleUseInputs::form_descriptor)
                .collect();
            ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(
                UnwrapAndDecryptGroupInputForms {
                    attempt_context_form: unwrap_input.attempt_context.form_summary(),
                    hash_card_form: unwrap_input.hash_card.form_descriptor(),
                    compatibility_statement_form: unwrap_input
                        .compatibility_statement
                        .form_descriptor(),
                    release_set_form: unwrap_input.release_compatibility_set.form_descriptor(),
                    piece_geometry_form: unwrap_input.piece_geometry.form(),
                    group_index_form: unwrap_input.group_index.form(),
                    sidecar_entry_form: unwrap_input.sidecar_entry.form_descriptor(),
                    sidecar_root_form: map_sidecar_slice_to_root_form(
                        unwrap_input.sidecar_slice.form(),
                    ),
                    ciphertext_slice_form: unwrap_input.ciphertext_slice.form(),
                    sidecar_slice_form: unwrap_input.sidecar_slice.form(),
                    plaintext_root_form: unwrap_input.plaintext_root.form(),
                    plaintext_outboard_form: unwrap_input
                        .plaintext_outboard
                        .as_ref()
                        .map(|p| p.form()),
                    verification_secret_form: unwrap_input
                        .verification_secret
                        .as_ref()
                        .map(|p| p.form()),
                    ciphertext_locator_form: unwrap_input.ciphertext_locator.form(),
                    sidecar_locator_form: unwrap_input.sidecar_locator.form(),
                    parameter_set_form: unwrap_input.parameter_set.form_descriptor(),
                    envelope_form: unwrap_input.envelope.form_descriptor(),
                    envelope_secret_key_form: unwrap_input.envelope_secret_key.form_descriptor(),
                    single_use_decrypt_forms,
                },
            )
        }
        ConsumptionStageInput::EvaluateIntervalZeroization(zeroization_input) => {
            let live_single_use_forms = zeroization_input
                .live_single_use_inputs
                .iter()
                .map(ConsumptionDecryptSingleUseInputs::form_descriptor)
                .collect();
            ConsumptionStageInputForms::EvaluateIntervalZeroization(
                EvaluateIntervalZeroizationInputForms {
                    attempt_context_form: zeroization_input.attempt_context.form_summary(),
                    live_single_use_forms,
                },
            )
        }
    }
}

pub(super) fn extract_baseline_unwrap_input_forms(
    baseline: &ConsumptionStageConsumerBaselineUnwrap,
    single_use_decrypt_forms: BTreeSet<SingleUseFormDescriptor>,
) -> ConsumptionStageInputForms {
    ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(UnwrapAndDecryptGroupInputForms {
        attempt_context_form: baseline.attempt_context.form_summary(),
        hash_card_form: baseline.hash_card.form_descriptor(),
        compatibility_statement_form: baseline.compatibility_statement.form_descriptor(),
        release_set_form: baseline.release_compatibility_set.form_descriptor(),
        piece_geometry_form: baseline.piece_geometry.form(),
        group_index_form: baseline.group_index.form(),
        sidecar_entry_form: baseline.sidecar_entry.form_descriptor(),
        sidecar_root_form: map_sidecar_slice_to_root_form(baseline.sidecar_slice.form()),
        ciphertext_slice_form: baseline.ciphertext_slice.form(),
        sidecar_slice_form: baseline.sidecar_slice.form(),
        plaintext_root_form: baseline.plaintext_root.form(),
        plaintext_outboard_form: baseline.plaintext_outboard.as_ref().map(|p| p.form()),
        verification_secret_form: baseline.verification_secret.as_ref().map(|p| p.form()),
        ciphertext_locator_form: baseline.ciphertext_locator.form(),
        sidecar_locator_form: baseline.sidecar_locator.form(),
        parameter_set_form: baseline.parameter_set.form_descriptor(),
        envelope_form: baseline.envelope.form_descriptor(),
        envelope_secret_key_form: baseline.envelope_secret_key.form_descriptor(),
        single_use_decrypt_forms,
    })
}

fn collect_single_use_secret_canaries_borrowed(
    items: &[ConsumptionDecryptSingleUseInputs],
    out: &mut Vec<Vec<u8>>,
) {
    for item in items {
        match item {
            ConsumptionDecryptSingleUseInputs::PieceGroupKey(product) => {
                if let Ok(view) =
                    product.decode_receipt(SingleUsePieceGroupKeyProductReceiptParams {
                        accepted_form: product.form_descriptor(),
                    })
                {
                    out.push(view.key_material.expose_secret_bytes().to_vec());
                }
            }
            ConsumptionDecryptSingleUseInputs::EncapsulatedKey(product) => {
                if let Ok(view) =
                    product.decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
                        accepted_form: product.form_descriptor(),
                    })
                {
                    out.push(view.key_material.expose_secret_bytes().to_vec());
                }
            }
            ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(_) => {}
        }
    }
}

pub(super) fn collect_input_secret_canaries(input: &ConsumptionStageInput) -> Vec<Vec<u8>> {
    let mut canaries = Vec::new();
    match input {
        ConsumptionStageInput::AuthorizeAttempt(_) => {}
        ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(unwrap_in) => {
            if let Some(secret) = &unwrap_in.verification_secret
                && let Ok(decoded) = secret.decode_receipt(DecodeMerkleVerificationSecretParams {
                    accepted_form: secret.form(),
                })
            {
                canaries.push(
                    decoded
                        .view
                        .verification_secret
                        .expose_secret_bytes()
                        .to_vec(),
                );
            }
            collect_single_use_secret_canaries_borrowed(
                &unwrap_in.single_use_decrypt_inputs,
                &mut canaries,
            );
        }
        ConsumptionStageInput::EvaluateIntervalZeroization(zero_in) => {
            collect_single_use_secret_canaries_borrowed(
                &zero_in.live_single_use_inputs,
                &mut canaries,
            );
        }
    }
    canaries
}

pub(super) fn extract_output_secret_canaries(
    output: ConsumptionStageOutput,
    out: &mut Vec<Vec<u8>>,
) {
    if let ConsumptionStageOutput::IntervalZeroization(zero_out) = output {
        let retained = match zero_out {
            IntervalZeroizationOutput::Continued {
                retained_single_use_inputs,
            }
            | IntervalZeroizationOutput::StoppedNewAttempts {
                retained_single_use_inputs,
            } => retained_single_use_inputs,
            IntervalZeroizationOutput::DestroyedAtHardTier
            | IntervalZeroizationOutput::PurgedForRevokedDevice => Vec::new(),
        };
        for item in retained {
            match item {
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(secret) => {
                    let wrapper = secret.into_inner();
                    out.push(wrapper.expose_secret_bytes().to_vec());
                }
                ConsumptionDecryptSingleUseInputs::PieceGroupKey(product) => {
                    if let Ok(view) =
                        product.decode_receipt(SingleUsePieceGroupKeyProductReceiptParams {
                            accepted_form: product.form_descriptor(),
                        })
                    {
                        out.push(view.key_material.expose_secret_bytes().to_vec());
                    }
                }
                ConsumptionDecryptSingleUseInputs::EncapsulatedKey(product) => {
                    if let Ok(view) =
                        product.decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
                            accepted_form: product.form_descriptor(),
                        })
                    {
                        out.push(view.key_material.expose_secret_bytes().to_vec());
                    }
                }
            }
        }
    }
}

pub(super) fn diagnostic_text_leaks_any_secret(text: &str, canaries: &[Vec<u8>]) -> bool {
    for secret in canaries {
        if secret.len() < 8 {
            continue;
        }
        if let Ok(as_utf8) = std::str::from_utf8(secret)
            && !as_utf8.is_empty()
            && text.contains(as_utf8)
        {
            return true;
        }
        let lower_hex = encode_lower_hex(secret);
        if text.contains(&lower_hex) {
            return true;
        }
        let upper_hex = lower_hex.to_ascii_uppercase();
        if text.contains(&upper_hex) {
            return true;
        }
        let debug_slice = format!("{secret:?}");
        if text.contains(&debug_slice) {
            return true;
        }
    }
    false
}

pub(super) fn ct_eq_single_use_inputs(
    left: &ConsumptionDecryptSingleUseInputs,
    right: &ConsumptionDecryptSingleUseInputs,
) -> Choice {
    match (left, right) {
        (
            ConsumptionDecryptSingleUseInputs::EncapsulatedKey(lhs),
            ConsumptionDecryptSingleUseInputs::EncapsulatedKey(rhs),
        ) => lhs.ct_eq(rhs),
        (
            ConsumptionDecryptSingleUseInputs::PieceGroupKey(lhs),
            ConsumptionDecryptSingleUseInputs::PieceGroupKey(rhs),
        ) => lhs.ct_eq(rhs),
        (
            ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(lhs),
            ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(rhs),
        ) => Choice::from(u8::from(lhs == rhs)),
        (
            ConsumptionDecryptSingleUseInputs::EncapsulatedKey(_),
            ConsumptionDecryptSingleUseInputs::PieceGroupKey(_)
            | ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(_),
        )
        | (
            ConsumptionDecryptSingleUseInputs::PieceGroupKey(_),
            ConsumptionDecryptSingleUseInputs::EncapsulatedKey(_)
            | ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(_),
        )
        | (
            ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(_),
            ConsumptionDecryptSingleUseInputs::EncapsulatedKey(_)
            | ConsumptionDecryptSingleUseInputs::PieceGroupKey(_),
        ) => Choice::from(0_u8),
    }
}

pub(super) fn verify_single_use_move_recovery(
    slot: ConsumptionInputSlot,
    control: &[ConsumptionDecryptSingleUseInputs],
    recovered: &[ConsumptionDecryptSingleUseInputs],
) -> Result<(), ConsumptionStageContractError> {
    if control.len() != recovered.len() {
        return Err(
            ConsumptionStageContractError::SingleUseMoveRecoveryViolation {
                slot,
                expected_count: control.len(),
                actual_count: recovered.len(),
            },
        );
    }
    let mut all_equal = Choice::from(1_u8);
    for (lhs, rhs) in control.iter().zip(recovered.iter()) {
        all_equal &= ct_eq_single_use_inputs(lhs, rhs);
    }
    if !bool::from(all_equal) {
        return Err(
            ConsumptionStageContractError::SingleUseMoveRecoveryViolation {
                slot,
                expected_count: control.len(),
                actual_count: recovered.len(),
            },
        );
    }
    Ok(())
}

pub(super) fn mix_u64(seed: u64) -> u64 {
    let mut z = seed.wrapping_add(SPLITMIX_GAMMA);
    z = (z ^ (z >> 30)).wrapping_mul(SPLITMIX_MUL_A);
    z = (z ^ (z >> 27)).wrapping_mul(SPLITMIX_MUL_B);
    z ^ (z >> 31)
}

fn derive_deterministic_secret_bytes(seed: u64, byte_length: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(byte_length);
    let mut counter = 0_u64;
    while bytes.len() < byte_length {
        let word = mix_u64(seed ^ counter.wrapping_mul(SPLITMIX_GAMMA));
        for b in word.to_be_bytes() {
            if bytes.len() < byte_length {
                bytes.push(b);
            }
        }
        counter = counter.wrapping_add(1);
    }
    if bytes.iter().all(|&b| b == 0)
        && let Some(first) = bytes.first_mut()
    {
        *first = 0xA5_u8;
    }
    bytes
}

pub(super) struct SeededSingleUsePair {
    pub(super) control: Vec<ConsumptionDecryptSingleUseInputs>,
    pub(super) probe: Vec<ConsumptionDecryptSingleUseInputs>,
    pub(super) secret_canaries: Vec<Vec<u8>>,
}

pub(super) fn make_seeded_single_use_pair(
    baseline: &ConsumptionStageConsumerBaselineUnwrap,
    plan_params: &ConsumptionStagePlanParams,
    probe_seed: u64,
) -> SeededSingleUsePair {
    let dec = plan_params.decrypt_form();
    let expected_form = dec.single_use_decrypt_input_form();
    let material_kind = expected_form.material_kind();
    match material_kind {
        Some(SecretMaterialKind::PieceGroupKey) => {
            let key_bytes =
                derive_deterministic_secret_bytes(probe_seed, AES_256_PIECE_GROUP_KEY_BYTES);
            let form_desc: PieceGroupKeyFormDescriptor = dec.piece_group_key_form();
            let make_one = || {
                let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                    form_descriptor: SecretFormDescriptor::PieceGroupKey {
                        declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
                    },
                    secret_bytes: key_bytes.clone(),
                })
                .expect("32-byte non-zero PieceGroupKey secret wrapper");
                let product = SingleUsePieceGroupKeyProduct::try_new(
                    SingleUsePieceGroupKeyProductConstructorParams {
                        form_descriptor: form_desc,
                        view: PieceGroupKeyView {
                            deployment_id: baseline.attempt_context.deployment_id().clone(),
                            group_index: baseline.attempt_context.group_index(),
                            counter_layout: form_desc.counter_layout(),
                            key_material: secret,
                        },
                    },
                )
                .expect("valid SingleUsePieceGroupKeyProduct");
                ConsumptionDecryptSingleUseInputs::PieceGroupKey(product)
            };
            SeededSingleUsePair {
                control: vec![make_one()],
                probe: vec![make_one()],
                secret_canaries: vec![key_bytes],
            }
        }
        Some(SecretMaterialKind::DerivedKeyMaterial) => {
            let enc_form: EncapsulatedKeyFormDescriptor = dec.encapsulated_key_form();
            let key_len = enc_form.key_byte_length();
            let key_bytes = derive_deterministic_secret_bytes(probe_seed, key_len);
            let make_one = || {
                let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                    form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: key_len,
                    },
                    secret_bytes: key_bytes.clone(),
                })
                .expect("non-zero DerivedKeyMaterial secret wrapper");
                let product = SingleUseEncapsulatedKeyProduct::try_new(
                    SingleUseEncapsulatedKeyProductConstructorParams {
                        form_descriptor: enc_form,
                        view: EncapsulatedKeyView {
                            form_descriptor: enc_form,
                            parameter_set_digest: baseline
                                .attempt_context
                                .parameter_set_digest()
                                .clone(),
                            key_material: secret,
                        },
                    },
                )
                .expect("valid SingleUseEncapsulatedKeyProduct");
                ConsumptionDecryptSingleUseInputs::EncapsulatedKey(product)
            };
            SeededSingleUsePair {
                control: vec![make_one()],
                probe: vec![make_one()],
                secret_canaries: vec![key_bytes],
            }
        }
        Some(
            SecretMaterialKind::IdentitySigningKey
            | SecretMaterialKind::PostQuantumAnchorKey
            | SecretMaterialKind::RecipientEnvelopeSecret
            | SecretMaterialKind::IssuanceSecret
            | SecretMaterialKind::HolderSeed
            | SecretMaterialKind::PublisherDerivationSeed
            | SecretMaterialKind::WrappingKey
            | SecretMaterialKind::DecryptedCredential
            | SecretMaterialKind::VerificationSecret
            | SecretMaterialKind::CipherState
            | SecretMaterialKind::EphemeralPairingSecret
            | SecretMaterialKind::TrapdoorSetupIntermediate
            | SecretMaterialKind::ProtocolWitness
            | SecretMaterialKind::EntropyDraw,
        )
        | None => {
            let secret_form =
                expected_form
                    .secret_form()
                    .unwrap_or(SecretFormDescriptor::PieceGroupKey {
                        declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
                    });
            let key_bytes =
                derive_deterministic_secret_bytes(probe_seed, secret_form.declared_byte_length());
            let make_one = || {
                let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                    form_descriptor: secret_form,
                    secret_bytes: key_bytes.clone(),
                })
                .expect("valid fallback secret wrapper");
                let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                    form_descriptor: expected_form,
                    material: SingleUseMaterial::Secret(secret),
                })
                .expect("valid SingleUseWrapper");
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    MemoryOnlySingleUseDecryptSecret::try_new(
                        MemoryOnlySingleUseDecryptSecretParams { wrapper },
                    )
                    .expect("MemoryOnly decrypt secret"),
                )
            };
            SeededSingleUsePair {
                control: vec![make_one()],
                probe: vec![make_one()],
                secret_canaries: vec![key_bytes],
            }
        }
    }
}
