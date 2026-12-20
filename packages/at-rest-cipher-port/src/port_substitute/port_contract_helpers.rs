//! Deterministic sample/key/timestamp builders and checked counter helpers for [`super::port_contract`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, MIN_ISSUED_AT_UNIX_MILLIS,
    OutputSlotCustodyMode, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, build_issuance_secret_product,
};
use protocol_products::deployment_identity::build_single_use_deployment_id;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyFormDescriptor, build_envelope_secret_key_product,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor, build_claim_voucher_product,
    build_signed_intent_product,
};

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestAssociatedDataContext, AtRestCipherDeclaration,
    AtRestCipherOperation, AtRestCipherPlanParams, AtRestCipherSuiteIdentifier,
    AtRestContextConstructorParamsOverrides, AtRestContextFormDescriptor, AtRestCustodyPurpose,
    AtRestCustodySubject, AtRestErasureReason, AtRestKeyBindingMode, DeviceCustodyRole,
    MIN_AT_REST_PLAINTEXT_BYTES, MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
    build_at_rest_associated_data_context,
};

use super::interface::{
    AtRestPortContractCheck, AtRestPortContractError, InternalPortContractUnitReturn,
};

pub(super) fn checked_increment(
    counter: &mut usize,
    delta: usize,
) -> InternalPortContractUnitReturn {
    *counter = counter
        .checked_add(delta)
        .ok_or(AtRestPortContractError::CounterOverflow)?;
    Ok(())
}

pub(super) const fn verify_completed_timestamp(
    check: AtRestPortContractCheck,
    operation: AtRestCipherOperation,
    call_started_at_unix_millis: u64,
    completed_at_unix_millis: u64,
) -> InternalPortContractUnitReturn {
    if completed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(AtRestPortContractError::ViolationDetected { check, operation });
    }
    let _elapsed = completed_at_unix_millis.saturating_sub(call_started_at_unix_millis);
    Ok(())
}

pub(super) const fn plan_for_context(
    operation: AtRestCipherOperation,
    suite: AtRestCipherSuiteIdentifier,
    context_form: AtRestContextFormDescriptor,
) -> AtRestCipherPlanParams {
    AtRestCipherPlanParams {
        operation,
        purpose: context_form.purpose(),
        suite,
        key_binding_mode: context_form.key_binding_mode(),
        device_role: context_form.device_role(),
    }
}

pub(super) fn deterministic_idempotency_key(
    seed: [u8; AT_REST_AES_256_KEY_BYTES],
    step: u64,
) -> StageIdempotencyKey {
    let mut correlation_id = [0x11_u8; CORRELATION_ID_BYTE_LENGTH];
    for (idx, byte) in seed.iter().enumerate() {
        let idx_u64 = u64::try_from(idx).unwrap_or(0);
        let mixed = byte ^ u8::try_from(step.wrapping_add(idx_u64) & 0xFF).unwrap_or(0);
        correlation_id[idx] = mixed;
    }
    if correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH] {
        correlation_id[0] = 1_u8;
    }
    let mut stage_identity_digest = [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
    stage_identity_digest[..8].copy_from_slice(&step.to_be_bytes());
    stage_identity_digest[8..40].copy_from_slice(&correlation_id);
    build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        correlation_id: Some(correlation_id),
        stage_identity_digest: Some(stage_identity_digest),
        issued_at_unix_millis: Some(1_700_000_000_000_u64.saturating_add(step.saturating_add(1))),
    })
}

pub(super) fn deterministic_timestamp(step: u64) -> u64 {
    1_700_000_000_000_u64.saturating_add(step.saturating_add(1))
}

pub(super) fn deterministic_pairwise_key(
    context_form: AtRestContextFormDescriptor,
    seed: [u8; AT_REST_AES_256_KEY_BYTES],
    step: u64,
    xor_mask: u8,
) -> Option<SecretWrapper> {
    match context_form.key_binding_mode() {
        AtRestKeyBindingMode::HolderManagedSlot => None,
        AtRestKeyBindingMode::PairwiseSessionDerived => {
            let mut key_bytes = vec![0_u8; AT_REST_AES_256_KEY_BYTES];
            for (idx, slot) in key_bytes.iter_mut().enumerate() {
                let s = seed.get(idx).copied().unwrap_or(0x55);
                let idx_u64 = u64::try_from(idx).unwrap_or(0);
                *slot = s ^ u8::try_from(step.wrapping_add(idx_u64) & 0xFF).unwrap_or(0) ^ xor_mask;
            }
            if key_bytes.iter().all(|b| *b == 0) {
                key_bytes[0] = 1_u8;
            }
            Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                    }),
                    secret_bytes: Some(key_bytes),
                },
            ))
        }
    }
}

pub(super) fn build_context(
    context_form: AtRestContextFormDescriptor,
) -> AtRestAssociatedDataContext {
    build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
        form_descriptor: Some(context_form),
        view: None,
    })
}

pub(super) fn subject_admitted(
    declaration: &AtRestCipherDeclaration,
    subject: &AtRestCustodySubject,
    context_form: AtRestContextFormDescriptor,
) -> bool {
    let form = subject.form_descriptor();
    if !declaration.admits_plaintext_target_kind(form.target_kind()) {
        return false;
    }
    if form.validate_for_context_form(context_form).is_err() {
        return false;
    }
    match form.declared_plaintext_byte_bounds() {
        Ok(bounds) => bounds.max_bytes <= declaration.max_plaintext_bytes(),
        Err(_) => false,
    }
}

pub(super) fn admitted_subject_for_context(
    declaration: &AtRestCipherDeclaration,
    context_form: AtRestContextFormDescriptor,
    fill: u8,
) -> Option<AtRestCustodySubject> {
    let fill = if fill == 0 { 0x5A } else { fill };
    let cap = declaration.max_plaintext_bytes();
    let multi_len = AT_REST_AES_256_KEY_BYTES
        .min(cap)
        .max(MIN_AT_REST_PLAINTEXT_BYTES);
    let candidates = match context_form.purpose() {
        AtRestCustodyPurpose::HolderKeyring => {
            let mut list = vec![
                AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
                            declared_byte_length: multi_len,
                        }),
                        secret_bytes: Some(vec![fill; multi_len]),
                    },
                )),
                AtRestCustodySubject::EnvelopeSecretKey(build_envelope_secret_key_product(
                    protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient),
                        ..Default::default()
                    },
                )),
            ];
            if context_form.device_role() == Some(DeviceCustodyRole::Root) {
                list.push(AtRestCustodySubject::IssuanceSecret(
                    build_issuance_secret_product(
                        protocol_products::credential_forms::IssuanceSecretProductConstructorParamsOverrides {
                            form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBn254Asset),
                            ..Default::default()
                        },
                    ),
                ));
            }
            list
        }
        AtRestCustodyPurpose::InFlightLease => vec![
            AtRestCustodySubject::SingleUseBuffer(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                        secret_form: SecretFormDescriptor::IssuanceSecret {
                            declared_byte_length: multi_len,
                        },
                    }),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                declared_byte_length: multi_len,
                            }),
                            secret_bytes: Some(vec![fill; multi_len]),
                        },
                    ))),
                },
            )),
            AtRestCustodySubject::AllocatedDeploymentId(build_single_use_deployment_id(
                Default::default(),
            )),
            AtRestCustodySubject::SignedIntent(build_signed_intent_product(
                protocol_products::intent_and_voucher_forms::SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                    ..Default::default()
                },
            )),
            AtRestCustodySubject::ClaimVoucher(build_claim_voucher_product(
                protocol_products::intent_and_voucher_forms::ClaimVoucherConstructorParamsOverrides {
                    form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                    ..Default::default()
                },
            )),
            AtRestCustodySubject::IssuanceSecret(build_issuance_secret_product(
                protocol_products::credential_forms::IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBn254Asset),
                    ..Default::default()
                },
            )),
        ],
        AtRestCustodyPurpose::SettledOutcomeSlot => {
            if context_form.outcome_custody_mode()
                == Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce)
            {
                vec![
                    AtRestCustodySubject::SingleUseBuffer(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                                secret_form: SecretFormDescriptor::IssuanceSecret {
                                    declared_byte_length: multi_len,
                                },
                            }),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                        declared_byte_length: multi_len,
                                    }),
                                    secret_bytes: Some(vec![fill; multi_len]),
                                },
                            ))),
                        },
                    )),
                    AtRestCustodySubject::AllocatedDeploymentId(build_single_use_deployment_id(
                        Default::default(),
                    )),
                    AtRestCustodySubject::SignedIntent(build_signed_intent_product(
                        Default::default(),
                    )),
                    AtRestCustodySubject::ClaimVoucher(build_claim_voucher_product(
                        Default::default(),
                    )),
                ]
            } else {
                vec![
                    AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                                declared_byte_length: multi_len,
                            }),
                            secret_bytes: Some(vec![fill; multi_len]),
                        },
                    )),
                    AtRestCustodySubject::EnvelopeSecretKey(build_envelope_secret_key_product(
                        protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient),
                            ..Default::default()
                        },
                    )),
                ]
            }
        }
        AtRestCustodyPurpose::PairwiseReaderSync => {
            let pw_len = MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES
                .max(AT_REST_AES_256_KEY_BYTES.min(cap));
            vec![
                AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::RecipientEnvelopeSecret {
                            declared_byte_length: pw_len,
                        }),
                        secret_bytes: Some(vec![fill; pw_len]),
                    },
                )),
                AtRestCustodySubject::EnvelopeSecretKey(build_envelope_secret_key_product(
                    protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient),
                        ..Default::default()
                    },
                )),
            ]
        }
    };
    candidates
        .into_iter()
        .find(|subject| subject_admitted(declaration, subject, context_form))
}

pub(super) fn admitted_erasure_reasons_for_purpose(
    purpose: AtRestCustodyPurpose,
) -> Vec<AtRestErasureReason> {
    AtRestErasureReason::ALL
        .into_iter()
        .filter(|reason| reason.is_admitted_for_purpose(purpose))
        .collect()
}
