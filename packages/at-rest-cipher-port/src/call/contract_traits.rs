//! Closed contract-check identifiers, secret-free error `Display`/`Error::source`, and shared contract-runner helpers for [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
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
    AT_REST_AES_256_KEY_BYTES, AtRestCipherDeclaration, AtRestCipherOperation,
    AtRestCipherPlanParams, AtRestCipherSuiteIdentifier, AtRestContextFormDescriptor,
    AtRestCustodyPurpose, AtRestCustodySubject, AtRestErasureReason, AtRestKeyBindingMode,
    AtRestPlaintextTargetKind, DeviceCustodyRole, MIN_AT_REST_PLAINTEXT_BYTES,
    MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
};

use super::interface::{
    AtRestConsumerContractCheck, AtRestConsumerContractError, AtRestProducerContractCheck,
    AtRestProducerContractError, InternalConsumerUnitReturn, InternalProducerUnitReturn,
};

impl AtRestProducerContractCheck {
    /// Complete ordered array of all three closed [`AtRestProducerContractCheck`] variants in ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::SealedCiphertextConformance,
        Self::OpenedPlaintextRoundTrip,
        Self::ErasureReceiptZeroization,
    ];

    /// Total canonical lowercase snake-case spelling for this producer contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SealedCiphertextConformance => "sealed_ciphertext_conformance",
            Self::OpenedPlaintextRoundTrip => "opened_plaintext_round_trip",
            Self::ErasureReceiptZeroization => "erasure_receipt_zeroization",
        }
    }
}

impl AtRestConsumerContractCheck {
    /// Complete ordered array of all four closed [`AtRestConsumerContractCheck`] variants in ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::AcceptedFormsAndRelations,
        Self::UnacceptedVariantRejection,
        Self::DeclaredBoundaryEnforcement,
        Self::MalformedInputValueRefusalRecovery,
    ];

    /// Total canonical lowercase snake-case spelling for this consumer contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedFormsAndRelations => "accepted_forms_and_relations",
            Self::UnacceptedVariantRejection => "unaccepted_variant_rejection",
            Self::DeclaredBoundaryEnforcement => "declared_boundary_enforcement",
            Self::MalformedInputValueRefusalRecovery => "malformed_input_value_refusal_recovery",
        }
    }
}

impl Display for AtRestProducerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroCasesPerForm => {
                write!(f, "producer contract requires cases_per_form >= 1")
            }
            Self::IdentifierDisagreement {
                runner_identifier,
                declaration_identifier,
            } => write!(
                f,
                "producer contract runner identifier {} disagrees with declaration member {}",
                runner_identifier.name(),
                declaration_identifier.name()
            ),
            Self::Declaration(err) => Display::fmt(err, f),
            Self::Composition(err) => Display::fmt(err, f),
            Self::FamilyCall { check, source } => write!(
                f,
                "producer contract check {} failed during family call: {source}",
                check.name()
            ),
            Self::UnexpectedOutputVariant {
                check,
                expected_operation,
            } => write!(
                f,
                "producer contract check {} received unexpected output variant for operation {}",
                check.name(),
                expected_operation.name()
            ),
            Self::SingleUseCommitReceiptMismatch {
                expected_single_use,
                actual_commit_mode,
            } => write!(
                f,
                "producer contract single_use commit receipt mismatch (expected_single_use={expected_single_use}, actual_commit_mode={})",
                actual_commit_mode.map_or("none", SingleUseCommitMode::name)
            ),
            Self::RoundTripSubjectMismatch {
                context_form,
                plaintext_form,
            } => write!(
                f,
                "producer contract round-trip subject mismatch on context {} for target {}",
                context_form.name(),
                plaintext_form.target_kind().name()
            ),
            Self::CaseCounterOverflow => {
                write!(f, "producer contract verified case counter overflowed")
            }
        }
    }
}

impl Error for AtRestProducerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::Composition(err) => Some(err),
            Self::FamilyCall { source, .. } => Some(source.as_ref()),
            Self::ZeroCasesPerForm
            | Self::IdentifierDisagreement { .. }
            | Self::UnexpectedOutputVariant { .. }
            | Self::SingleUseCommitReceiptMismatch { .. }
            | Self::RoundTripSubjectMismatch { .. }
            | Self::CaseCounterOverflow => None,
        }
    }
}

impl Display for AtRestConsumerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroCasesPerForm => {
                write!(f, "consumer contract requires cases_per_form >= 1")
            }
            Self::IdentifierDisagreement {
                runner_identifier,
                declaration_identifier,
            } => write!(
                f,
                "consumer contract runner identifier {} disagrees with declaration member {}",
                runner_identifier.name(),
                declaration_identifier.name()
            ),
            Self::Declaration(err) => Display::fmt(err, f),
            Self::Composition(err) => Display::fmt(err, f),
            Self::AcceptedCaseFailed { check, source } => write!(
                f,
                "consumer contract check {} rejected an accepted case: {source}",
                check.name()
            ),
            Self::UnacceptedVariantAdmitted { check, operation } => write!(
                f,
                "consumer contract check {} unexpectedly admitted an unaccepted input on operation {}",
                check.name(),
                operation.name()
            ),
            Self::BoundaryViolationAdmitted {
                context_form,
                attempted_bytes,
            } => write!(
                f,
                "consumer contract boundary violation admitted on context {} for {attempted_bytes}B",
                context_form.name()
            ),
            Self::WrongRefusalDisposition {
                check,
                actual_disposition,
            } => write!(
                f,
                "consumer contract check {} expected value_refusal but observed {}",
                check.name(),
                actual_disposition.name()
            ),
            Self::MissingSingleUseRecovery {
                check,
                plaintext_form,
            } => write!(
                f,
                "consumer contract check {} failed to preserve unconsumed wrapper for target {}",
                check.name(),
                plaintext_form.target_kind().name()
            ),
            Self::CaseCounterOverflow => {
                write!(f, "consumer contract verified case counter overflowed")
            }
        }
    }
}

impl Error for AtRestConsumerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::Composition(err) => Some(err),
            Self::AcceptedCaseFailed { source, .. } => Some(source.as_ref()),
            Self::ZeroCasesPerForm
            | Self::IdentifierDisagreement { .. }
            | Self::UnacceptedVariantAdmitted { .. }
            | Self::BoundaryViolationAdmitted { .. }
            | Self::WrongRefusalDisposition { .. }
            | Self::MissingSingleUseRecovery { .. }
            | Self::CaseCounterOverflow => None,
        }
    }
}

pub(super) fn increment_producer_cases(cases_verified: &mut usize) -> InternalProducerUnitReturn {
    *cases_verified = cases_verified
        .checked_add(1)
        .ok_or(AtRestProducerContractError::CaseCounterOverflow)?;
    Ok(())
}

pub(super) fn increment_consumer_cases(cases_verified: &mut usize) -> InternalConsumerUnitReturn {
    *cases_verified = cases_verified
        .checked_add(1)
        .ok_or(AtRestConsumerContractError::CaseCounterOverflow)?;
    Ok(())
}

pub(super) const fn plan_params_for_context(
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

pub(super) fn deterministic_idempotency_key(seed: [u8; 32], step: u64) -> StageIdempotencyKey {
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

pub(super) fn deterministic_call_timestamp(step: u64) -> u64 {
    1_700_000_000_000_u64.saturating_add(step.saturating_add(1))
}

pub(super) fn deterministic_pairwise_session_key(
    context_form: AtRestContextFormDescriptor,
    seed: [u8; 32],
    step: u64,
) -> Option<SecretWrapper> {
    match context_form.key_binding_mode() {
        AtRestKeyBindingMode::HolderManagedSlot => None,
        AtRestKeyBindingMode::PairwiseSessionDerived => {
            let mut key_bytes = vec![0_u8; AT_REST_AES_256_KEY_BYTES];
            for (idx, slot) in key_bytes.iter_mut().enumerate() {
                let s = seed.get(idx).copied().unwrap_or(0x55);
                let idx_u64 = u64::try_from(idx).unwrap_or(0);
                *slot = s ^ u8::try_from(step.wrapping_add(idx_u64) & 0xFF).unwrap_or(0) ^ 0xA5;
            }
            if key_bytes.iter().all(|b| *b == 0) {
                key_bytes[0] = 1_u8;
            }
            let form_descriptor = SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: AT_REST_AES_256_KEY_BYTES,
            };
            Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(form_descriptor),
                    secret_bytes: Some(key_bytes),
                },
            ))
        }
    }
}

pub(super) fn admitted_erasure_reason_for_purpose(
    purpose: AtRestCustodyPurpose,
) -> AtRestErasureReason {
    match purpose {
        AtRestCustodyPurpose::HolderKeyring => AtRestErasureReason::DeviceRevoked,
        AtRestCustodyPurpose::InFlightLease | AtRestCustodyPurpose::SettledOutcomeSlot => {
            AtRestErasureReason::Claimed
        }
        AtRestCustodyPurpose::PairwiseReaderSync => AtRestErasureReason::CompensationPurged,
    }
}

pub(super) fn disallowed_erasure_reason_for_purpose(
    purpose: AtRestCustodyPurpose,
) -> AtRestErasureReason {
    match purpose {
        AtRestCustodyPurpose::HolderKeyring => AtRestErasureReason::Claimed,
        AtRestCustodyPurpose::InFlightLease | AtRestCustodyPurpose::SettledOutcomeSlot => {
            AtRestErasureReason::DeviceRevoked
        }
        AtRestCustodyPurpose::PairwiseReaderSync => AtRestErasureReason::LeaseExpired,
    }
}

pub(super) fn subject_admitted_by_declaration(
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

pub(super) fn candidate_subjects_for_context(
    context_form: AtRestContextFormDescriptor,
    max_plaintext_bytes: usize,
    fill: u8,
) -> Vec<AtRestCustodySubject> {
    let fill = if fill == 0 { 0x5A } else { fill };
    let cap = max_plaintext_bytes;
    let multi_len = AT_REST_AES_256_KEY_BYTES
        .min(cap)
        .max(MIN_AT_REST_PLAINTEXT_BYTES);
    match context_form.purpose() {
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
            if matches!(
                context_form,
                AtRestContextFormDescriptor::SettledOutcomeSingleUseEvm
                    | AtRestContextFormDescriptor::SettledOutcomeSingleUsePq
            ) {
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
    }
}

pub(super) fn fallback_subject_for_declaration(
    declaration: &AtRestCipherDeclaration,
    context_form: AtRestContextFormDescriptor,
    fill: u8,
) -> Option<AtRestCustodySubject> {
    candidate_subjects_for_context(context_form, declaration.max_plaintext_bytes(), fill)
        .into_iter()
        .find(|subject| subject_admitted_by_declaration(declaration, subject, context_form))
}

pub(super) fn single_use_subject_for_target(
    target_kind: AtRestPlaintextTargetKind,
    fill: u8,
) -> Option<AtRestCustodySubject> {
    let fill = if fill == 0 { 0x4D } else { fill };
    match target_kind {
        AtRestPlaintextTargetKind::SingleUseBuffer => Some(AtRestCustodySubject::SingleUseBuffer(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::IssuanceSecret {
                        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                    },
                }),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                        }),
                        secret_bytes: Some(vec![fill; AT_REST_AES_256_KEY_BYTES]),
                    },
                ))),
            }),
        )),
        AtRestPlaintextTargetKind::AllocatedDeploymentId => {
            Some(AtRestCustodySubject::AllocatedDeploymentId(
                build_single_use_deployment_id(Default::default()),
            ))
        }
        AtRestPlaintextTargetKind::SignedIntent => Some(AtRestCustodySubject::SignedIntent(
            build_signed_intent_product(Default::default()),
        )),
        AtRestPlaintextTargetKind::ClaimVoucher => Some(AtRestCustodySubject::ClaimVoucher(
            build_claim_voucher_product(Default::default()),
        )),
        AtRestPlaintextTargetKind::SecretBuffer
        | AtRestPlaintextTargetKind::EnvelopeSecretKey
        | AtRestPlaintextTargetKind::IssuanceSecret
        | AtRestPlaintextTargetKind::DecryptedCredential
        | AtRestPlaintextTargetKind::ReissueWitness
        | AtRestPlaintextTargetKind::EncapsulatedKey
        | AtRestPlaintextTargetKind::PieceGroupKey
        | AtRestPlaintextTargetKind::WrapCoins => None,
    }
}
