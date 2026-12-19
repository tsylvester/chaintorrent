//! Reusable `test-support` builders for move-only custody wrappers, staging parameters, reconstruction parameters, commit errors, and pre-effect recovery envelopes in [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope,
    SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError, build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyProductConstructorParamsOverrides,
    PieceGroupKeyProductConstructorParamsOverrides,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, build_encapsulated_key_product,
    build_piece_group_key_product, build_single_use_encapsulated_key_product,
    build_single_use_piece_group_key_product,
};
use protocol_products::credential_forms::{
    CredentialProductConstructorParamsOverrides, IssuanceSecretProductConstructorParamsOverrides,
    ReissueWitnessProductConstructorParamsOverrides,
    SingleUseCredentialProductConstructorParamsOverrides, build_credential_product,
    build_issuance_secret_product, build_reissue_witness_product,
    build_single_use_credential_product,
};
use protocol_products::deployment_identity::{
    SingleUseDeploymentIdConstructorParamsOverrides, build_single_use_deployment_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyProductConstructorParamsOverrides, WrapCoinsProductConstructorParamsOverrides,
    build_envelope_secret_key_product, build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherConstructorParamsOverrides, SignedIntentConstructorParamsOverrides,
    build_claim_voucher_product, build_signed_intent_product,
};

use super::interface::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherDeclarationError, AtRestContextFormDescriptor,
    AtRestCustodySubject, AtRestCustodySubjectCommitError, AtRestPlaintextFormDescriptor,
    AtRestRecoverableInput, AtRestRecoverableInputParts, ReconstructCustodySubjectParams,
    StageCustodyPlaintextParams,
};
use super::mock_products::default_plaintext_form_for_context;

/// Optional field overrides for [`build_stage_custody_plaintext_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct StageCustodyPlaintextParamsOverrides {
    /// Optional replacement `expected_plaintext_form`.
    pub expected_plaintext_form: Option<AtRestPlaintextFormDescriptor>,
    /// Optional replacement `context_form`.
    pub context_form: Option<AtRestContextFormDescriptor>,
}

/// Builds a valid [`StageCustodyPlaintextParams`] aligned with `HolderKeyringRootEvm`.
#[must_use]
pub fn build_stage_custody_plaintext_params(
    overrides: StageCustodyPlaintextParamsOverrides,
) -> StageCustodyPlaintextParams {
    let context_form = overrides
        .context_form
        .unwrap_or(AtRestContextFormDescriptor::HolderKeyringRootEvm);
    let expected_plaintext_form = overrides
        .expected_plaintext_form
        .unwrap_or_else(|| default_plaintext_form_for_context(context_form));
    StageCustodyPlaintextParams {
        expected_plaintext_form,
        context_form,
    }
}

pub(super) fn build_subject_for_plaintext_form(
    form: AtRestPlaintextFormDescriptor,
) -> AtRestCustodySubject {
    match form {
        AtRestPlaintextFormDescriptor::SecretBuffer { secret_form } => {
            AtRestCustodySubject::SecretBuffer(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: None,
                },
            ))
        }
        AtRestPlaintextFormDescriptor::SingleUseBuffer { single_use_form } => {
            let material = match single_use_form {
                SingleUseFormDescriptor::Unscoped { secret_form }
                | SingleUseFormDescriptor::AssetScoped { secret_form }
                | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
                    SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: None,
                        },
                    ))
                }
                SingleUseFormDescriptor::PublicUnscoped {
                    declared_byte_length,
                    ..
                } => SingleUseMaterial::Public(vec![0x5C_u8; declared_byte_length.max(1)]),
            };
            AtRestCustodySubject::SingleUseBuffer(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(single_use_form),
                    material: Some(material),
                },
            ))
        }
        AtRestPlaintextFormDescriptor::EnvelopeSecretKey { key_form } => {
            AtRestCustodySubject::EnvelopeSecretKey(build_envelope_secret_key_product(
                EnvelopeSecretKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(key_form),
                    view: None,
                },
            ))
        }
        AtRestPlaintextFormDescriptor::IssuanceSecret { issuance_form } => {
            AtRestCustodySubject::IssuanceSecret(build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(issuance_form),
                    view: None,
                },
            ))
        }
        AtRestPlaintextFormDescriptor::AllocatedDeploymentId { deployment_form } => {
            AtRestCustodySubject::AllocatedDeploymentId(build_single_use_deployment_id(
                SingleUseDeploymentIdConstructorParamsOverrides {
                    form_descriptor: Some(deployment_form),
                    view: None,
                },
            ))
        }
        AtRestPlaintextFormDescriptor::SignedIntent { intent_form } => {
            AtRestCustodySubject::SignedIntent(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(intent_form),
                    view: None,
                },
            ))
        }
        AtRestPlaintextFormDescriptor::ClaimVoucher { voucher_form } => {
            AtRestCustodySubject::ClaimVoucher(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides {
                    form_descriptor: Some(voucher_form),
                    view: None,
                },
            ))
        }
        AtRestPlaintextFormDescriptor::DecryptedCredential {
            credential_form,
            single_use,
        } => {
            if single_use {
                AtRestCustodySubject::SingleUseDecryptedCredential(
                    build_single_use_credential_product(
                        SingleUseCredentialProductConstructorParamsOverrides {
                            form_descriptor: Some(credential_form),
                            view: None,
                        },
                    ),
                )
            } else {
                AtRestCustodySubject::DecryptedCredential(build_credential_product(
                    CredentialProductConstructorParamsOverrides {
                        form_descriptor: Some(credential_form),
                        view: None,
                    },
                ))
            }
        }
        AtRestPlaintextFormDescriptor::ReissueWitness { witness_form } => {
            AtRestCustodySubject::ReissueWitness(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(witness_form),
                    view: None,
                },
            ))
        }
        AtRestPlaintextFormDescriptor::EncapsulatedKey {
            encapsulated_key_form,
            single_use,
        } => {
            if single_use {
                AtRestCustodySubject::SingleUseEncapsulatedKey(
                    build_single_use_encapsulated_key_product(
                        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(encapsulated_key_form),
                            view: None,
                        },
                    ),
                )
            } else {
                AtRestCustodySubject::EncapsulatedKey(build_encapsulated_key_product(
                    EncapsulatedKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(encapsulated_key_form),
                        view: None,
                    },
                ))
            }
        }
        AtRestPlaintextFormDescriptor::PieceGroupKey {
            piece_group_key_form,
            single_use,
        } => {
            if single_use {
                AtRestCustodySubject::SingleUsePieceGroupKey(
                    build_single_use_piece_group_key_product(
                        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(piece_group_key_form),
                            view: None,
                        },
                    ),
                )
            } else {
                AtRestCustodySubject::PieceGroupKey(build_piece_group_key_product(
                    PieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(piece_group_key_form),
                        view: None,
                    },
                ))
            }
        }
        AtRestPlaintextFormDescriptor::WrapCoins { wrap_coins_form } => {
            AtRestCustodySubject::WrapCoins(build_wrap_coins_product(
                WrapCoinsProductConstructorParamsOverrides {
                    form_descriptor: Some(wrap_coins_form),
                    view: None,
                },
            ))
        }
    }
}

/// Optional field overrides for [`build_at_rest_custody_subject`].
#[derive(Default)]
pub struct AtRestCustodySubjectOverrides {
    /// Optional explicit move-only subject instance.
    pub subject: Option<AtRestCustodySubject>,
    /// Optional target [`AtRestPlaintextFormDescriptor`] driving default construction when `subject` is `None`.
    pub plaintext_form: Option<AtRestPlaintextFormDescriptor>,
}

/// Builds a valid move-only [`AtRestCustodySubject`] defaulting to a `32`-byte `WrappingKey` `SecretBuffer`.
#[must_use]
pub fn build_at_rest_custody_subject(
    overrides: AtRestCustodySubjectOverrides,
) -> AtRestCustodySubject {
    if let Some(subject) = overrides.subject {
        return subject;
    }
    let form = overrides.plaintext_form.unwrap_or_else(|| {
        default_plaintext_form_for_context(AtRestContextFormDescriptor::HolderKeyringRootEvm)
    });
    build_subject_for_plaintext_form(form)
}

/// Optional field overrides for [`build_reconstruct_custody_subject_params`].
#[derive(Default)]
pub struct ReconstructCustodySubjectParamsOverrides {
    /// Optional replacement `plaintext_form`.
    pub plaintext_form: Option<AtRestPlaintextFormDescriptor>,
    /// Optional replacement `context_form`.
    pub context_form: Option<AtRestContextFormDescriptor>,
    /// Optional replacement `decrypted_plaintext`.
    pub decrypted_plaintext: Option<SecretWrapper>,
}

/// Builds a valid [`ReconstructCustodySubjectParams`] with staged plaintext matching `plaintext_form`.
#[must_use]
pub fn build_reconstruct_custody_subject_params(
    overrides: ReconstructCustodySubjectParamsOverrides,
) -> ReconstructCustodySubjectParams {
    let context_form = overrides
        .context_form
        .unwrap_or(AtRestContextFormDescriptor::HolderKeyringRootEvm);
    let plaintext_form = overrides
        .plaintext_form
        .unwrap_or_else(|| default_plaintext_form_for_context(context_form));
    let decrypted_plaintext = overrides.decrypted_plaintext.unwrap_or_else(|| {
        let subject = build_subject_for_plaintext_form(plaintext_form);
        subject
            .stage_custody_plaintext(StageCustodyPlaintextParams {
                expected_plaintext_form: plaintext_form,
                context_form,
            })
            .unwrap_or_else(|_| {
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                    }),
                    secret_bytes: None,
                })
            })
    });
    ReconstructCustodySubjectParams {
        plaintext_form,
        context_form,
        decrypted_plaintext,
    }
}

/// Optional field overrides for [`build_at_rest_custody_subject_commit_error`].
#[derive(Default)]
pub struct AtRestCustodySubjectCommitErrorOverrides {
    /// Optional replacement `reason`.
    pub reason: Option<AtRestCipherDeclarationError>,
    /// Optional replacement `unconsumed` move-only custody subject.
    pub unconsumed: Option<AtRestCustodySubject>,
}

/// Builds a valid move-only [`AtRestCustodySubjectCommitError`] carrying an unconsumed single-use subject.
#[must_use]
pub fn build_at_rest_custody_subject_commit_error(
    overrides: AtRestCustodySubjectCommitErrorOverrides,
) -> AtRestCustodySubjectCommitError {
    let default_form = AtRestPlaintextFormDescriptor::SingleUseBuffer {
        single_use_form: SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: AT_REST_AES_256_KEY_BYTES,
            },
        },
    };
    let unconsumed = overrides
        .unconsumed
        .unwrap_or_else(|| build_subject_for_plaintext_form(default_form));
    let reason = overrides
        .reason
        .unwrap_or(AtRestCipherDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::Unscoped,
            },
        ));
    AtRestCustodySubjectCommitError {
        reason,
        unconsumed: Box::new(unconsumed),
    }
}

/// Optional field overrides for [`build_at_rest_recoverable_input`].
#[derive(Default)]
pub struct AtRestRecoverableInputOverrides {
    /// Optional explicit move-only [`AtRestRecoverableInput`] instance.
    pub recoverable_input: Option<AtRestRecoverableInput>,
    /// Optional replacement `subject`.
    pub subject: Option<AtRestCustodySubject>,
    /// Optional replacement `pairwise_session_key`.
    pub pairwise_session_key: Option<SecretWrapper>,
}

/// Builds a valid 3-arm move-only [`AtRestRecoverableInput`] defaulting to [`AtRestRecoverableInput::CustodySubject`].
#[must_use]
pub fn build_at_rest_recoverable_input(
    overrides: AtRestRecoverableInputOverrides,
) -> AtRestRecoverableInput {
    if let Some(recoverable_input) = overrides.recoverable_input {
        return recoverable_input;
    }
    match (overrides.subject, overrides.pairwise_session_key) {
        (Some(subject), Some(pairwise_session_key)) => {
            AtRestRecoverableInput::SubjectWithPairwise {
                subject,
                pairwise_session_key,
            }
        }
        (Some(subject), None) => AtRestRecoverableInput::CustodySubject(subject),
        (None, Some(pairwise_session_key)) => {
            AtRestRecoverableInput::PairwiseSessionKey(pairwise_session_key)
        }
        (None, None) => AtRestRecoverableInput::CustodySubject(build_at_rest_custody_subject(
            AtRestCustodySubjectOverrides::default(),
        )),
    }
}

/// Optional field overrides for [`build_at_rest_recoverable_input_parts`].
#[derive(Default)]
pub struct AtRestRecoverableInputPartsOverrides {
    /// Optional replacement `subject`.
    pub subject: Option<Option<AtRestCustodySubject>>,
    /// Optional replacement `pairwise_session_key`.
    pub pairwise_session_key: Option<Option<SecretWrapper>>,
}

/// Builds a valid move-only [`AtRestRecoverableInputParts`] carrying an unconsumed custody subject by default.
#[must_use]
pub fn build_at_rest_recoverable_input_parts(
    overrides: AtRestRecoverableInputPartsOverrides,
) -> AtRestRecoverableInputParts {
    let subject = overrides.subject.unwrap_or_else(|| {
        Some(build_at_rest_custody_subject(
            AtRestCustodySubjectOverrides::default(),
        ))
    });
    let pairwise_session_key = overrides.pairwise_session_key.unwrap_or(None);
    AtRestRecoverableInputParts {
        subject,
        pairwise_session_key,
    }
}
