//! Deterministic accepted stage-plan enumeration, per-plan valid call-input builders, and complete declared-bound stage-fixture assembly for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    CredentialProductConstructorParamsOverrides, CredentialProductFormDescriptor,
    build_credential_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, ParameterSetDigestConstructorParamsOverrides,
    PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView, build_compatibility_suite_id, build_parameter_set_digest,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductConstructorParamsOverrides,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductConstructorParamsOverrides,
    PopStatementFormDescriptor, PopStatementProductConstructorParamsOverrides,
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, build_envelope_product,
    build_envelope_public_key_product, build_envelope_secret_key_product,
    build_pop_statement_product, build_wrap_coins_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
    build_handshake_key_commitment,
};

use crate::declaration::{
    EnvelopeChannelRole, EnvelopeMemberDeclaration, EnvelopeStagePlanParams,
    MIN_KEY_GENERATION_SEED_BYTES, MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
    PairwiseGenerateKeysPlanParams, PairwiseHpkeKemId, PairwiseUnwrapPlanParams,
    PairwiseVerifyPopPlanParams, PairwiseWrapPlanParams, RecipientGenerateKeysPlanParams,
    RecipientUnwrapPlanParams, RecipientVerifyPopPlanParams, RecipientWrapPlanParams,
};
use crate::port::{
    EnvelopeGenerateKeysInput, EnvelopeUnwrapInput, EnvelopeVerifyPopInput, EnvelopeWrapInput,
    PairwiseGenerateKeysInput, PairwiseUnwrapInput, PairwiseVerifyPopInput, PairwiseWrapInput,
    RecipientGenerateKeysInput, RecipientUnwrapInput, RecipientVerifyPopInput, RecipientWrapInput,
};

use super::interface::EnvelopeCallInput;

pub(super) const fn make_secret_form_descriptor(
    material_kind: SecretMaterialKind,
    declared_byte_length: usize,
) -> SecretFormDescriptor {
    match material_kind {
        SecretMaterialKind::IdentitySigningKey => SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length,
        },
        SecretMaterialKind::PostQuantumAnchorKey => SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length,
        },
        SecretMaterialKind::RecipientEnvelopeSecret => {
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length,
            }
        }
        SecretMaterialKind::IssuanceSecret => SecretFormDescriptor::IssuanceSecret {
            declared_byte_length,
        },
        SecretMaterialKind::HolderSeed => SecretFormDescriptor::HolderSeed {
            declared_byte_length,
        },
        SecretMaterialKind::PublisherDerivationSeed => {
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length,
            }
        }
        SecretMaterialKind::WrappingKey => SecretFormDescriptor::WrappingKey {
            declared_byte_length,
        },
        SecretMaterialKind::DecryptedCredential => SecretFormDescriptor::DecryptedCredential {
            declared_byte_length,
        },
        SecretMaterialKind::PieceGroupKey => SecretFormDescriptor::PieceGroupKey {
            declared_byte_length,
        },
        SecretMaterialKind::VerificationSecret => SecretFormDescriptor::VerificationSecret {
            declared_byte_length,
        },
        SecretMaterialKind::CipherState => SecretFormDescriptor::CipherState {
            declared_byte_length,
        },
        SecretMaterialKind::EphemeralPairingSecret => {
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length,
            }
        }
        SecretMaterialKind::TrapdoorSetupIntermediate => {
            SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length,
            }
        }
        SecretMaterialKind::ProtocolWitness => SecretFormDescriptor::ProtocolWitness {
            declared_byte_length,
        },
        SecretMaterialKind::DerivedKeyMaterial => SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length,
        },
        SecretMaterialKind::EntropyDraw => SecretFormDescriptor::EntropyDraw {
            declared_byte_length,
        },
    }
}

pub(super) fn wrap_secret_with_fill(
    material_kind: SecretMaterialKind,
    declared_byte_length: usize,
    fill_byte: u8,
) -> SecretWrapper {
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: make_secret_form_descriptor(material_kind, declared_byte_length),
        secret_bytes: vec![fill_byte; declared_byte_length],
    })
    .expect("non-empty secret buffer matches declared_byte_length")
}

pub(super) const fn pairwise_envelope_form_for_kem(
    hpke_kem_id: PairwiseHpkeKemId,
) -> EnvelopeProductFormDescriptor {
    match hpke_kem_id {
        PairwiseHpkeKemId::PureMlKem1024 => {
            EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync
        }
        PairwiseHpkeKemId::HybridMlKem1024P384 => {
            EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync
        }
    }
}

pub(super) fn build_principal_for_form(form: PrincipalIdFormDescriptor) -> PrincipalId {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: form,
                view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: [0x42_u8; EVM_PRINCIPAL_ID_BYTES],
                }),
            })
            .expect("non-zero 20-byte EVM principal encodes validly")
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: form,
                view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                    bytes: [0x64_u8; BYTES64_IDENTIFIER_BYTES],
                }),
            })
            .expect("non-zero 64-byte protocol principal encodes validly")
        }
    }
}

pub(super) fn build_initial_anchor_with_byte(fill_byte: u8) -> PqKeyCommitment {
    PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
            scheme_id: SignatureSchemeId::MlDsa87,
            commitment: [fill_byte; BYTES64_IDENTIFIER_BYTES],
        }),
    })
    .expect("non-zero InitialMlDsa87Anchor encodes validly")
}

/// Enumerates every [`EnvelopeStagePlanParams`] combination accepted by `declaration` in deterministic ascending order.
pub(super) fn required_accepted_stage_plans(
    declaration: &EnvelopeMemberDeclaration,
) -> Vec<EnvelopeStagePlanParams> {
    let mut plans = Vec::new();
    match declaration.channel_role() {
        EnvelopeChannelRole::RecipientDelivery => {
            for &chain_forms in declaration.admitted_chain_forms() {
                for signer_commitment_form in HandshakeKeyCommitmentFormDescriptor::ALL {
                    if chain_forms == SuiteChainFormsIdentifier::ChainPq
                        && signer_commitment_form
                            != HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
                    {
                        continue;
                    }
                    plans.push(EnvelopeStagePlanParams::RecipientGenerateKeys(
                        RecipientGenerateKeysPlanParams {
                            chain_forms,
                            signer_commitment_form,
                        },
                    ));
                }
            }
            for &chain_forms in declaration.admitted_chain_forms() {
                for signer_commitment_form in HandshakeKeyCommitmentFormDescriptor::ALL {
                    if chain_forms == SuiteChainFormsIdentifier::ChainPq
                        && signer_commitment_form
                            != HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
                    {
                        continue;
                    }
                    plans.push(EnvelopeStagePlanParams::RecipientVerifyPop(
                        RecipientVerifyPopPlanParams {
                            chain_forms,
                            signer_commitment_form,
                        },
                    ));
                }
            }
            for &credential_form in declaration.accepted_credential_forms() {
                let scope = credential_form.identity_scope().to_single_use_scope();
                for &commit_mode in declaration.accepted_wrap_commit_modes() {
                    if commit_mode == SingleUseCommitMode::HolderAssistedGrantEmission
                        && !scope.admits_holder_assisted_grant()
                    {
                        continue;
                    }
                    plans.push(EnvelopeStagePlanParams::RecipientWrap(
                        RecipientWrapPlanParams {
                            credential_form,
                            commit_mode,
                        },
                    ));
                }
            }
            for &credential_form in declaration.accepted_credential_forms() {
                plans.push(EnvelopeStagePlanParams::RecipientUnwrap(
                    RecipientUnwrapPlanParams { credential_form },
                ));
            }
        }
        EnvelopeChannelRole::PairwiseDevicePairing => {
            let hpke_kem_id = declaration
                .pairwise_hpke_kem_id()
                .unwrap_or(PairwiseHpkeKemId::PureMlKem1024);
            plans.push(EnvelopeStagePlanParams::PairwiseGenerateKeys(
                PairwiseGenerateKeysPlanParams { hpke_kem_id },
            ));
            plans.push(EnvelopeStagePlanParams::PairwiseVerifyPop(
                PairwiseVerifyPopPlanParams { hpke_kem_id },
            ));
            for &commit_mode in declaration.accepted_wrap_commit_modes() {
                if commit_mode != SingleUseCommitMode::OutputEmission {
                    continue;
                }
                plans.push(EnvelopeStagePlanParams::PairwiseWrap(
                    PairwiseWrapPlanParams {
                        hpke_kem_id,
                        commit_mode,
                    },
                ));
            }
            plans.push(EnvelopeStagePlanParams::PairwiseUnwrap(
                PairwiseUnwrapPlanParams { hpke_kem_id },
            ));
        }
    }
    plans
}

/// Builds a deterministic valid [`EnvelopeCallInput`] whose outer descriptors match `(declaration, plan_params)`.
pub(super) fn build_valid_call_input_for_plan(
    declaration: &EnvelopeMemberDeclaration,
    plan_params: EnvelopeStagePlanParams,
) -> EnvelopeCallInput {
    match plan_params {
        EnvelopeStagePlanParams::RecipientGenerateKeys(plan) => EnvelopeCallInput::GenerateKeys(
            EnvelopeGenerateKeysInput::RecipientDelivery(RecipientGenerateKeysInput {
                key_generation_seed: wrap_secret_with_fill(
                    SecretMaterialKind::DerivedKeyMaterial,
                    MIN_KEY_GENERATION_SEED_BYTES,
                    0x31,
                ),
                compatibility_suite: build_compatibility_suite_id(
                    CompatibilitySuiteIdConstructorParamsOverrides::default(),
                ),
                recipient_principal: build_principal_for_form(plan.chain_forms.principal_form()),
                signer_key_commitment: build_handshake_key_commitment(
                    HandshakeKeyCommitmentConstructorParamsOverrides {
                        form_descriptor: Some(plan.signer_commitment_form),
                        view: None,
                    },
                ),
            }),
        ),
        EnvelopeStagePlanParams::PairwiseGenerateKeys(_plan) => EnvelopeCallInput::GenerateKeys(
            EnvelopeGenerateKeysInput::PairwiseDevicePairing(PairwiseGenerateKeysInput {
                key_generation_seed: wrap_secret_with_fill(
                    SecretMaterialKind::DerivedKeyMaterial,
                    MIN_KEY_GENERATION_SEED_BYTES,
                    0x32,
                ),
                reader_pq_anchor: build_initial_anchor_with_byte(0xAC),
            }),
        ),
        EnvelopeStagePlanParams::RecipientVerifyPop(plan) => {
            let pk_form = if declaration.channel_role() == EnvelopeChannelRole::RecipientDelivery {
                declaration.public_key_form()
            } else {
                crate::declaration::EnvelopeIdentifier::MlweCat5.public_key_form()
            };
            let pop_form = if declaration.channel_role() == EnvelopeChannelRole::RecipientDelivery {
                declaration.pop_statement_form()
            } else {
                crate::declaration::EnvelopeIdentifier::MlweCat5.pop_statement_form()
            };
            EnvelopeCallInput::VerifyPop(EnvelopeVerifyPopInput::RecipientDelivery(
                RecipientVerifyPopInput {
                    recipient_public_key: build_envelope_public_key_product(
                        EnvelopePublicKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(pk_form),
                            view: None,
                        },
                    ),
                    pop_statement: build_pop_statement_product(
                        PopStatementProductConstructorParamsOverrides {
                            form_descriptor: Some(pop_form),
                            view: None,
                        },
                    ),
                    compatibility_suite: build_compatibility_suite_id(
                        CompatibilitySuiteIdConstructorParamsOverrides::default(),
                    ),
                    recipient_principal: build_principal_for_form(
                        plan.chain_forms.principal_form(),
                    ),
                    signer_key_commitment: build_handshake_key_commitment(
                        HandshakeKeyCommitmentConstructorParamsOverrides {
                            form_descriptor: Some(plan.signer_commitment_form),
                            view: None,
                        },
                    ),
                },
            ))
        }
        EnvelopeStagePlanParams::PairwiseVerifyPop(plan) => {
            let algebra = plan.hpke_kem_id.envelope_algebra();
            EnvelopeCallInput::VerifyPop(EnvelopeVerifyPopInput::PairwiseDevicePairing(
                PairwiseVerifyPopInput {
                    recipient_public_key: build_envelope_public_key_product(
                        EnvelopePublicKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(EnvelopePublicKeyFormDescriptor::from_algebra(
                                algebra,
                            )),
                            view: None,
                        },
                    ),
                    pop_statement: build_pop_statement_product(
                        PopStatementProductConstructorParamsOverrides {
                            form_descriptor: Some(PopStatementFormDescriptor::from_algebra(
                                algebra,
                            )),
                            view: None,
                        },
                    ),
                    reader_pq_anchor: build_initial_anchor_with_byte(0xAC),
                },
            ))
        }
        EnvelopeStagePlanParams::RecipientWrap(plan) => {
            let env_form =
                EnvelopeProductFormDescriptor::from_credential_form(plan.credential_form);
            let coins_form = WrapCoinsFormDescriptor::from_envelope_form(env_form);
            let pk_form =
                EnvelopePublicKeyFormDescriptor::from_algebra(env_form.envelope_algebra());
            EnvelopeCallInput::Wrap(Box::new(EnvelopeWrapInput::RecipientDelivery(
                RecipientWrapInput {
                    recipient_public_key: build_envelope_public_key_product(
                        EnvelopePublicKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(pk_form),
                            view: None,
                        },
                    ),
                    parameter_set_digest: build_parameter_set_digest(
                        ParameterSetDigestConstructorParamsOverrides::default(),
                    ),
                    credential_payload: build_credential_product(
                        CredentialProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                CredentialProductFormDescriptor::from_credential_form(
                                    plan.credential_form,
                                ),
                            ),
                            view: None,
                        },
                    ),
                    wrap_coins: build_wrap_coins_product(
                        WrapCoinsProductConstructorParamsOverrides {
                            form_descriptor: Some(coins_form),
                            view: None,
                        },
                    ),
                },
            )))
        }
        EnvelopeStagePlanParams::PairwiseWrap(plan) => {
            let env_form = pairwise_envelope_form_for_kem(plan.hpke_kem_id);
            let coins_form = WrapCoinsFormDescriptor::from_envelope_form(env_form);
            let pk_form =
                EnvelopePublicKeyFormDescriptor::from_algebra(plan.hpke_kem_id.envelope_algebra());
            EnvelopeCallInput::Wrap(Box::new(EnvelopeWrapInput::PairwiseDevicePairing(
                PairwiseWrapInput {
                    recipient_public_key: build_envelope_public_key_product(
                        EnvelopePublicKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(pk_form),
                            view: None,
                        },
                    ),
                    root_pq_anchor: build_initial_anchor_with_byte(0xBD),
                    reader_pq_anchor: build_initial_anchor_with_byte(0xAC),
                    pairwise_secrets_payload: wrap_secret_with_fill(
                        SecretMaterialKind::RecipientEnvelopeSecret,
                        MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
                        0x73,
                    ),
                    wrap_coins: build_wrap_coins_product(
                        WrapCoinsProductConstructorParamsOverrides {
                            form_descriptor: Some(coins_form),
                            view: None,
                        },
                    ),
                },
            )))
        }
        EnvelopeStagePlanParams::RecipientUnwrap(plan) => {
            let env_form =
                EnvelopeProductFormDescriptor::from_credential_form(plan.credential_form);
            let algebra = env_form.envelope_algebra();
            EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::RecipientDelivery(
                RecipientUnwrapInput {
                    recipient_secret_key: build_envelope_secret_key_product(
                        EnvelopeSecretKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::from_algebra(
                                algebra,
                            )),
                            view: None,
                        },
                    ),
                    recipient_public_key: build_envelope_public_key_product(
                        EnvelopePublicKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(EnvelopePublicKeyFormDescriptor::from_algebra(
                                algebra,
                            )),
                            view: None,
                        },
                    ),
                    parameter_set_digest: build_parameter_set_digest(
                        ParameterSetDigestConstructorParamsOverrides::default(),
                    ),
                    wrapped_envelope: build_envelope_product(
                        EnvelopeProductConstructorParamsOverrides {
                            form_descriptor: Some(env_form),
                            view: None,
                        },
                    ),
                },
            ))
        }
        EnvelopeStagePlanParams::PairwiseUnwrap(plan) => {
            let env_form = pairwise_envelope_form_for_kem(plan.hpke_kem_id);
            let algebra = plan.hpke_kem_id.envelope_algebra();
            EnvelopeCallInput::Unwrap(EnvelopeUnwrapInput::PairwiseDevicePairing(
                PairwiseUnwrapInput {
                    recipient_secret_key: build_envelope_secret_key_product(
                        EnvelopeSecretKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::from_algebra(
                                algebra,
                            )),
                            view: None,
                        },
                    ),
                    recipient_public_key: build_envelope_public_key_product(
                        EnvelopePublicKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(EnvelopePublicKeyFormDescriptor::from_algebra(
                                algebra,
                            )),
                            view: None,
                        },
                    ),
                    root_pq_anchor: build_initial_anchor_with_byte(0xBD),
                    reader_pq_anchor: build_initial_anchor_with_byte(0xAC),
                    wrapped_envelope: build_envelope_product(
                        EnvelopeProductConstructorParamsOverrides {
                            form_descriptor: Some(env_form),
                            view: None,
                        },
                    ),
                },
            ))
        }
    }
}
