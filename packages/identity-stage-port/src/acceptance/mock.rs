//! Reusable `test-support` owned-object `Overrides`, `build_*` builder, and production-typed pure function mock for [`super`].

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, DeploymentIdFormDescriptor,
    ParameterSetDigestFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor, EnvelopeSecretKeyFormDescriptor,
    PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    BindIdentityInputFormsOverrides, CoordinateQ17gPairingInputFormsOverrides,
    DeviceMutationInputFormsOverrides, IdentityStageInputFormBundle,
    IdentityStageMemberDeclaration, IdentityStageOperationPlanParams,
    IdentityStageOutputFormBundleConstructorParamsOverrides, IdentityStagePlanParameters,
    PurgeRevokedDeviceInputFormsOverrides, RecoverIdentityInputFormsOverrides,
    RegisterEnvelopeKeysInputFormsOverrides, RotateAuthorityInputFormsOverrides,
    RotatePqKeyCommitmentInputFormsOverrides, UpgradeCustodyInPlaceInputFormsOverrides,
    build_bind_identity_input_forms, build_coordinate_q17g_pairing_input_forms,
    build_device_mutation_input_forms, build_identity_stage_output_form_bundle,
    build_purge_revoked_device_input_forms, build_recover_identity_input_forms,
    build_register_envelope_keys_input_forms, build_rotate_authority_input_forms,
    build_rotate_pq_key_commitment_input_forms, build_upgrade_custody_in_place_input_forms,
};

use super::interface::{
    AdmitIdentityStageCompositionFn, IdentityStageAcceptanceParams, IdentityStageAcceptanceReturn,
};

const DEFAULT_PRESENCE_NONCE_BYTES: usize = 32;
const DEFAULT_CUSTODY_SECRET_BYTES: usize = 32;

fn expected_intent_form_for_chain(
    chain_forms: SuiteChainFormsIdentifier,
) -> SignedIntentFormDescriptor {
    match chain_forms {
        SuiteChainFormsIdentifier::Evm => SignedIntentFormDescriptor::EvmEip712,
        SuiteChainFormsIdentifier::ChainPq => SignedIntentFormDescriptor::PqNativeMlDsa87,
    }
}

fn default_device_key_form_for_scheme(
    chain_forms: SuiteChainFormsIdentifier,
    scheme_id: SignatureSchemeId,
) -> HandshakeKeyCommitmentFormDescriptor {
    match chain_forms {
        SuiteChainFormsIdentifier::ChainPq => {
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
        }
        SuiteChainFormsIdentifier::Evm => {
            if HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
                .admits_scheme(scheme_id)
            {
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
            } else if HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake
                .admits_scheme(scheme_id)
            {
                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake
            } else {
                HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner
            }
        }
    }
}

fn default_pairwise_wrap_coins_for_algebra(
    algebra: EnvelopeAlgebraIdentifier,
) -> WrapCoinsFormDescriptor {
    match algebra {
        EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => {
            WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync
        }
        EnvelopeAlgebraIdentifier::MlKem1024Pairwise
        | EnvelopeAlgebraIdentifier::ModuleLweCat5
        | EnvelopeAlgebraIdentifier::ElGamalBls12_381
        | EnvelopeAlgebraIdentifier::ElGamalBn254
        | EnvelopeAlgebraIdentifier::DualModuleLweBls12_381
        | EnvelopeAlgebraIdentifier::ModuleLweCat3 => {
            WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync
        }
    }
}

fn secret_form_for_material_kind(material_kind: SecretMaterialKind) -> SecretFormDescriptor {
    let declared_byte_length = DEFAULT_CUSTODY_SECRET_BYTES;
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

fn build_matching_input_forms(
    plan_params: &IdentityStagePlanParameters,
) -> IdentityStageInputFormBundle {
    let principal_form = plan_params.expected_principal_form();
    let signed_intent_form = expected_intent_form_for_chain(plan_params.chain_forms());

    match plan_params.operation_params() {
        IdentityStageOperationPlanParams::BindIdentity(bind) => {
            IdentityStageInputFormBundle::BindIdentity(build_bind_identity_input_forms(
                BindIdentityInputFormsOverrides {
                    principal_form: Some(principal_form),
                    signed_intent_form: Some(signed_intent_form),
                    handshake_form: Some(bind.handshake_form),
                    pq_key_commitment_form: Some(
                        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    ),
                    did_anchor_form: Some(bind.did_anchor_form),
                },
            ))
        }
        IdentityStageOperationPlanParams::RegisterEnvelopeKeys(reg) => {
            IdentityStageInputFormBundle::RegisterEnvelopeKeys(
                build_register_envelope_keys_input_forms(RegisterEnvelopeKeysInputFormsOverrides {
                    principal_form: Some(principal_form),
                    signed_intent_form: Some(signed_intent_form),
                    envelope_public_key_form: Some(EnvelopePublicKeyFormDescriptor::from_algebra(
                        reg.envelope_algebra,
                    )),
                    pop_statement_form: Some(PopStatementFormDescriptor::from_algebra(
                        reg.envelope_algebra,
                    )),
                    compatibility_statement_form: Some(
                        CompatibilityStatementFormDescriptor::from_capability_choice(
                            reg.credential_form.capability_choice(),
                        ),
                    ),
                }),
            )
        }
        IdentityStageOperationPlanParams::RotatePqKeyCommitment(_) => {
            IdentityStageInputFormBundle::RotatePqKeyCommitment(
                build_rotate_pq_key_commitment_input_forms(
                    RotatePqKeyCommitmentInputFormsOverrides {
                        principal_form: Some(principal_form),
                        signed_intent_form: Some(signed_intent_form),
                        current_pq_key_commitment_form: Some(
                            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                        ),
                        next_pq_key_commitment_form: Some(
                            PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                        ),
                    },
                ),
            )
        }
        IdentityStageOperationPlanParams::CoordinateQ17gPairing(pairing) => {
            IdentityStageInputFormBundle::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_input_forms(
                    CoordinateQ17gPairingInputFormsOverrides {
                        principal_form: Some(principal_form),
                        pairwise_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::from_algebra(pairing.pairwise_algebra),
                        ),
                        pairwise_pop_form: Some(PopStatementFormDescriptor::from_algebra(
                            pairing.pairwise_algebra,
                        )),
                        recipient_envelope_secret_form: Some(
                            EnvelopeSecretKeyFormDescriptor::from_algebra(
                                pairing.recipient_envelope_algebra,
                            ),
                        ),
                        pairwise_wrap_coins_form: Some(default_pairwise_wrap_coins_for_algebra(
                            pairing.pairwise_algebra,
                        )),
                        presence_confirmation_form: Some(SingleUseFormDescriptor::PublicUnscoped {
                            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                            declared_byte_length: DEFAULT_PRESENCE_NONCE_BYTES,
                        }),
                    },
                ),
            )
        }
        IdentityStageOperationPlanParams::AdmitDevice(admit) => {
            IdentityStageInputFormBundle::AdmitDevice(build_device_mutation_input_forms(
                DeviceMutationInputFormsOverrides {
                    principal_form: Some(principal_form),
                    signed_intent_form: Some(signed_intent_form),
                    device_key_commitment_form: Some(default_device_key_form_for_scheme(
                        plan_params.chain_forms(),
                        admit.target_device_scheme,
                    )),
                },
            ))
        }
        IdentityStageOperationPlanParams::RescopeDevice(rescope) => {
            IdentityStageInputFormBundle::RescopeDevice(build_device_mutation_input_forms(
                DeviceMutationInputFormsOverrides {
                    principal_form: Some(principal_form),
                    signed_intent_form: Some(signed_intent_form),
                    device_key_commitment_form: Some(default_device_key_form_for_scheme(
                        plan_params.chain_forms(),
                        rescope.target_device_scheme,
                    )),
                },
            ))
        }
        IdentityStageOperationPlanParams::RevokeDevice(revoke) => {
            IdentityStageInputFormBundle::RevokeDevice(build_device_mutation_input_forms(
                DeviceMutationInputFormsOverrides {
                    principal_form: Some(principal_form),
                    signed_intent_form: Some(signed_intent_form),
                    device_key_commitment_form: Some(default_device_key_form_for_scheme(
                        plan_params.chain_forms(),
                        revoke.target_device_scheme,
                    )),
                },
            ))
        }
        IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(purge) => {
            IdentityStageInputFormBundle::PurgeRevokedDeviceLocalState(
                build_purge_revoked_device_input_forms(PurgeRevokedDeviceInputFormsOverrides {
                    principal_form: Some(principal_form),
                    device_key_commitment_form: Some(
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                    ),
                    revocation_tier: Some(purge.minimum_revocation_tier),
                }),
            )
        }
        IdentityStageOperationPlanParams::UpgradeCustodyInPlace(upgrade) => {
            let material_kind = upgrade
                .protected_secret_kinds
                .first()
                .copied()
                .unwrap_or(SecretMaterialKind::IdentitySigningKey);
            IdentityStageInputFormBundle::UpgradeCustodyInPlace(
                build_upgrade_custody_in_place_input_forms(
                    UpgradeCustodyInPlaceInputFormsOverrides {
                        principal_form: Some(principal_form),
                        custody_secret_form: Some(secret_form_for_material_kind(material_kind)),
                    },
                ),
            )
        }
        IdentityStageOperationPlanParams::RecoverIdentity(recover) => {
            IdentityStageInputFormBundle::RecoverIdentity(build_recover_identity_input_forms(
                RecoverIdentityInputFormsOverrides {
                    principal_form: Some(principal_form),
                    pq_key_commitment_form: Some(
                        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    ),
                    recipient_envelope_public_key_form: Some(
                        EnvelopePublicKeyFormDescriptor::from_algebra(
                            recover.recipient_envelope_algebra,
                        ),
                    ),
                },
            ))
        }
        IdentityStageOperationPlanParams::RotateAuthority(rotate) => {
            IdentityStageInputFormBundle::RotateAuthority(build_rotate_authority_input_forms(
                RotateAuthorityInputFormsOverrides {
                    current_authority_form: Some(principal_form),
                    successor_authority_form: Some(principal_form),
                    signed_intent_form: Some(signed_intent_form),
                    successor_pq_key_commitment_form: Some(rotate.successor_pq_form),
                    preserved_parameter_set_form: Some(
                        ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    ),
                    preserved_suite_form: Some(
                        CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                    ),
                    preserved_deployment_form: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
                },
            ))
        }
    }
}

/// Optional field overrides for [`build_identity_stage_acceptance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IdentityStageAcceptanceParamsOverrides {
    /// Optional replacement [`IdentityStageInputFormBundle`].
    pub input_forms: Option<IdentityStageInputFormBundle>,
}

/// Builds a valid [`IdentityStageAcceptanceParams`] taking handed `declaration` and `plan_params` borrows in field order and defaulting `input_forms` to match `plan_params`.
#[must_use]
pub fn build_identity_stage_acceptance_params<'a>(
    declaration: &'a IdentityStageMemberDeclaration,
    plan_params: &'a IdentityStagePlanParameters,
    overrides: IdentityStageAcceptanceParamsOverrides,
) -> IdentityStageAcceptanceParams<'a> {
    IdentityStageAcceptanceParams {
        declaration,
        plan_params,
        input_forms: overrides
            .input_forms
            .unwrap_or_else(|| build_matching_input_forms(plan_params)),
    }
}

/// Production-typed pure function mock matching [`AdmitIdentityStageCompositionFn`] with zero extra parameters, option bags, or call-recording state.
pub fn mock_admit_identity_stage_composition(
    _params: IdentityStageAcceptanceParams<'_>,
) -> IdentityStageAcceptanceReturn {
    Ok(build_identity_stage_output_form_bundle(
        IdentityStageOutputFormBundleConstructorParamsOverrides::default(),
    ))
}

const _: AdmitIdentityStageCompositionFn = mock_admit_identity_stage_composition;
