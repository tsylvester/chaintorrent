//! Internal `#[cfg(any(test, feature = "test-support"))]` policy, signing-origin, role, custody-capability, submission-mode, memory-only secret, and non-presence-nonce unaccepted-variant checks for [`super::consumer_unaccepted_and_bounds`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};

use crate::acceptance::{
    IdentityStageAcceptanceParams, IdentityStageAcceptanceParamsOverrides,
    build_identity_stage_acceptance_params,
};
use crate::declaration::{
    BindIdentityPlanParamsOverrides, CoordinateQ17gPairingInputFormsOverrides,
    IdentityCustodyCapability, IdentityDeviceRole, IdentitySigningOrigin,
    IdentityStageInputFormBundle, IdentityStageInputSlot, IdentityStageMemberDeclaration,
    IdentityStageOperationPlanParams, IdentityStagePlanParameters,
    IdentityStagePlanParametersConstructorParams, IdentitySubmissionMode,
    PurgeRevokedDevicePlanParamsOverrides, UpgradeCustodyInPlaceInputFormsOverrides,
    build_bind_identity_plan_params, build_coordinate_q17g_pairing_input_forms,
    build_purge_revoked_device_plan_params, build_upgrade_custody_in_place_input_forms,
};

use super::consumer_unaccepted_and_bounds::assert_refused;
use super::interface_contract::{IdentityStageContractCheck, IdentityStageContractError};

fn plan_for_op(
    chain_forms: SuiteChainFormsIdentifier,
    signing_origin: IdentitySigningOrigin,
    acting_device_role: IdentityDeviceRole,
    required_custody_capabilities: BTreeSet<IdentityCustodyCapability>,
    operation_params: IdentityStageOperationPlanParams,
) -> Option<IdentityStagePlanParameters> {
    let namespace = match chain_forms {
        SuiteChainFormsIdentifier::Evm => Caip2ChainNamespace::Eip155,
        SuiteChainFormsIdentifier::ChainPq => Caip2ChainNamespace::ChainPq,
    };
    let caip2_chain_id = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(namespace),
        chain_id: None,
    });
    IdentityStagePlanParameters::try_new(IdentityStagePlanParametersConstructorParams {
        chain_forms,
        caip2_chain_id,
        signing_origin,
        acting_device_role,
        required_custody_capabilities,
        admit_crash_repetition: false,
        operation_params,
    })
    .ok()
}

fn memory_only_secret_form(kind: SecretMaterialKind) -> Option<SecretFormDescriptor> {
    match kind {
        SecretMaterialKind::DecryptedCredential => {
            Some(SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 32,
            })
        }
        SecretMaterialKind::PieceGroupKey => Some(SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 32,
        }),
        SecretMaterialKind::VerificationSecret => Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        }),
        SecretMaterialKind::CipherState => Some(SecretFormDescriptor::CipherState {
            declared_byte_length: 32,
        }),
        SecretMaterialKind::EphemeralPairingSecret => {
            Some(SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: 32,
            })
        }
        SecretMaterialKind::TrapdoorSetupIntermediate => {
            Some(SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length: 32,
            })
        }
        SecretMaterialKind::ProtocolWitness => Some(SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: 32,
        }),
        SecretMaterialKind::DerivedKeyMaterial => Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 32,
        }),
        SecretMaterialKind::EntropyDraw => Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 32,
        }),
        SecretMaterialKind::IdentitySigningKey
        | SecretMaterialKind::PostQuantumAnchorKey
        | SecretMaterialKind::RecipientEnvelopeSecret
        | SecretMaterialKind::IssuanceSecret
        | SecretMaterialKind::HolderSeed
        | SecretMaterialKind::PublisherDerivationSeed
        | SecretMaterialKind::WrappingKey => None,
    }
}

pub(super) fn verify_unaccepted_policy_and_secret_variants(
    decl: &IdentityStageMemberDeclaration,
    base_chain: SuiteChainFormsIdentifier,
    base_pair_plan: &IdentityStagePlanParameters,
    base_upgrade_plan: &IdentityStagePlanParameters,
    refused: &mut usize,
) -> Result<(), IdentityStageContractError> {
    for &origin in &IdentitySigningOrigin::ALL {
        if !decl.accepted_signing_origins().contains(&origin)
            && let Some(plan) = plan_for_op(
                base_chain,
                origin,
                IdentityDeviceRole::Root,
                BTreeSet::from([
                    IdentityCustodyCapability::Signing,
                    IdentityCustodyCapability::ExternalKeyProtection,
                ]),
                IdentityStageOperationPlanParams::BindIdentity(build_bind_identity_plan_params(
                    BindIdentityPlanParamsOverrides::default(),
                )),
            )
        {
            let acc = build_identity_stage_acceptance_params(
                decl,
                &plan,
                IdentityStageAcceptanceParamsOverrides::default(),
            );
            assert_refused(acc, IdentityStageInputSlot::SignedIntent, refused)?;
        }
    }
    if plan_for_op(
        SuiteChainFormsIdentifier::ChainPq,
        IdentitySigningOrigin::ExternalWalletEip1193,
        IdentityDeviceRole::Root,
        BTreeSet::from([
            IdentityCustodyCapability::Signing,
            IdentityCustodyCapability::ExternalKeyProtection,
        ]),
        IdentityStageOperationPlanParams::BindIdentity(build_bind_identity_plan_params(
            BindIdentityPlanParamsOverrides::default(),
        )),
    )
    .is_some()
    {
        return Err(IdentityStageContractError::UnacceptedVariantAdmitted {
            check: IdentityStageContractCheck::ConsumerUnacceptedVariantRefusal,
            slot: IdentityStageInputSlot::SignedIntent,
        });
    }
    *refused = refused.saturating_add(1);

    for &role in &IdentityDeviceRole::ALL {
        if !decl.accepted_device_roles().contains(&role)
            && let Some(plan) = plan_for_op(
                base_chain,
                IdentitySigningOrigin::LocalCustodyKey,
                role,
                BTreeSet::from([
                    IdentityCustodyCapability::EnvelopeKey,
                    IdentityCustodyCapability::DeviceRole,
                ]),
                IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
                    build_purge_revoked_device_plan_params(
                        PurgeRevokedDevicePlanParamsOverrides::default(),
                    ),
                ),
            )
        {
            let acc = build_identity_stage_acceptance_params(
                decl,
                &plan,
                IdentityStageAcceptanceParamsOverrides::default(),
            );
            assert_refused(acc, IdentityStageInputSlot::Principal, refused)?;
        }
    }
    for &cap in &IdentityCustodyCapability::ALL {
        if !decl.accepted_custody_capabilities().contains(&cap)
            && let Some(plan) = plan_for_op(
                base_chain,
                IdentitySigningOrigin::LocalCustodyKey,
                IdentityDeviceRole::Root,
                BTreeSet::from([IdentityCustodyCapability::Signing, cap]),
                IdentityStageOperationPlanParams::BindIdentity(build_bind_identity_plan_params(
                    BindIdentityPlanParamsOverrides::default(),
                )),
            )
        {
            let acc = build_identity_stage_acceptance_params(
                decl,
                &plan,
                IdentityStageAcceptanceParamsOverrides::default(),
            );
            assert_refused(acc, IdentityStageInputSlot::CustodySecret, refused)?;
        }
    }
    for &mode in &IdentitySubmissionMode::ALL {
        if !decl.accepted_submission_modes().contains(&mode)
            && let Some(plan) = plan_for_op(
                base_chain,
                IdentitySigningOrigin::LocalCustodyKey,
                IdentityDeviceRole::Root,
                BTreeSet::from([IdentityCustodyCapability::Signing]),
                IdentityStageOperationPlanParams::BindIdentity(build_bind_identity_plan_params(
                    BindIdentityPlanParamsOverrides {
                        submission_mode: Some(mode),
                        ..BindIdentityPlanParamsOverrides::default()
                    },
                )),
            )
        {
            let acc = build_identity_stage_acceptance_params(
                decl,
                &plan,
                IdentityStageAcceptanceParamsOverrides::default(),
            );
            assert_refused(acc, IdentityStageInputSlot::SignedIntent, refused)?;
        }
    }

    for &kind in &SecretMaterialKind::ALL {
        if kind.custody_class() == SecretCustodyClass::MemoryOnly
            && let Some(mem_form) = memory_only_secret_form(kind)
        {
            let bundle = IdentityStageInputFormBundle::UpgradeCustodyInPlace(
                build_upgrade_custody_in_place_input_forms(
                    UpgradeCustodyInPlaceInputFormsOverrides {
                        custody_secret_form: Some(mem_form),
                        ..UpgradeCustodyInPlaceInputFormsOverrides::default()
                    },
                ),
            );
            assert_refused(
                IdentityStageAcceptanceParams {
                    declaration: decl,
                    plan_params: base_upgrade_plan,
                    input_forms: bundle,
                },
                IdentityStageInputSlot::CustodySecret,
                refused,
            )?;
        }
    }

    for &pub_kind in &PublicSingleUseMaterialKind::ALL {
        if pub_kind != PublicSingleUseMaterialKind::PresenceConfirmationNonce {
            let bundle = IdentityStageInputFormBundle::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_input_forms(
                    CoordinateQ17gPairingInputFormsOverrides {
                        presence_confirmation_form: Some(SingleUseFormDescriptor::PublicUnscoped {
                            material_kind: pub_kind,
                            declared_byte_length: 32,
                        }),
                        ..CoordinateQ17gPairingInputFormsOverrides::default()
                    },
                ),
            );
            assert_refused(
                IdentityStageAcceptanceParams {
                    declaration: decl,
                    plan_params: base_pair_plan,
                    input_forms: bundle,
                },
                IdentityStageInputSlot::PresenceConfirmation,
                refused,
            )?;
        }
    }

    Ok(())
}
