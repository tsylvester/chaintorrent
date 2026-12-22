//! Internal `#[cfg(any(test, feature = "test-support"))]` declared-bound admittance and outside-bound refusal checks for [`super::run_identity_stage_consumer_contract`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, SettlementTierIdentifier, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides,
    build_wrap_coins_product,
};

use crate::acceptance::{IdentityStageAcceptanceParams, admit_identity_stage_composition};
use crate::declaration::{
    CoordinateQ17gPairingFreshInputConstructorParamsOverrides,
    CoordinateQ17gPairingInputFormsOverrides, IdentityCustodyCapability, IdentityStageCallParams,
    IdentityStageFreshInput, IdentityStageIdentifier, IdentityStageInputFormBundle,
    IdentityStageInputSlot, IdentityStageInvocationEnvelope, IdentityStageOperationKind,
    IdentityStageOperationPlanParams, IdentityStagePayload,
    IdentityStagePlanParametersConstructorParamsOverrides, MIN_CUSTODY_ADAPTER_VERSION,
    PurgeRevokedDeviceFreshInputConstructorParamsOverrides, PurgeRevokedDeviceInputFormsOverrides,
    PurgeRevokedDevicePlanParamsOverrides,
    UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides,
    UpgradeCustodyInPlacePlanParamsOverrides, build_coordinate_q17g_pairing_fresh_input,
    build_coordinate_q17g_pairing_input_forms, build_identity_stage_plan_parameters,
    build_purge_revoked_device_fresh_input, build_purge_revoked_device_input_forms,
    build_purge_revoked_device_plan_params, build_upgrade_custody_in_place_fresh_input,
    build_upgrade_custody_in_place_plan_params,
};
use crate::error::IdentityStageDisposition;

use super::call_identity_stage;
use super::interface_contract::{
    IdentityStageConsumerBaselines, IdentityStageContractCheck, IdentityStageContractDeps,
    IdentityStageContractError,
};

const BOUND_PROBE_CORRELATION_BASE: u8 = 0xD0;

fn pairwise_coins_form(plan_params: &IdentityStageOperationPlanParams) -> WrapCoinsFormDescriptor {
    match plan_params {
        IdentityStageOperationPlanParams::CoordinateQ17gPairing(p) => match p.pairwise_algebra {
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
        },
        IdentityStageOperationPlanParams::BindIdentity(_)
        | IdentityStageOperationPlanParams::RegisterEnvelopeKeys(_)
        | IdentityStageOperationPlanParams::RotatePqKeyCommitment(_)
        | IdentityStageOperationPlanParams::AdmitDevice(_)
        | IdentityStageOperationPlanParams::RescopeDevice(_)
        | IdentityStageOperationPlanParams::RevokeDevice(_)
        | IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(_)
        | IdentityStageOperationPlanParams::UpgradeCustodyInPlace(_)
        | IdentityStageOperationPlanParams::RecoverIdentity(_)
        | IdentityStageOperationPlanParams::RotateAuthority(_) => {
            WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync
        }
    }
}

pub(super) async fn verify_declared_bounds(
    deps: &IdentityStageContractDeps<'_>,
    identifier: IdentityStageIdentifier,
    baselines: &IdentityStageConsumerBaselines,
) -> Result<usize, IdentityStageContractError> {
    let decl = deps.declaration;
    let mut verified: usize = 0;
    let base_chain = decl
        .accepted_chain_forms()
        .first()
        .copied()
        .unwrap_or(SuiteChainFormsIdentifier::Evm);
    let mut key_seq: u8 = BOUND_PROBE_CORRELATION_BASE;
    let mut next_key = || {
        key_seq = key_seq.saturating_add(1);
        build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                correlation_id: Some([key_seq; 32]),
                ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
            },
        )
    };

    if decl
        .accepted_operations()
        .contains(&IdentityStageOperationKind::PurgeRevokedDeviceLocalState)
    {
        let max_age: u32 = 300;
        let purge_plan = build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                chain_forms: Some(base_chain),
                required_custody_capabilities: Some(BTreeSet::from([
                    IdentityCustodyCapability::EnvelopeKey,
                    IdentityCustodyCapability::DeviceRole,
                ])),
                operation_params: Some(
                    IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
                        build_purge_revoked_device_plan_params(
                            PurgeRevokedDevicePlanParamsOverrides {
                                minimum_revocation_tier: Some(SettlementTierIdentifier::Hard),
                                max_view_age_seconds: Some(max_age),
                                ..PurgeRevokedDevicePlanParamsOverrides::default()
                            },
                        ),
                    ),
                ),
                ..IdentityStagePlanParametersConstructorParamsOverrides::default()
            },
        );

        let at_tier_bundle = IdentityStageInputFormBundle::PurgeRevokedDeviceLocalState(
            build_purge_revoked_device_input_forms(PurgeRevokedDeviceInputFormsOverrides {
                principal_form: Some(purge_plan.expected_principal_form()),
                revocation_tier: Some(SettlementTierIdentifier::Hard),
                ..PurgeRevokedDeviceInputFormsOverrides::default()
            }),
        );
        if admit_identity_stage_composition(IdentityStageAcceptanceParams {
            declaration: decl,
            plan_params: &purge_plan,
            input_forms: at_tier_bundle,
        })
        .is_err()
        {
            return Err(
                IdentityStageContractError::DeclaredBoundAdmittanceViolation {
                    check: IdentityStageContractCheck::ConsumerDeclaredBoundEnforcement,
                    slot: IdentityStageInputSlot::RevocationStateView,
                },
            );
        }
        verified = verified.saturating_add(1);

        let shallow_tier_bundle = IdentityStageInputFormBundle::PurgeRevokedDeviceLocalState(
            build_purge_revoked_device_input_forms(PurgeRevokedDeviceInputFormsOverrides {
                principal_form: Some(purge_plan.expected_principal_form()),
                revocation_tier: Some(SettlementTierIdentifier::Soft),
                ..PurgeRevokedDeviceInputFormsOverrides::default()
            }),
        );
        if admit_identity_stage_composition(IdentityStageAcceptanceParams {
            declaration: decl,
            plan_params: &purge_plan,
            input_forms: shallow_tier_bundle,
        })
        .is_ok()
        {
            return Err(IdentityStageContractError::DeclaredBoundRefusalViolation {
                check: IdentityStageContractCheck::ConsumerDeclaredBoundEnforcement,
                slot: IdentityStageInputSlot::RevocationStateView,
            });
        }
        verified = verified.saturating_add(1);

        let purge_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(purge_plan.expected_principal_form()),
            view: None,
        });
        let at_bound_fresh = IdentityStageFreshInput::PurgeRevokedDeviceLocalState(
            build_purge_revoked_device_fresh_input(
                PurgeRevokedDeviceFreshInputConstructorParamsOverrides {
                    principal: Some(purge_principal.clone()),
                    revocation_tier: Some(SettlementTierIdentifier::Hard),
                    revocation_view_age_seconds: Some(max_age),
                    ..PurgeRevokedDeviceFreshInputConstructorParamsOverrides::default()
                },
            ),
        );
        if call_identity_stage(
            deps.call_deps,
            IdentityStageCallParams {
                identifier,
                plan_params: purge_plan.clone(),
            },
            IdentityStagePayload {
                idempotency_key: next_key(),
                envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(at_bound_fresh)),
            },
        )
        .await
        .is_err()
        {
            return Err(
                IdentityStageContractError::DeclaredBoundAdmittanceViolation {
                    check: IdentityStageContractCheck::ConsumerDeclaredBoundEnforcement,
                    slot: IdentityStageInputSlot::RevocationStateView,
                },
            );
        }
        verified = verified.saturating_add(1);

        for out_of_bound_fresh in [
            IdentityStageFreshInput::PurgeRevokedDeviceLocalState(
                build_purge_revoked_device_fresh_input(
                    PurgeRevokedDeviceFreshInputConstructorParamsOverrides {
                        principal: Some(purge_principal.clone()),
                        revocation_tier: Some(SettlementTierIdentifier::Hard),
                        revocation_view_age_seconds: Some(max_age.saturating_add(1)),
                        ..PurgeRevokedDeviceFreshInputConstructorParamsOverrides::default()
                    },
                ),
            ),
            IdentityStageFreshInput::PurgeRevokedDeviceLocalState(
                build_purge_revoked_device_fresh_input(
                    PurgeRevokedDeviceFreshInputConstructorParamsOverrides {
                        principal: Some(purge_principal),
                        revocation_tier: Some(SettlementTierIdentifier::Soft),
                        revocation_view_age_seconds: Some(max_age),
                        ..PurgeRevokedDeviceFreshInputConstructorParamsOverrides::default()
                    },
                ),
            ),
        ] {
            match call_identity_stage(
                deps.call_deps,
                IdentityStageCallParams {
                    identifier,
                    plan_params: purge_plan.clone(),
                },
                IdentityStagePayload {
                    idempotency_key: next_key(),
                    envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(out_of_bound_fresh)),
                },
            )
            .await
            {
                Err(err) if err.disposition() == IdentityStageDisposition::ValueRefusal => {
                    verified = verified.saturating_add(1);
                }
                Ok(_) | Err(_) => {
                    return Err(IdentityStageContractError::DeclaredBoundRefusalViolation {
                        check: IdentityStageContractCheck::ConsumerDeclaredBoundEnforcement,
                        slot: IdentityStageInputSlot::RevocationStateView,
                    });
                }
            }
        }
    }

    if decl
        .accepted_operations()
        .contains(&IdentityStageOperationKind::UpgradeCustodyInPlace)
    {
        let prev = MIN_CUSTODY_ADAPTER_VERSION;
        let target = prev.saturating_add(1);
        let upgrade_plan = build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                chain_forms: Some(base_chain),
                required_custody_capabilities: Some(BTreeSet::from([
                    IdentityCustodyCapability::EnvelopeKey,
                    IdentityCustodyCapability::InPlaceUpgrade,
                ])),
                operation_params: Some(IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
                    build_upgrade_custody_in_place_plan_params(
                        UpgradeCustodyInPlacePlanParamsOverrides {
                            target_adapter_version: Some(target),
                            ..UpgradeCustodyInPlacePlanParamsOverrides::default()
                        },
                    ),
                )),
                ..IdentityStagePlanParametersConstructorParamsOverrides::default()
            },
        );

        let upgrade_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(upgrade_plan.expected_principal_form()),
            view: None,
        });
        let at_bound_upgrade = IdentityStageFreshInput::UpgradeCustodyInPlace(
            build_upgrade_custody_in_place_fresh_input(
                UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides {
                    principal: Some(upgrade_principal.clone()),
                    previous_adapter_version: Some(prev),
                    ..UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides::default()
                },
            ),
        );
        if call_identity_stage(
            deps.call_deps,
            IdentityStageCallParams {
                identifier,
                plan_params: upgrade_plan.clone(),
            },
            IdentityStagePayload {
                idempotency_key: next_key(),
                envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(at_bound_upgrade)),
            },
        )
        .await
        .is_err()
        {
            return Err(
                IdentityStageContractError::DeclaredBoundAdmittanceViolation {
                    check: IdentityStageContractCheck::ConsumerDeclaredBoundEnforcement,
                    slot: IdentityStageInputSlot::CustodySecret,
                },
            );
        }
        verified = verified.saturating_add(1);

        let non_advancing_upgrade = IdentityStageFreshInput::UpgradeCustodyInPlace(
            build_upgrade_custody_in_place_fresh_input(
                UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides {
                    principal: Some(upgrade_principal),
                    previous_adapter_version: Some(target),
                    ..UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides::default()
                },
            ),
        );
        match call_identity_stage(
            deps.call_deps,
            IdentityStageCallParams {
                identifier,
                plan_params: upgrade_plan,
            },
            IdentityStagePayload {
                idempotency_key: next_key(),
                envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(non_advancing_upgrade)),
            },
        )
        .await
        {
            Err(err) if err.disposition() == IdentityStageDisposition::ValueRefusal => {
                verified = verified.saturating_add(1);
            }
            Ok(_) | Err(_) => {
                return Err(IdentityStageContractError::DeclaredBoundRefusalViolation {
                    check: IdentityStageContractCheck::ConsumerDeclaredBoundEnforcement,
                    slot: IdentityStageInputSlot::CustodySecret,
                });
            }
        }
    }

    if decl
        .accepted_operations()
        .contains(&IdentityStageOperationKind::CoordinateQ17gPairing)
        && let Some(pairing_base) = &baselines.coordinate_q17g_pairing
    {
        let coins_form = pairwise_coins_form(pairing_base.plan_params.operation_params());
        for valid_len in [MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH] {
            let bundle = IdentityStageInputFormBundle::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_input_forms(
                    CoordinateQ17gPairingInputFormsOverrides {
                        principal_form: Some(pairing_base.principal.form_descriptor()),
                        pairwise_public_key_form: Some(
                            pairing_base.pairwise_public_key.form_descriptor(),
                        ),
                        pairwise_pop_form: Some(pairing_base.pairwise_pop.form_descriptor()),
                        recipient_envelope_secret_form: Some(
                            pairing_base.recipient_envelope_secret.form_descriptor(),
                        ),
                        pairwise_wrap_coins_form: Some(coins_form),
                        presence_confirmation_form: Some(SingleUseFormDescriptor::PublicUnscoped {
                            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                            declared_byte_length: valid_len,
                        }),
                    },
                ),
            );
            if admit_identity_stage_composition(IdentityStageAcceptanceParams {
                declaration: decl,
                plan_params: &pairing_base.plan_params,
                input_forms: bundle,
            })
            .is_err()
            {
                return Err(
                    IdentityStageContractError::DeclaredBoundAdmittanceViolation {
                        check: IdentityStageContractCheck::ConsumerDeclaredBoundEnforcement,
                        slot: IdentityStageInputSlot::PresenceConfirmation,
                    },
                );
            }
            verified = verified.saturating_add(1);
        }

        for invalid_len in [
            MIN_SINGLE_USE_BYTE_LENGTH.saturating_sub(1),
            MAX_SINGLE_USE_BYTE_LENGTH.saturating_add(1),
        ] {
            let bundle = IdentityStageInputFormBundle::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_input_forms(
                    CoordinateQ17gPairingInputFormsOverrides {
                        principal_form: Some(pairing_base.principal.form_descriptor()),
                        pairwise_public_key_form: Some(
                            pairing_base.pairwise_public_key.form_descriptor(),
                        ),
                        pairwise_pop_form: Some(pairing_base.pairwise_pop.form_descriptor()),
                        recipient_envelope_secret_form: Some(
                            pairing_base.recipient_envelope_secret.form_descriptor(),
                        ),
                        pairwise_wrap_coins_form: Some(coins_form),
                        presence_confirmation_form: Some(SingleUseFormDescriptor::PublicUnscoped {
                            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                            declared_byte_length: invalid_len,
                        }),
                    },
                ),
            );
            if admit_identity_stage_composition(IdentityStageAcceptanceParams {
                declaration: decl,
                plan_params: &pairing_base.plan_params,
                input_forms: bundle,
            })
            .is_ok()
            {
                return Err(IdentityStageContractError::DeclaredBoundRefusalViolation {
                    check: IdentityStageContractCheck::ConsumerDeclaredBoundEnforcement,
                    slot: IdentityStageInputSlot::PresenceConfirmation,
                });
            }
            verified = verified.saturating_add(1);
        }

        let min_presence =
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                    declared_byte_length: MIN_SINGLE_USE_BYTE_LENGTH,
                }),
                material: Some(SingleUseMaterial::Public(vec![
                    0x5A;
                    MIN_SINGLE_USE_BYTE_LENGTH
                ])),
            });
        let min_pairing_fresh = IdentityStageFreshInput::CoordinateQ17gPairing(
            build_coordinate_q17g_pairing_fresh_input(
                CoordinateQ17gPairingFreshInputConstructorParamsOverrides {
                    principal: Some(pairing_base.principal.clone()),
                    pairwise_public_key: Some(pairing_base.pairwise_public_key.clone()),
                    pairwise_pop: Some(pairing_base.pairwise_pop.clone()),
                    recipient_envelope_secret: Some(pairing_base.recipient_envelope_secret.clone()),
                    pairwise_wrap_coins: Some(build_wrap_coins_product(
                        WrapCoinsProductConstructorParamsOverrides {
                            form_descriptor: Some(coins_form),
                            view: None,
                        },
                    )),
                    presence_confirmation: Some(min_presence),
                },
            ),
        );
        if call_identity_stage(
            deps.call_deps,
            IdentityStageCallParams {
                identifier,
                plan_params: pairing_base.plan_params.clone(),
            },
            IdentityStagePayload {
                idempotency_key: next_key(),
                envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(min_pairing_fresh)),
            },
        )
        .await
        .is_err()
        {
            return Err(
                IdentityStageContractError::DeclaredBoundAdmittanceViolation {
                    check: IdentityStageContractCheck::ConsumerDeclaredBoundEnforcement,
                    slot: IdentityStageInputSlot::PresenceConfirmation,
                },
            );
        }
        verified = verified.saturating_add(1);
    }

    Ok(verified)
}
