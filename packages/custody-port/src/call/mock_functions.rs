//! Standalone production-typed function mocks for [`super::mock`].

use crate::declaration::CustodyOperationKind;
use crate::port::{
    CustodyCallFuture, CustodyFamilyOutput, FinalizeVerifiedUpgradeResponseOverrides,
    PersistEntitlementEnvelopeResponseOverrides,
    ProvisionDeviceAndEnvelopeSecretsResponseOverrides, ProvisionRootAuthorityResponseOverrides,
    PurgeRevokedDeviceCustodyResponseOverrides, ReadCustodiedMaterialResponseOverrides,
    RecoverRootFromHolderSeedResponseOverrides, StoreErasedRzIssuanceSecretResponseOverrides,
    VerifyAndStageInPlaceUpgradeResponseOverrides, build_finalize_verified_upgrade_response,
    build_persist_entitlement_envelope_response,
    build_provision_device_and_envelope_secrets_response, build_provision_root_authority_response,
    build_purge_revoked_device_custody_response, build_read_custodied_material_response,
    build_recover_root_from_holder_seed_response, build_store_erased_rz_issuance_secret_response,
    build_verify_and_stage_in_place_upgrade_response,
};

use super::interface::{CustodyCallDeps, CustodyCallParams, CustodyCallPayload};
use super::interface_contract::{
    CustodyConsumerContractDeps, CustodyConsumerContractFuture, CustodyConsumerContractParams,
    CustodyConsumerContractPayload, CustodyProducerContractDeps, CustodyProducerContractFuture,
    CustodyProducerContractParams, CustodyProducerContractPayload,
};
use super::mock::{
    CustodyConsumerContractSuccessReturnOverrides, CustodyProducerContractSuccessReturnOverrides,
    build_custody_consumer_contract_success_return, build_custody_producer_contract_success_return,
};

/// Standalone function mock implementing [`super::CustodyCallFn`] with zero extra parameters.
pub fn mock_call_custody<'a>(
    _deps: &'a CustodyCallDeps,
    params: CustodyCallParams,
    _payload: CustodyCallPayload,
) -> CustodyCallFuture<'a> {
    let operation_kind = params.plan_params.operation_kind();
    let device_role = params.plan_params.device_role();
    Box::pin(async move {
        let output = match operation_kind {
            CustodyOperationKind::ProvisionRootAuthority => {
                CustodyFamilyOutput::ProvisionRootAuthority(Box::new(
                    build_provision_root_authority_response(
                        ProvisionRootAuthorityResponseOverrides::default(),
                    ),
                ))
            }
            CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets => {
                CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
                    build_provision_device_and_envelope_secrets_response(
                        ProvisionDeviceAndEnvelopeSecretsResponseOverrides {
                            device_role: Some(device_role),
                            ..Default::default()
                        },
                    ),
                ))
            }
            CustodyOperationKind::StoreErasedRzIssuanceSecret => {
                CustodyFamilyOutput::StoreErasedRzIssuanceSecret(Box::new(
                    build_store_erased_rz_issuance_secret_response(
                        StoreErasedRzIssuanceSecretResponseOverrides::default(),
                    ),
                ))
            }
            CustodyOperationKind::PersistEntitlementEnvelope => {
                CustodyFamilyOutput::PersistEntitlementEnvelope(Box::new(
                    build_persist_entitlement_envelope_response(
                        PersistEntitlementEnvelopeResponseOverrides::default(),
                    ),
                ))
            }
            CustodyOperationKind::VerifyAndStageInPlaceUpgrade => {
                CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(Box::new(
                    build_verify_and_stage_in_place_upgrade_response(
                        VerifyAndStageInPlaceUpgradeResponseOverrides {
                            device_role: Some(device_role),
                            ..Default::default()
                        },
                    ),
                ))
            }
            CustodyOperationKind::FinalizeVerifiedUpgrade => {
                CustodyFamilyOutput::FinalizeVerifiedUpgrade(
                    build_finalize_verified_upgrade_response(
                        FinalizeVerifiedUpgradeResponseOverrides {
                            device_role: Some(device_role),
                            ..Default::default()
                        },
                    ),
                )
            }
            CustodyOperationKind::RecoverRootFromHolderSeed => {
                CustodyFamilyOutput::RecoverRootFromHolderSeed(Box::new(
                    build_recover_root_from_holder_seed_response(
                        RecoverRootFromHolderSeedResponseOverrides::default(),
                    ),
                ))
            }
            CustodyOperationKind::PurgeRevokedDeviceCustody => {
                CustodyFamilyOutput::PurgeRevokedDeviceCustody(
                    build_purge_revoked_device_custody_response(
                        PurgeRevokedDeviceCustodyResponseOverrides {
                            device_role: Some(device_role),
                            ..Default::default()
                        },
                    ),
                )
            }
            CustodyOperationKind::ReadCustodiedMaterial => {
                CustodyFamilyOutput::ReadCustodiedMaterial(Box::new(
                    build_read_custodied_material_response(
                        ReadCustodiedMaterialResponseOverrides {
                            device_role: Some(device_role),
                            ..Default::default()
                        },
                    ),
                ))
            }
        };
        Ok(output)
    })
}

/// Standalone function mock implementing [`super::CustodyProducerContractFn`] with zero extra parameters.
pub fn mock_run_custody_producer_contract<'a>(
    _deps: &'a CustodyProducerContractDeps,
    params: CustodyProducerContractParams,
    payload: CustodyProducerContractPayload,
) -> CustodyProducerContractFuture<'a> {
    let replayed = u32::try_from(payload.regression_cases.len()).unwrap_or(u32::MAX);
    let supplemental = u32::try_from(payload.supplemental_valid_cases.len()).unwrap_or(u32::MAX);
    let generated = params.sample_count;
    let verified = replayed
        .saturating_add(supplemental)
        .saturating_add(generated);
    Box::pin(async move {
        Ok(build_custody_producer_contract_success_return(
            CustodyProducerContractSuccessReturnOverrides {
                replayed_regression_count: Some(replayed),
                supplemental_case_count: Some(supplemental),
                generated_sample_count: Some(generated),
                verified_output_count: Some(verified),
            },
        ))
    })
}

/// Standalone function mock implementing [`super::CustodyConsumerContractFn`] with zero extra parameters.
pub fn mock_run_custody_consumer_contract<'a>(
    _deps: &'a CustodyConsumerContractDeps,
    params: CustodyConsumerContractParams,
    payload: CustodyConsumerContractPayload,
) -> CustodyConsumerContractFuture<'a> {
    let replayed = u32::try_from(payload.regression_cases.len()).unwrap_or(u32::MAX);
    let supplemental = u32::try_from(payload.supplemental_cases.len()).unwrap_or(u32::MAX);
    let sample = params.sample_count;
    Box::pin(async move {
        Ok(build_custody_consumer_contract_success_return(
            CustodyConsumerContractSuccessReturnOverrides {
                replayed_regression_count: Some(replayed),
                supplemental_case_count: Some(supplemental),
                accepted_case_count: Some(sample),
                refused_descriptor_count: Some(sample),
                boundary_check_count: Some(sample),
                malformed_refusal_count: Some(sample),
            },
        ))
    })
}
