//! Declaration-excluded closed-descriptor consumer contract case builders for [`super::contract_consumer_cases`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use proptest::test_runner::TestRunner;
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProductReceiptParams,
    arb_issuance_secret_product_for_form,
};
use protocol_products::deployment_identity::{
    PrincipalIdFormDescriptor, arb_deployment_id, arb_principal_id_for_form,
};
use protocol_products::envelope_and_pop_forms::arb_envelope_secret_key_product_for_form;

use crate::declaration::{
    CustodyIdentifier, CustodyMemberDeclaration, CustodyOperationKind, DeviceRole,
    IssuanceCustodyOrigin, RecipientEnvelopeAlgebra,
};
use crate::error::{
    CustodyUnconsumedInputs, CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
};
use crate::port::{
    CustodyFamilyInput, CustodyInvocationEnvelope, CustodyReadQuery,
    ProvisionDeviceAndEnvelopeSecretsRequest, ReadCustodiedMaterialRequest,
    StoreErasedRzIssuanceSecretRequest,
};

use super::contract_samples::{new_seeded_runner, pick_handshake_and_scheme, sample_value};
use super::contract_traits::{
    deterministic_stage_key, empty_unconsumed, extract_issuance_digest, plan_params_for_declaration,
};
use super::interface::{CustodyCallParams, CustodyCallPayload};
use super::interface_contract::{
    CustodyConsumerCaseExpectation, CustodyConsumerContractCheck, CustodyConsumerSampleCase,
};

pub(super) fn build_declaration_excluded_cases(
    declaration: &CustodyMemberDeclaration,
    identifier: CustodyIdentifier,
    seed: u64,
    runner: &mut TestRunner,
    start_index: u32,
) -> Vec<CustodyConsumerSampleCase> {
    let mut cases = Vec::new();
    let mut idx = start_index;
    let next_idx = |i: &mut u32| -> u32 {
        let cur = *i;
        *i = cur.saturating_add(1_u32);
        cur
    };

    if let Some(&role) = declaration.supported_device_roles().first()
        && declaration
            .supported_operations()
            .contains(&CustodyOperationKind::ReadCustodiedMaterial)
        && let Some(read_plan) = plan_params_for_declaration(
            declaration,
            CustodyOperationKind::ReadCustodiedMaterial,
            role,
        )
    {
        for unaccepted_pform in PrincipalIdFormDescriptor::ALL
            .into_iter()
            .filter(|f| !declaration.supported_principal_id_forms().contains(f))
        {
            let case_index = next_idx(&mut idx);
            cases.push(CustodyConsumerSampleCase {
                case_index,
                check: CustodyConsumerContractCheck::UnacceptedDescriptorRefused,
                expectation: CustodyConsumerCaseExpectation::RefuseWithValueDisposition,
                params: CustodyCallParams {
                    identifier,
                    plan_params: read_plan,
                },
                payload: CustodyCallPayload {
                    idempotency_key: deterministic_stage_key(
                        seed,
                        u64::from(case_index).saturating_add(520),
                        IdempotencyScopeKind::StageExecution,
                    ),
                    envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                        CustodyFamilyInput::ReadCustodiedMaterial(Box::new(
                            ReadCustodiedMaterialRequest {
                                principal_id_form: unaccepted_pform,
                                expected_blob_header: None,
                                query: CustodyReadQuery::DeviceMlDsa87SignerKey,
                            },
                        )),
                    )),
                },
                expected_unconsumed_inputs: empty_unconsumed(),
            });
        }
    }

    if let Some(&role) = declaration.supported_device_roles().first()
        && declaration
            .supported_operations()
            .contains(&CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets)
        && let Some(dev_plan) = plan_params_for_declaration(
            declaration,
            CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets,
            role,
        )
        && let Some(&pform) = declaration.supported_principal_id_forms().first()
        && let Some((hform, _)) = pick_handshake_and_scheme(declaration, 0, true)
    {
        for unaccepted_alg in RecipientEnvelopeAlgebra::ALL.into_iter().filter(|a| {
            !declaration
                .supported_recipient_envelope_algebras()
                .contains(a)
        }) {
            if let Some(principal_id) = sample_value(&arb_principal_id_for_form(pform), runner)
                && let Some(env_key) = sample_value(
                    &arb_envelope_secret_key_product_for_form(unaccepted_alg.secret_key_form()),
                    runner,
                )
            {
                let case_index = next_idx(&mut idx);
                let expected =
                    CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
                        slots: CustodyUnconsumedSlotSet::DeviceAndEnvelopeSecrets {
                            device_signing_secret: None,
                            primary_envelope_secret: env_key.clone(),
                            additional_envelope_secrets: [None, None, None, None],
                        },
                    });
                cases.push(CustodyConsumerSampleCase {
                    case_index,
                    check: CustodyConsumerContractCheck::UnacceptedDescriptorRefused,
                    expectation: CustodyConsumerCaseExpectation::RefuseWithValueDisposition,
                    params: CustodyCallParams {
                        identifier,
                        plan_params: dev_plan,
                    },
                    payload: CustodyCallPayload {
                        idempotency_key: deterministic_stage_key(
                            seed,
                            u64::from(case_index).saturating_add(540),
                            IdempotencyScopeKind::StageExecution,
                        ),
                        envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                            CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
                                ProvisionDeviceAndEnvelopeSecretsRequest {
                                    principal_id,
                                    handshake_commitment_form: hform,
                                    device_signing_secret: None,
                                    primary_envelope_secret: env_key,
                                    additional_envelope_secrets: [None, None, None, None],
                                },
                            )),
                        )),
                    },
                    expected_unconsumed_inputs: expected,
                });
            }
        }
    }

    if declaration
        .supported_device_roles()
        .contains(&DeviceRole::Root)
        && declaration
            .supported_operations()
            .contains(&CustodyOperationKind::StoreErasedRzIssuanceSecret)
        && let Some(iss_plan) = plan_params_for_declaration(
            declaration,
            CustodyOperationKind::StoreErasedRzIssuanceSecret,
            DeviceRole::Root,
        )
        && let Some(&pform) = declaration.supported_principal_id_forms().first()
    {
        for (offset, unaccepted_iss) in IssuanceSecretFormDescriptor::ALL
            .into_iter()
            .filter(|f| !declaration.supported_erased_rz_issuance_forms().contains(f))
            .enumerate()
        {
            let sub_seed = seed
                .wrapping_add(560)
                .wrapping_add(u64::try_from(offset).unwrap_or(0_u64));
            let mut twin_a = new_seeded_runner(sub_seed);
            let mut twin_b = new_seeded_runner(sub_seed);
            if let (Some(iss_live), Some(iss_twin)) = (
                sample_value(
                    &arb_issuance_secret_product_for_form(unaccepted_iss),
                    &mut twin_a,
                ),
                sample_value(
                    &arb_issuance_secret_product_for_form(unaccepted_iss),
                    &mut twin_b,
                ),
            ) && let Ok(view) = iss_live.decode_receipt(IssuanceSecretProductReceiptParams {
                accepted_form: unaccepted_iss,
            }) && let Some(deployment_id) = sample_value(&arb_deployment_id(), runner)
            {
                let case_index = next_idx(&mut idx);
                let expected =
                    CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
                        slots: CustodyUnconsumedSlotSet::ErasedRzIssuance {
                            issuance_secret: iss_twin,
                            accompanying_single_use: None,
                        },
                    });
                cases.push(CustodyConsumerSampleCase {
                    case_index,
                    check: CustodyConsumerContractCheck::UnacceptedDescriptorRefused,
                    expectation: CustodyConsumerCaseExpectation::RefuseWithValueDisposition,
                    params: CustodyCallParams {
                        identifier,
                        plan_params: iss_plan,
                    },
                    payload: CustodyCallPayload {
                        idempotency_key: deterministic_stage_key(
                            seed,
                            u64::from(case_index).saturating_add(560),
                            IdempotencyScopeKind::StageExecution,
                        ),
                        envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                            CustodyFamilyInput::StoreErasedRzIssuanceSecret(Box::new(
                                StoreErasedRzIssuanceSecretRequest {
                                    deployment_id,
                                    credential_form: unaccepted_iss.credential_form(),
                                    expected_parameter_set_digest: extract_issuance_digest(&view),
                                    issuance_origin: IssuanceCustodyOrigin::RandomEscrowCustodian,
                                    principal_id_form: pform,
                                    erased_rz_issuance_secret: iss_live,
                                    accompanying_single_use: None,
                                },
                            )),
                        )),
                    },
                    expected_unconsumed_inputs: expected,
                });
            }
        }
    }

    cases
}
