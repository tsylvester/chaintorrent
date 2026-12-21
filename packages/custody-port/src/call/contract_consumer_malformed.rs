//! Malformed-encoding and cross-slot-mismatch consumer contract case builders for [`super::contract_consumer`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use proptest::test_runner::TestRunner;
use protocol_products::credential_forms::{
    IssuanceSecretProductReceiptParams, arb_issuance_secret_product_for_form,
    arb_malformed_issuance_secret_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, EntitlementIdFormDescriptor,
    IntervalIndexFormDescriptor, ParameterSetDigest, ParameterSetDigestConstructorParams,
    ParameterSetDigestFormDescriptor, ParameterSetDigestView, arb_deployment_id,
    arb_entitlement_id_for_form, arb_interval_index_for_form, arb_malformed_deployment_id,
    arb_malformed_entitlement_id, arb_malformed_interval_index, arb_malformed_parameter_set_digest,
    arb_malformed_principal_id, arb_principal_id_for_form,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopeProductReceiptParams, arb_envelope_product_for_form,
    arb_envelope_secret_key_product_for_form, arb_malformed_envelope_product,
    arb_malformed_envelope_secret_key_product,
};

use crate::declaration::{
    CustodyIdentifier, CustodyMemberDeclaration, CustodyOperationKind, DeviceRole,
    IssuanceCustodyOrigin,
};
use crate::error::{
    CustodyUnconsumedInputs, CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
};
use crate::port::{
    CustodyFamilyInput, CustodyInvocationEnvelope, PersistEntitlementEnvelopeRequest,
    ProvisionDeviceAndEnvelopeSecretsRequest, StoreErasedRzIssuanceSecretRequest,
};

use super::contract_consumer_cases::{
    distinct_parameter_set_digest, make_presence_nonce, single_use_only_unconsumed,
};
use super::contract_samples::{
    new_seeded_runner, pick_from_set, pick_handshake_and_scheme, sample_value,
};
use super::contract_traits::{
    deterministic_stage_key, empty_unconsumed, extract_envelope_digest, extract_issuance_digest,
    plan_params_for_declaration,
};
use super::interface::{CustodyCallParams, CustodyCallPayload};
use super::interface_contract::{
    CustodyConsumerCaseExpectation, CustodyConsumerContractCheck, CustodyConsumerSampleCase,
};

pub(super) fn build_malformed_and_mismatch_cases(
    declaration: &CustodyMemberDeclaration,
    identifier: CustodyIdentifier,
    seed: u64,
    sample_count: u32,
    runner: &mut TestRunner,
) -> Vec<CustodyConsumerSampleCase> {
    let mut cases = Vec::new();
    let mut idx = 0_u32;
    let next_idx = |i: &mut u32| -> u32 {
        let cur = *i;
        *i = cur.saturating_add(1_u32);
        cur
    };

    for sample_idx in 0..sample_count {
        let step = usize::try_from(sample_idx).unwrap_or(0_usize);

        // 1. Malformed EnvelopeProduct, EntitlementId, IntervalIndex, and ParameterSetDigest mismatch on PersistEntitlementEnvelope
        if declaration
            .supported_operations()
            .contains(&CustodyOperationKind::PersistEntitlementEnvelope)
            && let Some(&role) = declaration.supported_device_roles().first()
            && let Some(plan) = plan_params_for_declaration(
                declaration,
                CustodyOperationKind::PersistEntitlementEnvelope,
                role,
            )
            && let Some(pform) = pick_from_set(declaration.supported_principal_id_forms(), step)
            && let Some(suite) =
                pick_from_set(declaration.supported_upgrade_verification_suites(), step)
        {
            let env_form = EnvelopeProductFormDescriptor::from_credential_form(suite);
            if let Some(malformed_env) =
                sample_value(&arb_malformed_envelope_product(env_form), runner)
                && let Some(ent_id) = sample_value(
                    &arb_entitlement_id_for_form(EntitlementIdFormDescriptor::EvmUint256),
                    runner,
                )
                && let Some(int_idx) = sample_value(
                    &arb_interval_index_for_form(IntervalIndexFormDescriptor::UnconstrainedU64),
                    runner,
                )
                && let Ok(digest) =
                    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
                        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        view: ParameterSetDigestView {
                            bytes: [0x51_u8; BYTES64_IDENTIFIER_BYTES],
                        },
                    })
            {
                let case_index = next_idx(&mut idx);
                let tag =
                    u8::try_from(sample_idx.rem_euclid(200).saturating_add(10)).unwrap_or(10_u8);
                let nonce_live = make_presence_nonce(tag);
                let nonce_twin = make_presence_nonce(tag);
                cases.push(CustodyConsumerSampleCase {
                    case_index,
                    check: CustodyConsumerContractCheck::MalformedEncodingValueRefusal,
                    expectation: CustodyConsumerCaseExpectation::RefuseWithValueDisposition,
                    params: CustodyCallParams {
                        identifier,
                        plan_params: plan,
                    },
                    payload: CustodyCallPayload {
                        idempotency_key: deterministic_stage_key(
                            seed,
                            u64::from(case_index).saturating_add(700),
                            IdempotencyScopeKind::StageExecution,
                        ),
                        envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                            CustodyFamilyInput::PersistEntitlementEnvelope(Box::new(
                                PersistEntitlementEnvelopeRequest {
                                    principal_id_form: pform,
                                    entitlement_id: ent_id,
                                    interval_index: int_idx,
                                    parameter_set_digest: digest,
                                    envelope: malformed_env,
                                    presence_confirmation_nonce: nonce_live,
                                },
                            )),
                        )),
                    },
                    expected_unconsumed_inputs: single_use_only_unconsumed(nonce_twin),
                });
            }

            if let Some(valid_env) = sample_value(&arb_envelope_product_for_form(env_form), runner)
                && let Ok(view) = valid_env.decode_receipt(EnvelopeProductReceiptParams {
                    accepted_form: env_form,
                })
                && let Some(env_digest) = extract_envelope_digest(&view)
            {
                if let Some(bad_ent) = sample_value(
                    &arb_malformed_entitlement_id(EntitlementIdFormDescriptor::EvmUint256),
                    runner,
                ) && let Some(good_int) = sample_value(
                    &arb_interval_index_for_form(IntervalIndexFormDescriptor::UnconstrainedU64),
                    runner,
                ) {
                    let case_index = next_idx(&mut idx);
                    cases.push(CustodyConsumerSampleCase {
                        case_index,
                        check: CustodyConsumerContractCheck::MalformedEncodingValueRefusal,
                        expectation: CustodyConsumerCaseExpectation::RefuseWithValueDisposition,
                        params: CustodyCallParams {
                            identifier,
                            plan_params: plan,
                        },
                        payload: CustodyCallPayload {
                            idempotency_key: deterministic_stage_key(
                                seed,
                                u64::from(case_index).saturating_add(710),
                                IdempotencyScopeKind::StageExecution,
                            ),
                            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                                CustodyFamilyInput::PersistEntitlementEnvelope(Box::new(
                                    PersistEntitlementEnvelopeRequest {
                                        principal_id_form: pform,
                                        entitlement_id: bad_ent,
                                        interval_index: good_int,
                                        parameter_set_digest: env_digest.clone(),
                                        envelope: valid_env.clone(),
                                        presence_confirmation_nonce: None,
                                    },
                                )),
                            )),
                        },
                        expected_unconsumed_inputs: empty_unconsumed(),
                    });
                }

                if let Some(mismatched_digest) = distinct_parameter_set_digest(&env_digest)
                    && let Some(good_ent) = sample_value(
                        &arb_entitlement_id_for_form(EntitlementIdFormDescriptor::EvmUint256),
                        runner,
                    )
                    && let Some(bad_int) = sample_value(
                        &arb_malformed_interval_index(
                            IntervalIndexFormDescriptor::UnconstrainedU64,
                        ),
                        runner,
                    )
                {
                    let case_index = next_idx(&mut idx);
                    cases.push(CustodyConsumerSampleCase {
                        case_index,
                        check: CustodyConsumerContractCheck::MalformedEncodingValueRefusal,
                        expectation: CustodyConsumerCaseExpectation::RefuseWithValueDisposition,
                        params: CustodyCallParams {
                            identifier,
                            plan_params: plan,
                        },
                        payload: CustodyCallPayload {
                            idempotency_key: deterministic_stage_key(
                                seed,
                                u64::from(case_index).saturating_add(720),
                                IdempotencyScopeKind::StageExecution,
                            ),
                            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                                CustodyFamilyInput::PersistEntitlementEnvelope(Box::new(
                                    PersistEntitlementEnvelopeRequest {
                                        principal_id_form: pform,
                                        entitlement_id: good_ent,
                                        interval_index: bad_int,
                                        parameter_set_digest: mismatched_digest,
                                        envelope: valid_env,
                                        presence_confirmation_nonce: None,
                                    },
                                )),
                            )),
                        },
                        expected_unconsumed_inputs: empty_unconsumed(),
                    });
                }
            }
        }

        // 2. Malformed IssuanceSecretProduct, cross-slot ParameterSetDigest mismatch, and malformed DeploymentId/Digest on StoreErasedRzIssuanceSecret
        if declaration
            .supported_device_roles()
            .contains(&DeviceRole::Root)
            && declaration
                .supported_operations()
                .contains(&CustodyOperationKind::StoreErasedRzIssuanceSecret)
            && let Some(plan) = plan_params_for_declaration(
                declaration,
                CustodyOperationKind::StoreErasedRzIssuanceSecret,
                DeviceRole::Root,
            )
            && let Some(issuance_form) =
                pick_from_set(declaration.supported_erased_rz_issuance_forms(), step)
            && let Some(pform) = pick_from_set(declaration.supported_principal_id_forms(), step)
        {
            let mal_seed = seed.wrapping_add(800).wrapping_add(u64::from(sample_idx));
            let mut twin_a = new_seeded_runner(mal_seed);
            let mut twin_b = new_seeded_runner(mal_seed);
            if let (Some(mal_live), Some(mal_twin)) = (
                sample_value(
                    &arb_malformed_issuance_secret_product(issuance_form),
                    &mut twin_a,
                ),
                sample_value(
                    &arb_malformed_issuance_secret_product(issuance_form),
                    &mut twin_b,
                ),
            ) && let Some(dep_id) = sample_value(&arb_deployment_id(), runner)
                && let Ok(digest) =
                    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
                        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        view: ParameterSetDigestView {
                            bytes: [0x61_u8; BYTES64_IDENTIFIER_BYTES],
                        },
                    })
            {
                let case_index = next_idx(&mut idx);
                let expected =
                    CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
                        slots: CustodyUnconsumedSlotSet::ErasedRzIssuance {
                            issuance_secret: mal_twin,
                            accompanying_single_use: None,
                        },
                    });
                cases.push(CustodyConsumerSampleCase {
                    case_index,
                    check: CustodyConsumerContractCheck::UnconsumedWrapperRecovery,
                    expectation: CustodyConsumerCaseExpectation::RefuseWithValueDisposition,
                    params: CustodyCallParams {
                        identifier,
                        plan_params: plan,
                    },
                    payload: CustodyCallPayload {
                        idempotency_key: deterministic_stage_key(
                            seed,
                            u64::from(case_index).saturating_add(810),
                            IdempotencyScopeKind::StageExecution,
                        ),
                        envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                            CustodyFamilyInput::StoreErasedRzIssuanceSecret(Box::new(
                                StoreErasedRzIssuanceSecretRequest {
                                    deployment_id: dep_id,
                                    credential_form: issuance_form.credential_form(),
                                    expected_parameter_set_digest: digest,
                                    issuance_origin: IssuanceCustodyOrigin::RandomEscrowCustodian,
                                    principal_id_form: pform,
                                    erased_rz_issuance_secret: mal_live,
                                    accompanying_single_use: None,
                                },
                            )),
                        )),
                    },
                    expected_unconsumed_inputs: expected,
                });
            }

            let rel_seed = seed.wrapping_add(850).wrapping_add(u64::from(sample_idx));
            let mut twin_c = new_seeded_runner(rel_seed);
            let mut twin_d = new_seeded_runner(rel_seed);
            if let (Some(iss_live), Some(iss_twin)) = (
                sample_value(
                    &arb_issuance_secret_product_for_form(issuance_form),
                    &mut twin_c,
                ),
                sample_value(
                    &arb_issuance_secret_product_for_form(issuance_form),
                    &mut twin_d,
                ),
            ) && let Ok(view) = iss_live.decode_receipt(IssuanceSecretProductReceiptParams {
                accepted_form: issuance_form,
            }) && let Some(wrong_digest) =
                distinct_parameter_set_digest(&extract_issuance_digest(&view))
                && let Some(dep_id) = sample_value(&arb_deployment_id(), runner)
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
                    check: CustodyConsumerContractCheck::MalformedEncodingValueRefusal,
                    expectation: CustodyConsumerCaseExpectation::RefuseWithValueDisposition,
                    params: CustodyCallParams {
                        identifier,
                        plan_params: plan,
                    },
                    payload: CustodyCallPayload {
                        idempotency_key: deterministic_stage_key(
                            seed,
                            u64::from(case_index).saturating_add(860),
                            IdempotencyScopeKind::StageExecution,
                        ),
                        envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                            CustodyFamilyInput::StoreErasedRzIssuanceSecret(Box::new(
                                StoreErasedRzIssuanceSecretRequest {
                                    deployment_id: dep_id,
                                    credential_form: issuance_form.credential_form(),
                                    expected_parameter_set_digest: wrong_digest,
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

            let dep_seed = seed.wrapping_add(880).wrapping_add(u64::from(sample_idx));
            let mut twin_e = new_seeded_runner(dep_seed);
            let mut twin_f = new_seeded_runner(dep_seed);
            if let (Some(iss_live), Some(iss_twin)) = (
                sample_value(
                    &arb_issuance_secret_product_for_form(issuance_form),
                    &mut twin_e,
                ),
                sample_value(
                    &arb_issuance_secret_product_for_form(issuance_form),
                    &mut twin_f,
                ),
            ) && let Some(bad_dep) = sample_value(
                &arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64),
                runner,
            ) && let Some(bad_digest) = sample_value(
                &arb_malformed_parameter_set_digest(
                    ParameterSetDigestFormDescriptor::CanonicalBytes64,
                ),
                runner,
            ) {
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
                    check: CustodyConsumerContractCheck::MalformedEncodingValueRefusal,
                    expectation: CustodyConsumerCaseExpectation::RefuseWithValueDisposition,
                    params: CustodyCallParams {
                        identifier,
                        plan_params: plan,
                    },
                    payload: CustodyCallPayload {
                        idempotency_key: deterministic_stage_key(
                            seed,
                            u64::from(case_index).saturating_add(890),
                            IdempotencyScopeKind::StageExecution,
                        ),
                        envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                            CustodyFamilyInput::StoreErasedRzIssuanceSecret(Box::new(
                                StoreErasedRzIssuanceSecretRequest {
                                    deployment_id: bad_dep,
                                    credential_form: issuance_form.credential_form(),
                                    expected_parameter_set_digest: bad_digest,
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

        // 3. Malformed PrincipalId and EnvelopeSecretKeyProduct on ProvisionDeviceAndEnvelopeSecrets
        if declaration
            .supported_operations()
            .contains(&CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets)
            && let Some(&role) = declaration.supported_device_roles().first()
            && let Some(plan) = plan_params_for_declaration(
                declaration,
                CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets,
                role,
            )
            && let Some(pform) = pick_from_set(declaration.supported_principal_id_forms(), step)
            && let Some((hform, _)) = pick_handshake_and_scheme(declaration, step, true)
            && let Some(alg) =
                pick_from_set(declaration.supported_recipient_envelope_algebras(), step)
        {
            if let Some(bad_principal) = sample_value(&arb_malformed_principal_id(pform), runner)
                && let Some(good_key) = sample_value(
                    &arb_envelope_secret_key_product_for_form(alg.secret_key_form()),
                    runner,
                )
            {
                let case_index = next_idx(&mut idx);
                let expected =
                    CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
                        slots: CustodyUnconsumedSlotSet::DeviceAndEnvelopeSecrets {
                            device_signing_secret: None,
                            primary_envelope_secret: good_key.clone(),
                            additional_envelope_secrets: [None, None, None, None],
                        },
                    });
                cases.push(CustodyConsumerSampleCase {
                    case_index,
                    check: CustodyConsumerContractCheck::MalformedEncodingValueRefusal,
                    expectation: CustodyConsumerCaseExpectation::RefuseWithValueDisposition,
                    params: CustodyCallParams {
                        identifier,
                        plan_params: plan,
                    },
                    payload: CustodyCallPayload {
                        idempotency_key: deterministic_stage_key(
                            seed,
                            u64::from(case_index).saturating_add(920),
                            IdempotencyScopeKind::StageExecution,
                        ),
                        envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                            CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
                                ProvisionDeviceAndEnvelopeSecretsRequest {
                                    principal_id: bad_principal,
                                    handshake_commitment_form: hform,
                                    device_signing_secret: None,
                                    primary_envelope_secret: good_key,
                                    additional_envelope_secrets: [None, None, None, None],
                                },
                            )),
                        )),
                    },
                    expected_unconsumed_inputs: expected,
                });
            }

            if let Some(good_principal) = sample_value(&arb_principal_id_for_form(pform), runner)
                && let Some(bad_key) = sample_value(
                    &arb_malformed_envelope_secret_key_product(alg.secret_key_form()),
                    runner,
                )
            {
                let case_index = next_idx(&mut idx);
                let expected =
                    CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
                        slots: CustodyUnconsumedSlotSet::DeviceAndEnvelopeSecrets {
                            device_signing_secret: None,
                            primary_envelope_secret: bad_key.clone(),
                            additional_envelope_secrets: [None, None, None, None],
                        },
                    });
                cases.push(CustodyConsumerSampleCase {
                    case_index,
                    check: CustodyConsumerContractCheck::UnconsumedWrapperRecovery,
                    expectation: CustodyConsumerCaseExpectation::RefuseWithValueDisposition,
                    params: CustodyCallParams {
                        identifier,
                        plan_params: plan,
                    },
                    payload: CustodyCallPayload {
                        idempotency_key: deterministic_stage_key(
                            seed,
                            u64::from(case_index).saturating_add(950),
                            IdempotencyScopeKind::StageExecution,
                        ),
                        envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                            CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
                                ProvisionDeviceAndEnvelopeSecretsRequest {
                                    principal_id: good_principal,
                                    handshake_commitment_form: hform,
                                    device_signing_secret: None,
                                    primary_envelope_secret: bad_key,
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

    cases
}
