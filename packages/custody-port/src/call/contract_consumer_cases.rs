//! Generated unaccepted-descriptor consumer contract case builders and shared helpers for [`super::contract_consumer`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use proptest::test_runner::TestRunner;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementIdFormDescriptor, IntervalIndexFormDescriptor,
    ParameterSetDigest, ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestView, arb_entitlement_id_for_form, arb_interval_index_for_form,
    arb_principal_id_for_form,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopeSecretKeyFormDescriptor, arb_envelope_product_for_form,
    arb_envelope_secret_key_product_for_form,
};

use crate::declaration::{
    CustodyIdentifier, CustodyMemberDeclaration, CustodyOperationKind, DeviceRole,
};
use crate::error::{
    CustodyUnconsumedInputs, CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
};
use crate::port::{
    CustodyFamilyInput, CustodyInvocationEnvelope, CustodyReadQuery,
    PersistEntitlementEnvelopeRequest, ProvisionDeviceAndEnvelopeSecretsRequest,
    ProvisionRootAuthorityRequest, ReadCustodiedMaterialRequest,
};

use super::contract_consumer_excluded::build_declaration_excluded_cases;
use super::contract_samples::{
    build_valid_fresh_input, make_secret, new_seeded_runner, pick_handshake_and_scheme,
    sample_value,
};
use super::contract_traits::{
    deterministic_stage_key, empty_unconsumed, plan_params_for_declaration,
};
use super::interface::{CustodyCallParams, CustodyCallPayload};
use super::interface_contract::{
    CustodyConsumerCaseExpectation, CustodyConsumerContractCheck, CustodyConsumerSampleCase,
};

pub(super) fn make_presence_nonce(byte_tag: u8) -> Option<SingleUseWrapper> {
    let fill = if byte_tag == 0_u8 { 0x33_u8 } else { byte_tag };
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: 32,
        },
        material: SingleUseMaterial::Public(vec![fill; 32]),
    })
    .ok()
}

pub(super) fn single_use_only_unconsumed(
    nonce: Option<SingleUseWrapper>,
) -> CustodyUnconsumedInputs {
    let slots = match nonce {
        Some(primary_single_use) => CustodyUnconsumedSlotSet::SingleUseOnly {
            primary_single_use,
            accompanying_single_use: None,
        },
        None => CustodyUnconsumedSlotSet::Empty,
    };
    CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams { slots })
}

pub(super) fn distinct_parameter_set_digest(
    other: &ParameterSetDigest,
) -> Option<ParameterSetDigest> {
    let candidate_a = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView {
            bytes: [0xEE_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .ok()?;
    if candidate_a != *other {
        return Some(candidate_a);
    }
    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView {
            bytes: [0xDD_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .ok()
}

pub(super) fn build_unaccepted_descriptor_cases(
    declaration: &CustodyMemberDeclaration,
    identifier: CustodyIdentifier,
    seed: u64,
    runner: &mut TestRunner,
) -> Vec<CustodyConsumerSampleCase> {
    let mut cases = Vec::new();
    let mut idx = 0_u32;
    let next_idx = |i: &mut u32| -> u32 {
        let cur = *i;
        *i = cur.saturating_add(1_u32);
        cur
    };

    // 1. MemoryOnly secrets + OS keystore WrappingKey refused on ProvisionRootAuthority (when Root supported)
    if declaration
        .supported_device_roles()
        .contains(&DeviceRole::Root)
        && declaration
            .supported_operations()
            .contains(&CustodyOperationKind::ProvisionRootAuthority)
        && let Some(plan) = plan_params_for_declaration(
            declaration,
            CustodyOperationKind::ProvisionRootAuthority,
            DeviceRole::Root,
        )
        && let Some(pform) = declaration.supported_principal_id_forms().first().copied()
        && let Some((hform, scheme)) = pick_handshake_and_scheme(declaration, 0, false)
        && let Some(pq_form) = declaration.supported_pq_anchor_forms().first().copied()
    {
        let forbidden_secret_forms = [
            SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 32,
            },
            SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: 32,
            },
            SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 32,
            },
            SecretFormDescriptor::CipherState {
                declared_byte_length: 32,
            },
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: 32,
            },
            SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length: 32,
            },
            SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: 32,
            },
            SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: 32,
            },
            SecretFormDescriptor::EntropyDraw {
                declared_byte_length: 32,
            },
            SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            },
        ];
        for (offset, secret_form) in forbidden_secret_forms.into_iter().enumerate() {
            let tag = u8::try_from(offset.saturating_add(0x21)).unwrap_or(0x21_u8);
            if let (Some(sec_live), Some(sec_twin)) =
                (make_secret(secret_form, tag), make_secret(secret_form, tag))
            {
                let case_index = next_idx(&mut idx);
                let expected =
                    CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
                        slots: CustodyUnconsumedSlotSet::HolderAndAuthoritySecrets {
                            holder_seed: Some(sec_twin),
                            signing_secret: None,
                            pq_anchor_secret: None,
                            publisher_seed: None,
                        },
                    });
                cases.push(CustodyConsumerSampleCase {
                    case_index,
                    check: CustodyConsumerContractCheck::UnacceptedDescriptorRefused,
                    expectation: CustodyConsumerCaseExpectation::RefuseWithValueDisposition,
                    params: CustodyCallParams {
                        identifier,
                        plan_params: plan,
                    },
                    payload: CustodyCallPayload {
                        idempotency_key: deterministic_stage_key(
                            seed,
                            u64::from(case_index).saturating_add(100),
                            IdempotencyScopeKind::StageExecution,
                        ),
                        envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                            CustodyFamilyInput::ProvisionRootAuthority(Box::new(
                                ProvisionRootAuthorityRequest {
                                    holder_seed: sec_live,
                                    identity_signing_secret: None,
                                    pq_anchor_secret: None,
                                    publisher_derivation_seed: None,
                                    principal_id_form: pform,
                                    signing_scheme: scheme,
                                    handshake_commitment_form: hform,
                                    pq_anchor_commitment_form: pq_form,
                                },
                            )),
                        )),
                    },
                    expected_unconsumed_inputs: expected,
                });
            }
        }
    }

    // 2. Q17g pairwise secret keys refused on ProvisionDeviceAndEnvelopeSecrets
    if declaration
        .supported_operations()
        .contains(&CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets)
        && let Some(&role) = declaration.supported_device_roles().first()
        && let Some(plan) = plan_params_for_declaration(
            declaration,
            CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets,
            role,
        )
        && let Some(pform) = declaration.supported_principal_id_forms().first().copied()
        && let Some((hform, _)) = pick_handshake_and_scheme(declaration, 0, true)
    {
        for pairwise_form in [
            EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
        ] {
            if let Some(principal_id) = sample_value(&arb_principal_id_for_form(pform), runner)
                && let Some(pairwise_key) = sample_value(
                    &arb_envelope_secret_key_product_for_form(pairwise_form),
                    runner,
                )
            {
                let case_index = next_idx(&mut idx);
                let expected =
                    CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
                        slots: CustodyUnconsumedSlotSet::DeviceAndEnvelopeSecrets {
                            device_signing_secret: None,
                            primary_envelope_secret: pairwise_key.clone(),
                            additional_envelope_secrets: [None, None, None, None],
                        },
                    });
                cases.push(CustodyConsumerSampleCase {
                    case_index,
                    check: CustodyConsumerContractCheck::UnacceptedDescriptorRefused,
                    expectation: CustodyConsumerCaseExpectation::RefuseWithValueDisposition,
                    params: CustodyCallParams {
                        identifier,
                        plan_params: plan,
                    },
                    payload: CustodyCallPayload {
                        idempotency_key: deterministic_stage_key(
                            seed,
                            u64::from(case_index).saturating_add(200),
                            IdempotencyScopeKind::StageExecution,
                        ),
                        envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                            CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
                                ProvisionDeviceAndEnvelopeSecretsRequest {
                                    principal_id,
                                    handshake_commitment_form: hform,
                                    device_signing_secret: None,
                                    primary_envelope_secret: pairwise_key,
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

    // 3. Q17g pairwise sync envelopes refused on PersistEntitlementEnvelope
    if declaration
        .supported_operations()
        .contains(&CustodyOperationKind::PersistEntitlementEnvelope)
        && let Some(&role) = declaration.supported_device_roles().first()
        && let Some(plan) = plan_params_for_declaration(
            declaration,
            CustodyOperationKind::PersistEntitlementEnvelope,
            role,
        )
        && let Some(pform) = declaration.supported_principal_id_forms().first().copied()
    {
        for sync_form in [
            EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
            EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync,
        ] {
            if let Some(envelope) = sample_value(&arb_envelope_product_for_form(sync_form), runner)
                && let Some(entitlement_id) = sample_value(
                    &arb_entitlement_id_for_form(EntitlementIdFormDescriptor::EvmUint256),
                    runner,
                )
                && let Some(interval_index) = sample_value(
                    &arb_interval_index_for_form(IntervalIndexFormDescriptor::UnconstrainedU64),
                    runner,
                )
                && let Ok(parameter_set_digest) =
                    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
                        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        view: ParameterSetDigestView {
                            bytes: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
                        },
                    })
            {
                let case_index = next_idx(&mut idx);
                let nonce_live = make_presence_nonce(0x45);
                let nonce_twin = make_presence_nonce(0x45);
                cases.push(CustodyConsumerSampleCase {
                    case_index,
                    check: CustodyConsumerContractCheck::UnacceptedDescriptorRefused,
                    expectation: CustodyConsumerCaseExpectation::RefuseWithValueDisposition,
                    params: CustodyCallParams {
                        identifier,
                        plan_params: plan,
                    },
                    payload: CustodyCallPayload {
                        idempotency_key: deterministic_stage_key(
                            seed,
                            u64::from(case_index).saturating_add(300),
                            IdempotencyScopeKind::StageExecution,
                        ),
                        envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                            CustodyFamilyInput::PersistEntitlementEnvelope(Box::new(
                                PersistEntitlementEnvelopeRequest {
                                    principal_id_form: pform,
                                    entitlement_id,
                                    interval_index,
                                    parameter_set_digest,
                                    envelope,
                                    presence_confirmation_nonce: nonce_live,
                                },
                            )),
                        )),
                    },
                    expected_unconsumed_inputs: single_use_only_unconsumed(nonce_twin),
                });
            }
        }
    }

    // 4. Reader attempting Root-confined HolderSeed read + ReadCustodiedMaterial ResumeByKey
    if let Some(pform) = declaration.supported_principal_id_forms().first().copied() {
        if declaration
            .supported_device_roles()
            .contains(&DeviceRole::Reader)
            && let Some(reader_read_plan) = plan_params_for_declaration(
                declaration,
                CustodyOperationKind::ReadCustodiedMaterial,
                DeviceRole::Reader,
            )
        {
            let case_index = next_idx(&mut idx);
            cases.push(CustodyConsumerSampleCase {
                case_index,
                check: CustodyConsumerContractCheck::UnacceptedDescriptorRefused,
                expectation: CustodyConsumerCaseExpectation::RefuseWithValueDisposition,
                params: CustodyCallParams {
                    identifier,
                    plan_params: reader_read_plan,
                },
                payload: CustodyCallPayload {
                    idempotency_key: deterministic_stage_key(
                        seed,
                        u64::from(case_index).saturating_add(400),
                        IdempotencyScopeKind::StageExecution,
                    ),
                    envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                        CustodyFamilyInput::ReadCustodiedMaterial(Box::new(
                            ReadCustodiedMaterialRequest {
                                principal_id_form: pform,
                                expected_blob_header: None,
                                query: CustodyReadQuery::HolderSeed,
                            },
                        )),
                    )),
                },
                expected_unconsumed_inputs: empty_unconsumed(),
            });
        }

        if let Some(&role) = declaration.supported_device_roles().first()
            && let Some(read_plan) = plan_params_for_declaration(
                declaration,
                CustodyOperationKind::ReadCustodiedMaterial,
                role,
            )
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
                        u64::from(case_index).saturating_add(450),
                        IdempotencyScopeKind::StageExecution,
                    ),
                    envelope: CustodyInvocationEnvelope::ResumeByKey,
                },
                expected_unconsumed_inputs: empty_unconsumed(),
            });
        }
    }

    // 5. SagaRun key scope refused with intact unconsumed wrapper recovery
    if let Some(&role) = declaration.supported_device_roles().first()
        && let Some(&op) = declaration
            .supported_operations()
            .iter()
            .find(|&&o| !(role == DeviceRole::Reader && o.requires_root_role()))
        && let Some(plan) = plan_params_for_declaration(declaration, op, role)
    {
        let mut twin_runner_a = new_seeded_runner(seed.wrapping_add(501));
        let mut twin_runner_b = new_seeded_runner(seed.wrapping_add(501));
        if let (Some(live_in), Some(twin_in)) = (
            build_valid_fresh_input(declaration, plan, 0, &mut twin_runner_a),
            build_valid_fresh_input(declaration, plan, 0, &mut twin_runner_b),
        ) {
            let case_index = next_idx(&mut idx);
            cases.push(CustodyConsumerSampleCase {
                case_index,
                check: CustodyConsumerContractCheck::UnacceptedDescriptorRefused,
                expectation: CustodyConsumerCaseExpectation::RefuseWithValueDisposition,
                params: CustodyCallParams {
                    identifier,
                    plan_params: plan,
                },
                payload: CustodyCallPayload {
                    idempotency_key: deterministic_stage_key(
                        seed,
                        u64::from(case_index).saturating_add(500),
                        IdempotencyScopeKind::SagaRun,
                    ),
                    envelope: CustodyInvocationEnvelope::Fresh(Box::new(live_in)),
                },
                expected_unconsumed_inputs: twin_in.into_unconsumed_inputs(),
            });
        }
    }

    cases.extend(build_declaration_excluded_cases(
        declaration,
        identifier,
        seed,
        runner,
        idx,
    ));

    cases
}
