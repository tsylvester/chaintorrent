//! Negative-case single-use recovery fingerprinting and closed unaccepted-descriptor refusal helpers for [`super::run_delivery_proof_consumer_contract`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::KeyedDigest;
use boundary_wrappers::single_use_wrapper::MIN_SINGLE_USE_BYTE_LENGTH;
use protocol_products::credential_forms::{
    CredentialSecretKeyedDigestParams, ParameterSetFormDescriptor,
    ParameterSetProductConstructorParamsOverrides, ReissueWitnessFormDescriptor,
    ReissueWitnessProduct, ReissueWitnessProductConstructorParamsOverrides,
    build_parameter_set_product, build_reissue_witness_product,
};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    build_delivery_proof_product, build_delivery_statement_product,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductConstructorParamsOverrides,
    WrapCoinsFormDescriptor, WrapCoinsProduct, WrapCoinsProductConstructorParamsOverrides,
    build_envelope_secret_key_product, build_wrap_coins_product,
};

use crate::declaration::{
    DeliveryProofInputSlot, DeliveryProofMemberDeclaration, DeliveryProofOperationKind,
    DeliveryProofSlotProfile,
};
use crate::error::{
    DeliveryProofDisposition, DeliveryProofUnconsumedInputDescriptors,
    DeliveryProofUnconsumedInputs,
};
use crate::port::DeliveryProofInvocationEnvelope;

use super::call_delivery_proof;
use super::interface::{
    BuildValidEnvelopeParams, BuildValidEnvelopePayload, DeliveryProofCallCase,
    DeliveryProofCallParams, DeliveryProofCallPayload, DeliveryProofCallReturn,
    DeliveryProofConsumerContractCheck, DeliveryProofConsumerContractDeps,
    DeliveryProofConsumerContractError, DeliveryProofContractRegressionCase,
    InternalConsumerCheckCountReturn, InternalConsumerCheckUnitReturn,
};
use super::mock::block_on_future;
use super::mock_proptest::execution_context_from_seed;

const RECOVERY_DIGEST_KEY: &[u8] = b"proof-port-consumer-recovery-digest-key";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SingleUseFingerprintPair {
    descriptors: DeliveryProofUnconsumedInputDescriptors,
    witness_digest: Option<KeyedDigest>,
    wrap_coins_digest: Option<KeyedDigest>,
}

fn witness_fingerprint(product: &ReissueWitnessProduct) -> KeyedDigest {
    product
        .keyed_digest(CredentialSecretKeyedDigestParams {
            digest_key: RECOVERY_DIGEST_KEY,
            context: b"witness-slot",
        })
        .expect("non-empty digest key computes ReissueWitnessProduct keyed_digest")
}

fn wrap_coins_fingerprint(product: &WrapCoinsProduct) -> KeyedDigest {
    product
        .keyed_digest(CredentialSecretKeyedDigestParams {
            digest_key: RECOVERY_DIGEST_KEY,
            context: b"wrap-coins-slot",
        })
        .expect("non-empty digest key computes WrapCoinsProduct keyed_digest")
}

fn capture_payload_fingerprints(payload: &DeliveryProofCallPayload) -> SingleUseFingerprintPair {
    let descriptors = payload.unconsumed_input_descriptors();
    match &payload.envelope {
        DeliveryProofInvocationEnvelope::ProveMint(i) => SingleUseFingerprintPair {
            descriptors,
            witness_digest: Some(witness_fingerprint(&i.witness)),
            wrap_coins_digest: Some(wrap_coins_fingerprint(&i.wrap_coins)),
        },
        DeliveryProofInvocationEnvelope::ProveTransfer(i) => SingleUseFingerprintPair {
            descriptors,
            witness_digest: Some(witness_fingerprint(&i.witness)),
            wrap_coins_digest: Some(wrap_coins_fingerprint(&i.wrap_coins)),
        },
        DeliveryProofInvocationEnvelope::Verify(_) => SingleUseFingerprintPair {
            descriptors,
            witness_digest: None,
            wrap_coins_digest: None,
        },
    }
}

fn verify_recovered_fingerprints(
    expected: SingleUseFingerprintPair,
    recovered: &DeliveryProofUnconsumedInputs,
) -> bool {
    if recovered.credential.is_some()
        || recovered.single_use_wrapper.is_some()
        || recovered.descriptors() != expected.descriptors
    {
        return false;
    }
    let actual_witness = recovered.witness.as_ref().map(witness_fingerprint);
    let actual_wrap = recovered.wrap_coins.as_ref().map(wrap_coins_fingerprint);
    actual_witness == expected.witness_digest && actual_wrap == expected.wrap_coins_digest
}

#[derive(Clone, Copy)]
pub(super) enum NegativeOutcomeKind {
    UnacceptedDescriptor(DeliveryProofInputSlot),
    OutOfBoundsWrapper(DeliveryProofInputSlot),
    MalformedOrMismatched(DeliveryProofInputSlot),
}

pub(super) fn verify_negative_call_case(
    deps: &DeliveryProofConsumerContractDeps,
    check: DeliveryProofConsumerContractCheck,
    regression: DeliveryProofContractRegressionCase,
    outcome_kind: NegativeOutcomeKind,
    case: DeliveryProofCallCase,
) -> InternalConsumerCheckUnitReturn {
    let expected_fp = capture_payload_fingerprints(&case.payload);
    let call_outcome: DeliveryProofCallReturn = block_on_future(call_delivery_proof(
        &deps.call_deps,
        case.params,
        case.payload,
    ));
    match call_outcome {
        Ok(_) => Err(match outcome_kind {
            NegativeOutcomeKind::UnacceptedDescriptor(slot) => {
                DeliveryProofConsumerContractError::UnacceptedDescriptorAccepted {
                    check,
                    minimized_regression: Box::new(regression),
                    slot,
                }
            }
            NegativeOutcomeKind::OutOfBoundsWrapper(slot) => {
                DeliveryProofConsumerContractError::OutOfBoundsWrapperAccepted {
                    check,
                    minimized_regression: Box::new(regression),
                    slot,
                }
            }
            NegativeOutcomeKind::MalformedOrMismatched(slot) => {
                DeliveryProofConsumerContractError::MalformedOrMismatchedInputAccepted {
                    check,
                    minimized_regression: Box::new(regression),
                    slot,
                }
            }
        }),
        Err(err) => {
            if err.disposition() != DeliveryProofDisposition::ValueRefusal {
                return Err(
                    DeliveryProofConsumerContractError::UnexpectedRefusalDisposition {
                        check,
                        minimized_regression: Box::new(regression),
                        actual_disposition: err.disposition(),
                    },
                );
            }
            let recovered = err.into_unconsumed_inputs();
            if !verify_recovered_fingerprints(expected_fp, &recovered) {
                return Err(
                    DeliveryProofConsumerContractError::MissingSingleUseInputRecovery {
                        check,
                        minimized_regression: Box::new(regression),
                    },
                );
            }
            Ok(())
        }
    }
}

pub(super) fn infer_corrupted_slot(
    declaration: &DeliveryProofMemberDeclaration,
    case: &DeliveryProofCallCase,
) -> DeliveryProofInputSlot {
    let Ok(profile) = declaration.resolve_slot_profile(case.params.plan_params) else {
        return DeliveryProofInputSlot::DeliveryStatement;
    };
    let forms = case.payload.input_form_set();
    if forms.parameter_set_form != profile.parameter_set_form {
        return DeliveryProofInputSlot::ParameterSet;
    }
    if forms.statement_form != profile.statement_form {
        return DeliveryProofInputSlot::DeliveryStatement;
    }
    match case.params.plan_params.operation {
        DeliveryProofOperationKind::ProveMint | DeliveryProofOperationKind::ProveTransfer => {
            if forms.witness_single_use_descriptor.is_some_and(|d| {
                profile.witness_slot.is_none_or(|s| {
                    d.declared_byte_length() < MIN_SINGLE_USE_BYTE_LENGTH
                        || d.declared_byte_length() > s.max_encoded_bytes
                })
            }) {
                return DeliveryProofInputSlot::SingleUseWitness;
            }
            if forms.author_secret_descriptor.is_some() {
                return DeliveryProofInputSlot::AuthorEnvelopeSecretKey;
            }
            DeliveryProofInputSlot::ParameterSet
        }
        DeliveryProofOperationKind::Verify => DeliveryProofInputSlot::DeliveryProof,
    }
}

pub(super) fn verify_accepted_sample(
    deps: &DeliveryProofConsumerContractDeps,
    check: DeliveryProofConsumerContractCheck,
    regression: DeliveryProofContractRegressionCase,
    envelope: DeliveryProofInvocationEnvelope,
) -> InternalConsumerCheckUnitReturn {
    let call_outcome = block_on_future(call_delivery_proof(
        &deps.call_deps,
        DeliveryProofCallParams {
            identifier: regression.identifier,
            plan_params: regression.plan_params,
        },
        DeliveryProofCallPayload {
            context: execution_context_from_seed(regression.sample_seed, true),
            envelope,
        },
    ));
    match call_outcome {
        Ok(_) => Ok(()),
        Err(err) => Err(DeliveryProofConsumerContractError::AcceptedInputRefused {
            check,
            minimized_regression: Box::new(regression),
            disposition: err.disposition(),
        }),
    }
}

pub(super) fn verify_unaccepted_variants_for_stage(
    deps: &DeliveryProofConsumerContractDeps,
    profile: &DeliveryProofSlotProfile,
) -> InternalConsumerCheckCountReturn {
    let identifier = profile.member_identifier;
    let plan_params = profile.plan_params;
    let check = DeliveryProofConsumerContractCheck::UnacceptedDescriptorVariantsRefused;
    let req_params = BuildValidEnvelopeParams {
        identifier,
        plan_params,
    };
    let req_payload = BuildValidEnvelopePayload { sample_seed: 0_u64 };
    let fresh_env = || {
        deps.sample_source
            .build_valid_envelope(req_params, req_payload)
    };
    let mut count = 0_usize;
    let make_case = |slot: DeliveryProofInputSlot, env: DeliveryProofInvocationEnvelope| {
        let reg = DeliveryProofContractRegressionCase {
            identifier,
            plan_params,
            sample_seed: 0_u64,
            corrupted_slot: Some(slot),
        };
        let call_case = DeliveryProofCallCase {
            params: DeliveryProofCallParams {
                identifier,
                plan_params,
            },
            payload: DeliveryProofCallPayload {
                context: execution_context_from_seed(0_u64, true),
                envelope: env,
            },
        };
        (reg, call_case)
    };

    for candidate in ParameterSetFormDescriptor::ALL {
        if candidate == profile.parameter_set_form {
            continue;
        }
        let wrong = build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(candidate),
            view: None,
        });
        let env = match fresh_env() {
            DeliveryProofInvocationEnvelope::ProveMint(mut i) => {
                i.parameter_set = wrong;
                DeliveryProofInvocationEnvelope::ProveMint(i)
            }
            DeliveryProofInvocationEnvelope::ProveTransfer(mut i) => {
                i.parameter_set = wrong;
                DeliveryProofInvocationEnvelope::ProveTransfer(i)
            }
            DeliveryProofInvocationEnvelope::Verify(mut i) => {
                i.parameter_set = wrong;
                DeliveryProofInvocationEnvelope::Verify(i)
            }
        };
        let (reg, call_case) = make_case(DeliveryProofInputSlot::ParameterSet, env);
        verify_negative_call_case(
            deps,
            check,
            reg,
            NegativeOutcomeKind::UnacceptedDescriptor(DeliveryProofInputSlot::ParameterSet),
            call_case,
        )?;
        count = count.saturating_add(1_usize);
    }

    for candidate in DeliveryStatementFormDescriptor::ALL {
        if candidate == profile.statement_form {
            continue;
        }
        let wrong = build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(candidate),
            view: None,
        });
        let env = match fresh_env() {
            DeliveryProofInvocationEnvelope::ProveMint(mut i) => {
                i.statement = wrong;
                DeliveryProofInvocationEnvelope::ProveMint(i)
            }
            DeliveryProofInvocationEnvelope::ProveTransfer(mut i) => {
                i.statement = wrong;
                DeliveryProofInvocationEnvelope::ProveTransfer(i)
            }
            DeliveryProofInvocationEnvelope::Verify(mut i) => {
                i.statement = wrong;
                DeliveryProofInvocationEnvelope::Verify(i)
            }
        };
        let (reg, call_case) = make_case(DeliveryProofInputSlot::DeliveryStatement, env);
        verify_negative_call_case(
            deps,
            check,
            reg,
            NegativeOutcomeKind::UnacceptedDescriptor(DeliveryProofInputSlot::DeliveryStatement),
            call_case,
        )?;
        count = count.saturating_add(1_usize);
    }

    for candidate in PrincipalIdFormDescriptor::ALL {
        if candidate == profile.principal_form {
            continue;
        }
        let wrong_ent = match candidate {
            PrincipalIdFormDescriptor::EvmBytes20 => EntitlementIdFormDescriptor::EvmUint256,
            PrincipalIdFormDescriptor::ProtocolBytes64 => {
                EntitlementIdFormDescriptor::ProtocolBytes64
            }
        };
        let env = match fresh_env() {
            DeliveryProofInvocationEnvelope::ProveMint(mut i) => {
                i.addressing_forms.principal_form = candidate;
                i.addressing_forms.entitlement_form = wrong_ent;
                DeliveryProofInvocationEnvelope::ProveMint(i)
            }
            DeliveryProofInvocationEnvelope::ProveTransfer(mut i) => {
                i.addressing_forms.principal_form = candidate;
                i.addressing_forms.entitlement_form = wrong_ent;
                DeliveryProofInvocationEnvelope::ProveTransfer(i)
            }
            DeliveryProofInvocationEnvelope::Verify(mut i) => {
                i.addressing_forms.principal_form = candidate;
                i.addressing_forms.entitlement_form = wrong_ent;
                DeliveryProofInvocationEnvelope::Verify(i)
            }
        };
        let (reg, call_case) = make_case(DeliveryProofInputSlot::DeliveryStatement, env);
        verify_negative_call_case(
            deps,
            check,
            reg,
            NegativeOutcomeKind::UnacceptedDescriptor(DeliveryProofInputSlot::DeliveryStatement),
            call_case,
        )?;
        count = count.saturating_add(1_usize);
    }

    if let Some(witness_slot) = profile.witness_slot {
        for candidate in ReissueWitnessFormDescriptor::ALL {
            if candidate == witness_slot.witness_form {
                continue;
            }
            let wrong =
                build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(candidate),
                    view: None,
                });
            let env = match fresh_env() {
                DeliveryProofInvocationEnvelope::ProveMint(mut i) => {
                    i.witness = wrong;
                    DeliveryProofInvocationEnvelope::ProveMint(i)
                }
                DeliveryProofInvocationEnvelope::ProveTransfer(mut i) => {
                    i.witness = wrong;
                    DeliveryProofInvocationEnvelope::ProveTransfer(i)
                }
                DeliveryProofInvocationEnvelope::Verify(i) => {
                    DeliveryProofInvocationEnvelope::Verify(i)
                }
            };
            let (reg, call_case) = make_case(DeliveryProofInputSlot::SingleUseWitness, env);
            verify_negative_call_case(
                deps,
                check,
                reg,
                NegativeOutcomeKind::UnacceptedDescriptor(DeliveryProofInputSlot::SingleUseWitness),
                call_case,
            )?;
            count = count.saturating_add(1_usize);
        }
    }

    if let Some(wrap_slot) = profile.wrap_coins_slot {
        for candidate in WrapCoinsFormDescriptor::ALL {
            if candidate == wrap_slot.wrap_coins_form {
                continue;
            }
            let wrong = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(candidate),
                view: None,
            });
            let env = match fresh_env() {
                DeliveryProofInvocationEnvelope::ProveMint(mut i) => {
                    i.wrap_coins = wrong;
                    DeliveryProofInvocationEnvelope::ProveMint(i)
                }
                DeliveryProofInvocationEnvelope::ProveTransfer(mut i) => {
                    i.wrap_coins = wrong;
                    DeliveryProofInvocationEnvelope::ProveTransfer(i)
                }
                DeliveryProofInvocationEnvelope::Verify(i) => {
                    DeliveryProofInvocationEnvelope::Verify(i)
                }
            };
            let (reg, call_case) = make_case(DeliveryProofInputSlot::SingleUseWrapCoins, env);
            verify_negative_call_case(
                deps,
                check,
                reg,
                NegativeOutcomeKind::UnacceptedDescriptor(
                    DeliveryProofInputSlot::SingleUseWrapCoins,
                ),
                call_case,
            )?;
            count = count.saturating_add(1_usize);
        }
    }

    if plan_params.operation == DeliveryProofOperationKind::ProveTransfer {
        match profile.author_secret_key_slot {
            None => {
                let unexpected_sk = build_envelope_secret_key_product(
                    EnvelopeSecretKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
                        ),
                        view: None,
                    },
                );
                let env = match fresh_env() {
                    DeliveryProofInvocationEnvelope::ProveTransfer(mut i) => {
                        i.author_envelope_secret_key = Some(unexpected_sk);
                        DeliveryProofInvocationEnvelope::ProveTransfer(i)
                    }
                    DeliveryProofInvocationEnvelope::ProveMint(i) => {
                        DeliveryProofInvocationEnvelope::ProveMint(i)
                    }
                    DeliveryProofInvocationEnvelope::Verify(i) => {
                        DeliveryProofInvocationEnvelope::Verify(i)
                    }
                };
                let (reg, call_case) =
                    make_case(DeliveryProofInputSlot::AuthorEnvelopeSecretKey, env);
                verify_negative_call_case(
                    deps,
                    check,
                    reg,
                    NegativeOutcomeKind::UnacceptedDescriptor(
                        DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
                    ),
                    call_case,
                )?;
                count = count.saturating_add(1_usize);
            }
            Some(author_slot) => {
                for candidate in EnvelopeSecretKeyFormDescriptor::ALL {
                    if candidate == author_slot.secret_key_form {
                        continue;
                    }
                    let wrong = build_envelope_secret_key_product(
                        EnvelopeSecretKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(candidate),
                            view: None,
                        },
                    );
                    let env = match fresh_env() {
                        DeliveryProofInvocationEnvelope::ProveTransfer(mut i) => {
                            i.author_envelope_secret_key = Some(wrong);
                            DeliveryProofInvocationEnvelope::ProveTransfer(i)
                        }
                        DeliveryProofInvocationEnvelope::ProveMint(i) => {
                            DeliveryProofInvocationEnvelope::ProveMint(i)
                        }
                        DeliveryProofInvocationEnvelope::Verify(i) => {
                            DeliveryProofInvocationEnvelope::Verify(i)
                        }
                    };
                    let (reg, call_case) =
                        make_case(DeliveryProofInputSlot::AuthorEnvelopeSecretKey, env);
                    verify_negative_call_case(
                        deps,
                        check,
                        reg,
                        NegativeOutcomeKind::UnacceptedDescriptor(
                            DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
                        ),
                        call_case,
                    )?;
                    count = count.saturating_add(1_usize);
                }
            }
        }
    }

    if let Some(expected_proof_form) = profile.delivery_proof_input_form {
        for candidate in DeliveryProofFormDescriptor::ALL {
            if candidate == expected_proof_form {
                continue;
            }
            let wrong = build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
                form_descriptor: Some(candidate),
                view: None,
            });
            let env = match fresh_env() {
                DeliveryProofInvocationEnvelope::Verify(mut i) => {
                    i.proof = wrong;
                    DeliveryProofInvocationEnvelope::Verify(i)
                }
                DeliveryProofInvocationEnvelope::ProveMint(i) => {
                    DeliveryProofInvocationEnvelope::ProveMint(i)
                }
                DeliveryProofInvocationEnvelope::ProveTransfer(i) => {
                    DeliveryProofInvocationEnvelope::ProveTransfer(i)
                }
            };
            let (reg, call_case) = make_case(DeliveryProofInputSlot::DeliveryProof, env);
            verify_negative_call_case(
                deps,
                check,
                reg,
                NegativeOutcomeKind::UnacceptedDescriptor(DeliveryProofInputSlot::DeliveryProof),
                call_case,
            )?;
            count = count.saturating_add(1_usize);
        }
    }

    Ok(count)
}
