//! Unit tests for `run_delivery_proof_consumer_contract` across every refusal and single-use recovery violation arm.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor, DeliveryProofView,
    DeliveryPurpose, DeliveryStatementReceiptParams, SCHNORR_MINT_SCALAR_COUNT,
    SCHNORR_TRANSFER_SCALAR_COUNT, SchnorrBn254G2FirstMessageMintProofViewOverrides,
    SchnorrBn254G2FirstMessageTransferProofViewOverrides, VerifierForm,
    build_delivery_proof_product, build_schnorr_bn254_g2_first_message_mint_proof_view,
    build_schnorr_bn254_g2_first_message_transfer_proof_view,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;

use crate::declaration::{
    DeliveryProofIdentifier, DeliveryProofInputSlot, DeliveryProofMemberDeclarationOverrides,
    DeliveryProofOperationKind, DeliveryProofStagePlanParamsOverrides,
    build_delivery_proof_member_declaration, build_delivery_proof_stage_plan_params,
};
use crate::error::{
    DeliveryProofDisposition, DeliveryProofErrorContextOverrides, DeliveryProofErrorOverrides,
    DeliveryProofFailureEnvelope, DeliveryProofSampleMemberErrorOverrides,
    DeliveryProofUnconsumedInputs, build_delivery_proof_error, build_delivery_proof_error_context,
    build_delivery_proof_sample_member_error,
};
use crate::port::{
    IDeliveryProofPort, ProveMintOutputOverrides, ProveMintParams, ProveMintPayload,
    ProveMintPortFuture, ProveTransferOutputOverrides, ProveTransferParams, ProveTransferPayload,
    ProveTransferPortFuture, VerifiedDeliveryBinding, VerifyDeliveryOutputOverrides,
    VerifyDeliveryParams, VerifyDeliveryPayload, VerifyDeliveryPortFuture, build_prove_mint_output,
    build_prove_transfer_output, build_verify_delivery_output,
};

use super::{
    DeliveryProofCallDepsOverrides, DeliveryProofConsumerContractCheck,
    DeliveryProofConsumerContractDepsOverrides, DeliveryProofConsumerContractError,
    DeliveryProofConsumerContractFn, DeliveryProofConsumerContractParamsOverrides,
    DeliveryProofConsumerContractPayloadOverrides, DeliveryProofContractRegressionCaseOverrides,
    DeliveryProofReferenceFaultMode, DeliveryProofReferencePortConstructorParamsOverrides,
    DeliveryProofRegisteredMemberOverrides, build_delivery_proof_call_deps,
    build_delivery_proof_consumer_contract_deps, build_delivery_proof_consumer_contract_params,
    build_delivery_proof_consumer_contract_payload, build_delivery_proof_contract_regression_case,
    build_delivery_proof_reference_port, build_delivery_proof_registered_member,
    mock_run_delivery_proof_consumer_contract, run_delivery_proof_consumer_contract,
};

#[derive(Clone, Copy)]
enum ConsumerPortFault {
    AcceptEverythingWithoutDecode,
    FailMalformedWithPreEffect,
    DropSingleUseOnRefusal,
}

struct FaultyConsumerPort {
    identifier: DeliveryProofIdentifier,
    fault: ConsumerPortFault,
}

impl IDeliveryProofPort for FaultyConsumerPort {
    fn prove_mint<'a>(
        &'a self,
        params: ProveMintParams,
        payload: ProveMintPayload,
    ) -> ProveMintPortFuture<'a> {
        let identifier = self.identifier;
        let fault = self.fault;
        Box::pin(async move {
            let context = build_delivery_proof_error_context(DeliveryProofErrorContextOverrides {
                member_identifier: Some(Some(identifier)),
                operation: Some(Some(params.plan_params.operation)),
                purpose: Some(Some(params.plan_params.purpose)),
                verifier_form: Some(Some(params.plan_params.verifier_form)),
            });
            match fault {
                ConsumerPortFault::AcceptEverythingWithoutDecode => {
                    let stmt_form = payload.input.statement.form_descriptor();
                    let proof_form = stmt_form.expected_proof_form();
                    let proof = match proof_form {
                        DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint => {
                            let mut s = [0x01_u8; 32];
                            s[0] = 0_u8;
                            build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
                                form_descriptor: Some(proof_form),
                                view: Some(DeliveryProofView::SchnorrBn254G2FirstMessageMint(
                                    build_schnorr_bn254_g2_first_message_mint_proof_view(
                                        SchnorrBn254G2FirstMessageMintProofViewOverrides {
                                            purpose: Some(params.plan_params.purpose),
                                            schnorr_scalars: Some([s; SCHNORR_MINT_SCALAR_COUNT]),
                                            g2_first_messages: None,
                                        },
                                    ),
                                )),
                            })
                        }
                        other @ (DeliveryProofFormDescriptor::SchnorrG2DirectMint
                        | DeliveryProofFormDescriptor::SchnorrG2DirectTransfer
                        | DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer
                        | DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB
                        | DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA
                        | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint
                        | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
                        | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint
                        | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer
                        | DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB
                        | DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA) => {
                            build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
                                form_descriptor: Some(other),
                                view: None,
                            })
                        }
                    };
                    let witness_receipt = payload
                        .input
                        .witness
                        .commit(SingleUseCommitParams {
                            mode: SingleUseCommitMode::OutputEmission,
                        })
                        .expect("OutputEmission commit succeeds");
                    let wrap_receipt = payload
                        .input
                        .wrap_coins
                        .commit(SingleUseCommitParams {
                            mode: SingleUseCommitMode::OutputEmission,
                        })
                        .expect("OutputEmission commit succeeds");
                    Ok(build_prove_mint_output(ProveMintOutputOverrides {
                        proof: Some(proof),
                        statement_form: Some(stmt_form),
                        credential_form: Some(params.plan_params.credential_form),
                        witness_commit_receipt: Some(witness_receipt),
                        wrap_coins_commit_receipt: Some(wrap_receipt),
                    }))
                }
                ConsumerPortFault::FailMalformedWithPreEffect => {
                    Err(build_delivery_proof_error(DeliveryProofErrorOverrides {
                        context: Some(context),
                        envelope: Some(DeliveryProofFailureEnvelope::PreEffectWithMember {
                            source: Box::new(build_delivery_proof_sample_member_error(
                                DeliveryProofSampleMemberErrorOverrides::default(),
                            )),
                            unconsumed_inputs: payload.into_unconsumed_inputs(),
                        }),
                    }))
                }
                ConsumerPortFault::DropSingleUseOnRefusal => {
                    drop(payload);
                    Err(build_delivery_proof_error(DeliveryProofErrorOverrides {
                        context: Some(context),
                        envelope: Some(DeliveryProofFailureEnvelope::ValueRefusalWithMember {
                            source: Box::new(build_delivery_proof_sample_member_error(
                                DeliveryProofSampleMemberErrorOverrides::default(),
                            )),
                            unconsumed_inputs: DeliveryProofUnconsumedInputs::none(),
                        }),
                    }))
                }
            }
        })
    }

    fn prove_transfer<'a>(
        &'a self,
        params: ProveTransferParams,
        payload: ProveTransferPayload,
    ) -> ProveTransferPortFuture<'a> {
        let stmt_form = payload.input.statement.form_descriptor();
        let proof_form = stmt_form.expected_proof_form();
        let used_sk = payload
            .input
            .author_envelope_secret_key
            .as_ref()
            .map(protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyProduct::form_descriptor)
            .or(match self.identifier {
                DeliveryProofIdentifier::SchnorrBn254Arkworks
                | DeliveryProofIdentifier::SchnorrBn254Halo2curves => {
                    Some(EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient)
                }
                DeliveryProofIdentifier::Lnp22VeCat5 | DeliveryProofIdentifier::Lnp22VeCat3 => None,
                DeliveryProofIdentifier::DualLnp22SchnorrBls12_381 => {
                    Some(EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient)
                }
                DeliveryProofIdentifier::SchnorrBls12_381Arkworks
                | DeliveryProofIdentifier::SchnorrBls12_381Halo2curves => {
                    Some(EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient)
                }
            });
        let proof = match proof_form {
            DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer => {
                let mut s = [0x01_u8; 32];
                s[0] = 0_u8;
                build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
                    form_descriptor: Some(proof_form),
                    view: Some(DeliveryProofView::SchnorrBn254G2FirstMessageTransfer(
                        build_schnorr_bn254_g2_first_message_transfer_proof_view(
                            SchnorrBn254G2FirstMessageTransferProofViewOverrides {
                                purpose: Some(params.plan_params.purpose),
                                schnorr_scalars: Some([s; SCHNORR_TRANSFER_SCALAR_COUNT]),
                                g2_first_messages: None,
                            },
                        ),
                    )),
                })
            }
            other @ (DeliveryProofFormDescriptor::SchnorrG2DirectMint
            | DeliveryProofFormDescriptor::SchnorrG2DirectTransfer
            | DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint
            | DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB
            | DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA
            | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint
            | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
            | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint
            | DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer
            | DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB
            | DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA) => {
                build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
                    form_descriptor: Some(other),
                    view: None,
                })
            }
        };
        let witness_receipt = payload
            .input
            .witness
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            })
            .expect("OutputEmission commit succeeds");
        let wrap_receipt = payload
            .input
            .wrap_coins
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            })
            .expect("OutputEmission commit succeeds");
        Box::pin(async move {
            Ok(build_prove_transfer_output(ProveTransferOutputOverrides {
                proof: Some(proof),
                statement_form: Some(stmt_form),
                credential_form: Some(params.plan_params.credential_form),
                witness_commit_receipt: Some(witness_receipt),
                wrap_coins_commit_receipt: Some(wrap_receipt),
                used_author_envelope_secret_key: Some(used_sk),
            }))
        })
    }

    fn verify<'a>(
        &'a self,
        _params: VerifyDeliveryParams,
        payload: VerifyDeliveryPayload,
    ) -> VerifyDeliveryPortFuture<'a> {
        Box::pin(async move {
            let forms = payload.input_form_set();
            let view = payload
                .input
                .statement
                .decode_receipt(DeliveryStatementReceiptParams {
                    accepted_form: forms.statement_form,
                })
                .expect("statement decodes");
            Ok(build_verify_delivery_output(
                VerifyDeliveryOutputOverrides {
                    statement_form: Some(forms.statement_form),
                    proof_form: forms.delivery_proof_form,
                    binding: Some(Box::new(VerifiedDeliveryBinding::from_statement_view(view))),
                },
            ))
        })
    }
}

/// Covers: CD-01@v3, CD-02@v3, CR-09@v3, BRANCH-CONSUMER-CONTRACT-RUNNER-VIOLATION
/// Contract: run_delivery_proof_consumer_contract rejects unregistered members, zero case counts, refused accepted inputs, non-canonically widened declarations accepting disallowed forms, permissive ports accepting malformed encodings, non-ValueRefusal negative dispositions, and missing single-use input recovery with typed DeliveryProofConsumerContractError variants.
/// Arrange: empty deps, zero-count params, ValueRefusalMemberFailure port, widened SchnorrBn254Arkworks declaration admitting ChainPq, AcceptEverythingWithoutDecode port, FailMalformedWithPreEffect port, and DropSingleUseOnRefusal port.
/// Act: invoke run_delivery_proof_consumer_contract across all seven failure scenarios.
/// Assert: each scenario returns the exact expected DeliveryProofConsumerContractError variant.
#[test]
fn consumer_contract_runner_surfaces_typed_errors_across_all_violation_arms() {
    // Arrange
    let runner_fn: DeliveryProofConsumerContractFn = run_delivery_proof_consumer_contract;
    let _mock_fn: DeliveryProofConsumerContractFn = mock_run_delivery_proof_consumer_contract;
    let empty_deps =
        build_delivery_proof_consumer_contract_deps(DeliveryProofConsumerContractDepsOverrides {
            call_deps: Some(build_delivery_proof_call_deps(
                DeliveryProofCallDepsOverrides {
                    members: Some(BTreeMap::new()),
                },
            )),
            sample_source: None,
        });
    let canonical_deps = build_delivery_proof_consumer_contract_deps(
        DeliveryProofConsumerContractDepsOverrides::default(),
    );
    let default_params = build_delivery_proof_consumer_contract_params(
        DeliveryProofConsumerContractParamsOverrides {
            cases_per_check: Some(1_u32),
            ..Default::default()
        },
    );
    let empty_payload = build_delivery_proof_consumer_contract_payload(
        DeliveryProofConsumerContractPayloadOverrides::default(),
    );

    let lnp_decl =
        build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides::default());
    let mut refusing_map = BTreeMap::new();
    refusing_map.insert(
        DeliveryProofIdentifier::Lnp22VeCat5,
        build_delivery_proof_registered_member(
            Box::new(build_delivery_proof_reference_port(
                DeliveryProofReferencePortConstructorParamsOverrides {
                    declaration: Some(lnp_decl.clone()),
                    fault_mode: Some(DeliveryProofReferenceFaultMode::ValueRefusalMemberFailure),
                },
            )),
            DeliveryProofRegisteredMemberOverrides {
                declaration: Some(lnp_decl.clone()),
            },
        ),
    );
    let refusing_deps =
        build_delivery_proof_consumer_contract_deps(DeliveryProofConsumerContractDepsOverrides {
            call_deps: Some(build_delivery_proof_call_deps(
                DeliveryProofCallDepsOverrides {
                    members: Some(refusing_map),
                },
            )),
            sample_source: None,
        });

    let widened_bn_decl =
        build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides {
            identifier: Some(DeliveryProofIdentifier::SchnorrBn254Arkworks),
            admitted_chain_forms: Some(BTreeSet::from([
                SuiteChainFormsIdentifier::Evm,
                SuiteChainFormsIdentifier::ChainPq,
            ])),
            admitted_principal_forms: Some(BTreeSet::from([
                PrincipalIdFormDescriptor::EvmBytes20,
                PrincipalIdFormDescriptor::ProtocolBytes64,
            ])),
            admitted_entitlement_forms: Some(BTreeSet::from([
                EntitlementIdFormDescriptor::EvmUint256,
                EntitlementIdFormDescriptor::ProtocolBytes64,
            ])),
            ..Default::default()
        });
    let mut widened_map = BTreeMap::new();
    widened_map.insert(
        DeliveryProofIdentifier::SchnorrBn254Arkworks,
        build_delivery_proof_registered_member(
            Box::new(FaultyConsumerPort {
                identifier: DeliveryProofIdentifier::SchnorrBn254Arkworks,
                fault: ConsumerPortFault::AcceptEverythingWithoutDecode,
            }),
            DeliveryProofRegisteredMemberOverrides {
                declaration: Some(widened_bn_decl),
            },
        ),
    );
    let widened_deps =
        build_delivery_proof_consumer_contract_deps(DeliveryProofConsumerContractDepsOverrides {
            call_deps: Some(build_delivery_proof_call_deps(
                DeliveryProofCallDepsOverrides {
                    members: Some(widened_map),
                },
            )),
            sample_source: None,
        });

    let permissive_deps =
        build_delivery_proof_consumer_contract_deps(DeliveryProofConsumerContractDepsOverrides {
            call_deps: Some(build_delivery_proof_call_deps(
                DeliveryProofCallDepsOverrides {
                    members: Some(BTreeMap::from([(
                        DeliveryProofIdentifier::Lnp22VeCat5,
                        build_delivery_proof_registered_member(
                            Box::new(FaultyConsumerPort {
                                identifier: DeliveryProofIdentifier::Lnp22VeCat5,
                                fault: ConsumerPortFault::AcceptEverythingWithoutDecode,
                            }),
                            DeliveryProofRegisteredMemberOverrides {
                                declaration: Some(lnp_decl.clone()),
                            },
                        ),
                    )])),
                },
            )),
            sample_source: None,
        });
    let pre_effect_deps =
        build_delivery_proof_consumer_contract_deps(DeliveryProofConsumerContractDepsOverrides {
            call_deps: Some(build_delivery_proof_call_deps(
                DeliveryProofCallDepsOverrides {
                    members: Some(BTreeMap::from([(
                        DeliveryProofIdentifier::Lnp22VeCat5,
                        build_delivery_proof_registered_member(
                            Box::new(FaultyConsumerPort {
                                identifier: DeliveryProofIdentifier::Lnp22VeCat5,
                                fault: ConsumerPortFault::FailMalformedWithPreEffect,
                            }),
                            DeliveryProofRegisteredMemberOverrides {
                                declaration: Some(lnp_decl.clone()),
                            },
                        ),
                    )])),
                },
            )),
            sample_source: None,
        });
    let drop_recovery_deps =
        build_delivery_proof_consumer_contract_deps(DeliveryProofConsumerContractDepsOverrides {
            call_deps: Some(build_delivery_proof_call_deps(
                DeliveryProofCallDepsOverrides {
                    members: Some(BTreeMap::from([(
                        DeliveryProofIdentifier::Lnp22VeCat5,
                        build_delivery_proof_registered_member(
                            Box::new(FaultyConsumerPort {
                                identifier: DeliveryProofIdentifier::Lnp22VeCat5,
                                fault: ConsumerPortFault::DropSingleUseOnRefusal,
                            }),
                            DeliveryProofRegisteredMemberOverrides {
                                declaration: Some(lnp_decl),
                            },
                        ),
                    )])),
                },
            )),
            sample_source: None,
        });

    let corrupted_reg = build_delivery_proof_contract_regression_case(
        DeliveryProofContractRegressionCaseOverrides {
            corrupted_slot: Some(Some(DeliveryProofInputSlot::ParameterSet)),
            ..Default::default()
        },
    );
    let corrupted_reg_payload = build_delivery_proof_consumer_contract_payload(
        DeliveryProofConsumerContractPayloadOverrides {
            persisted_regressions: Some(vec![corrupted_reg]),
        },
    );

    let valid_reg = build_delivery_proof_contract_regression_case(
        DeliveryProofContractRegressionCaseOverrides::default(),
    );
    let valid_reg_payload = build_delivery_proof_consumer_contract_payload(
        DeliveryProofConsumerContractPayloadOverrides {
            persisted_regressions: Some(vec![valid_reg]),
        },
    );
    let expected_unaccepted_reg = build_delivery_proof_contract_regression_case(
        DeliveryProofContractRegressionCaseOverrides {
            identifier: Some(DeliveryProofIdentifier::SchnorrBn254Arkworks),
            plan_params: Some(build_delivery_proof_stage_plan_params(
                DeliveryProofStagePlanParamsOverrides {
                    operation: Some(DeliveryProofOperationKind::ProveMint),
                    purpose: Some(DeliveryPurpose::Mint),
                    verifier_form: Some(VerifierForm::SchnorrBn254G2FirstMessage),
                    credential_form: Some(CredentialForm::BonehBoyenBn254Asset),
                    chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                },
            )),
            sample_seed: Some(0_u64),
            corrupted_slot: Some(Some(DeliveryProofInputSlot::DeliveryStatement)),
        },
    );

    // Act
    let unregistered = runner_fn(&empty_deps, default_params, empty_payload.clone());
    let zero_cases = runner_fn(
        &canonical_deps,
        build_delivery_proof_consumer_contract_params(
            DeliveryProofConsumerContractParamsOverrides {
                cases_per_check: Some(0_u32),
                ..Default::default()
            },
        ),
        empty_payload.clone(),
    );
    let accepted_refused = runner_fn(&refusing_deps, default_params, valid_reg_payload);
    let unaccepted_accepted = runner_fn(
        &widened_deps,
        build_delivery_proof_consumer_contract_params(
            DeliveryProofConsumerContractParamsOverrides {
                identifier: Some(DeliveryProofIdentifier::SchnorrBn254Arkworks),
                cases_per_check: Some(1_u32),
                deterministic_seed: None,
            },
        ),
        empty_payload,
    );
    let malformed_accepted = runner_fn(
        &permissive_deps,
        default_params,
        corrupted_reg_payload.clone(),
    );
    let wrong_disposition = runner_fn(
        &pre_effect_deps,
        default_params,
        corrupted_reg_payload.clone(),
    );
    let missing_recovery = runner_fn(&drop_recovery_deps, default_params, corrupted_reg_payload);

    // Assert
    assert_eq!(
        unregistered,
        Err(
            DeliveryProofConsumerContractError::UnregisteredTargetMember {
                identifier: DeliveryProofIdentifier::Lnp22VeCat5,
            }
        )
    );
    assert_eq!(
        zero_cases,
        Err(DeliveryProofConsumerContractError::ZeroCasesPerCheck)
    );
    assert_eq!(
        accepted_refused,
        Err(DeliveryProofConsumerContractError::AcceptedInputRefused {
            check: DeliveryProofConsumerContractCheck::PersistedRegressionReplay,
            minimized_regression: Box::new(valid_reg),
            disposition: DeliveryProofDisposition::ValueRefusal,
        })
    );
    assert_eq!(
        unaccepted_accepted,
        Err(
            DeliveryProofConsumerContractError::UnacceptedDescriptorAccepted {
                check: DeliveryProofConsumerContractCheck::UnacceptedDescriptorVariantsRefused,
                minimized_regression: Box::new(expected_unaccepted_reg),
                slot: DeliveryProofInputSlot::DeliveryStatement,
            }
        )
    );
    assert_eq!(
        malformed_accepted,
        Err(
            DeliveryProofConsumerContractError::MalformedOrMismatchedInputAccepted {
                check: DeliveryProofConsumerContractCheck::PersistedRegressionReplay,
                minimized_regression: Box::new(corrupted_reg),
                slot: DeliveryProofInputSlot::ParameterSet,
            }
        )
    );
    assert_eq!(
        wrong_disposition,
        Err(
            DeliveryProofConsumerContractError::UnexpectedRefusalDisposition {
                check: DeliveryProofConsumerContractCheck::PersistedRegressionReplay,
                minimized_regression: Box::new(corrupted_reg),
                actual_disposition: DeliveryProofDisposition::PreEffectFailure,
            }
        )
    );
    assert_eq!(
        missing_recovery,
        Err(
            DeliveryProofConsumerContractError::MissingSingleUseInputRecovery {
                check: DeliveryProofConsumerContractCheck::PersistedRegressionReplay,
                minimized_regression: Box::new(corrupted_reg),
            }
        )
    );
} // consumer_contract_runner_surfaces_typed_errors_across_all_violation_arms
