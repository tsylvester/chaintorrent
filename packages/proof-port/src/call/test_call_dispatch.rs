//! Unit tests for `call_delivery_proof` pre-dispatch member selection, envelope-operation alignment, pre-dispatch form refusal, member error propagation, and proving/verification dispatch success.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    CredentialForm, ParameterSetFormDescriptor, ParameterSetProductConstructorParamsOverrides,
    ReissueWitnessFormDescriptor, ReissueWitnessProductConstructorParamsOverrides,
    build_parameter_set_product, build_reissue_witness_product,
};
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};

use crate::declaration::{
    DeliveryProofCrossSlotRelation, DeliveryProofIdentifier, DeliveryProofInputSlot,
    DeliveryProofMemberDeclarationOverrides, DeliveryProofOperationKind,
    DeliveryProofStagePlanParamsOverrides, build_delivery_proof_member_declaration,
    build_delivery_proof_stage_plan_params,
};
use crate::error::{
    DeliveryProofErrorContext, DeliveryProofErrorOverrides, DeliveryProofFailureEnvelope,
    DeliveryProofPreEffectDisposition, DeliveryProofSlotFormDescriptor,
    DeliveryProofUnconsumedInputs, build_delivery_proof_error,
};
use crate::port::{
    DeliveryProofInvocationEnvelope, IDeliveryProofPort, ProveMintInputOverrides, ProveMintParams,
    ProveMintPayload, ProveMintPortFuture, ProveTransferParams, ProveTransferPayload,
    ProveTransferPortFuture, VerifyDeliveryInputOverrides, VerifyDeliveryParams,
    VerifyDeliveryPayload, VerifyDeliveryPortFuture, build_prove_mint_input,
    build_verify_delivery_input,
};

use super::mock::block_on_future;
use super::{
    BuildValidEnvelopeParamsOverrides, BuildValidEnvelopePayloadOverrides,
    DeliveryProofCallCaseOverrides, DeliveryProofCallDepsOverrides, DeliveryProofCallFn,
    DeliveryProofCallParamsOverrides, DeliveryProofCallPayloadOverrides,
    DeliveryProofRegisteredMemberOverrides, IDeliveryProofValidSampleSource,
    ProtocolProductsValidSampleSource, build_build_valid_envelope_params,
    build_build_valid_envelope_payload, build_delivery_proof_call_case,
    build_delivery_proof_call_deps, build_delivery_proof_call_params,
    build_delivery_proof_call_payload, build_delivery_proof_registered_member, call_delivery_proof,
    mock_call_delivery_proof,
};

struct StaticCountingPort {
    invocations: std::sync::Arc<AtomicUsize>,
}

impl IDeliveryProofPort for StaticCountingPort {
    fn prove_mint<'a>(
        &'a self,
        params: ProveMintParams,
        payload: ProveMintPayload,
    ) -> ProveMintPortFuture<'a> {
        self.invocations.fetch_add(1, Ordering::SeqCst);
        let _ = params;
        Box::pin(async move {
            Err(build_delivery_proof_error(DeliveryProofErrorOverrides {
                context: Some(DeliveryProofErrorContext::none()),
                envelope: Some(DeliveryProofFailureEnvelope::LeaseConflict {
                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                }),
            }))
        })
    }

    fn prove_transfer<'a>(
        &'a self,
        params: ProveTransferParams,
        payload: ProveTransferPayload,
    ) -> ProveTransferPortFuture<'a> {
        self.invocations.fetch_add(1, Ordering::SeqCst);
        let _ = params;
        Box::pin(async move {
            Err(build_delivery_proof_error(DeliveryProofErrorOverrides {
                context: Some(DeliveryProofErrorContext::none()),
                envelope: Some(DeliveryProofFailureEnvelope::LeaseConflict {
                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                }),
            }))
        })
    }

    fn verify<'a>(
        &'a self,
        params: VerifyDeliveryParams,
        payload: VerifyDeliveryPayload,
    ) -> VerifyDeliveryPortFuture<'a> {
        self.invocations.fetch_add(1, Ordering::SeqCst);
        let _ = params;
        Box::pin(async move {
            Err(build_delivery_proof_error(DeliveryProofErrorOverrides {
                context: Some(DeliveryProofErrorContext::none()),
                envelope: Some(DeliveryProofFailureEnvelope::LeaseConflict {
                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                }),
            }))
        })
    }
}

/// Covers: CD-01@v3, CD-02@v3, CR-09@v3, BRANCH-CALL-UNSELECTED-MEMBER@v3
/// Contract: call_delivery_proof refuses both unregistered member identifiers and registry entries whose declaration.identifier() disagrees with params.identifier before invoking any port, returning UnselectedIdentifier under ValueRefusal with unconsumed single-use inputs recovered by move.
/// Arrange: an empty registry and a single-entry registry mapping Lnp22VeCat5 to a mismatched Lnp22VeCat3 declaration with a call-counting port, plus matching ProveMint payloads and shadow single-use expectations.
/// Act: invoke call_delivery_proof against both registries.
/// Assert: port invocation count stays 0, both calls return the whole expected UnselectedMember DeliveryProofError, and extracted unconsumed inputs equal the original move-only witness and wrap_coins products.
#[test]
fn call_delivery_proof_refuses_unregistered_and_mismatched_declaration_members_with_recovery() {
    // Arrange
    let fn_ptr: DeliveryProofCallFn = call_delivery_proof;
    let _mock_ptr: DeliveryProofCallFn = mock_call_delivery_proof;
    let invocations = std::sync::Arc::new(AtomicUsize::new(0));
    let empty_deps = build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides {
        members: Some(BTreeMap::new()),
    });
    let mismatched_decl =
        build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides {
            identifier: Some(DeliveryProofIdentifier::Lnp22VeCat3),
            ..Default::default()
        });
    let mut mismatched_map = BTreeMap::new();
    mismatched_map.insert(
        DeliveryProofIdentifier::Lnp22VeCat5,
        build_delivery_proof_registered_member(
            Box::new(StaticCountingPort {
                invocations: std::sync::Arc::clone(&invocations),
            }),
            DeliveryProofRegisteredMemberOverrides {
                declaration: Some(mismatched_decl),
            },
        ),
    );
    let mismatched_deps = build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides {
        members: Some(mismatched_map),
    });

    let case_missing = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides::default());
    let expected_unconsumed_missing =
        build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides::default())
            .into_unconsumed_inputs();
    let expected_err_missing = build_delivery_proof_error(DeliveryProofErrorOverrides {
        context: Some(case_missing.params.error_context()),
        envelope: Some(DeliveryProofFailureEnvelope::UnselectedMember {
            disposition: DeliveryProofPreEffectDisposition::ValueRefusal,
            identifier: DeliveryProofIdentifier::Lnp22VeCat5,
            unconsumed_inputs: build_delivery_proof_call_payload(
                DeliveryProofCallPayloadOverrides::default(),
            )
            .into_unconsumed_inputs(),
        }),
    });

    let case_mismatched = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides::default());
    let expected_unconsumed_mismatched =
        build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides::default())
            .into_unconsumed_inputs();
    let expected_err_mismatched = build_delivery_proof_error(DeliveryProofErrorOverrides {
        context: Some(case_mismatched.params.error_context()),
        envelope: Some(DeliveryProofFailureEnvelope::UnselectedMember {
            disposition: DeliveryProofPreEffectDisposition::ValueRefusal,
            identifier: DeliveryProofIdentifier::Lnp22VeCat5,
            unconsumed_inputs: build_delivery_proof_call_payload(
                DeliveryProofCallPayloadOverrides::default(),
            )
            .into_unconsumed_inputs(),
        }),
    });

    // Act
    let missing_err = block_on_future(fn_ptr(
        &empty_deps,
        case_missing.params,
        case_missing.payload,
    ))
    .expect_err("unregistered member must refuse");
    let mismatched_err = block_on_future(call_delivery_proof(
        &mismatched_deps,
        case_mismatched.params,
        case_mismatched.payload,
    ))
    .expect_err("mismatched declaration identifier must refuse");

    // Assert
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    assert_eq!(missing_err, expected_err_missing);
    assert_eq!(
        missing_err.into_unconsumed_inputs(),
        expected_unconsumed_missing
    );
    assert_eq!(mismatched_err, expected_err_mismatched);
    assert_eq!(
        mismatched_err.into_unconsumed_inputs(),
        expected_unconsumed_mismatched
    );
} // call_delivery_proof_refuses_unregistered_and_mismatched_declaration_members_with_recovery

/// Covers: CD-01@v3, CD-02@v3, CR-09@v3, BRANCH-CALL-ENVELOPE-OPERATION-MISMATCH@v3
/// Contract: call_delivery_proof refuses invocation envelopes whose operation arm disagrees with params.plan_params.operation ahead of acceptance and port dispatch, reporting SingleUseWitness for ProveMint/ProveTransfer plans and DeliveryProof for Verify plans while recovering unconsumed single-use inputs by move.
/// Arrange: a registered call-counting Lnp22VeCat5 member and three mismatched (params, payload) pairs: ProveTransfer plan + ProveMint envelope, ProveMint plan + Verify envelope, and Verify plan + ProveMint envelope.
/// Act: invoke call_delivery_proof on each misaligned pair.
/// Assert: port invocation count remains 0, each call returns the whole expected ReceiptForm DeliveryProofError with expected_slot SingleUseWitness or DeliveryProof, and move-only single-use inputs on ProveMint envelopes are recovered intact.
#[test]
fn call_delivery_proof_refuses_envelope_operation_mismatches_before_port_dispatch() {
    // Arrange
    let invocations = std::sync::Arc::new(AtomicUsize::new(0));
    let mut members = BTreeMap::new();
    members.insert(
        DeliveryProofIdentifier::Lnp22VeCat5,
        build_delivery_proof_registered_member(
            Box::new(StaticCountingPort {
                invocations: std::sync::Arc::clone(&invocations),
            }),
            DeliveryProofRegisteredMemberOverrides::default(),
        ),
    );
    let deps = build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides {
        members: Some(members),
    });

    let transfer_params = build_delivery_proof_call_params(DeliveryProofCallParamsOverrides {
        identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
        plan_params: Some(build_delivery_proof_stage_plan_params(
            DeliveryProofStagePlanParamsOverrides {
                operation: Some(DeliveryProofOperationKind::ProveTransfer),
                purpose: Some(DeliveryPurpose::Resale),
                ..Default::default()
            },
        )),
    });
    let mint_payload_for_transfer =
        build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides::default());
    let expected_transfer_recovery =
        build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides::default())
            .into_unconsumed_inputs();
    let expected_transfer_err = build_delivery_proof_error(DeliveryProofErrorOverrides {
        context: Some(transfer_params.error_context()),
        envelope: Some(DeliveryProofFailureEnvelope::ReceiptForm {
            expected_slot: DeliveryProofInputSlot::SingleUseWitness,
            violated_relation: None,
            expected_form: None,
            actual_form: None,
            unconsumed_inputs: build_delivery_proof_call_payload(
                DeliveryProofCallPayloadOverrides::default(),
            )
            .into_unconsumed_inputs(),
        }),
    });

    let mint_params = build_delivery_proof_call_params(DeliveryProofCallParamsOverrides::default());
    let verify_payload_for_mint =
        build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides {
            context: None,
            envelope: Some(DeliveryProofInvocationEnvelope::Verify(
                build_verify_delivery_input(VerifyDeliveryInputOverrides::default()),
            )),
        });
    let expected_mint_err = build_delivery_proof_error(DeliveryProofErrorOverrides {
        context: Some(mint_params.error_context()),
        envelope: Some(DeliveryProofFailureEnvelope::ReceiptForm {
            expected_slot: DeliveryProofInputSlot::SingleUseWitness,
            violated_relation: None,
            expected_form: None,
            actual_form: None,
            unconsumed_inputs: DeliveryProofUnconsumedInputs::none(),
        }),
    });

    let verify_params = build_delivery_proof_call_params(DeliveryProofCallParamsOverrides {
        identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
        plan_params: Some(build_delivery_proof_stage_plan_params(
            DeliveryProofStagePlanParamsOverrides {
                operation: Some(DeliveryProofOperationKind::Verify),
                purpose: Some(DeliveryPurpose::Mint),
                ..Default::default()
            },
        )),
    });
    let mint_payload_for_verify =
        build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides::default());
    let expected_verify_recovery =
        build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides::default())
            .into_unconsumed_inputs();
    let expected_verify_err = build_delivery_proof_error(DeliveryProofErrorOverrides {
        context: Some(verify_params.error_context()),
        envelope: Some(DeliveryProofFailureEnvelope::ReceiptForm {
            expected_slot: DeliveryProofInputSlot::DeliveryProof,
            violated_relation: None,
            expected_form: None,
            actual_form: None,
            unconsumed_inputs: build_delivery_proof_call_payload(
                DeliveryProofCallPayloadOverrides::default(),
            )
            .into_unconsumed_inputs(),
        }),
    });

    // Act
    let transfer_err = block_on_future(call_delivery_proof(
        &deps,
        transfer_params,
        mint_payload_for_transfer,
    ))
    .expect_err("ProveTransfer plan with ProveMint envelope must refuse");
    let mint_err = block_on_future(call_delivery_proof(
        &deps,
        mint_params,
        verify_payload_for_mint,
    ))
    .expect_err("ProveMint plan with Verify envelope must refuse");
    let verify_err = block_on_future(call_delivery_proof(
        &deps,
        verify_params,
        mint_payload_for_verify,
    ))
    .expect_err("Verify plan with ProveMint envelope must refuse");

    // Assert
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    assert_eq!(transfer_err, expected_transfer_err);
    assert_eq!(
        transfer_err.into_unconsumed_inputs(),
        expected_transfer_recovery
    );
    assert_eq!(mint_err, expected_mint_err);
    assert!(mint_err.into_unconsumed_inputs().is_empty());
    assert_eq!(verify_err, expected_verify_err);
    assert_eq!(
        verify_err.into_unconsumed_inputs(),
        expected_verify_recovery
    );
} // call_delivery_proof_refuses_envelope_operation_mismatches_before_port_dispatch

/// Covers: CD-01@v3, CD-02@v3, CR-09@v3, BRANCH-CALL-PRE-DISPATCH-FORM-REFUSAL@v3
/// Contract: call_delivery_proof maps pre-dispatch accept_delivery_proof_forms composition refusals onto ReceiptFormRefusal with ValueRefusal without invoking the registered port and recovers unconsumed single-use inputs intact by move.
/// Arrange: a call-counting Lnp22VeCat5 registry and two invalid ProveMint payloads (one with BonehBoyenBn254Asset ParameterSetFormMismatch, one with C12MpCat5AssetTransfer WitnessFormMismatch), plus a DualLnp22SchnorrBls12_381 disallowed Grant ProveTransfer stage refusal.
/// Act: invoke call_delivery_proof on all three pre-dispatch form refusal cases.
/// Assert: port invocation count stays 0, each call returns the whole expected ReceiptForm DeliveryProofError with exact expected_slot, violated_relation, expected_form, and actual_form, and all unconsumed witness and wrap_coins wrappers are recovered by move.
#[test]
fn call_delivery_proof_maps_pre_dispatch_form_refusals_and_recovers_single_use_inputs() {
    // Arrange
    let invocations = std::sync::Arc::new(AtomicUsize::new(0));
    let mut members = BTreeMap::new();
    for id in [
        DeliveryProofIdentifier::Lnp22VeCat5,
        DeliveryProofIdentifier::DualLnp22SchnorrBls12_381,
    ] {
        members.insert(
            id,
            build_delivery_proof_registered_member(
                Box::new(StaticCountingPort {
                    invocations: std::sync::Arc::clone(&invocations),
                }),
                DeliveryProofRegisteredMemberOverrides {
                    declaration: Some(build_delivery_proof_member_declaration(
                        DeliveryProofMemberDeclarationOverrides {
                            identifier: Some(id),
                            ..Default::default()
                        },
                    )),
                },
            ),
        );
    }
    let deps = build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides {
        members: Some(members),
    });
    let mint_params = build_delivery_proof_call_params(DeliveryProofCallParamsOverrides::default());

    let bad_ps_payload = build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides {
        context: None,
        envelope: Some(DeliveryProofInvocationEnvelope::ProveMint(
            build_prove_mint_input(ProveMintInputOverrides {
                parameter_set: Some(build_parameter_set_product(
                    ParameterSetProductConstructorParamsOverrides {
                        form_descriptor: Some(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
                        view: None,
                    },
                )),
                ..Default::default()
            }),
        )),
    });
    let expected_ps_recovery =
        build_prove_mint_input(ProveMintInputOverrides::default()).into_unconsumed_inputs();
    let expected_ps_err = build_delivery_proof_error(DeliveryProofErrorOverrides {
        context: Some(mint_params.error_context()),
        envelope: Some(DeliveryProofFailureEnvelope::ReceiptForm {
            expected_slot: DeliveryProofInputSlot::ParameterSet,
            violated_relation: Some(DeliveryProofCrossSlotRelation::ParameterSetDigestEquality),
            expected_form: Some(DeliveryProofSlotFormDescriptor::ParameterSet(
                ParameterSetFormDescriptor::C12MpCat5Asset,
            )),
            actual_form: Some(DeliveryProofSlotFormDescriptor::ParameterSet(
                ParameterSetFormDescriptor::BonehBoyenBn254Asset,
            )),
            unconsumed_inputs: build_prove_mint_input(ProveMintInputOverrides::default())
                .into_unconsumed_inputs(),
        }),
    });

    let bad_witness_payload =
        build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides {
            context: None,
            envelope: Some(DeliveryProofInvocationEnvelope::ProveMint(
                build_prove_mint_input(ProveMintInputOverrides {
                    witness: Some(build_reissue_witness_product(
                        ReissueWitnessProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
                            ),
                            view: None,
                        },
                    )),
                    ..Default::default()
                }),
            )),
        });
    let expected_witness_recovery = build_prove_mint_input(ProveMintInputOverrides {
        witness: Some(build_reissue_witness_product(
            ReissueWitnessProductConstructorParamsOverrides {
                form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer),
                view: None,
            },
        )),
        ..Default::default()
    })
    .into_unconsumed_inputs();
    let expected_witness_err = build_delivery_proof_error(DeliveryProofErrorOverrides {
        context: Some(mint_params.error_context()),
        envelope: Some(DeliveryProofFailureEnvelope::ReceiptForm {
            expected_slot: DeliveryProofInputSlot::SingleUseWitness,
            violated_relation: Some(
                DeliveryProofCrossSlotRelation::WitnessCredentialAndOriginAgreement,
            ),
            expected_form: Some(DeliveryProofSlotFormDescriptor::ReissueWitness(
                ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
            )),
            actual_form: Some(DeliveryProofSlotFormDescriptor::ReissueWitness(
                ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
            )),
            unconsumed_inputs: build_prove_mint_input(ProveMintInputOverrides {
                witness: Some(build_reissue_witness_product(
                    ReissueWitnessProductConstructorParamsOverrides {
                        form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer),
                        view: None,
                    },
                )),
                ..Default::default()
            })
            .into_unconsumed_inputs(),
        }),
    });

    let grant_entitlement_params =
        build_delivery_proof_call_params(DeliveryProofCallParamsOverrides {
            identifier: Some(DeliveryProofIdentifier::DualLnp22SchnorrBls12_381),
            plan_params: Some(build_delivery_proof_stage_plan_params(
                DeliveryProofStagePlanParamsOverrides {
                    operation: Some(DeliveryProofOperationKind::ProveTransfer),
                    purpose: Some(DeliveryPurpose::Grant),
                    verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                    credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                    chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                },
            )),
        });
    let resale_env_params = build_build_valid_envelope_params(BuildValidEnvelopeParamsOverrides {
        identifier: Some(DeliveryProofIdentifier::DualLnp22SchnorrBls12_381),
        plan_params: Some(build_delivery_proof_stage_plan_params(
            DeliveryProofStagePlanParamsOverrides {
                operation: Some(DeliveryProofOperationKind::ProveTransfer),
                purpose: Some(DeliveryPurpose::Resale),
                verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            },
        )),
    });
    let resale_env_payload =
        build_build_valid_envelope_payload(BuildValidEnvelopePayloadOverrides::default());
    let grant_payload = build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides {
        context: None,
        envelope: Some(
            ProtocolProductsValidSampleSource
                .build_valid_envelope(resale_env_params, resale_env_payload),
        ),
    });
    let expected_grant_recovery = ProtocolProductsValidSampleSource
        .build_valid_envelope(resale_env_params, resale_env_payload)
        .into_unconsumed_inputs();
    let expected_grant_err = build_delivery_proof_error(DeliveryProofErrorOverrides {
        context: Some(grant_entitlement_params.error_context()),
        envelope: Some(DeliveryProofFailureEnvelope::ReceiptForm {
            expected_slot: DeliveryProofInputSlot::DeliveryStatement,
            violated_relation: None,
            expected_form: None,
            actual_form: None,
            unconsumed_inputs: ProtocolProductsValidSampleSource
                .build_valid_envelope(resale_env_params, resale_env_payload)
                .into_unconsumed_inputs(),
        }),
    });

    // Act
    let ps_err = block_on_future(call_delivery_proof(&deps, mint_params, bad_ps_payload))
        .expect_err("ParameterSetFormMismatch must refuse");
    let witness_err = block_on_future(call_delivery_proof(&deps, mint_params, bad_witness_payload))
        .expect_err("WitnessFormMismatch must refuse");
    let grant_err = block_on_future(call_delivery_proof(
        &deps,
        grant_entitlement_params,
        grant_payload,
    ))
    .expect_err("Entitlement Grant stage must refuse");

    // Assert
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    assert_eq!(ps_err, expected_ps_err);
    assert_eq!(ps_err.into_unconsumed_inputs(), expected_ps_recovery);
    assert_eq!(witness_err, expected_witness_err);
    assert_eq!(
        witness_err.into_unconsumed_inputs(),
        expected_witness_recovery
    );
    assert_eq!(grant_err, expected_grant_err);
    assert_eq!(grant_err.into_unconsumed_inputs(), expected_grant_recovery);
} // call_delivery_proof_maps_pre_dispatch_form_refusals_and_recovers_single_use_inputs
