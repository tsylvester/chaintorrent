//! `tracing` telemetry unit tests for `ProveTransfer` / `Verify` `Ok` completions and pre-dispatch refusals in [`super::call_delivery_proof`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    C12MpMintWitnessMaterialViewOverrides, CredentialForm, MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
    ParameterSetFormDescriptor, ParameterSetProductConstructorParamsOverrides,
    ReissueWitnessFormDescriptor, ReissueWitnessProductConstructorParamsOverrides,
    ReissueWitnessView, build_c12_mp_mint_witness_material_view, build_parameter_set_product,
    build_reissue_witness_product,
};
use protocol_products::delivery_statements::{
    AlternativeDConjunctiveTransferStatementViewOverrides, DeliveryPurpose,
    DeliveryStatementCommonContextOverrides, DeliveryStatementConstructorParamsOverrides,
    DeliveryStatementFormDescriptor, DeliveryStatementView, VerifierForm,
    build_alternative_d_conjunctive_transfer_statement_view,
    build_delivery_statement_common_context, build_delivery_statement_product,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdConstructorParamsOverrides, ParameterSetDigestConstructorParamsOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_compatibility_suite_id,
    build_parameter_set_digest, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    AlternativeDSecretKeyViewOverrides, EnvelopeSecretKeyFormDescriptor,
    EnvelopeSecretKeyProductConstructorParamsOverrides, EnvelopeSecretKeyView,
    MIN_MLWE_SECRET_KEY_BYTES, WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides,
    build_alternative_d_secret_key_view, build_envelope_secret_key_product,
    build_wrap_coins_product,
};

use crate::declaration::{
    DeliveryProofIdentifier, DeliveryProofOperationKind, DeliveryProofStagePlanParamsOverrides,
    build_delivery_proof_stage_plan_params,
};
use crate::port::{
    DeliveryProofInvocationEnvelope, DeliveryProofOperationOutput, ProveMintInputOverrides,
    ProveTransferInputOverrides, build_prove_mint_input, build_prove_transfer_input,
};

use super::test_telemetry::{capture_err_call, capture_ok_call};
use super::{
    DeliveryProofCallCaseOverrides, DeliveryProofCallDepsOverrides,
    DeliveryProofCallParamsOverrides, DeliveryProofCallPayloadOverrides,
    build_delivery_proof_call_case, build_delivery_proof_call_deps,
    build_delivery_proof_call_params, build_delivery_proof_call_payload, call_delivery_proof,
};

/// Covers: CD-01, CD-02, CR-09, BRANCH-CALL-PROVE-TRANSFER-SUCCESS, BRANCH-CALL-VERIFY-SUCCESS
/// Contract: call_delivery_proof emits secret-free INFO completion events inside "proof_port.call" carrying duration_micros and emitted output form descriptors across ProveTransfer (including used_author_envelope_secret_key_form) and Verify (including statement_version and identity_scope).
/// Arrange: canonical deps, DualLnp22SchnorrBls12_381 ProveTransfer Resale carrying a secret canary in author_envelope_secret_key, and Lnp22VeCat3 Verify Resale.
/// Act: invoke call_delivery_proof under capture_ok_call for both ProveTransfer and Verify.
/// Assert: both emit one child INFO event inside "proof_port.call" recording canonical emitted form descriptors, zero Debug fields, and zero secret canary bytes.
#[test]
fn call_delivery_proof_emits_secret_free_info_telemetry_on_prove_transfer_and_verify_ok() {
    // Arrange
    let transfer_canary = "AUTHOR_ENVELOPE_SK_CANARY_8484";
    let canonical_deps = build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides::default());
    let transfer_statement =
        build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
            ),
            view: Some(
                DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(
                    build_alternative_d_conjunctive_transfer_statement_view(
                        AlternativeDConjunctiveTransferStatementViewOverrides {
                            common: Some(build_delivery_statement_common_context(
                                DeliveryStatementCommonContextOverrides {
                                    purpose: Some(DeliveryPurpose::Resale),
                                    suite_id: Some(build_compatibility_suite_id(
                                        CompatibilitySuiteIdConstructorParamsOverrides::default(),
                                    )),
                                    entitlement_contract: Some(build_principal_id(
                                        PrincipalIdConstructorParamsOverrides {
                                            form_descriptor: Some(
                                                PrincipalIdFormDescriptor::ProtocolBytes64,
                                            ),
                                            view: None,
                                        },
                                    )),
                                    parameter_set_digest: Some(build_parameter_set_digest(
                                        ParameterSetDigestConstructorParamsOverrides::default(),
                                    )),
                                    ..Default::default()
                                },
                            )),
                            ..Default::default()
                        },
                    ),
                ),
            ),
        });
    let transfer_input = build_prove_transfer_input(ProveTransferInputOverrides {
        parameter_set: Some(build_parameter_set_product(
            ParameterSetProductConstructorParamsOverrides {
                form_descriptor: Some(ParameterSetFormDescriptor::AlternativeDDualEntitlement),
                view: None,
            },
        )),
        statement: Some(transfer_statement),
        witness: Some(build_reissue_witness_product(
            ReissueWitnessProductConstructorParamsOverrides {
                form_descriptor: Some(
                    ReissueWitnessFormDescriptor::AlternativeDDualEntitlementTransfer,
                ),
                view: None,
            },
        )),
        witness_single_use_descriptor: Some(None),
        wrap_coins: Some(build_wrap_coins_product(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::AlternativeDDualEntitlement),
                view: None,
            },
        )),
        wrap_coins_single_use_descriptor: Some(None),
        author_envelope_secret_key: Some(Some(build_envelope_secret_key_product(
            EnvelopeSecretKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient),
                view: Some(EnvelopeSecretKeyView::AlternativeDDualRecipient(
                    build_alternative_d_secret_key_view(AlternativeDSecretKeyViewOverrides {
                        short_secret_s_b: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(
                                    SecretFormDescriptor::RecipientEnvelopeSecret {
                                        declared_byte_length: MIN_MLWE_SECRET_KEY_BYTES,
                                    },
                                ),
                                secret_bytes: Some(
                                    transfer_canary
                                        .bytes()
                                        .cycle()
                                        .take(MIN_MLWE_SECRET_KEY_BYTES)
                                        .collect(),
                                ),
                            },
                        )),
                        ..Default::default()
                    }),
                )),
            },
        ))),
        author_secret_descriptor: Some(None),
        ..Default::default()
    });
    let transfer_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides {
        params: Some(build_delivery_proof_call_params(
            DeliveryProofCallParamsOverrides {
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
            },
        )),
        payload: Some(build_delivery_proof_call_payload(
            DeliveryProofCallPayloadOverrides {
                context: None,
                envelope: Some(DeliveryProofInvocationEnvelope::ProveTransfer(
                    transfer_input,
                )),
            },
        )),
    });

    let verify_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides {
        params: Some(build_delivery_proof_call_params(
            DeliveryProofCallParamsOverrides {
                identifier: Some(DeliveryProofIdentifier::Lnp22VeCat3),
                plan_params: Some(build_delivery_proof_stage_plan_params(
                    DeliveryProofStagePlanParamsOverrides {
                        operation: Some(DeliveryProofOperationKind::Verify),
                        purpose: Some(DeliveryPurpose::Resale),
                        verifier_form: Some(VerifierForm::Lnp22VeCat3RegimeB),
                        credential_form: Some(CredentialForm::C12MpCat3Asset),
                        chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                    },
                )),
            },
        )),
        payload: None,
    });

    // Act
    let transfer_captured = capture_ok_call(|| {
        call_delivery_proof(&canonical_deps, transfer_case.params, transfer_case.payload)
    });
    let verify_captured = capture_ok_call(|| {
        call_delivery_proof(&canonical_deps, verify_case.params, verify_case.payload)
    });

    // Assert
    assert!(matches!(
        transfer_captured.outcome,
        DeliveryProofOperationOutput::TransferProof(_)
    ));
    assert!(
        !transfer_captured
            .span
            .fields
            .contains_substring(transfer_canary)
    );
    assert!(
        !transfer_captured
            .event
            .fields
            .contains_substring(transfer_canary)
    );
    assert_eq!(
        transfer_captured.event.fields.str_field("output_kind"),
        Some("transfer_proof")
    );
    assert_eq!(
        transfer_captured
            .event
            .fields
            .str_field("used_author_envelope_secret_key_form"),
        Some("envelope_secret_key_alternative_d_dual_recipient")
    );

    assert!(matches!(
        verify_captured.outcome,
        DeliveryProofOperationOutput::VerifiedDelivery(_)
    ));
    assert_eq!(
        verify_captured.event.fields.str_field("output_kind"),
        Some("verified_delivery")
    );
    assert_eq!(
        verify_captured.event.fields.str_field("statement_form"),
        Some("delivery_statement_unchained_lnp22_cat3_regime_b_asset")
    );
    assert_eq!(
        verify_captured.event.fields.str_field("proof_form"),
        Some("delivery_proof_lnp22_ve_cat3_regime_b")
    );
    assert_eq!(
        verify_captured.event.fields.str_field("statement_version"),
        Some("unchained_lnp22")
    );
    assert_eq!(
        verify_captured.event.fields.str_field("identity_scope"),
        Some("asset_scope")
    );
} // call_delivery_proof_emits_secret_free_info_telemetry_on_prove_transfer_and_verify_ok

/// Covers: CD-01, CD-02, CR-09, BRANCH-CALL-UNSELECTED-MEMBER, BRANCH-CALL-ENVELOPE-OPERATION-MISMATCH, BRANCH-CALL-PRE-DISPATCH-FORM-REFUSAL
/// Contract: call_delivery_proof emits secret-free WARN refusal events inside "proof_port.call" carrying duration_micros, disposition, refusal_detail identifiers/form descriptors, and unconsumed single-use descriptors across unselected-member, envelope-operation mismatch, and pre-dispatch form-acceptance refusals.
/// Arrange: an empty registry and a canonical registry alongside canary-bearing ProveMint payloads triggering UnselectedIdentifier, Verify-vs-ProveMint operation mismatch, and ParameterSetFormMismatch.
/// Act: capture each refusal call via capture_err_call and inspect recovered single-use wrappers and telemetry fields.
/// Assert: every call emits one child WARN event inside "proof_port.call" with exact disposition, refusal_kind, slot/relation/expected_form/actual_form identifiers, unconsumed single-use form descriptors, zero Debug fields, zero secret canary substrings, and intact move-only single-use input recovery.
#[test]
fn call_delivery_proof_emits_secret_free_warn_telemetry_on_pre_dispatch_refusals() {
    // Arrange
    let canary = "PRE_DISPATCH_WITNESS_CANARY_1357";
    let canary_bytes: Vec<u8> = canary
        .bytes()
        .cycle()
        .take(MIN_C12_MP_CREDENTIAL_E_REST_BYTES)
        .collect();
    let empty_deps = build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides {
        members: Some(BTreeMap::new()),
    });
    let canonical_deps = build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides::default());

    let unselected_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides {
        params: None,
        payload: Some(build_delivery_proof_call_payload(
            DeliveryProofCallPayloadOverrides {
                context: None,
                envelope: Some(DeliveryProofInvocationEnvelope::ProveMint(
                    build_prove_mint_input(ProveMintInputOverrides {
                        witness: Some(build_reissue_witness_product(
                            ReissueWitnessProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                                ),
                                view: Some(ReissueWitnessView::C12MpCat5AssetMint(
                                    build_c12_mp_mint_witness_material_view(
                                        C12MpMintWitnessMaterialViewOverrides {
                                            parameter_set_digest: None,
                                            credential_e_rest: Some(build_secret_wrapper(
                                                SecretWrapperConstructorParamsOverrides {
                                                    form_descriptor: Some(
                                                        SecretFormDescriptor::ProtocolWitness {
                                                            declared_byte_length:
                                                                MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                                                        },
                                                    ),
                                                    secret_bytes: Some(canary_bytes.clone()),
                                                },
                                            )),
                                        },
                                    ),
                                )),
                            },
                        )),
                        witness_single_use_descriptor: Some(None),
                        wrap_coins_single_use_descriptor: Some(None),
                        ..Default::default()
                    }),
                )),
            },
        )),
    });
    let expected_unselected_recovery = build_prove_mint_input(ProveMintInputOverrides {
        witness: Some(build_reissue_witness_product(
            ReissueWitnessProductConstructorParamsOverrides {
                form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetMint),
                view: Some(ReissueWitnessView::C12MpCat5AssetMint(
                    build_c12_mp_mint_witness_material_view(
                        C12MpMintWitnessMaterialViewOverrides {
                            parameter_set_digest: None,
                            credential_e_rest: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                                        declared_byte_length: MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                                    }),
                                    secret_bytes: Some(canary_bytes.clone()),
                                },
                            )),
                        },
                    ),
                )),
            },
        )),
        witness_single_use_descriptor: Some(None),
        wrap_coins_single_use_descriptor: Some(None),
        ..Default::default()
    })
    .into_unconsumed_inputs();

    let mismatch_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides {
        params: None,
        payload: Some(build_delivery_proof_call_payload(
            DeliveryProofCallPayloadOverrides {
                context: None,
                envelope: Some(DeliveryProofInvocationEnvelope::ProveMint(
                    build_prove_mint_input(ProveMintInputOverrides {
                        witness: Some(build_reissue_witness_product(
                            ReissueWitnessProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                                ),
                                view: Some(ReissueWitnessView::C12MpCat5AssetMint(
                                    build_c12_mp_mint_witness_material_view(
                                        C12MpMintWitnessMaterialViewOverrides {
                                            parameter_set_digest: None,
                                            credential_e_rest: Some(build_secret_wrapper(
                                                SecretWrapperConstructorParamsOverrides {
                                                    form_descriptor: Some(
                                                        SecretFormDescriptor::ProtocolWitness {
                                                            declared_byte_length:
                                                                MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                                                        },
                                                    ),
                                                    secret_bytes: Some(canary_bytes.clone()),
                                                },
                                            )),
                                        },
                                    ),
                                )),
                            },
                        )),
                        witness_single_use_descriptor: Some(None),
                        wrap_coins_single_use_descriptor: Some(None),
                        ..Default::default()
                    }),
                )),
            },
        )),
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

    let bad_form_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides {
        params: None,
        payload: Some(build_delivery_proof_call_payload(
            DeliveryProofCallPayloadOverrides {
                context: None,
                envelope: Some(DeliveryProofInvocationEnvelope::ProveMint(
                    build_prove_mint_input(ProveMintInputOverrides {
                        parameter_set: Some(build_parameter_set_product(
                            ParameterSetProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    ParameterSetFormDescriptor::BonehBoyenBn254Asset,
                                ),
                                view: None,
                            },
                        )),
                        witness: Some(build_reissue_witness_product(
                            ReissueWitnessProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                                ),
                                view: Some(ReissueWitnessView::C12MpCat5AssetMint(
                                    build_c12_mp_mint_witness_material_view(
                                        C12MpMintWitnessMaterialViewOverrides {
                                            parameter_set_digest: None,
                                            credential_e_rest: Some(build_secret_wrapper(
                                                SecretWrapperConstructorParamsOverrides {
                                                    form_descriptor: Some(
                                                        SecretFormDescriptor::ProtocolWitness {
                                                            declared_byte_length:
                                                                MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                                                        },
                                                    ),
                                                    secret_bytes: Some(canary_bytes),
                                                },
                                            )),
                                        },
                                    ),
                                )),
                            },
                        )),
                        witness_single_use_descriptor: Some(None),
                        wrap_coins_single_use_descriptor: Some(None),
                        ..Default::default()
                    }),
                )),
            },
        )),
    });

    // Act
    let unselected = capture_err_call(|| {
        call_delivery_proof(&empty_deps, unselected_case.params, unselected_case.payload)
    });
    let mismatch = capture_err_call(|| {
        call_delivery_proof(&canonical_deps, verify_params, mismatch_case.payload)
    });
    let form_refusal = capture_err_call(|| {
        call_delivery_proof(&canonical_deps, bad_form_case.params, bad_form_case.payload)
    });

    // Assert
    assert_eq!(
        unselected.outcome.into_unconsumed_inputs(),
        expected_unselected_recovery
    );
    assert_eq!(
        unselected.event.fields.str_field("disposition"),
        Some("value_refusal")
    );
    assert_eq!(
        unselected.event.fields.str_field("cause_kind"),
        Some("refusal_detail")
    );
    assert_eq!(
        unselected.event.fields.str_field("refusal_kind"),
        Some("unselected_identifier")
    );
    assert_eq!(
        unselected.event.fields.str_field("refused_identifier"),
        Some("lnp22_ve_cat5")
    );
    assert_eq!(
        unselected.event.fields.bool_field("has_unconsumed_inputs"),
        Some(true)
    );
    assert_eq!(
        unselected.event.fields.str_field("unconsumed_witness_form"),
        Some("reissue_witness_c12_mp_cat5_asset_mint")
    );
    assert_eq!(
        unselected
            .event
            .fields
            .str_field("unconsumed_wrap_coins_form"),
        Some("wrap_coins_c12_mp_cat5_asset_mlwe")
    );

    assert_eq!(mismatch.span.fields.str_field("operation"), Some("verify"));
    assert_eq!(
        mismatch.span.fields.str_field("envelope_operation"),
        Some("prove_mint")
    );
    assert_eq!(
        mismatch.event.fields.str_field("refusal_kind"),
        Some("receipt_form_refusal")
    );
    assert_eq!(
        mismatch.event.fields.str_field("expected_slot"),
        Some("delivery_proof")
    );
    assert_eq!(mismatch.event.fields.str_field("expected_form"), None);
    assert!(mismatch.outcome.has_unconsumed_inputs());

    assert_eq!(
        form_refusal.event.fields.str_field("refusal_kind"),
        Some("receipt_form_refusal")
    );
    assert_eq!(
        form_refusal.event.fields.str_field("expected_slot"),
        Some("parameter_set")
    );
    assert_eq!(
        form_refusal.event.fields.str_field("violated_relation"),
        Some("parameter_set_digest_equality")
    );
    assert_eq!(
        form_refusal.event.fields.str_field("expected_form"),
        Some("parameter_set:parameter_set_c12_mp_cat5_asset")
    );
    assert_eq!(
        form_refusal.event.fields.str_field("actual_form"),
        Some("parameter_set:parameter_set_boneh_boyen_bn254_asset")
    );
    assert!(form_refusal.outcome.has_unconsumed_inputs());

    for captured in [&unselected.span, &mismatch.span, &form_refusal.span] {
        assert!(!captured.fields.contains_substring(canary));
    }
    for captured in [&unselected.event, &mismatch.event, &form_refusal.event] {
        assert!(!captured.fields.contains_substring(canary));
    }
} // call_delivery_proof_emits_secret_free_warn_telemetry_on_pre_dispatch_refusals
