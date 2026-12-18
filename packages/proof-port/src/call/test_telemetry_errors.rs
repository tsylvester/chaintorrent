//! Unit tests verifying secret-free `"proof_port.call"` `WARN` outcome telemetry across opaque member-error propagation and fail-closed post-dispatch output-form refusals in [`super::call_delivery_proof`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::credential_forms::{
    C12MpMintWitnessMaterialViewOverrides, MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
    ReissueWitnessFormDescriptor, ReissueWitnessProductConstructorParamsOverrides,
    ReissueWitnessView, build_c12_mp_mint_witness_material_view, build_reissue_witness_product,
};
use protocol_products::delivery_statements::{
    DeliveryStatementCommonContextOverrides, DeliveryStatementConstructorParamsOverrides,
    DeliveryStatementFormDescriptor, DeliveryStatementView, UnchainedLnp22StatementViewOverrides,
    build_delivery_statement_common_context, build_delivery_statement_product,
    build_unchained_lnp22_statement_view,
};
use protocol_products::deployment_identity::{
    ParameterSetDigestConstructorParamsOverrides, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, build_parameter_set_digest, build_principal_id,
};

use crate::declaration::{
    DeliveryProofIdentifier, DeliveryProofMemberDeclarationOverrides,
    build_delivery_proof_member_declaration,
};
use crate::error::{
    DeliveryProofDisposition, DeliveryProofErrorContextOverrides, DeliveryProofErrorOverrides,
    DeliveryProofFailureEnvelope, build_delivery_proof_error, build_delivery_proof_error_context,
};
use crate::port::{
    DeliveryProofInvocationEnvelope, IDeliveryProofPort, ProveMintInputOverrides, ProveMintParams,
    ProveMintPayload, ProveMintPortFuture, ProveTransferParams, ProveTransferPayload,
    ProveTransferPortFuture, VerifyDeliveryParams, VerifyDeliveryPayload, VerifyDeliveryPortFuture,
    build_prove_mint_input,
};

use super::test_telemetry::capture_err_call;
use super::{
    DeliveryProofCallCaseOverrides, DeliveryProofCallDepsOverrides,
    DeliveryProofCallPayloadOverrides, DeliveryProofReferenceFaultMode,
    DeliveryProofReferencePortConstructorParamsOverrides, DeliveryProofRegisteredMemberOverrides,
    build_delivery_proof_call_case, build_delivery_proof_call_deps,
    build_delivery_proof_call_payload, build_delivery_proof_reference_port,
    build_delivery_proof_registered_member, call_delivery_proof,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct CanaryMemberError {
    secret_marker: &'static str,
}

impl Display for CanaryMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "member failure carrying {}", self.secret_marker)
    }
}

impl Error for CanaryMemberError {}

struct CanaryMemberErrorPort {
    disposition: DeliveryProofDisposition,
    secret_marker: &'static str,
}

impl IDeliveryProofPort for CanaryMemberErrorPort {
    fn prove_mint<'a>(
        &'a self,
        params: ProveMintParams,
        payload: ProveMintPayload,
    ) -> ProveMintPortFuture<'a> {
        let disposition = self.disposition;
        let secret_marker = self.secret_marker;
        Box::pin(async move {
            let source = Box::new(CanaryMemberError { secret_marker });
            let context = build_delivery_proof_error_context(DeliveryProofErrorContextOverrides {
                member_identifier: Some(Some(DeliveryProofIdentifier::Lnp22VeCat5)),
                operation: Some(Some(params.plan_params.operation)),
                purpose: Some(Some(params.plan_params.purpose)),
                verifier_form: Some(Some(params.plan_params.verifier_form)),
            });
            let envelope = match disposition {
                DeliveryProofDisposition::ValueRefusal => {
                    DeliveryProofFailureEnvelope::ValueRefusalWithMember {
                        source,
                        unconsumed_inputs: payload.into_unconsumed_inputs(),
                    }
                }
                DeliveryProofDisposition::PreEffectFailure => {
                    DeliveryProofFailureEnvelope::PreEffectWithMember {
                        source,
                        unconsumed_inputs: payload.into_unconsumed_inputs(),
                    }
                }
                DeliveryProofDisposition::SettledPostEffectFailure => {
                    DeliveryProofFailureEnvelope::SettledPostEffectWithMember { source }
                }
                DeliveryProofDisposition::AmbiguousInFlightFailure => {
                    DeliveryProofFailureEnvelope::AmbiguousInFlightWithMember { source }
                }
            };
            Err(build_delivery_proof_error(DeliveryProofErrorOverrides {
                context: Some(context),
                envelope: Some(envelope),
            }))
        })
    }

    fn prove_transfer<'a>(
        &'a self,
        params: ProveTransferParams,
        payload: ProveTransferPayload,
    ) -> ProveTransferPortFuture<'a> {
        let secret_marker = self.secret_marker;
        Box::pin(async move {
            Err(build_delivery_proof_error(DeliveryProofErrorOverrides {
                context: Some(build_delivery_proof_error_context(
                    DeliveryProofErrorContextOverrides {
                        member_identifier: Some(Some(DeliveryProofIdentifier::Lnp22VeCat5)),
                        operation: Some(Some(params.plan_params.operation)),
                        purpose: Some(Some(params.plan_params.purpose)),
                        verifier_form: Some(Some(params.plan_params.verifier_form)),
                    },
                )),
                envelope: Some(DeliveryProofFailureEnvelope::PreEffectWithMember {
                    source: Box::new(CanaryMemberError { secret_marker }),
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
        let secret_marker = self.secret_marker;
        Box::pin(async move {
            Err(build_delivery_proof_error(DeliveryProofErrorOverrides {
                context: Some(build_delivery_proof_error_context(
                    DeliveryProofErrorContextOverrides {
                        member_identifier: Some(Some(DeliveryProofIdentifier::Lnp22VeCat5)),
                        operation: Some(Some(params.plan_params.operation)),
                        purpose: Some(Some(params.plan_params.purpose)),
                        verifier_form: Some(Some(params.plan_params.verifier_form)),
                    },
                )),
                envelope: Some(DeliveryProofFailureEnvelope::ValueRefusalWithMember {
                    source: Box::new(CanaryMemberError { secret_marker }),
                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                }),
            }))
        })
    }
}

/// Covers: CD-01, CD-02, CR-09, BRANCH-CALL-MEMBER-ERROR-PROPAGATED, BRANCH-CALL-EMITTED-OUTPUT-FORM-MISMATCH
/// Contract: call_delivery_proof emits secret-free WARN events inside "proof_port.call" when propagating opaque member errors (recording disposition and cause_kind "member_source" without dumping opaque member error text) and when refusing non-conforming post-dispatch member outputs.
/// Arrange: CanaryMemberErrorPort instances for PreEffectFailure and AmbiguousInFlightFailure carrying "OPAQUE_MEMBER_SECRET_CANARY_9999", plus a MismatchedEmittedProofForm reference port registry, with canary-bearing ProveMint payloads.
/// Act: invoke call_delivery_proof under capture_err_call across both member-error dispositions and the post-dispatch output-form mismatch.
/// Assert: member-error events record exact disposition, cause_kind "member_source", refusal_kind None, zero opaque error text, and zero witness canary bytes while preserving typed downcast_member_source; post-dispatch mismatch event records receipt_form_refusal on delivery_proof with expected and actual form descriptors and has_unconsumed_inputs == false.
#[test]
fn call_delivery_proof_emits_secret_free_warn_telemetry_on_member_errors_and_post_dispatch_refusals()
 {
    // Arrange
    let witness_canary = "MEMBER_WITNESS_CANARY_2468";
    let opaque_canary = "OPAQUE_MEMBER_SECRET_CANARY_9999";
    let pre_effect_deps = build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides {
        members: Some(BTreeMap::from([(
            DeliveryProofIdentifier::Lnp22VeCat5,
            build_delivery_proof_registered_member(
                Box::new(CanaryMemberErrorPort {
                    disposition: DeliveryProofDisposition::PreEffectFailure,
                    secret_marker: opaque_canary,
                }),
                DeliveryProofRegisteredMemberOverrides::default(),
            ),
        )])),
    });
    let in_flight_deps = build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides {
        members: Some(BTreeMap::from([(
            DeliveryProofIdentifier::Lnp22VeCat5,
            build_delivery_proof_registered_member(
                Box::new(CanaryMemberErrorPort {
                    disposition: DeliveryProofDisposition::AmbiguousInFlightFailure,
                    secret_marker: opaque_canary,
                }),
                DeliveryProofRegisteredMemberOverrides::default(),
            ),
        )])),
    });

    let decl =
        build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides::default());
    let mut bad_post_members = BTreeMap::new();
    bad_post_members.insert(
        DeliveryProofIdentifier::Lnp22VeCat5,
        build_delivery_proof_registered_member(
            Box::new(build_delivery_proof_reference_port(
                DeliveryProofReferencePortConstructorParamsOverrides {
                    declaration: Some(decl.clone()),
                    fault_mode: Some(DeliveryProofReferenceFaultMode::MismatchedEmittedProofForm),
                },
            )),
            DeliveryProofRegisteredMemberOverrides {
                declaration: Some(decl),
            },
        ),
    );
    let bad_post_deps = build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides {
        members: Some(bad_post_members),
    });

    let canary_secret_bytes: Vec<u8> = witness_canary
        .bytes()
        .cycle()
        .take(MIN_C12_MP_CREDENTIAL_E_REST_BYTES)
        .collect();
    let aligned_statement =
        build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
            view: Some(DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(
                build_unchained_lnp22_statement_view(UnchainedLnp22StatementViewOverrides {
                    common: Some(build_delivery_statement_common_context(
                        DeliveryStatementCommonContextOverrides {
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
                }),
            )),
        });

    let pre_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides {
        params: None,
        payload: Some(build_delivery_proof_call_payload(
            DeliveryProofCallPayloadOverrides {
                context: None,
                envelope: Some(DeliveryProofInvocationEnvelope::ProveMint(
                    build_prove_mint_input(ProveMintInputOverrides {
                        statement: Some(aligned_statement.clone()),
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
                                                    secret_bytes: Some(canary_secret_bytes.clone()),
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
    let expected_pre_recovery = build_prove_mint_input(ProveMintInputOverrides {
        statement: Some(aligned_statement.clone()),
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
                                    secret_bytes: Some(canary_secret_bytes.clone()),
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
    let in_flight_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides {
        params: None,
        payload: Some(build_delivery_proof_call_payload(
            DeliveryProofCallPayloadOverrides {
                context: None,
                envelope: Some(DeliveryProofInvocationEnvelope::ProveMint(
                    build_prove_mint_input(ProveMintInputOverrides {
                        statement: Some(aligned_statement.clone()),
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
                                                    secret_bytes: Some(canary_secret_bytes.clone()),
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
    let post_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides {
        params: None,
        payload: Some(build_delivery_proof_call_payload(
            DeliveryProofCallPayloadOverrides {
                context: None,
                envelope: Some(DeliveryProofInvocationEnvelope::ProveMint(
                    build_prove_mint_input(ProveMintInputOverrides {
                        statement: Some(aligned_statement),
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
                                                    secret_bytes: Some(canary_secret_bytes),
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
    let pre_captured = capture_err_call(|| {
        call_delivery_proof(&pre_effect_deps, pre_case.params, pre_case.payload)
    });
    let in_flight_captured = capture_err_call(|| {
        call_delivery_proof(
            &in_flight_deps,
            in_flight_case.params,
            in_flight_case.payload,
        )
    });
    let post_captured = capture_err_call(|| {
        call_delivery_proof(&bad_post_deps, post_case.params, post_case.payload)
    });

    // Assert
    assert_eq!(
        pre_captured
            .outcome
            .downcast_member_source::<CanaryMemberError>(),
        Some(&CanaryMemberError {
            secret_marker: opaque_canary,
        })
    );
    assert_eq!(
        pre_captured.outcome.into_unconsumed_inputs(),
        expected_pre_recovery
    );
    assert_eq!(
        pre_captured.event.fields.str_field("disposition"),
        Some("pre_effect_failure")
    );
    assert_eq!(
        pre_captured.event.fields.str_field("cause_kind"),
        Some("member_source")
    );
    assert_eq!(pre_captured.event.fields.str_field("refusal_kind"), None);
    assert_eq!(
        pre_captured
            .event
            .fields
            .bool_field("has_unconsumed_inputs"),
        Some(true)
    );

    assert_eq!(
        in_flight_captured
            .outcome
            .downcast_member_source::<CanaryMemberError>(),
        Some(&CanaryMemberError {
            secret_marker: opaque_canary,
        })
    );
    assert!(
        in_flight_captured
            .outcome
            .into_unconsumed_inputs()
            .is_empty()
    );
    assert_eq!(
        in_flight_captured.event.fields.str_field("disposition"),
        Some("ambiguous_in_flight_failure")
    );
    assert_eq!(
        in_flight_captured.event.fields.str_field("cause_kind"),
        Some("member_source")
    );
    assert_eq!(
        in_flight_captured
            .event
            .fields
            .bool_field("has_unconsumed_inputs"),
        Some(false)
    );

    assert!(post_captured.outcome.into_unconsumed_inputs().is_empty());
    assert_eq!(
        post_captured.event.fields.str_field("disposition"),
        Some("value_refusal")
    );
    assert_eq!(
        post_captured.event.fields.str_field("cause_kind"),
        Some("refusal_detail")
    );
    assert_eq!(
        post_captured.event.fields.str_field("refusal_kind"),
        Some("receipt_form_refusal")
    );
    assert_eq!(
        post_captured.event.fields.str_field("expected_slot"),
        Some("delivery_proof")
    );
    assert_eq!(
        post_captured.event.fields.str_field("violated_relation"),
        Some("statement_and_proof_binding")
    );
    assert_eq!(
        post_captured.event.fields.str_field("expected_form"),
        Some("delivery_proof:delivery_proof_lnp22_ve_cat5_regime_b")
    );
    assert_eq!(
        post_captured.event.fields.str_field("actual_form"),
        Some("delivery_proof:delivery_proof_lnp22_ve_cat3_regime_b")
    );
    assert_eq!(
        post_captured
            .event
            .fields
            .bool_field("has_unconsumed_inputs"),
        Some(false)
    );

    for fields in [
        &pre_captured.span.fields,
        &pre_captured.event.fields,
        &in_flight_captured.span.fields,
        &in_flight_captured.event.fields,
        &post_captured.span.fields,
        &post_captured.event.fields,
    ] {
        assert!(!fields.contains_substring(witness_canary));
        assert!(!fields.contains_substring(opaque_canary));
    }
} // call_delivery_proof_emits_secret_free_warn_telemetry_on_member_errors_and_post_dispatch_refusals
