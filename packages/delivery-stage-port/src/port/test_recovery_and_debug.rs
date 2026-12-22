//! Unit tests proving read-only settlement snapshot inspection, pre-effect single-use recovery with opaque member-source downcasting, total `Ord` on [`DeliveryStagePortParams`], and secret-free `Debug` rendering in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    build_observed_service_settlement,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::credential_forms::{
    BonehBoyenIssuanceSecretMaterialViewOverrides, CredentialForm, CredentialProductFormDescriptor,
    IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    IssuanceSecretView, ReissueWitnessFormDescriptor,
    ReissueWitnessProductConstructorParamsOverrides,
    SingleUseCredentialProductConstructorParamsOverrides,
    build_boneh_boyen_issuance_secret_material_view, build_issuance_secret_product,
    build_reissue_witness_product, build_single_use_credential_product,
};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::envelope_and_pop_forms::{
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_signed_intent_product,
};

use crate::declaration::{DeliveryStageOperationKind, DeliveryStageOutputSlot};
use crate::error::{
    AlreadyClaimedSingleUseOutputErrorParams, DeliveryStageCapabilityIdentifier,
    DeliveryStageError, DeliveryStageRecoveredInputsOverrides, DeliveryStageRecoveryAction,
    EntitlementScopeGrantRefusalErrorParams, PreEffectDeliveryDisposition,
    PreEffectMemberErrorParams, build_delivery_stage_recovered_inputs,
};

use super::interface::{
    ClaimLineageInput, ClaimLineageOutput, DeliveryStageFreshInput,
    DeliveryStageInvocationEnvelope, DeliveryStageOutput, DeliveryStagePortParams,
    DeliveryStageSettlementSnapshot, IDeliveryStagePort,
};
use super::mock::{
    AssetScopeGrantInputOverrides, DeliveryStageAbsentStatusOverrides,
    DeliveryStageObservedRefusalOverrides, DeliveryStagePendingStatusOverrides,
    DeliveryStagePortParamsOverrides, DeliveryStagePortPayloadOverrides,
    DeliveryStageSettledSnapshotOverrides, DeliveryStageSettlementQueryOverrides,
    IssuanceSecretHandoverInputOverrides, IssuanceSecretHandoverOutputOverrides,
    MintDeliveryInputOverrides, build_asset_scope_grant_input, build_delivery_stage_absent_status,
    build_delivery_stage_observed_refusal, build_delivery_stage_pending_status,
    build_delivery_stage_port_params, build_delivery_stage_port_payload,
    build_delivery_stage_settled_snapshot, build_delivery_stage_settlement_query,
    build_issuance_secret_handover_input, build_issuance_secret_handover_output,
    build_mint_delivery_input,
};
use super::test::{
    DispatchProbeStagePort, SampleConcreteDeliveryError, poll_port_ready, poll_query_ready,
};

/// Covers: CD-01, CD-02, CD-04, CD-06, LC-05, LC-11
/// Contract: `IDeliveryStagePort::inspect_settlement` dispatches read-only through `&dyn IDeliveryStagePort` and returns `Settled`, `ObservedRefusal`, `Pending`, and `Absent` snapshots carrying strictly data-only settlement observations.
/// Arrange: `DispatchProbeStagePort` behind `&dyn IDeliveryStagePort`, default `DeliveryStagePortParams`, and four `DeliveryStageSettlementQuery` requests covering `Mint`, `ResaleTransfer`, `AssetScopeGrant`, and `ArchiveEnvelopePickup`.
/// Act: invoke `inspect_settlement` across all four queries and poll each `Send` future to completion.
/// Assert: each query returns its exact expected `DeliveryStageSettlementSnapshot` variant (`Settled`, `ObservedRefusal(DeadlineElapsedUnfulfilled)`, `Pending`, and `Absent`).
#[test]
fn dyn_delivery_stage_port_inspects_all_four_settlement_snapshots() {
    // Arrange
    let port: &dyn IDeliveryStagePort = &DispatchProbeStagePort {
        refuse_mint_with_member_code: None,
        refuse_grant_as_entitlement_scope: false,
        refuse_handover_as_already_claimed: false,
    };
    let params = build_delivery_stage_port_params(DeliveryStagePortParamsOverrides::default());
    let mint_query = build_delivery_stage_settlement_query(DeliveryStageSettlementQueryOverrides {
        operation_kind: Some(DeliveryStageOperationKind::Mint),
        ..DeliveryStageSettlementQueryOverrides::default()
    });
    let resale_query =
        build_delivery_stage_settlement_query(DeliveryStageSettlementQueryOverrides {
            operation_kind: Some(DeliveryStageOperationKind::ResaleTransfer),
            ..DeliveryStageSettlementQueryOverrides::default()
        });
    let grant_query =
        build_delivery_stage_settlement_query(DeliveryStageSettlementQueryOverrides {
            operation_kind: Some(DeliveryStageOperationKind::AssetScopeGrant),
            ..DeliveryStageSettlementQueryOverrides::default()
        });
    let archive_query =
        build_delivery_stage_settlement_query(DeliveryStageSettlementQueryOverrides {
            operation_kind: Some(DeliveryStageOperationKind::ArchiveEnvelopePickup),
            ..DeliveryStageSettlementQueryOverrides::default()
        });

    // Act
    let settled = poll_query_ready(port.inspect_settlement(params, mint_query));
    let refused = poll_query_ready(port.inspect_settlement(params, resale_query));
    let pending = poll_query_ready(port.inspect_settlement(params, grant_query));
    let absent = poll_query_ready(port.inspect_settlement(params, archive_query));

    // Assert
    assert_eq!(
        settled,
        Ok(DeliveryStageSettlementSnapshot::Settled(Box::new(
            build_delivery_stage_settled_snapshot(DeliveryStageSettledSnapshotOverrides::default())
        )))
    );
    assert_eq!(
        refused,
        Ok(DeliveryStageSettlementSnapshot::ObservedRefusal(
            build_delivery_stage_observed_refusal(DeliveryStageObservedRefusalOverrides {
                operation_kind: Some(DeliveryStageOperationKind::ResaleTransfer),
                observation: Some(build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides {
                        fact_kind: Some(ObservedSettlementFactKind::DeadlineElapsedUnfulfilled),
                        ..ObservedServiceSettlementConstructorParamsOverrides::default()
                    },
                )),
            })
        ))
    );
    assert_eq!(
        pending,
        Ok(DeliveryStageSettlementSnapshot::Pending(
            build_delivery_stage_pending_status(DeliveryStagePendingStatusOverrides {
                operation_kind: Some(DeliveryStageOperationKind::AssetScopeGrant),
                ..DeliveryStagePendingStatusOverrides::default()
            })
        ))
    );
    assert_eq!(
        absent,
        Ok(DeliveryStageSettlementSnapshot::Absent(
            build_delivery_stage_absent_status(DeliveryStageAbsentStatusOverrides {
                operation_kind: Some(DeliveryStageOperationKind::ArchiveEnvelopePickup),
                ..DeliveryStageAbsentStatusOverrides::default()
            })
        ))
    );
} // dyn_delivery_stage_port_inspects_all_four_settlement_snapshots

/// Covers: CD-01, CD-02, CD-03, CD-05, CD-06, CD-08, LC-11
/// Contract: Pre-effect refusals across `IDeliveryStagePort` return whole `DeliveryStageError` values preserving opaque concrete member sources and move-only single-use wrappers, while `AlreadyClaimedSingleUseOutput` returns `None` from `into_unconsumed_inputs()`.
/// Arrange: `DispatchProbeStagePort` configured to refuse mint with concrete error code `91`, refuse grant with `CD-08` entitlement-scope refusal, and refuse handover with `CD-06` `AlreadyClaimedSingleUseOutput`.
/// Act: invoke all three payloads through `&dyn IDeliveryStagePort`, inspect whole errors, downcast the opaque member source, and extract unconsumed single-use inputs by move.
/// Assert: mint failure matches its whole expected `DeliveryStageError`, downcasts `SampleConcreteDeliveryError { code: 91 }`, and returns all four mint single-use wrappers intact; grant failure matches its whole expected `CD-08` `DeliveryStageError` and returns all four grant single-use wrappers intact; handover failure equals `AlreadyClaimedSingleUseOutput` with `into_unconsumed_inputs() == None`.
#[test]
fn dyn_delivery_stage_port_pre_effect_refusal_recovers_single_use_inputs_and_opaque_source() {
    // Arrange
    let port: &dyn IDeliveryStagePort = &DispatchProbeStagePort {
        refuse_mint_with_member_code: Some(91),
        refuse_grant_as_entitlement_scope: true,
        refuse_handover_as_already_claimed: true,
    };
    let params = build_delivery_stage_port_params(DeliveryStagePortParamsOverrides::default());
    let mint_payload =
        build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides::default());
    let grant_payload = build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
        envelope: Some(DeliveryStageInvocationEnvelope::Fresh(
            DeliveryStageFreshInput::AssetScopeGrant(Box::new(build_asset_scope_grant_input(
                AssetScopeGrantInputOverrides::default(),
            ))),
        )),
        ..DeliveryStagePortPayloadOverrides::default()
    });
    let handover_payload = build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
        envelope: Some(DeliveryStageInvocationEnvelope::Fresh(
            DeliveryStageFreshInput::ClaimLineage(Box::new(
                ClaimLineageInput::IssuanceSecretHandover(build_issuance_secret_handover_input(
                    IssuanceSecretHandoverInputOverrides::default(),
                )),
            )),
        )),
        ..DeliveryStagePortPayloadOverrides::default()
    });

    // Act
    let mint_err = poll_port_ready(port.invoke(params, mint_payload))
        .expect_err("configured mint refusal must fail");
    let grant_err = poll_port_ready(port.invoke(params, grant_payload))
        .expect_err("configured CD-08 grant refusal must fail");
    let handover_err = poll_port_ready(port.invoke(params, handover_payload))
        .expect_err("configured CD-06 already-claimed refusal must fail");

    // Assert
    let expected_mint_err =
        DeliveryStageError::from_pre_effect_member_source(PreEffectMemberErrorParams {
            disposition: PreEffectDeliveryDisposition::PreEffectFailure,
            operation_kind: DeliveryStageOperationKind::Mint,
            failed_capability: DeliveryStageCapabilityIdentifier::DeliveryProof,
            recovery_action: DeliveryStageRecoveryAction::VerifyRecipientKeysAndStatement,
            source: Box::new(SampleConcreteDeliveryError { code: 91 }),
            unconsumed_inputs: Some(build_delivery_stage_recovered_inputs(
                DeliveryStageRecoveredInputsOverrides {
                    issuance_secret: Some(Some(build_issuance_secret_product(
                        IssuanceSecretProductConstructorParamsOverrides {
                            form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
                            view: None,
                        },
                    ))),
                    holder_credential: Some(None),
                    reissue_witness: Some(Some(build_reissue_witness_product(
                        ReissueWitnessProductConstructorParamsOverrides {
                            form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetMint),
                            view: None,
                        },
                    ))),
                    wrap_coins: Some(Some(build_wrap_coins_product(
                        WrapCoinsProductConstructorParamsOverrides {
                            form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                            view: None,
                        },
                    ))),
                    signed_intent: Some(Some(build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides {
                            form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                            view: None,
                        },
                    ))),
                    claim_voucher: Some(None),
                },
            )),
        });
    assert_eq!(mint_err, expected_mint_err);
    assert_eq!(
        mint_err.downcast_member_source::<SampleConcreteDeliveryError>(),
        Some(&SampleConcreteDeliveryError { code: 91 })
    );
    assert_eq!(
        mint_err.into_unconsumed_inputs(),
        Some(build_delivery_stage_recovered_inputs(
            DeliveryStageRecoveredInputsOverrides {
                issuance_secret: Some(Some(build_issuance_secret_product(
                    IssuanceSecretProductConstructorParamsOverrides {
                        form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
                        view: None,
                    },
                ))),
                holder_credential: Some(None),
                reissue_witness: Some(Some(build_reissue_witness_product(
                    ReissueWitnessProductConstructorParamsOverrides {
                        form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetMint),
                        view: None,
                    },
                ))),
                wrap_coins: Some(Some(build_wrap_coins_product(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                        view: None,
                    },
                ))),
                signed_intent: Some(Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides {
                        form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                        view: None,
                    },
                ))),
                claim_voucher: Some(None),
            },
        ))
    );

    let expected_grant_err = DeliveryStageError::from_entitlement_scope_grant_refusal(
        EntitlementScopeGrantRefusalErrorParams {
            credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
            unconsumed_inputs: Some(build_delivery_stage_recovered_inputs(
                DeliveryStageRecoveredInputsOverrides {
                    issuance_secret: Some(None),
                    holder_credential: Some(Some(build_single_use_credential_product(
                        SingleUseCredentialProductConstructorParamsOverrides {
                            form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat5Asset),
                            view: None,
                        },
                    ))),
                    reissue_witness: Some(Some(build_reissue_witness_product(
                        ReissueWitnessProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
                            ),
                            view: None,
                        },
                    ))),
                    wrap_coins: Some(Some(build_wrap_coins_product(
                        WrapCoinsProductConstructorParamsOverrides {
                            form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                            view: None,
                        },
                    ))),
                    signed_intent: Some(Some(build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides {
                            form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                            view: None,
                        },
                    ))),
                    claim_voucher: Some(None),
                },
            )),
        },
    );
    assert_eq!(grant_err, expected_grant_err);
    assert_eq!(
        grant_err.into_unconsumed_inputs(),
        Some(build_delivery_stage_recovered_inputs(
            DeliveryStageRecoveredInputsOverrides {
                issuance_secret: Some(None),
                holder_credential: Some(Some(build_single_use_credential_product(
                    SingleUseCredentialProductConstructorParamsOverrides {
                        form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat5Asset),
                        view: None,
                    },
                ))),
                reissue_witness: Some(Some(build_reissue_witness_product(
                    ReissueWitnessProductConstructorParamsOverrides {
                        form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,),
                        view: None,
                    },
                ))),
                wrap_coins: Some(Some(build_wrap_coins_product(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                        view: None,
                    },
                ))),
                signed_intent: Some(Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides {
                        form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                        view: None,
                    },
                ))),
                claim_voucher: Some(None),
            },
        ))
    );

    assert_eq!(
        handover_err,
        DeliveryStageError::from_already_claimed_single_use_output(
            AlreadyClaimedSingleUseOutputErrorParams {
                operation_kind: DeliveryStageOperationKind::ClaimLineage,
                output_slot: DeliveryStageOutputSlot::HandedOverIssuanceSecret,
            },
        )
    );
    assert!(!handover_err.has_unconsumed_inputs());
    assert_eq!(handover_err.into_unconsumed_inputs(), None);
} // dyn_delivery_stage_port_pre_effect_refusal_recovers_single_use_inputs_and_opaque_source

/// Covers: CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, CD-08, LC-05, LC-11
/// Contract: `DeliveryStagePortParams` orders canonically in a `BTreeSet`, and secret-bearing port inputs, outputs, and payloads render only form descriptors in `Debug` without leaking raw secret sentinel bytes.
/// Arrange: three `DeliveryStagePortParams` ordered by `expected_verifier_form` and `enforces_delivery_only_ownership_guard`, plus an `IssuanceSecretProduct` populated with sentinel byte `0xCE` wrapped inside `MintDeliveryInput`, `IssuanceSecretHandoverOutput`, and `DeliveryStagePortPayload`.
/// Act: insert the three params into a `BTreeSet` and format the secret-bearing payload and handover output via `Debug`.
/// Assert: `BTreeSet` preserves strict ascending `Ord` order, and `Debug` strings contain the closed form descriptor name while omitting raw secret sentinel bytes (`206, 206, 206`).
#[test]
fn port_params_order_canonically_and_secret_bearing_debug_is_form_descriptor_only() {
    // Arrange
    let p_none = build_delivery_stage_port_params(DeliveryStagePortParamsOverrides {
        expected_verifier_form: Some(None),
        enforces_delivery_only_ownership_guard: Some(false),
        ..DeliveryStagePortParamsOverrides::default()
    });
    let p_unguarded = build_delivery_stage_port_params(DeliveryStagePortParamsOverrides {
        expected_verifier_form: Some(Some(VerifierForm::Lnp22VeCat5RegimeB)),
        enforces_delivery_only_ownership_guard: Some(false),
        ..DeliveryStagePortParamsOverrides::default()
    });
    let p_guarded = build_delivery_stage_port_params(DeliveryStagePortParamsOverrides {
        expected_verifier_form: Some(Some(VerifierForm::Lnp22VeCat5RegimeB)),
        enforces_delivery_only_ownership_guard: Some(true),
        ..DeliveryStagePortParamsOverrides::default()
    });
    let mint_payload = build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
        envelope: Some(DeliveryStageInvocationEnvelope::Fresh(
            DeliveryStageFreshInput::Mint(Box::new(build_mint_delivery_input(
                MintDeliveryInputOverrides {
                    issuance_secret: Some(build_issuance_secret_product(
                        IssuanceSecretProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
                            ),
                            view: Some(IssuanceSecretView::BonehBoyenBls12_381Asset(
                                build_boneh_boyen_issuance_secret_material_view(
                                    BonehBoyenIssuanceSecretMaterialViewOverrides {
                                        master_scalar_alpha: Some(build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(
                                                    SecretFormDescriptor::IssuanceSecret {
                                                        declared_byte_length: 32,
                                                    },
                                                ),
                                                secret_bytes: Some(vec![0xCE_u8; 32]),
                                            },
                                        )),
                                        ..BonehBoyenIssuanceSecretMaterialViewOverrides::default()
                                    },
                                ),
                            )),
                        },
                    )),
                    ..MintDeliveryInputOverrides::default()
                },
            ))),
        )),
        ..DeliveryStagePortPayloadOverrides::default()
    });
    let handover_output =
        DeliveryStageOutput::ClaimLineage(Box::new(ClaimLineageOutput::IssuanceSecretHandover(
            build_issuance_secret_handover_output(IssuanceSecretHandoverOutputOverrides {
                handed_over_issuance_secret: Some(build_issuance_secret_product(
                    IssuanceSecretProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
                        ),
                        view: Some(IssuanceSecretView::BonehBoyenBls12_381Asset(
                            build_boneh_boyen_issuance_secret_material_view(
                                BonehBoyenIssuanceSecretMaterialViewOverrides {
                                    master_scalar_alpha: Some(build_secret_wrapper(
                                        SecretWrapperConstructorParamsOverrides {
                                            form_descriptor: Some(
                                                SecretFormDescriptor::IssuanceSecret {
                                                    declared_byte_length: 32,
                                                },
                                            ),
                                            secret_bytes: Some(vec![0xCE_u8; 32]),
                                        },
                                    )),
                                    ..BonehBoyenIssuanceSecretMaterialViewOverrides::default()
                                },
                            ),
                        )),
                    },
                )),
                ..IssuanceSecretHandoverOutputOverrides::default()
            }),
        )));

    // Act
    let ordered: Vec<DeliveryStagePortParams> = BTreeSet::from([p_guarded, p_none, p_unguarded])
        .into_iter()
        .collect();
    let payload_debug = format!("{mint_payload:?}");
    let output_debug = format!("{handover_output:?}");

    // Assert
    assert_eq!(ordered, vec![p_none, p_unguarded, p_guarded]);
    assert!(payload_debug.contains("BonehBoyenBls12_381Asset"));
    assert!(output_debug.contains("BonehBoyenBls12_381Asset"));
    assert!(!payload_debug.contains("206, 206, 206"));
    assert!(!output_debug.contains("206, 206, 206"));
} // port_params_order_canonically_and_secret_bearing_debug_is_form_descriptor_only
