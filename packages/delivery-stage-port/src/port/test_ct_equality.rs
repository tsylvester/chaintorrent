//! Unit tests proving `test-support` constant-time `PartialEq`/`Eq` mismatch detection across all fourteen move-only input, envelope, payload, and output types in [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::credential_forms::{
    BonehBoyenIssuanceSecretMaterialViewOverrides, IssuanceSecretFormDescriptor,
    IssuanceSecretProductConstructorParamsOverrides, IssuanceSecretView,
    ParameterSetFormDescriptor, ParameterSetProductConstructorParamsOverrides,
    build_boneh_boyen_issuance_secret_material_view, build_issuance_secret_product,
    build_parameter_set_product,
};

use super::interface::{
    ClaimLineageInput, ClaimLineageOutput, DeliveryStageFreshInput,
    DeliveryStageInvocationEnvelope, DeliveryStageOutput,
};
use super::mock::{
    ArchiveEnvelopePickupOutputOverrides, AssetScopeGrantInputOverrides,
    DeliveryStagePortPayloadOverrides, DeliveryStageResumeByKeyRequestOverrides,
    IssuanceSecretHandoverInputOverrides, IssuanceSecretHandoverOutputOverrides,
    MintDeliveryInputOverrides, MintDeliveryOutputOverrides, ParameterSetRetirementInputOverrides,
    ParameterSetRetirementOutputOverrides, ResaleTransferInputOverrides,
    SidecarAdditionInputOverrides, VoluntaryReplacementInputOverrides,
    build_archive_envelope_pickup_output, build_asset_scope_grant_input,
    build_delivery_stage_port_payload, build_delivery_stage_resume_by_key_request,
    build_issuance_secret_handover_input, build_issuance_secret_handover_output,
    build_mint_delivery_input, build_mint_delivery_output, build_parameter_set_retirement_input,
    build_parameter_set_retirement_output, build_resale_transfer_input,
    build_sidecar_addition_input, build_voluntary_replacement_input,
};

/// Covers: CD-01, CD-02, CD-03, CD-05, CD-06, CD-08, LC-05, LC-11
/// Contract: `test-support` constant-time `PartialEq`/`Eq` across all fourteen move-only input, envelope, payload, and output types evaluates true for identical values and false on any secret-byte, field, or variant difference.
/// Arrange: pairs of identical and single-field/variant-perturbed move-only structs and enums across `MintDeliveryInput`, `ResaleTransferInput`, `AssetScopeGrantInput`, `SidecarAdditionInput`, `IssuanceSecretHandoverInput`, `VoluntaryReplacementInput`, `ParameterSetRetirementInput`, `ClaimLineageInput`, `DeliveryStageFreshInput`, `DeliveryStageInvocationEnvelope`, `DeliveryStagePortPayload`, `IssuanceSecretHandoverOutput`, `ClaimLineageOutput`, and `DeliveryStageOutput`.
/// Act: evaluate equality across all identical pairs and mismatched field/secret/variant pairs.
/// Assert: identical move-only pairs compare equal while secret-byte mutations (`0x11` vs `0x22`, `0x31` vs `0x32`), public-field differences, and distinct enum arms compare unequal across all fourteen move-only types.
#[test]
fn move_only_types_constant_time_equality_detects_field_and_variant_mismatches() {
    // Arrange
    let alt_param_set =
        build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat3Asset),
            view: None,
        });
    let mint_a = build_mint_delivery_input(MintDeliveryInputOverrides {
        issuance_secret: Some(build_issuance_secret_product(
            IssuanceSecretProductConstructorParamsOverrides {
                form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
                view: Some(IssuanceSecretView::BonehBoyenBls12_381Asset(
                    build_boneh_boyen_issuance_secret_material_view(
                        BonehBoyenIssuanceSecretMaterialViewOverrides {
                            master_scalar_alpha: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                        declared_byte_length: 32,
                                    }),
                                    secret_bytes: Some(vec![0x11_u8; 32]),
                                },
                            )),
                            ..BonehBoyenIssuanceSecretMaterialViewOverrides::default()
                        },
                    ),
                )),
            },
        )),
        ..MintDeliveryInputOverrides::default()
    });
    let mint_b = build_mint_delivery_input(MintDeliveryInputOverrides {
        issuance_secret: Some(build_issuance_secret_product(
            IssuanceSecretProductConstructorParamsOverrides {
                form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
                view: Some(IssuanceSecretView::BonehBoyenBls12_381Asset(
                    build_boneh_boyen_issuance_secret_material_view(
                        BonehBoyenIssuanceSecretMaterialViewOverrides {
                            master_scalar_alpha: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                        declared_byte_length: 32,
                                    }),
                                    secret_bytes: Some(vec![0x11_u8; 32]),
                                },
                            )),
                            ..BonehBoyenIssuanceSecretMaterialViewOverrides::default()
                        },
                    ),
                )),
            },
        )),
        ..MintDeliveryInputOverrides::default()
    });
    let mint_diff = build_mint_delivery_input(MintDeliveryInputOverrides {
        issuance_secret: Some(build_issuance_secret_product(
            IssuanceSecretProductConstructorParamsOverrides {
                form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
                view: Some(IssuanceSecretView::BonehBoyenBls12_381Asset(
                    build_boneh_boyen_issuance_secret_material_view(
                        BonehBoyenIssuanceSecretMaterialViewOverrides {
                            master_scalar_alpha: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                        declared_byte_length: 32,
                                    }),
                                    secret_bytes: Some(vec![0x22_u8; 32]),
                                },
                            )),
                            ..BonehBoyenIssuanceSecretMaterialViewOverrides::default()
                        },
                    ),
                )),
            },
        )),
        ..MintDeliveryInputOverrides::default()
    });
    let resale_a = build_resale_transfer_input(ResaleTransferInputOverrides::default());
    let resale_b = build_resale_transfer_input(ResaleTransferInputOverrides::default());
    let resale_diff = build_resale_transfer_input(ResaleTransferInputOverrides {
        parameter_set: Some(alt_param_set.clone()),
        ..ResaleTransferInputOverrides::default()
    });
    let grant_a = build_asset_scope_grant_input(AssetScopeGrantInputOverrides::default());
    let grant_b = build_asset_scope_grant_input(AssetScopeGrantInputOverrides::default());
    let grant_diff = build_asset_scope_grant_input(AssetScopeGrantInputOverrides {
        parameter_set: Some(alt_param_set.clone()),
        ..AssetScopeGrantInputOverrides::default()
    });
    let sidecar_a = build_sidecar_addition_input(SidecarAdditionInputOverrides::default());
    let sidecar_b = build_sidecar_addition_input(SidecarAdditionInputOverrides::default());
    let sidecar_diff = build_sidecar_addition_input(SidecarAdditionInputOverrides {
        claimant_parameter_set: Some(alt_param_set.clone()),
        ..SidecarAdditionInputOverrides::default()
    });
    let handover_in_a =
        build_issuance_secret_handover_input(IssuanceSecretHandoverInputOverrides::default());
    let handover_in_b =
        build_issuance_secret_handover_input(IssuanceSecretHandoverInputOverrides::default());
    let handover_in_diff =
        build_issuance_secret_handover_input(IssuanceSecretHandoverInputOverrides {
            source_parameter_set: Some(alt_param_set.clone()),
            ..IssuanceSecretHandoverInputOverrides::default()
        });
    let replace_in_a =
        build_voluntary_replacement_input(VoluntaryReplacementInputOverrides::default());
    let replace_in_b =
        build_voluntary_replacement_input(VoluntaryReplacementInputOverrides::default());
    let replace_in_diff = build_voluntary_replacement_input(VoluntaryReplacementInputOverrides {
        claimant_parameter_set: Some(alt_param_set.clone()),
        ..VoluntaryReplacementInputOverrides::default()
    });
    let retire_in_a =
        build_parameter_set_retirement_input(ParameterSetRetirementInputOverrides::default());
    let retire_in_b =
        build_parameter_set_retirement_input(ParameterSetRetirementInputOverrides::default());
    let retire_in_diff =
        build_parameter_set_retirement_input(ParameterSetRetirementInputOverrides {
            source_parameter_set: Some(alt_param_set),
            ..ParameterSetRetirementInputOverrides::default()
        });
    let lineage_sidecar_a = ClaimLineageInput::SidecarAddition(build_sidecar_addition_input(
        SidecarAdditionInputOverrides::default(),
    ));
    let lineage_sidecar_b = ClaimLineageInput::SidecarAddition(build_sidecar_addition_input(
        SidecarAdditionInputOverrides::default(),
    ));
    let lineage_retire = ClaimLineageInput::ParameterSetRetirement(
        build_parameter_set_retirement_input(ParameterSetRetirementInputOverrides::default()),
    );
    let fresh_mint_a = DeliveryStageFreshInput::Mint(Box::new(build_mint_delivery_input(
        MintDeliveryInputOverrides::default(),
    )));
    let fresh_mint_b = DeliveryStageFreshInput::Mint(Box::new(build_mint_delivery_input(
        MintDeliveryInputOverrides::default(),
    )));
    let fresh_resale = DeliveryStageFreshInput::ResaleTransfer(Box::new(
        build_resale_transfer_input(ResaleTransferInputOverrides::default()),
    ));
    let env_fresh_a =
        DeliveryStageInvocationEnvelope::Fresh(DeliveryStageFreshInput::Mint(Box::new(
            build_mint_delivery_input(MintDeliveryInputOverrides::default()),
        )));
    let env_fresh_b =
        DeliveryStageInvocationEnvelope::Fresh(DeliveryStageFreshInput::Mint(Box::new(
            build_mint_delivery_input(MintDeliveryInputOverrides::default()),
        )));
    let env_resume =
        DeliveryStageInvocationEnvelope::ResumeByKey(build_delivery_stage_resume_by_key_request(
            DeliveryStageResumeByKeyRequestOverrides::default(),
        ));
    let handover_out_a =
        build_issuance_secret_handover_output(IssuanceSecretHandoverOutputOverrides {
            handed_over_issuance_secret: Some(build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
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
                                        secret_bytes: Some(vec![0x31_u8; 32]),
                                    },
                                )),
                                ..BonehBoyenIssuanceSecretMaterialViewOverrides::default()
                            },
                        ),
                    )),
                },
            )),
            ..IssuanceSecretHandoverOutputOverrides::default()
        });
    let handover_out_b =
        build_issuance_secret_handover_output(IssuanceSecretHandoverOutputOverrides {
            handed_over_issuance_secret: Some(build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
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
                                        secret_bytes: Some(vec![0x31_u8; 32]),
                                    },
                                )),
                                ..BonehBoyenIssuanceSecretMaterialViewOverrides::default()
                            },
                        ),
                    )),
                },
            )),
            ..IssuanceSecretHandoverOutputOverrides::default()
        });
    let handover_out_diff =
        build_issuance_secret_handover_output(IssuanceSecretHandoverOutputOverrides {
            handed_over_issuance_secret: Some(build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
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
                                        secret_bytes: Some(vec![0x32_u8; 32]),
                                    },
                                )),
                                ..BonehBoyenIssuanceSecretMaterialViewOverrides::default()
                            },
                        ),
                    )),
                },
            )),
            ..IssuanceSecretHandoverOutputOverrides::default()
        });
    let payload_fresh_a =
        build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides::default());
    let payload_fresh_b =
        build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides::default());
    let payload_resume = build_delivery_stage_port_payload(DeliveryStagePortPayloadOverrides {
        envelope: Some(DeliveryStageInvocationEnvelope::ResumeByKey(
            build_delivery_stage_resume_by_key_request(
                DeliveryStageResumeByKeyRequestOverrides::default(),
            ),
        )),
        ..DeliveryStagePortPayloadOverrides::default()
    });
    let lineage_out_handover_a = ClaimLineageOutput::IssuanceSecretHandover(
        build_issuance_secret_handover_output(IssuanceSecretHandoverOutputOverrides::default()),
    );
    let lineage_out_handover_b = ClaimLineageOutput::IssuanceSecretHandover(
        build_issuance_secret_handover_output(IssuanceSecretHandoverOutputOverrides::default()),
    );
    let lineage_out_retire = ClaimLineageOutput::ParameterSetRetirement(
        build_parameter_set_retirement_output(ParameterSetRetirementOutputOverrides::default()),
    );
    let out_mint_a = DeliveryStageOutput::Mint(Box::new(build_mint_delivery_output(
        MintDeliveryOutputOverrides::default(),
    )));
    let out_mint_b = DeliveryStageOutput::Mint(Box::new(build_mint_delivery_output(
        MintDeliveryOutputOverrides::default(),
    )));
    let out_archive = DeliveryStageOutput::ArchiveEnvelopePickup(Box::new(
        build_archive_envelope_pickup_output(ArchiveEnvelopePickupOutputOverrides::default()),
    ));
    let out_handover =
        DeliveryStageOutput::ClaimLineage(Box::new(ClaimLineageOutput::IssuanceSecretHandover(
            build_issuance_secret_handover_output(IssuanceSecretHandoverOutputOverrides::default()),
        )));
    let out_retire =
        DeliveryStageOutput::ClaimLineage(Box::new(ClaimLineageOutput::ParameterSetRetirement(
            build_parameter_set_retirement_output(ParameterSetRetirementOutputOverrides::default()),
        )));

    // Act
    let mint_equal = mint_a == mint_b;
    let mint_differs = mint_a != mint_diff;
    let resale_equal = resale_a == resale_b;
    let resale_differs = resale_a != resale_diff;
    let grant_equal = grant_a == grant_b;
    let grant_differs = grant_a != grant_diff;
    let sidecar_equal = sidecar_a == sidecar_b;
    let sidecar_differs = sidecar_a != sidecar_diff;
    let handover_in_equal = handover_in_a == handover_in_b;
    let handover_in_differs = handover_in_a != handover_in_diff;
    let replace_in_equal = replace_in_a == replace_in_b;
    let replace_in_differs = replace_in_a != replace_in_diff;
    let retire_in_equal = retire_in_a == retire_in_b;
    let retire_in_differs = retire_in_a != retire_in_diff;
    let lineage_in_equal = lineage_sidecar_a == lineage_sidecar_b;
    let lineage_in_differs = lineage_sidecar_a != lineage_retire;
    let fresh_equal = fresh_mint_a == fresh_mint_b;
    let fresh_differs = fresh_mint_a != fresh_resale;
    let envelope_equal = env_fresh_a == env_fresh_b;
    let envelope_differs = env_fresh_a != env_resume;
    let payload_equal = payload_fresh_a == payload_fresh_b;
    let payload_differs = payload_fresh_a != payload_resume;
    let handover_out_equal = handover_out_a == handover_out_b;
    let handover_out_differs = handover_out_a != handover_out_diff;
    let lineage_out_equal = lineage_out_handover_a == lineage_out_handover_b;
    let lineage_out_differs = lineage_out_handover_a != lineage_out_retire;
    let out_mint_equal = out_mint_a == out_mint_b;
    let out_variant_differs = out_mint_a != out_archive;
    let out_lineage_differs = out_handover != out_retire;

    // Assert
    assert!(mint_equal);
    assert!(mint_differs);
    assert!(resale_equal);
    assert!(resale_differs);
    assert!(grant_equal);
    assert!(grant_differs);
    assert!(sidecar_equal);
    assert!(sidecar_differs);
    assert!(handover_in_equal);
    assert!(handover_in_differs);
    assert!(replace_in_equal);
    assert!(replace_in_differs);
    assert!(retire_in_equal);
    assert!(retire_in_differs);
    assert!(lineage_in_equal);
    assert!(lineage_in_differs);
    assert!(fresh_equal);
    assert!(fresh_differs);
    assert!(envelope_equal);
    assert!(envelope_differs);
    assert!(payload_equal);
    assert!(payload_differs);
    assert!(handover_out_equal);
    assert!(handover_out_differs);
    assert!(lineage_out_equal);
    assert!(lineage_out_differs);
    assert!(out_mint_equal);
    assert!(out_variant_differs);
    assert!(out_lineage_differs);
} // move_only_types_constant_time_equality_detects_field_and_variant_mismatches
