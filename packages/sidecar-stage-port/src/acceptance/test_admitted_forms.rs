//! Unit tests for admitted [`super::accept_sidecar_stage_forms`] output forms, Option C1 commitment schemes, suite primitives, memory-only secret slots, single-use bindings, and geometry/liveness counts across all four operations.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, BLS12_381_GT_ENCAPSULATED_KEY_BYTES,
    C12_MP_ENCAPSULATED_KEY_BYTES, SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
    WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, SuiteKdfIdentifier, SuiteKemConstructionIdentifier,
    SuitePayloadCipherIdentifier,
};
use protocol_products::credential_forms::{CredentialForm, ParameterSetFormDescriptor};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, MerkleVerifiedSliceForm,
    PlaintextRootDisclosureMode, VERIFICATION_SECRET_BYTE_LENGTH,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, MIN_PIECE_SIZE_BYTES,
    PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, PieceGeometryForm,
};

use crate::declaration::{
    HeaderSidecarBundleFormOverrides, KeyCustodyLifecycleMode, SidecarBuildInputFormOverrides,
    SidecarBuildPlanParamsOverrides, SidecarBuildSourceMode, SidecarBuildSourceSlotForm,
    SidecarCapsuleDerivationMode, SidecarInputSlot, SidecarKeySlotFormOverrides,
    SidecarLocatorSetKind, SidecarPieceGroupKeySlotForm, SidecarPieceGroupKeySlotFormOverrides,
    SidecarReleaseAdmissionPolicy, SidecarStageIdentifier, SidecarStageInputForm,
    SidecarStageMemberDeclarationOverrides, SidecarStageOutputForm, SidecarStagePlanParams,
    SidecarUnwrapInputFormOverrides, SidecarUnwrapOutputForm, SidecarUnwrapPlanParamsOverrides,
    SidecarUnwrapSourceKind, SidecarUnwrapSourceSlotForm, SidecarValidateInputFormOverrides,
    SidecarValidatePlanParamsOverrides, SidecarValidationTargetScope,
    SidecarVerificationCarrierForm, SidecarWrapInputFormOverrides, SidecarWrapOutputForm,
    SidecarWrapPlanParamsOverrides, build_header_sidecar_bundle_form,
    build_sidecar_build_input_form, build_sidecar_build_plan_params, build_sidecar_key_slot_form,
    build_sidecar_piece_group_key_slot_form, build_sidecar_stage_member_declaration,
    build_sidecar_unwrap_input_form, build_sidecar_unwrap_plan_params,
    build_sidecar_validate_input_form, build_sidecar_validate_plan_params,
    build_sidecar_wrap_input_form, build_sidecar_wrap_plan_params,
};
use crate::derivation_context::{DerivationContextForm, DerivationRole};

use super::{
    SidecarAssetParameterSetSlotOverrides, SidecarGeometryPlanPolicy,
    SidecarMemoryOnlySecretSlotBinding, SidecarParameterSetLifecycleState,
    SidecarParameterSetLivenessPolicy, SidecarPlannedGeometryBoundsOverrides,
    SidecarSingleUseInputBinding, SidecarStageAcceptanceDeps,
    SidecarStageAcceptanceParamsOverrides, SidecarStageAcceptancePayloadOverrides,
    accept_sidecar_stage_forms, build_sidecar_asset_parameter_set_slot,
    build_sidecar_planned_geometry_bounds, build_sidecar_stage_acceptance_params,
    build_sidecar_stage_acceptance_payload,
};

/// Covers: IC-05, CR-06, BRANCH-ACCEPT-SIDECAR-FORMS-ADMITTED
/// Contract: accept_sidecar_stage_forms computes exact output forms, Option C1 plaintext commitment scheme, suite primitives, MemoryOnly secret slots, SingleUse slots, group count, and live-set count across Wrap, Unwrap, Build (Keyed/Absent/PreWrapped), and Validate (FullBundle/SingleGroupSlice, Blake3Bao1k + Public universal CT-MERKLE-512-4K-V1).
/// Arrange: valid Wrap (SingleUse), Unwrap (SingleUse emission + AssetRosterCoverage + PlannedDeploymentGeometry), Build (ExplicitPublisher Keyed + SingleUse DeploymentId + PlannedDeploymentGeometry), Build (ExplicitPublisher Absent + PreWrappedEntries), Validate (classical BLS12-381 Blake3Bao1k Public + SingleGroupVerifiedSlice), and classical BLS12-381 Wrap.
/// Act: invoke accept_sidecar_stage_forms on each admitted scenario.
/// Assert: every returned SidecarStageAcceptedForms field matches exact expected output forms, Option C1 scheme, suite IDs, secret/single-use custody sets, and counts.
#[test]
fn accept_sidecar_stage_forms_computes_exact_accepted_forms_across_all_operations() {
    // Arrange
    let deps = SidecarStageAcceptanceDeps;
    let decl =
        build_sidecar_stage_member_declaration(SidecarStageMemberDeclarationOverrides::default());

    // 1. WrapPieceGroupKey with SingleUseMoveOnly on both keys
    let wrap_plan = SidecarStagePlanParams::WrapPieceGroupKey(build_sidecar_wrap_plan_params(
        SidecarWrapPlanParamsOverrides {
            encapsulated_key_custody: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
            piece_group_key_custody: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
            ..Default::default()
        },
    ));
    let wrap_input = SidecarStageInputForm::WrapPieceGroupKey(build_sidecar_wrap_input_form(
        SidecarWrapInputFormOverrides {
            encapsulated_key_slot: Some(build_sidecar_key_slot_form(SidecarKeySlotFormOverrides {
                credential_form: Some(CredentialForm::C12MpCat5Asset),
                custody_mode: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
            })),
            piece_group_key_slot: Some(build_sidecar_piece_group_key_slot_form(
                SidecarPieceGroupKeySlotFormOverrides {
                    counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                    custody_mode: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
                },
            )),
            ..Default::default()
        },
    ));

    // 2. UnwrapPieceGroupKey with AssetRosterCoverage (2 live + 1 retired) & PlannedDeploymentGeometry
    let roster_slot_0 =
        build_sidecar_asset_parameter_set_slot(SidecarAssetParameterSetSlotOverrides {
            slot_ordinal: Some(0),
            credential_form: Some(CredentialForm::C12MpCat5Asset),
            wrap_suite: Some(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
            lifecycle_state: Some(SidecarParameterSetLifecycleState::Live),
            has_live_entitlements: Some(true),
        });
    let roster_slot_1 =
        build_sidecar_asset_parameter_set_slot(SidecarAssetParameterSetSlotOverrides {
            slot_ordinal: Some(1),
            credential_form: Some(CredentialForm::C12MpCat3Asset),
            wrap_suite: Some(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
            lifecycle_state: Some(SidecarParameterSetLifecycleState::Live),
            has_live_entitlements: Some(true),
        });
    let roster_slot_2 =
        build_sidecar_asset_parameter_set_slot(SidecarAssetParameterSetSlotOverrides {
            slot_ordinal: Some(2),
            credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
            wrap_suite: Some(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
            lifecycle_state: Some(SidecarParameterSetLifecycleState::RetiredZeroLiveEntitlements),
            has_live_entitlements: Some(false),
        });
    let unwrap_params =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            stage_plan_params: Some(SidecarStagePlanParams::UnwrapPieceGroupKey(
                build_sidecar_unwrap_plan_params(SidecarUnwrapPlanParamsOverrides {
                    unwrap_source_kind: Some(SidecarUnwrapSourceKind::StandaloneWrappedKey),
                    emitted_piece_group_key_custody: Some(
                        KeyCustodyLifecycleMode::SingleUseMoveOnly,
                    ),
                    ..Default::default()
                }),
            )),
            liveness_policy: Some(SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
                registered_sets: BTreeSet::from([roster_slot_0, roster_slot_1, roster_slot_2]),
                covered_live_set_ordinals: BTreeSet::from([0, 1]),
                target_slot_ordinal: 0,
            }),
            geometry_policy: Some(SidecarGeometryPlanPolicy::PlannedDeploymentGeometry(
                build_sidecar_planned_geometry_bounds(SidecarPlannedGeometryBoundsOverrides {
                    total_extent_bytes: Some(u128::from(PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES) * 3),
                    target_group_index: Some(Some(2)),
                    ..Default::default()
                }),
            )),
        });
    let unwrap_input = SidecarStageInputForm::UnwrapPieceGroupKey(build_sidecar_unwrap_input_form(
        SidecarUnwrapInputFormOverrides {
            unwrap_source_slot: Some(SidecarUnwrapSourceSlotForm::StandaloneWrappedKey {
                wrapped_key_form: WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
                credential_form: CredentialForm::C12MpCat5Asset,
            }),
            ..Default::default()
        },
    ));

    // 3. BuildHeaderSidecar with ExplicitPublisher + Keyed + SingleUse DeploymentId + PlannedDeploymentGeometry
    let build_keyed_ctx = DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::SidecarKeyWrap,
        authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
        credential_form: CredentialForm::AlternativeDDualEntitlement,
        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Keyed,
    };
    let build_keyed_params =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            stage_plan_params: Some(SidecarStagePlanParams::BuildHeaderSidecar(
                build_sidecar_build_plan_params(SidecarBuildPlanParamsOverrides {
                    authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
                    credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                    plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
                    capsule_derivation_mode: Some(
                        SidecarCapsuleDerivationMode::PublisherCapsuleCoins,
                    ),
                    piece_group_key_custody: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
                    ..Default::default()
                }),
            )),
            geometry_policy: Some(SidecarGeometryPlanPolicy::PlannedDeploymentGeometry(
                build_sidecar_planned_geometry_bounds(SidecarPlannedGeometryBoundsOverrides {
                    total_extent_bytes: Some(u128::from(PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES) * 2),
                    target_group_index: Some(None),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });
    let build_keyed_input = SidecarStageInputForm::BuildHeaderSidecar(
        build_sidecar_build_input_form(SidecarBuildInputFormOverrides {
            wrap_context_form: Some(build_keyed_ctx),
            deployment_id_custody: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
            build_source_slot: Some(SidecarBuildSourceSlotForm::EncapsulateAndWrap {
                piece_group_key_slot: build_sidecar_piece_group_key_slot_form(
                    SidecarPieceGroupKeySlotFormOverrides {
                        custody_mode: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
                        ..Default::default()
                    },
                ),
            }),
            ..Default::default()
        }),
    );

    // 4. BuildHeaderSidecar with ExplicitPublisher + Absent + PreWrappedEntries
    let build_absent_ctx = DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::SidecarKeyWrap,
        authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
        credential_form: CredentialForm::C12MpCat5Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Absent,
    };
    let build_absent_params =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            stage_plan_params: Some(SidecarStagePlanParams::BuildHeaderSidecar(
                build_sidecar_build_plan_params(SidecarBuildPlanParamsOverrides {
                    authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
                    plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Absent),
                    build_source_mode: Some(SidecarBuildSourceMode::PreWrappedEntries),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });
    let build_absent_input = SidecarStageInputForm::BuildHeaderSidecar(
        build_sidecar_build_input_form(SidecarBuildInputFormOverrides {
            wrap_context_form: Some(build_absent_ctx),
            build_source_slot: Some(SidecarBuildSourceSlotForm::PreWrappedEntries {
                entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
            }),
            ..Default::default()
        }),
    );

    // 5. ValidateManifestAndSidecar classical BLS12-381 + Blake3Bao1k + Public (Option C1 universal CT-MERKLE-512-4K-V1)
    let validate_classical_params =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            stage_plan_params: Some(SidecarStagePlanParams::ValidateManifestAndSidecar(
                build_sidecar_validate_plan_params(SidecarValidatePlanParamsOverrides {
                    hash_card_form: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                    release_admission_policy: Some(
                        SidecarReleaseAdmissionPolicy::EnforceReleaseSet(
                            ReleaseCompatibilitySetFormDescriptor::DualStage,
                        ),
                    ),
                    credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                    wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
                    deployment_commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                    plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
                    locator_set_kind: Some(
                        SidecarLocatorSetKind::MultiHomedBitTorrentAndMerkleStream,
                    ),
                    target_scope: Some(SidecarValidationTargetScope::SingleGroupVerifiedSlice),
                    ..Default::default()
                }),
            )),
            geometry_policy: Some(SidecarGeometryPlanPolicy::PlannedDeploymentGeometry(
                build_sidecar_planned_geometry_bounds(SidecarPlannedGeometryBoundsOverrides {
                    piece_size_bytes: Some(MIN_PIECE_SIZE_BYTES),
                    piece_group_size_bytes: Some(MIN_PIECE_SIZE_BYTES),
                    total_extent_bytes: Some(u128::from(MIN_PIECE_SIZE_BYTES) * 4),
                    target_group_index: Some(Some(3)),
                }),
            )),
            ..Default::default()
        });
    let validate_classical_input = SidecarStageInputForm::ValidateManifestAndSidecar(
        build_sidecar_validate_input_form(SidecarValidateInputFormOverrides {
            hash_card_form: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
            release_compatibility_set_form: Some(Some(
                ReleaseCompatibilitySetFormDescriptor::DualStage,
            )),
            parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBls12_381Asset),
            sidecar_root_form: Some(MerkleRootForm::Sidecar {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
            locator_set_kind: Some(SidecarLocatorSetKind::MultiHomedBitTorrentAndMerkleStream),
            group_index_form: Some(Some(GroupIndexForm::EvmAbi)),
            verification_carrier_form: Some(SidecarVerificationCarrierForm::VerifiedGroupSlice {
                slice_form: MerkleVerifiedSliceForm::Sidecar {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                entry_form: SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetBlake3Keyed,
            }),
            ..Default::default()
        }),
    );

    // 6. Classical BLS12-381 Wrap (576-byte GT encapsulated-key byte width)
    let bls_wrap_ctx = DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::SidecarKeyWrap,
        authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        credential_form: CredentialForm::BonehBoyenBls12_381Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        deployment_commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
    };
    let bls_wrap_params =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            stage_plan_params: Some(SidecarStagePlanParams::WrapPieceGroupKey(
                build_sidecar_wrap_plan_params(SidecarWrapPlanParamsOverrides {
                    credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                    wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
                    deployment_commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });
    let bls_wrap_payload = build_sidecar_stage_acceptance_payload(
        &decl,
        SidecarStageAcceptancePayloadOverrides {
            input_form: Some(SidecarStageInputForm::WrapPieceGroupKey(
                build_sidecar_wrap_input_form(SidecarWrapInputFormOverrides {
                    wrap_context_form: Some(bls_wrap_ctx),
                    group_index_form: Some(GroupIndexForm::FieldFrame),
                    ..Default::default()
                }),
            )),
        },
    );

    // Act
    let wrap_accepted = accept_sidecar_stage_forms(
        &deps,
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            stage_plan_params: Some(wrap_plan),
            ..Default::default()
        }),
        build_sidecar_stage_acceptance_payload(
            &decl,
            SidecarStageAcceptancePayloadOverrides {
                input_form: Some(wrap_input),
            },
        ),
    )
    .expect("wrap single-use scenario must be admitted");
    let unwrap_accepted = accept_sidecar_stage_forms(
        &deps,
        unwrap_params,
        build_sidecar_stage_acceptance_payload(
            &decl,
            SidecarStageAcceptancePayloadOverrides {
                input_form: Some(unwrap_input),
            },
        ),
    )
    .expect("unwrap roster+geometry scenario must be admitted");
    let build_keyed_accepted = accept_sidecar_stage_forms(
        &deps,
        build_keyed_params,
        build_sidecar_stage_acceptance_payload(
            &decl,
            SidecarStageAcceptancePayloadOverrides {
                input_form: Some(build_keyed_input),
            },
        ),
    )
    .expect("build keyed scenario must be admitted");
    let build_absent_accepted = accept_sidecar_stage_forms(
        &deps,
        build_absent_params,
        build_sidecar_stage_acceptance_payload(
            &decl,
            SidecarStageAcceptancePayloadOverrides {
                input_form: Some(build_absent_input),
            },
        ),
    )
    .expect("build absent pre-wrapped scenario must be admitted");
    let validate_classical_accepted = accept_sidecar_stage_forms(
        &deps,
        validate_classical_params,
        build_sidecar_stage_acceptance_payload(
            &decl,
            SidecarStageAcceptancePayloadOverrides {
                input_form: Some(validate_classical_input),
            },
        ),
    )
    .expect("validate classical single-group scenario must be admitted");
    let bls_wrap = accept_sidecar_stage_forms(&deps, bls_wrap_params, bls_wrap_payload)
        .expect("classical BLS12-381 wrap must be admitted");

    // Assert
    let expected_encap_secret = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: C12_MP_ENCAPSULATED_KEY_BYTES,
    };
    let expected_pgk_secret = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
    };
    assert_eq!(
        wrap_accepted.admitted_member,
        SidecarStageIdentifier::SidecarStage
    );
    assert_eq!(
        wrap_accepted.output_form,
        SidecarStageOutputForm::WrapPieceGroupKey(SidecarWrapOutputForm {
            wrapped_piece_group_key_form:
                WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
            sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
        })
    );
    assert_eq!(
        wrap_accepted.single_use_input_bindings,
        BTreeSet::from([
            SidecarSingleUseInputBinding {
                slot: SidecarInputSlot::EncapsulatedKey,
                single_use_form: SingleUseFormDescriptor::AssetScoped {
                    secret_form: expected_encap_secret,
                },
            },
            SidecarSingleUseInputBinding {
                slot: SidecarInputSlot::PieceGroupKey,
                single_use_form: SingleUseFormDescriptor::Unscoped {
                    secret_form: expected_pgk_secret,
                },
            },
        ])
    );
    assert!(
        wrap_accepted
            .memory_only_secret_inputs
            .iter()
            .all(|b| b.secret_form.custody_class() == SecretCustodyClass::MemoryOnly)
    );
    assert_eq!(wrap_accepted.emitted_memory_only_secret_form, None);
    assert_eq!(wrap_accepted.emitted_single_use_output_form, None);

    assert_eq!(
        unwrap_accepted.output_form,
        SidecarStageOutputForm::UnwrapPieceGroupKey(SidecarUnwrapOutputForm {
            emitted_piece_group_key_slot: SidecarPieceGroupKeySlotForm {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                custody_mode: KeyCustodyLifecycleMode::SingleUseMoveOnly,
            },
        })
    );
    assert_eq!(
        unwrap_accepted.emitted_memory_only_secret_form,
        Some(expected_pgk_secret)
    );
    assert_eq!(
        unwrap_accepted.emitted_single_use_output_form,
        Some(SingleUseFormDescriptor::Unscoped {
            secret_form: expected_pgk_secret,
        })
    );
    assert_eq!(unwrap_accepted.computed_group_count, Some(3));
    assert_eq!(unwrap_accepted.admitted_live_set_count, Some(2));

    assert_eq!(
        build_keyed_accepted.plaintext_commitment_scheme,
        Some(CommitmentSchemeId::CtMerkle512_4kV1)
    );
    assert_eq!(
        build_keyed_accepted.resolved_suite_kem,
        SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1
    );
    assert_eq!(
        build_keyed_accepted.memory_only_secret_inputs,
        BTreeSet::from([
            SidecarMemoryOnlySecretSlotBinding {
                slot: SidecarInputSlot::PieceGroupKey,
                secret_form: expected_pgk_secret,
            },
            SidecarMemoryOnlySecretSlotBinding {
                slot: SidecarInputSlot::KeyedVerificationSecret,
                secret_form: SecretFormDescriptor::VerificationSecret {
                    declared_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
                },
            },
        ])
    );
    assert_eq!(
        build_keyed_accepted.single_use_input_bindings,
        BTreeSet::from([
            SidecarSingleUseInputBinding {
                slot: SidecarInputSlot::PieceGroupKey,
                single_use_form: SingleUseFormDescriptor::Unscoped {
                    secret_form: expected_pgk_secret,
                },
            },
            SidecarSingleUseInputBinding {
                slot: SidecarInputSlot::DeploymentIdentity,
                single_use_form: DeploymentIdFormDescriptor::CanonicalBytes64
                    .single_use_form_descriptor(),
            },
        ])
    );
    assert_eq!(build_keyed_accepted.computed_group_count, Some(2));
    assert_eq!(
        build_keyed_accepted.output_form,
        SidecarStageOutputForm::BuildHeaderSidecar(build_header_sidecar_bundle_form(
            HeaderSidecarBundleFormOverrides {
                authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
                entry_form: Some(SidecarEntryFormDescriptor::AlternativeDDualEntitlementKmac256),
                piece_geometry_form: Some(PieceGeometryForm::EvmAbi {
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    extent_width: ExtentWireWidth::SixtyFour,
                }),
                deployment_commitment_scheme: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                merkle_codec_kind: Some(MerkleCodecKind::EvmAbi),
                plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
            }
        ))
    );

    assert_eq!(build_absent_accepted.plaintext_commitment_scheme, None);
    assert!(build_absent_accepted.memory_only_secret_inputs.is_empty());
    assert!(build_absent_accepted.single_use_input_bindings.is_empty());

    assert_eq!(
        validate_classical_accepted.deployment_commitment_scheme,
        CommitmentSchemeId::Blake3Bao1k
    );
    assert_eq!(
        validate_classical_accepted.plaintext_commitment_scheme,
        Some(CommitmentSchemeId::CtMerkle512_4kV1)
    );
    assert_eq!(
        validate_classical_accepted.resolved_suite_kem,
        SuiteKemConstructionIdentifier::Bb1DepthOne
    );
    assert_eq!(
        validate_classical_accepted.resolved_suite_kdf,
        SuiteKdfIdentifier::Blake3Keyed
    );
    assert_eq!(
        validate_classical_accepted.resolved_payload_cipher,
        SuitePayloadCipherIdentifier::Aes256Ctr
    );
    assert!(
        validate_classical_accepted
            .memory_only_secret_inputs
            .is_empty()
    );
    assert_eq!(
        validate_classical_accepted.emitted_memory_only_secret_form,
        None
    );
    assert!(
        validate_classical_accepted
            .single_use_input_bindings
            .is_empty()
    );
    assert_eq!(
        validate_classical_accepted.emitted_single_use_output_form,
        None
    );
    assert_eq!(validate_classical_accepted.computed_group_count, Some(4));
    assert_eq!(validate_classical_accepted.admitted_live_set_count, None);

    assert!(
        bls_wrap
            .memory_only_secret_inputs
            .contains(&SidecarMemoryOnlySecretSlotBinding {
                slot: SidecarInputSlot::EncapsulatedKey,
                secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: BLS12_381_GT_ENCAPSULATED_KEY_BYTES,
                },
            })
    );
} // accept_sidecar_stage_forms_computes_exact_accepted_forms_across_all_operations
