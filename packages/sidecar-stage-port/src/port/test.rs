//! Unit tests proving `dyn ISidecarStagePort` compatibility, closed-set parameter `Ord` total ordering, and per-operation and unified form projections.

use std::collections::BTreeSet;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, SidecarEntryFormDescriptor,
    SidecarEntryProductConstructorParamsOverrides, SidecarWrapSuiteIdentifier,
    WrappedPieceGroupKeyFormDescriptor, build_sidecar_entry_product,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::{CredentialForm, ParameterSetFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProductConstructorParamsOverrides, PlaintextRootDisclosureMode,
    build_merkle_verified_slice_product,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm,
};
use protocol_products::swarm_locators::SwarmCodecKind;

use crate::declaration::{
    HeaderSidecarBundleForm, KeyCustodyLifecycleMode, SidecarBuildInputForm,
    SidecarBuildSourceMode, SidecarBuildSourceSlotForm, SidecarInputSlot, SidecarKeySlotForm,
    SidecarLocatorSetKind, SidecarPieceGroupKeySlotForm, SidecarReleaseAdmissionPolicy,
    SidecarStageIdentifier, SidecarStageInputForm, SidecarStageOperationKind,
    SidecarStageOutputForm, SidecarUnwrapInputForm, SidecarUnwrapOutputForm,
    SidecarUnwrapSourceKind, SidecarUnwrapSourceSlotForm, SidecarValidateInputForm,
    SidecarValidationTargetScope, SidecarVerificationCarrierForm, SidecarWrapInputForm,
    SidecarWrapOutputForm, ValidatedSidecarGateForm, build_sidecar_build_plan_params,
    build_sidecar_unwrap_plan_params, build_sidecar_validate_plan_params,
    build_sidecar_wrap_plan_params,
};
use crate::derivation_context::{DerivationContextForm, DerivationRole};

use super::{
    BuildHeaderSidecarFuture, BuildHeaderSidecarInputOverrides, BuildHeaderSidecarParams,
    BuildHeaderSidecarParamsOverrides, BuildHeaderSidecarPayload,
    BuildHeaderSidecarPayloadOverrides, ISidecarStagePort, ReceiptFormRefusalParams,
    ReceiptFormRefusalParamsOverrides, SharedSidecarStagePort, SidecarBuildSourceInput,
    SidecarStageInput, SidecarStageOutput, SidecarVerificationCarrierInput,
    UnwrapPieceGroupKeyFuture, UnwrapPieceGroupKeyParams, UnwrapPieceGroupKeyParamsOverrides,
    UnwrapPieceGroupKeyPayload, ValidateManifestAndSidecarFuture,
    ValidateManifestAndSidecarInputOverrides, ValidateManifestAndSidecarParams,
    ValidateManifestAndSidecarParamsOverrides, ValidateManifestAndSidecarPayload,
    WrapPieceGroupKeyFuture, WrapPieceGroupKeyParams, WrapPieceGroupKeyParamsOverrides,
    WrapPieceGroupKeyPayload, build_build_header_sidecar_input, build_build_header_sidecar_output,
    build_build_header_sidecar_params, build_build_header_sidecar_payload,
    build_receipt_form_refusal_params, build_unwrap_piece_group_key_output,
    build_unwrap_piece_group_key_params, build_unwrap_piece_group_key_payload,
    build_validate_manifest_and_sidecar_input, build_validate_manifest_and_sidecar_output,
    build_validate_manifest_and_sidecar_params, build_validate_manifest_and_sidecar_payload,
    build_wrap_piece_group_key_output, build_wrap_piece_group_key_params,
    build_wrap_piece_group_key_payload,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

struct ReadyTestPort;

impl ISidecarStagePort for ReadyTestPort {
    fn wrap_piece_group_key<'a>(
        &'a self,
        _params: WrapPieceGroupKeyParams,
        _payload: WrapPieceGroupKeyPayload,
    ) -> WrapPieceGroupKeyFuture<'a> {
        Box::pin(std::future::ready(Ok(build_wrap_piece_group_key_output(
            Default::default(),
        ))))
    }

    fn unwrap_piece_group_key<'a>(
        &'a self,
        _params: UnwrapPieceGroupKeyParams,
        _payload: UnwrapPieceGroupKeyPayload,
    ) -> UnwrapPieceGroupKeyFuture<'a> {
        Box::pin(std::future::ready(Ok(build_unwrap_piece_group_key_output(
            Default::default(),
        ))))
    }

    fn build_header_sidecar<'a>(
        &'a self,
        _params: BuildHeaderSidecarParams,
        _payload: BuildHeaderSidecarPayload,
    ) -> BuildHeaderSidecarFuture<'a> {
        Box::pin(std::future::ready(Ok(build_build_header_sidecar_output(
            Default::default(),
        ))))
    }

    fn validate_manifest_and_sidecar<'a>(
        &'a self,
        _params: ValidateManifestAndSidecarParams,
        _payload: ValidateManifestAndSidecarPayload,
    ) -> ValidateManifestAndSidecarFuture<'a> {
        Box::pin(std::future::ready(Ok(
            build_validate_manifest_and_sidecar_output(Default::default()),
        )))
    }
}

fn poll_ready_once<T>(
    mut future: Pin<Box<dyn std::future::Future<Output = T> + Send + '_>>,
) -> Option<T> {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(val) => Some(val),
        Poll::Pending => None,
    }
}

/// Covers: CR-06, CR-11, EC-01, BRANCH-CLOSED-SET-PARAMS-ORDER
/// Contract: ReceiptFormRefusalParams, WrapPieceGroupKeyParams, UnwrapPieceGroupKeyParams, BuildHeaderSidecarParams, and ValidateManifestAndSidecarParams order canonically under Ord and BTreeSet matching crate::declaration total order, and ISidecarStagePort is dynamically dispatchable as SharedSidecarStagePort.
/// Arrange: distinct instances of all five parameter structs varying member_identifier, expected_slot, and plan_params fields, plus a SharedSidecarStagePort trait object.
/// Act: insert each parameter pair into a BTreeSet, verify strict ordering, check Send + Sync + 'static bounds, and dispatch all four trait methods through SharedSidecarStagePort.
/// Assert: every BTreeSet yields strictly ascending canonical order, all boundary types satisfy Send + Sync + 'static, and all four dynamically dispatched trait futures resolve to Ok outputs.
#[test]
fn closed_set_params_preserve_canonical_ord_and_port_is_dyn_compatible() {
    // Arrange
    let refusal_a = build_receipt_form_refusal_params(ReceiptFormRefusalParamsOverrides {
        member_identifier: Some(None),
        expected_slot: Some(SidecarInputSlot::WrapContext),
    });
    let refusal_b = build_receipt_form_refusal_params(ReceiptFormRefusalParamsOverrides {
        member_identifier: Some(Some(SidecarStageIdentifier::SidecarStage)),
        expected_slot: Some(SidecarInputSlot::WrapContext),
    });
    let refusal_c = build_receipt_form_refusal_params(ReceiptFormRefusalParamsOverrides {
        member_identifier: Some(Some(SidecarStageIdentifier::SidecarStage)),
        expected_slot: Some(SidecarInputSlot::PlanParameters),
    });
    let wrap_a = build_wrap_piece_group_key_params(WrapPieceGroupKeyParamsOverrides {
        plan_params: Some(build_sidecar_wrap_plan_params(
            crate::declaration::SidecarWrapPlanParamsOverrides {
                encapsulated_key_custody: Some(KeyCustodyLifecycleMode::MultiUseInMemory),
                ..Default::default()
            },
        )),
    });
    let wrap_b = build_wrap_piece_group_key_params(WrapPieceGroupKeyParamsOverrides {
        plan_params: Some(build_sidecar_wrap_plan_params(
            crate::declaration::SidecarWrapPlanParamsOverrides {
                encapsulated_key_custody: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
                ..Default::default()
            },
        )),
    });
    let unwrap_a = build_unwrap_piece_group_key_params(UnwrapPieceGroupKeyParamsOverrides {
        plan_params: Some(build_sidecar_unwrap_plan_params(
            crate::declaration::SidecarUnwrapPlanParamsOverrides {
                unwrap_source_kind: Some(SidecarUnwrapSourceKind::SidecarEntry),
                ..Default::default()
            },
        )),
    });
    let unwrap_b = build_unwrap_piece_group_key_params(UnwrapPieceGroupKeyParamsOverrides {
        plan_params: Some(build_sidecar_unwrap_plan_params(
            crate::declaration::SidecarUnwrapPlanParamsOverrides {
                unwrap_source_kind: Some(SidecarUnwrapSourceKind::StandaloneWrappedKey),
                ..Default::default()
            },
        )),
    });
    let build_a = build_build_header_sidecar_params(BuildHeaderSidecarParamsOverrides {
        plan_params: Some(build_sidecar_build_plan_params(
            crate::declaration::SidecarBuildPlanParamsOverrides {
                build_source_mode: Some(SidecarBuildSourceMode::EncapsulateAndWrap),
                ..Default::default()
            },
        )),
    });
    let build_b = build_build_header_sidecar_params(BuildHeaderSidecarParamsOverrides {
        plan_params: Some(build_sidecar_build_plan_params(
            crate::declaration::SidecarBuildPlanParamsOverrides {
                build_source_mode: Some(SidecarBuildSourceMode::PreWrappedEntries),
                ..Default::default()
            },
        )),
    });
    let validate_a =
        build_validate_manifest_and_sidecar_params(ValidateManifestAndSidecarParamsOverrides {
            plan_params: Some(build_sidecar_validate_plan_params(
                crate::declaration::SidecarValidatePlanParamsOverrides {
                    target_scope: Some(SidecarValidationTargetScope::FullSidecarBundle),
                    ..Default::default()
                },
            )),
        });
    let validate_b =
        build_validate_manifest_and_sidecar_params(ValidateManifestAndSidecarParamsOverrides {
            plan_params: Some(build_sidecar_validate_plan_params(
                crate::declaration::SidecarValidatePlanParamsOverrides {
                    target_scope: Some(SidecarValidationTargetScope::SingleGroupVerifiedSlice),
                    ..Default::default()
                },
            )),
        });
    let port: SharedSidecarStagePort = Arc::new(ReadyTestPort);

    // Act
    assert_send_sync_static::<SharedSidecarStagePort>();
    assert_send_sync_static::<SidecarStageInput>();
    assert_send_sync_static::<SidecarStageOutput>();

    let refusal_set: Vec<ReceiptFormRefusalParams> =
        BTreeSet::from([refusal_c, refusal_a, refusal_b])
            .into_iter()
            .collect();
    let wrap_set: Vec<WrapPieceGroupKeyParams> =
        BTreeSet::from([wrap_b, wrap_a]).into_iter().collect();
    let unwrap_set: Vec<UnwrapPieceGroupKeyParams> =
        BTreeSet::from([unwrap_b, unwrap_a]).into_iter().collect();
    let build_set: Vec<BuildHeaderSidecarParams> =
        BTreeSet::from([build_b, build_a]).into_iter().collect();
    let validate_set: Vec<ValidateManifestAndSidecarParams> =
        BTreeSet::from([validate_b, validate_a])
            .into_iter()
            .collect();

    let wrap_res = poll_ready_once(port.wrap_piece_group_key(
        wrap_a,
        build_wrap_piece_group_key_payload(Default::default()),
    ));
    let unwrap_res = poll_ready_once(port.unwrap_piece_group_key(
        unwrap_a,
        build_unwrap_piece_group_key_payload(Default::default()),
    ));
    let build_res = poll_ready_once(port.build_header_sidecar(
        build_a,
        build_build_header_sidecar_payload(Default::default()),
    ));
    let validate_res = poll_ready_once(port.validate_manifest_and_sidecar(
        validate_a,
        build_validate_manifest_and_sidecar_payload(Default::default()),
    ));

    // Assert
    assert_eq!(refusal_set, vec![refusal_a, refusal_b, refusal_c]);
    assert_eq!(wrap_set, vec![wrap_a, wrap_b]);
    assert_eq!(unwrap_set, vec![unwrap_a, unwrap_b]);
    assert_eq!(build_set, vec![build_a, build_b]);
    assert_eq!(validate_set, vec![validate_a, validate_b]);
    assert!(matches!(wrap_res, Some(Ok(_))));
    assert!(matches!(unwrap_res, Some(Ok(_))));
    assert!(matches!(build_res, Some(Ok(_))));
    assert!(matches!(validate_res, Some(Ok(_))));
} // closed_set_params_preserve_canonical_ord_and_port_is_dyn_compatible

/// Covers: CR-06, CR-11, EC-01, BRANCH-OPERATION-INPUT-AND-OUTPUT-FORM-PROJECTIONS
/// Contract: Every per-operation *Input, *Payload, *Output, and every SidecarStageInput / SidecarStageOutput variant projects its exact SidecarStageOperationKind, received_input_form, and emitted_output_form (including 0-group BuildHeaderSidecar and FullBundle / VerifiedGroupSlice ValidateManifestAndSidecar).
/// Arrange: valid built inputs, payloads, and outputs for all four operations including a 0-group BuildHeaderSidecarInput and a VerifiedGroupSlice ValidateManifestAndSidecarInput, paired with independently constructed expected input and output form descriptors.
/// Act: invoke operation_kind, received_input_form, and emitted_output_form across per-operation types and unified SidecarStageInput / SidecarStageOutput sums.
/// Assert: every per-operation, payload, and unified sum projection equals its independently stated expected form descriptor and operation kind.
#[test]
fn operation_and_unified_input_and_output_form_projections_match_across_all_operations() {
    // Arrange
    let wrap_ctx_form = DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::SidecarKeyWrap,
        authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        credential_form: CredentialForm::C12MpCat5Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
    };
    let kem_ctx_form = DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::KemEncapsulation,
        authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        credential_form: CredentialForm::C12MpCat5Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
    };
    let geometry_form = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::SixtyFour,
    };
    let expected_wrap_in_form = SidecarWrapInputForm {
        wrap_context_form: wrap_ctx_form,
        encapsulated_key_slot: SidecarKeySlotForm {
            credential_form: CredentialForm::C12MpCat5Asset,
            custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
        },
        piece_group_key_slot: SidecarPieceGroupKeySlotForm {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
        },
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        group_index_form: GroupIndexForm::EvmAbi,
        capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
    };
    let expected_unwrap_in_form = SidecarUnwrapInputForm {
        wrap_context_form: wrap_ctx_form,
        encapsulated_key_slot: SidecarKeySlotForm {
            credential_form: CredentialForm::C12MpCat5Asset,
            custody_mode: KeyCustodyLifecycleMode::SingleUseMoveOnly,
        },
        unwrap_source_slot: SidecarUnwrapSourceSlotForm::SidecarEntry(
            SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
        ),
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        group_index_form: GroupIndexForm::EvmAbi,
    };
    let expected_build_in_form = SidecarBuildInputForm {
        wrap_context_form: wrap_ctx_form,
        kem_encapsulation_context_form: Some(kem_ctx_form),
        compatibility_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        deployment_id_custody: KeyCustodyLifecycleMode::MultiUseInMemory,
        parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
        piece_geometry_form: geometry_form,
        group_index_form: GroupIndexForm::EvmAbi,
        ciphertext_root_form: MerkleRootForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        plaintext_commitment_form: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        build_source_slot: SidecarBuildSourceSlotForm::EncapsulateAndWrap {
            piece_group_key_slot: SidecarPieceGroupKeySlotForm {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
            },
        },
        keyed_verification_secret_form: None,
    };
    let expected_bundle_form = HeaderSidecarBundleForm {
        authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
        piece_geometry_form: geometry_form,
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        merkle_codec_kind: MerkleCodecKind::EvmAbi,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
    };
    let expected_validate_in_form = SidecarValidateInputForm {
        hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        release_compatibility_set_form: Some(
            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
        ),
        compatibility_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
        piece_geometry_form: geometry_form,
        group_index_form: None,
        sidecar_root_form: MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        locator_set_kind: SidecarLocatorSetKind::MerkleStreamNativeOnly,
        swarm_codec_kind: SwarmCodecKind::EvmAbi,
        verification_carrier_form: SidecarVerificationCarrierForm::FullBundle(expected_bundle_form),
    };
    let expected_wrap_out_form = SidecarWrapOutputForm {
        wrapped_piece_group_key_form:
            WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
        sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
    };
    let expected_unwrap_out_form = SidecarUnwrapOutputForm {
        emitted_piece_group_key_slot: SidecarPieceGroupKeySlotForm {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            custody_mode: KeyCustodyLifecycleMode::SingleUseMoveOnly,
        },
    };
    let expected_validate_out_form = ValidatedSidecarGateForm {
        hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        release_admission_policy: SidecarReleaseAdmissionPolicy::EnforceReleaseSet(
            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
        ),
        entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
        piece_geometry_form: geometry_form,
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        merkle_codec_kind: MerkleCodecKind::EvmAbi,
        swarm_codec_kind: SwarmCodecKind::EvmAbi,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
        locator_set_kind: SidecarLocatorSetKind::MerkleStreamNativeOnly,
        target_scope: SidecarValidationTargetScope::FullSidecarBundle,
    };

    let wrap_payload = build_wrap_piece_group_key_payload(Default::default());
    let unwrap_payload = build_unwrap_piece_group_key_payload(Default::default());
    let zero_group_build_in = build_build_header_sidecar_input(BuildHeaderSidecarInputOverrides {
        build_source: Some(SidecarBuildSourceInput::EncapsulateAndWrap {
            wrap_context_form: wrap_ctx_form,
            kem_encapsulation_context_form: kem_ctx_form,
            group_index_form: GroupIndexForm::EvmAbi,
            piece_group_key_slot: SidecarPieceGroupKeySlotForm {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
            },
            groups: Vec::new(),
            keyed_verification: None,
        }),
        ..Default::default()
    });
    let build_payload = build_build_header_sidecar_payload(BuildHeaderSidecarPayloadOverrides {
        input: Some(zero_group_build_in),
        ..Default::default()
    });
    let validate_payload = build_validate_manifest_and_sidecar_payload(Default::default());

    let slice_form = MerkleVerifiedSliceForm::Sidecar {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let validate_slice_in =
        build_validate_manifest_and_sidecar_input(ValidateManifestAndSidecarInputOverrides {
            target_group_index: Some(Some(
                protocol_products::piece_geometry::build_group_index_product(
                    protocol_products::piece_geometry::GroupIndexProductOverrides {
                        form: Some(GroupIndexForm::EvmAbi),
                        view: None,
                    },
                ),
            )),
            verification_carrier: Some(SidecarVerificationCarrierInput::VerifiedGroupSlice {
                verified_slice: build_merkle_verified_slice_product(
                    MerkleVerifiedSliceProductConstructorParamsOverrides {
                        form: Some(slice_form),
                        view: None,
                    },
                ),
                candidate_entry: build_sidecar_entry_product(
                    SidecarEntryProductConstructorParamsOverrides {
                        form_descriptor: Some(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
                        view: None,
                    },
                ),
                candidate_keyed_verification_entry: None,
            }),
            ..Default::default()
        });

    let wrap_out = build_wrap_piece_group_key_output(Default::default());
    let unwrap_out = build_unwrap_piece_group_key_output(Default::default());
    let build_out = build_build_header_sidecar_output(Default::default());
    let validate_out = build_validate_manifest_and_sidecar_output(Default::default());

    // Act
    let wrap_form = wrap_payload.input.received_input_form();
    let wrap_payload_form = wrap_payload.received_input_form();
    let wrap_stage_in = SidecarStageInput::WrapPieceGroupKey(wrap_payload.input);
    let unwrap_form = unwrap_payload.input.received_input_form();
    let unwrap_payload_form = unwrap_payload.received_input_form();
    let unwrap_stage_in = SidecarStageInput::UnwrapPieceGroupKey(unwrap_payload.input);
    let build_form = build_payload.input.received_input_form();
    let build_payload_form = build_payload.received_input_form();
    let build_stage_in = SidecarStageInput::BuildHeaderSidecar(build_payload.input);
    let validate_form = validate_payload.input.received_input_form();
    let validate_payload_form = validate_payload.received_input_form();
    let validate_stage_in = SidecarStageInput::ValidateManifestAndSidecar(validate_payload.input);
    let validate_slice_form = validate_slice_in.received_input_form();

    let wrap_out_form = wrap_out.emitted_output_form();
    let unwrap_out_form = unwrap_out.emitted_output_form();
    let build_out_form = build_out.emitted_output_form();
    let validate_out_form = validate_out.emitted_output_form();
    let stage_wrap_out = SidecarStageOutput::WrapPieceGroupKey(wrap_out);
    let stage_unwrap_out = SidecarStageOutput::UnwrapPieceGroupKey(unwrap_out);
    let stage_build_out = SidecarStageOutput::BuildHeaderSidecar(build_out);
    let stage_validate_out = SidecarStageOutput::ValidateManifestAndSidecar(validate_out);

    // Assert
    assert_eq!(wrap_form, expected_wrap_in_form);
    assert_eq!(wrap_payload_form, expected_wrap_in_form);
    assert_eq!(
        wrap_stage_in.operation_kind(),
        SidecarStageOperationKind::WrapPieceGroupKey
    );
    assert_eq!(
        wrap_stage_in.received_input_form(),
        SidecarStageInputForm::WrapPieceGroupKey(expected_wrap_in_form)
    );
    assert_eq!(unwrap_form, expected_unwrap_in_form);
    assert_eq!(unwrap_payload_form, expected_unwrap_in_form);
    assert_eq!(
        unwrap_stage_in.operation_kind(),
        SidecarStageOperationKind::UnwrapPieceGroupKey
    );
    assert_eq!(
        unwrap_stage_in.received_input_form(),
        SidecarStageInputForm::UnwrapPieceGroupKey(expected_unwrap_in_form)
    );
    assert_eq!(build_form, expected_build_in_form);
    assert_eq!(build_payload_form, expected_build_in_form);
    assert_eq!(
        build_stage_in.operation_kind(),
        SidecarStageOperationKind::BuildHeaderSidecar
    );
    assert_eq!(
        build_stage_in.received_input_form(),
        SidecarStageInputForm::BuildHeaderSidecar(expected_build_in_form)
    );
    assert_eq!(validate_form, expected_validate_in_form);
    assert_eq!(validate_payload_form, expected_validate_in_form);
    assert_eq!(
        validate_stage_in.operation_kind(),
        SidecarStageOperationKind::ValidateManifestAndSidecar
    );
    assert_eq!(
        validate_stage_in.received_input_form(),
        SidecarStageInputForm::ValidateManifestAndSidecar(expected_validate_in_form)
    );
    assert_eq!(
        validate_slice_form.group_index_form,
        Some(GroupIndexForm::EvmAbi)
    );
    assert_eq!(
        validate_slice_form.verification_carrier_form,
        SidecarVerificationCarrierForm::VerifiedGroupSlice {
            slice_form,
            entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
        }
    );

    assert_eq!(wrap_out_form, expected_wrap_out_form);
    assert_eq!(
        stage_wrap_out.operation_kind(),
        SidecarStageOperationKind::WrapPieceGroupKey
    );
    assert_eq!(
        stage_wrap_out.emitted_output_form(),
        SidecarStageOutputForm::WrapPieceGroupKey(expected_wrap_out_form)
    );
    assert_eq!(unwrap_out_form, expected_unwrap_out_form);
    assert_eq!(
        stage_unwrap_out.operation_kind(),
        SidecarStageOperationKind::UnwrapPieceGroupKey
    );
    assert_eq!(
        stage_unwrap_out.emitted_output_form(),
        SidecarStageOutputForm::UnwrapPieceGroupKey(expected_unwrap_out_form)
    );
    assert_eq!(build_out_form, expected_bundle_form);
    assert_eq!(
        stage_build_out.operation_kind(),
        SidecarStageOperationKind::BuildHeaderSidecar
    );
    assert_eq!(
        stage_build_out.emitted_output_form(),
        SidecarStageOutputForm::BuildHeaderSidecar(expected_bundle_form)
    );
    assert_eq!(validate_out_form, expected_validate_out_form);
    assert_eq!(
        stage_validate_out.operation_kind(),
        SidecarStageOperationKind::ValidateManifestAndSidecar
    );
    assert_eq!(
        stage_validate_out.emitted_output_form(),
        SidecarStageOutputForm::ValidateManifestAndSidecar(expected_validate_out_form)
    );
} // operation_and_unified_input_and_output_form_projections_match_across_all_operations
