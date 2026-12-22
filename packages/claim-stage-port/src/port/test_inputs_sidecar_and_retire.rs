//! Unit tests for move-only [`AddSidecarInput`] and [`RetireParameterSetInput`] validation, pre-effect single-use recovery, non-decoding slot form projections, and secret-free diagnostics in [`super`].

use std::collections::BTreeMap;
use std::error::Error;

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::ParameterSetDigestFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, SignedIntentConstructorParamsOverrides,
    SignedIntentFormDescriptor, build_signed_intent_product,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::declaration::{
    ClaimStageInputFormDescriptor, ClaimStageInputSlot, ClaimStageOperation, SidecarMutationPolicy,
};
use crate::error::{
    ClaimStageError, ClaimStagePreEffectRefusalDetail, ClaimStagePreEffectRefusalParams,
    ClaimStageSlot, ClaimStageUnconsumedInputs,
};

use super::interface::{AddSidecarInput, RetireParameterSetInput};
use super::mock::{
    AddSidecarInputConstructorParamsOverrides, ClaimStageSidecarBundleConstructorParamsOverrides,
    RetireParameterSetInputConstructorParamsOverrides, build_add_sidecar_input_constructor_params,
    build_claim_stage_sidecar_bundle, build_retire_parameter_set_input_constructor_params,
};

fn assert_receipt_form_refusal(
    case_name: &str,
    actual: ClaimStageError,
    operation: ClaimStageOperation,
    expected_slot: ClaimStageInputSlot,
    expected_for_outer: ClaimStageUnconsumedInputs,
    expected_for_extract: ClaimStageUnconsumedInputs,
) {
    let expected = ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
        detail: ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
            operation,
            expected_slot: ClaimStageSlot::Input(expected_slot),
        },
        unconsumed_inputs: expected_for_outer,
    });
    assert_eq!(actual, expected, "case `{case_name}` outer error mismatch");
    assert!(
        actual.source().is_none(),
        "case `{case_name}` expected source() == None"
    );
    assert_eq!(
        actual.into_unconsumed_inputs(),
        expected_for_extract,
        "case `{case_name}` extracted unconsumed inputs mismatch"
    );
}

/// Covers: PC-05, CD-06, LC-09, X33, BRANCH-ADD-SIDECAR-INPUT-REFUSED-RECOVERING-SINGLE-USE, BRANCH-ADD-SIDECAR-INPUT-VALID, BRANCH-RETIRE-PARAMETER-SET-INPUT-REFUSED-RECOVERING-SINGLE-USE, BRANCH-RETIRE-PARAMETER-SET-INPUT-VALID
/// Contract: AddSidecarInput and RetireParameterSetInput enforce chain alignment and AppendForNewlyLiveSet policy, recover SignedIntentOnly unchanged on refusal, and expose exact slot projections, readers, and secret-free Display/Debug when valid.
/// Arrange: chain-mismatched and wrong-mutation-policy AddSidecar params, chain-mismatched RetireParameterSet params, and valid params for both operations.
/// Act: invoke try_new on invalid and valid cases, verify whole-error refusal and single-use recovery, and inspect readers, input_slot_forms, and Display/Debug on valid inputs.
/// Assert: refusals match whole expected ClaimStageError with source() == None and recovered SignedIntentOnly; valid inputs expose readers, exact 3-slot and 2-slot form maps, secret-free Display/Debug, and exact recovered intents.
#[test]
fn add_sidecar_and_retire_parameter_set_inputs_validate_and_recover_intent() {
    // Arrange
    let bad_sidecar_chain =
        build_add_sidecar_input_constructor_params(AddSidecarInputConstructorParamsOverrides {
            intent: Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                    view: None,
                },
            )),
            ..Default::default()
        });
    let bad_sidecar_policy =
        build_add_sidecar_input_constructor_params(AddSidecarInputConstructorParamsOverrides {
            sidecar_bundle: Some(build_claim_stage_sidecar_bundle(
                ClaimStageSidecarBundleConstructorParamsOverrides {
                    mutation_policy: Some(SidecarMutationPolicy::FullLiveSetCoverage),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let valid_sidecar_params = build_add_sidecar_input_constructor_params(Default::default());
    let expected_sidecar_card = valid_sidecar_params.escrow_hash_card.clone();
    let expected_sidecar_bundle = valid_sidecar_params.sidecar_bundle.clone();
    let bad_retire_chain = build_retire_parameter_set_input_constructor_params(
        RetireParameterSetInputConstructorParamsOverrides {
            intent: Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                    view: None,
                },
            )),
            ..Default::default()
        },
    );
    let valid_retire_params =
        build_retire_parameter_set_input_constructor_params(Default::default());
    let expected_retire_card = valid_retire_params.escrow_hash_card.clone();
    let expected_retiring_digest = valid_retire_params.retiring_parameter_set_digest.clone();
    let expected_hash_card_form = ClaimStageInputFormDescriptor::EscrowHashCard {
        hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        chain_forms: SuiteChainFormsIdentifier::ChainPq,
        authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        geometry_form: PieceGeometryForm::EvmAbi {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::TwoFiftySix,
        },
        plaintext_disclosure: PlaintextRootDisclosureMode::Public,
    };

    // Act
    let sidecar_chain_err = AddSidecarInput::try_new(bad_sidecar_chain).unwrap_err();
    let sidecar_policy_err = AddSidecarInput::try_new(bad_sidecar_policy).unwrap_err();
    let sidecar_ok = AddSidecarInput::try_new(valid_sidecar_params).expect("valid add sidecar");
    let sidecar_debug = format!("{sidecar_ok:?}");
    let retire_chain_err = RetireParameterSetInput::try_new(bad_retire_chain).unwrap_err();
    let retire_ok =
        RetireParameterSetInput::try_new(valid_retire_params).expect("valid retire param set");
    let retire_debug = format!("{retire_ok:?}");

    // Assert
    let [expected_evm_outer, expected_evm_extract] = std::array::from_fn(|_| {
        ClaimStageUnconsumedInputs::SignedIntentOnly(Box::new(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                view: None,
            },
        )))
    });
    assert_receipt_form_refusal(
        "add_sidecar_chain_mismatch",
        sidecar_chain_err,
        ClaimStageOperation::AddSidecar,
        ClaimStageInputSlot::Intent,
        expected_evm_outer,
        expected_evm_extract,
    );
    let [expected_pq_outer, expected_pq_extract] = std::array::from_fn(|_| {
        ClaimStageUnconsumedInputs::SignedIntentOnly(Box::new(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                view: None,
            },
        )))
    });
    assert_receipt_form_refusal(
        "add_sidecar_mutation_policy",
        sidecar_policy_err,
        ClaimStageOperation::AddSidecar,
        ClaimStageInputSlot::SidecarBundle,
        expected_pq_outer,
        expected_pq_extract,
    );
    assert_eq!(sidecar_ok.escrow_hash_card(), &expected_sidecar_card);
    assert_eq!(sidecar_ok.sidecar_bundle(), &expected_sidecar_bundle);
    assert_eq!(
        sidecar_ok.intent().form_descriptor(),
        SignedIntentFormDescriptor::PqNativeMlDsa87
    );
    assert_eq!(
        sidecar_ok.input_slot_forms(),
        BTreeMap::from([
            (
                ClaimStageInputSlot::Intent,
                ClaimStageInputFormDescriptor::Intent {
                    intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
                    caip2_namespace: Caip2ChainNamespace::ChainPq,
                    action_kind: IntentActionKind::AddSidecar,
                    replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                    single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
                },
            ),
            (ClaimStageInputSlot::EscrowHashCard, expected_hash_card_form),
            (
                ClaimStageInputSlot::SidecarBundle,
                ClaimStageInputFormDescriptor::SidecarBundle {
                    sidecar_entry_form: SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetKmac256,
                    capsule_form: CapsuleFormDescriptor::BonehBoyenBls12_381Asset,
                    wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                    sidecar_root_form: MerkleRootForm::Sidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    },
                    sidecar_locator_form: SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    },
                    mutation_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
                },
            ),
        ])
    );
    assert_eq!(
        sidecar_ok.to_string(),
        format!(
            "AddSidecarInput(intent={}, mutation_policy={})",
            SignedIntentFormDescriptor::PqNativeMlDsa87.name(),
            SidecarMutationPolicy::AppendForNewlyLiveSet.name()
        )
    );
    assert!(sidecar_debug.contains("AddSidecarInput"));
    assert!(!sidecar_debug.contains("bytes"));
    assert_eq!(
        sidecar_ok.into_unconsumed_inputs(),
        ClaimStageUnconsumedInputs::SignedIntentOnly(Box::new(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                view: None,
            },
        )))
    );

    let [expected_retire_outer, expected_retire_extract] = std::array::from_fn(|_| {
        ClaimStageUnconsumedInputs::SignedIntentOnly(Box::new(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                view: None,
            },
        )))
    });
    assert_receipt_form_refusal(
        "retire_parameter_set_chain_mismatch",
        retire_chain_err,
        ClaimStageOperation::RetireParameterSet,
        ClaimStageInputSlot::Intent,
        expected_retire_outer,
        expected_retire_extract,
    );
    assert_eq!(retire_ok.escrow_hash_card(), &expected_retire_card);
    assert_eq!(
        retire_ok.retiring_parameter_set_digest(),
        &expected_retiring_digest
    );
    assert_eq!(
        retire_ok.intent().form_descriptor(),
        SignedIntentFormDescriptor::PqNativeMlDsa87
    );
    assert_eq!(
        retire_ok.input_slot_forms(),
        BTreeMap::from([
            (
                ClaimStageInputSlot::Intent,
                ClaimStageInputFormDescriptor::Intent {
                    intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
                    caip2_namespace: Caip2ChainNamespace::ChainPq,
                    action_kind: IntentActionKind::RetireParameterSet,
                    replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                    single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
                },
            ),
            (ClaimStageInputSlot::EscrowHashCard, expected_hash_card_form),
        ])
    );
    assert_eq!(
        retire_ok.to_string(),
        format!(
            "RetireParameterSetInput(intent={}, retiring_digest_form={})",
            SignedIntentFormDescriptor::PqNativeMlDsa87.name(),
            ParameterSetDigestFormDescriptor::CanonicalBytes64.name()
        )
    );
    assert!(retire_debug.contains("RetireParameterSetInput"));
    assert!(!retire_debug.contains("bytes"));
    assert_eq!(
        retire_ok.into_unconsumed_inputs(),
        ClaimStageUnconsumedInputs::SignedIntentOnly(Box::new(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                view: None,
            },
        )))
    );
} // add_sidecar_and_retire_parameter_set_inputs_validate_and_recover_intent
