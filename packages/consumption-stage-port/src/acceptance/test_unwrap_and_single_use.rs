//! Unit tests for pairwise envelope algebra refusal, unwrap input-slot form mismatches, and single-use decrypt form admission in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::capsule_and_key_forms::{
    BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES, SidecarEntryFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::ParameterSetFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopeSecretKeyFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, MerkleVerificationSecretForm,
    MerkleVerifiedSliceForm,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::declaration::{
    ConsumptionInputSlot, ConsumptionOperationKind,
    ConsumptionStageMemberDeclarationConstructorParamsOverrides,
    ConsumptionStagePlanParamsConstructorParamsOverrides,
    build_consumption_stage_member_declaration, build_consumption_stage_plan_params,
};

use super::{
    ConsumptionStageCompositionRefusal, ConsumptionStageInputForms,
    EvaluateIntervalZeroizationInputFormsOverrides, UnwrapAndDecryptGroupInputFormsOverrides,
    admit_consumption_stage_composition, build_evaluate_interval_zeroization_input_forms,
    build_unwrap_and_decrypt_group_input_forms,
};

/// Covers: CR-04, EC-06, BRANCH-ACCEPT-PAIRWISE-ENVELOPE-ALGEBRA-REFUSED
/// Contract: admit_consumption_stage_composition explicitly refuses Q17g pairwise device-pairing envelope and secret-key algebras on UnwrapCredentialAndDecryptGroup before generic slot-equality checks, evaluating Envelope ahead of EnvelopeSecretKey.
/// Arrange: default declaration, default UnwrapCredentialAndDecryptGroup plan, and table of pairwise envelope and secret-key input overrides.
/// Act: invoke admit_consumption_stage_composition for each row.
/// Assert: every row returns Err(PairwiseEnvelopeAlgebraRefused { slot, algebra }) with Envelope checked ahead of EnvelopeSecretKey.
#[test]
fn admit_refuses_pairwise_envelope_algebras_before_generic_slot_mismatch() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(
        ConsumptionStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let plan = build_consumption_stage_plan_params(
        ConsumptionStagePlanParamsConstructorParamsOverrides::default(),
    );
    let cases = [
        (
            "BRANCH-ACCEPT-PAIRWISE-ENVELOPE-ALGEBRA-REFUSED: pairwise envelope precedes pairwise secret key and hash-card mismatch",
            ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(
                build_unwrap_and_decrypt_group_input_forms(
                    UnwrapAndDecryptGroupInputFormsOverrides {
                        hash_card_form: Some(
                            DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                        ),
                        envelope_form: Some(
                            EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
                        ),
                        envelope_secret_key_form: Some(
                            EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
                        ),
                        ..Default::default()
                    },
                ),
            ),
            ConsumptionStageCompositionRefusal::PairwiseEnvelopeAlgebraRefused {
                slot: ConsumptionInputSlot::Envelope,
                algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            },
        ),
        (
            "BRANCH-ACCEPT-PAIRWISE-ENVELOPE-ALGEBRA-REFUSED: pairwise envelope_secret_key alone",
            ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(
                build_unwrap_and_decrypt_group_input_forms(
                    UnwrapAndDecryptGroupInputFormsOverrides {
                        envelope_secret_key_form: Some(
                            EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
                        ),
                        ..Default::default()
                    },
                ),
            ),
            ConsumptionStageCompositionRefusal::PairwiseEnvelopeAlgebraRefused {
                slot: ConsumptionInputSlot::EnvelopeSecretKey,
                algebra: EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
            },
        ),
    ];

    // Act & Assert
    for (label, inputs, expected) in cases {
        let result = admit_consumption_stage_composition(&declaration, &plan, &inputs);
        assert_eq!(result, Err(expected), "case failed: {label}");
    }
} // admit_refuses_pairwise_envelope_algebras_before_generic_slot_mismatch

/// Covers: IC-05, EC-01, EC-02, EC-06, EC-07, CR-01, CR-04, CR-08, BRANCH-ACCEPT-UNWRAP-SLOT-FORM-MISMATCH
/// Contract: admit_consumption_stage_composition refuses any received unwrap slot form disagreeing with plan_params and names the exact offending ConsumptionInputSlot in checked order.
/// Arrange: default declaration, default UnwrapCredentialAndDecryptGroup plan, and table overriding each of the 17 checked unwrap slots individually.
/// Act: invoke admit_consumption_stage_composition for each row.
/// Assert: every row returns Err(InputSlotFormMismatch { slot }) naming its exact ConsumptionInputSlot.
#[test]
fn admit_refuses_unwrap_input_slot_form_mismatches_for_every_slot_in_order() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(
        ConsumptionStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let plan = build_consumption_stage_plan_params(
        ConsumptionStagePlanParamsConstructorParamsOverrides::default(),
    );
    let cases: [(
        &str,
        UnwrapAndDecryptGroupInputFormsOverrides,
        ConsumptionInputSlot,
    ); 17] = [
        (
            "BRANCH-ACCEPT-UNWRAP-SLOT-FORM-MISMATCH: hash_card_form",
            UnwrapAndDecryptGroupInputFormsOverrides {
                hash_card_form: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                ..Default::default()
            },
            ConsumptionInputSlot::HashCard,
        ),
        (
            "BRANCH-ACCEPT-UNWRAP-SLOT-FORM-MISMATCH: compatibility_statement_form",
            UnwrapAndDecryptGroupInputFormsOverrides {
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::HybridDualCombiner,
                ),
                ..Default::default()
            },
            ConsumptionInputSlot::CompatibilityStatement,
        ),
        (
            "BRANCH-ACCEPT-UNWRAP-SLOT-FORM-MISMATCH: release_set_form",
            UnwrapAndDecryptGroupInputFormsOverrides {
                release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
                ..Default::default()
            },
            ConsumptionInputSlot::ReleaseCompatibilitySet,
        ),
        (
            "BRANCH-ACCEPT-UNWRAP-SLOT-FORM-MISMATCH: piece_geometry_form",
            UnwrapAndDecryptGroupInputFormsOverrides {
                piece_geometry_form: Some(PieceGeometryForm::FieldFrame {
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    extent_width: ExtentWireWidth::SixtyFour,
                }),
                ..Default::default()
            },
            ConsumptionInputSlot::PieceGeometry,
        ),
        (
            "BRANCH-ACCEPT-UNWRAP-SLOT-FORM-MISMATCH: group_index_form",
            UnwrapAndDecryptGroupInputFormsOverrides {
                group_index_form: Some(GroupIndexForm::FieldFrame),
                ..Default::default()
            },
            ConsumptionInputSlot::GroupIndex,
        ),
        (
            "BRANCH-ACCEPT-UNWRAP-SLOT-FORM-MISMATCH: sidecar_entry_form",
            UnwrapAndDecryptGroupInputFormsOverrides {
                sidecar_entry_form: Some(SidecarEntryFormDescriptor::C12MpCat3AssetKmac256),
                ..Default::default()
            },
            ConsumptionInputSlot::SidecarEntry,
        ),
        (
            "BRANCH-ACCEPT-UNWRAP-SLOT-FORM-MISMATCH: sidecar_root_form",
            UnwrapAndDecryptGroupInputFormsOverrides {
                sidecar_root_form: Some(MerkleRootForm::Sidecar {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::EvmAbi,
                }),
                ..Default::default()
            },
            ConsumptionInputSlot::MerkleRoot,
        ),
        (
            "BRANCH-ACCEPT-UNWRAP-SLOT-FORM-MISMATCH: ciphertext_slice_form",
            UnwrapAndDecryptGroupInputFormsOverrides {
                ciphertext_slice_form: Some(MerkleVerifiedSliceForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::EvmAbi,
                }),
                ..Default::default()
            },
            ConsumptionInputSlot::CiphertextSlice,
        ),
        (
            "BRANCH-ACCEPT-UNWRAP-SLOT-FORM-MISMATCH: sidecar_slice_form",
            UnwrapAndDecryptGroupInputFormsOverrides {
                sidecar_slice_form: Some(MerkleVerifiedSliceForm::Sidecar {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::EvmAbi,
                }),
                ..Default::default()
            },
            ConsumptionInputSlot::SidecarSlice,
        ),
        (
            "BRANCH-ACCEPT-UNWRAP-SLOT-FORM-MISMATCH: plaintext_root_form",
            UnwrapAndDecryptGroupInputFormsOverrides {
                plaintext_root_form: Some(MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                }),
                ..Default::default()
            },
            ConsumptionInputSlot::MerkleRoot,
        ),
        (
            "BRANCH-ACCEPT-UNWRAP-SLOT-FORM-MISMATCH: plaintext_outboard_form",
            UnwrapAndDecryptGroupInputFormsOverrides {
                plaintext_outboard_form: Some(None),
                ..Default::default()
            },
            ConsumptionInputSlot::PlaintextOutboard,
        ),
        (
            "BRANCH-ACCEPT-UNWRAP-SLOT-FORM-MISMATCH: verification_secret_form",
            UnwrapAndDecryptGroupInputFormsOverrides {
                verification_secret_form: Some(Some(MerkleVerificationSecretForm {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                })),
                ..Default::default()
            },
            ConsumptionInputSlot::VerificationSecret,
        ),
        (
            "BRANCH-ACCEPT-UNWRAP-SLOT-FORM-MISMATCH: ciphertext_locator_form",
            UnwrapAndDecryptGroupInputFormsOverrides {
                ciphertext_locator_form: Some(SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: SwarmCodecKind::EvmAbi,
                }),
                ..Default::default()
            },
            ConsumptionInputSlot::SwarmLocator,
        ),
        (
            "BRANCH-ACCEPT-UNWRAP-SLOT-FORM-MISMATCH: sidecar_locator_form",
            UnwrapAndDecryptGroupInputFormsOverrides {
                sidecar_locator_form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: SwarmCodecKind::EvmAbi,
                }),
                ..Default::default()
            },
            ConsumptionInputSlot::SwarmLocator,
        ),
        (
            "BRANCH-ACCEPT-UNWRAP-SLOT-FORM-MISMATCH: parameter_set_form",
            UnwrapAndDecryptGroupInputFormsOverrides {
                parameter_set_form: Some(ParameterSetFormDescriptor::C12MpCat3Asset),
                ..Default::default()
            },
            ConsumptionInputSlot::ParameterSet,
        ),
        (
            "BRANCH-ACCEPT-UNWRAP-SLOT-FORM-MISMATCH: envelope_form",
            UnwrapAndDecryptGroupInputFormsOverrides {
                envelope_form: Some(EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe),
                ..Default::default()
            },
            ConsumptionInputSlot::Envelope,
        ),
        (
            "BRANCH-ACCEPT-UNWRAP-SLOT-FORM-MISMATCH: envelope_secret_key_form",
            UnwrapAndDecryptGroupInputFormsOverrides {
                envelope_secret_key_form: Some(
                    EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient,
                ),
                ..Default::default()
            },
            ConsumptionInputSlot::EnvelopeSecretKey,
        ),
    ];

    // Act & Assert
    for (label, overrides, expected_slot) in cases {
        let inputs = ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(
            build_unwrap_and_decrypt_group_input_forms(overrides),
        );
        let result = admit_consumption_stage_composition(&declaration, &plan, &inputs);
        assert_eq!(
            result,
            Err(ConsumptionStageCompositionRefusal::InputSlotFormMismatch {
                slot: expected_slot,
            }),
            "case failed: {label}"
        );
    }
} // admit_refuses_unwrap_input_slot_form_mismatches_for_every_slot_in_order

/// Covers: EC-08, CR-01, BRANCH-ACCEPT-SINGLE-USE-DECRYPT-FORM-REFUSED
/// Contract: admit_consumption_stage_composition refuses public, custody-protected, non-decrypt, unaccepted, or (solely on unwrap) plan-mismatched single-use decrypt forms across UnwrapCredentialAndDecryptGroup and EvaluateIntervalZeroization.
/// Arrange: default declaration, unwrap and zeroization plans, and table of refused single-use form inputs.
/// Act: invoke admit_consumption_stage_composition for each row.
/// Assert: every row returns the exact NonMemoryOnlySingleUseDecryptFormRefused, SingleUseDecryptFormNotAccepted, or InputSlotFormMismatch refusal.
#[test]
fn admit_refuses_invalid_unaccepted_or_mismatched_single_use_decrypt_forms() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(
        ConsumptionStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let unwrap_plan = build_consumption_stage_plan_params(
        ConsumptionStagePlanParamsConstructorParamsOverrides::default(),
    );
    let zeroize_plan =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            operation: Some(ConsumptionOperationKind::EvaluateIntervalZeroization),
            ..Default::default()
        });
    let public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 8,
    };
    let custody_protected_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: 64,
        },
    };
    let non_decrypt_memory_only_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::CipherState {
            declared_byte_length: 32,
        },
    };
    let unaccepted_memory_only_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 32,
        },
    };
    let accepted_but_plan_mismatched_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES,
        },
    };
    let cases = [
        (
            "BRANCH-ACCEPT-SINGLE-USE-DECRYPT-FORM-REFUSED: unwrap public single-use form",
            &unwrap_plan,
            ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(
                build_unwrap_and_decrypt_group_input_forms(
                    UnwrapAndDecryptGroupInputFormsOverrides {
                        single_use_decrypt_forms: Some(BTreeSet::from([public_form])),
                        ..Default::default()
                    },
                ),
            ),
            ConsumptionStageCompositionRefusal::NonMemoryOnlySingleUseDecryptFormRefused {
                actual_form: public_form,
            },
        ),
        (
            "BRANCH-ACCEPT-SINGLE-USE-DECRYPT-FORM-REFUSED: zeroize custody-protected form",
            &zeroize_plan,
            ConsumptionStageInputForms::EvaluateIntervalZeroization(
                build_evaluate_interval_zeroization_input_forms(
                    EvaluateIntervalZeroizationInputFormsOverrides {
                        live_single_use_forms: Some(BTreeSet::from([custody_protected_form])),
                        ..Default::default()
                    },
                ),
            ),
            ConsumptionStageCompositionRefusal::NonMemoryOnlySingleUseDecryptFormRefused {
                actual_form: custody_protected_form,
            },
        ),
        (
            "BRANCH-ACCEPT-SINGLE-USE-DECRYPT-FORM-REFUSED: unwrap non-decrypt MemoryOnly CipherState",
            &unwrap_plan,
            ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(
                build_unwrap_and_decrypt_group_input_forms(
                    UnwrapAndDecryptGroupInputFormsOverrides {
                        single_use_decrypt_forms: Some(BTreeSet::from([
                            non_decrypt_memory_only_form,
                        ])),
                        ..Default::default()
                    },
                ),
            ),
            ConsumptionStageCompositionRefusal::NonMemoryOnlySingleUseDecryptFormRefused {
                actual_form: non_decrypt_memory_only_form,
            },
        ),
        (
            "BRANCH-ACCEPT-SINGLE-USE-DECRYPT-FORM-REFUSED: zeroize unaccepted MemoryOnly form",
            &zeroize_plan,
            ConsumptionStageInputForms::EvaluateIntervalZeroization(
                build_evaluate_interval_zeroization_input_forms(
                    EvaluateIntervalZeroizationInputFormsOverrides {
                        live_single_use_forms: Some(BTreeSet::from([unaccepted_memory_only_form])),
                        ..Default::default()
                    },
                ),
            ),
            ConsumptionStageCompositionRefusal::SingleUseDecryptFormNotAccepted {
                actual_form: unaccepted_memory_only_form,
            },
        ),
        (
            "BRANCH-ACCEPT-SINGLE-USE-DECRYPT-FORM-REFUSED: unwrap accepted but plan-mismatched form",
            &unwrap_plan,
            ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(
                build_unwrap_and_decrypt_group_input_forms(
                    UnwrapAndDecryptGroupInputFormsOverrides {
                        single_use_decrypt_forms: Some(BTreeSet::from([
                            accepted_but_plan_mismatched_form,
                        ])),
                        ..Default::default()
                    },
                ),
            ),
            ConsumptionStageCompositionRefusal::InputSlotFormMismatch {
                slot: ConsumptionInputSlot::SingleUseDecryptInput,
            },
        ),
    ];

    // Act & Assert
    for (label, plan, inputs, expected) in cases {
        let result = admit_consumption_stage_composition(&declaration, plan, &inputs);
        assert_eq!(result, Err(expected), "case failed: {label}");
    }
} // admit_refuses_invalid_unaccepted_or_mismatched_single_use_decrypt_forms
