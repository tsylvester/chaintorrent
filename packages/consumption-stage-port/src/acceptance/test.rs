//! Unit tests for closed-set ordering, spellings, input-form operation projection, function mock conformance, and admitted consumption-stage compositions in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES, PIECE_GROUP_KEY_ENCODED_BYTES,
};
use protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor;
use protocol_products::deployment_identity::{
    IntervalIndexFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleRootForm,
    MerkleVerificationSecretForm, PlaintextRootDisclosureMode,
};

use crate::declaration::{
    AttemptContextFormSummaryOverrides, ConsumptionInnerFamilyKind, ConsumptionInputSlot,
    ConsumptionOperationKind, ConsumptionOutputFormDescriptor, ConsumptionOutputInheritance,
    ConsumptionStageMemberDeclarationConstructorParamsOverrides,
    ConsumptionStagePlanParamsConstructorParamsOverrides, DecryptedPlaintextOutputForm,
    PieceAcquisitionReceiptFormParamsOverrides, PreDecapsulationReceiptFormParamsOverrides,
    build_attempt_context_form_summary, build_consumption_stage_member_declaration,
    build_consumption_stage_plan_params, build_piece_acquisition_receipt_form_descriptor,
    build_pre_decapsulation_receipt_form_descriptor,
};

use super::{
    AdmitConsumptionStageCompositionFn, AuthorizeAttemptInputFormsOverrides,
    ConsumptionFreshnessWindowKind, ConsumptionStageInputForms,
    EvaluateIntervalZeroizationInputFormsOverrides, UnwrapAndDecryptGroupInputFormsOverrides,
    admit_consumption_stage_composition, build_authorize_attempt_input_forms,
    build_evaluate_interval_zeroization_input_forms, build_unwrap_and_decrypt_group_input_forms,
    mock_admit_consumption_stage_composition,
};

/// Covers: IC-05, EC-04, XA-06, BRANCH-CLOSED-SET-ORDER
/// Contract: ConsumptionFreshnessWindowKind::ALL is strictly ascending under derived Ord and matches BTreeSet iteration, and ConsumptionStageInputForms orders deterministically by variant then fields.
/// Arrange: ConsumptionFreshnessWindowKind::ALL and all three ConsumptionStageInputForms variants plus a differing AuthorizeAttempt input set.
/// Act: insert ALL into a BTreeSet, inspect adjacent pairs, and compare ConsumptionStageInputForms values via Ord::cmp.
/// Assert: BTreeSet iteration matches ALL identically in strictly ascending order and ConsumptionStageInputForms ranks AuthorizeAttempt < UnwrapCredentialAndDecryptGroup < EvaluateIntervalZeroization with deterministic field ordering.
#[test]
fn closed_set_order_ranks_freshness_window_kind_and_input_forms_deterministically() {
    // Arrange
    let all = ConsumptionFreshnessWindowKind::ALL;
    let auth_a = ConsumptionStageInputForms::AuthorizeAttempt(build_authorize_attempt_input_forms(
        AuthorizeAttemptInputFormsOverrides::default(),
    ));
    let auth_b = ConsumptionStageInputForms::AuthorizeAttempt(build_authorize_attempt_input_forms(
        AuthorizeAttemptInputFormsOverrides {
            attempt_context_forms: Some(BTreeSet::from([build_attempt_context_form_summary(
                AttemptContextFormSummaryOverrides {
                    interval_index_form: Some(IntervalIndexFormDescriptor::UnconstrainedU64),
                    declared_tier: Some(SettlementTierIdentifier::Hard),
                    ..Default::default()
                },
            )])),
        },
    ));
    let unwrap = ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(
        build_unwrap_and_decrypt_group_input_forms(
            UnwrapAndDecryptGroupInputFormsOverrides::default(),
        ),
    );
    let zeroize = ConsumptionStageInputForms::EvaluateIntervalZeroization(
        build_evaluate_interval_zeroization_input_forms(
            EvaluateIntervalZeroizationInputFormsOverrides::default(),
        ),
    );

    // Act
    let ordered_windows: Vec<ConsumptionFreshnessWindowKind> =
        BTreeSet::from(all).into_iter().collect();
    let ordered_inputs: Vec<ConsumptionStageInputForms> = BTreeSet::from([
        zeroize.clone(),
        unwrap.clone(),
        auth_b.clone(),
        auth_a.clone(),
    ])
    .into_iter()
    .collect();

    // Assert
    assert_eq!(ordered_windows, all.to_vec());
    assert!(all[0] < all[1]);
    assert_eq!(ordered_inputs, vec![auth_a, auth_b, unwrap, zeroize]);
} // closed_set_order_ranks_freshness_window_kind_and_input_forms_deterministically

/// Covers: EC-04, XA-06, BRANCH-FRESHNESS-WINDOW-KIND-SPELLING
/// Contract: ConsumptionFreshnessWindowKind::name maps StateViewTauSoft to "state_view_tau_soft" and WalletAssertionTauWallet to "wallet_assertion_tau_wallet".
/// Arrange: table of both ConsumptionFreshnessWindowKind variants and their expected canonical snake-case spellings.
/// Act: invoke name() for each row.
/// Assert: every row matches its expected distinct canonical spelling.
#[test]
fn freshness_window_kind_name_returns_canonical_snake_case_spellings() {
    // Arrange
    let cases = [
        (
            "BRANCH-FRESHNESS-WINDOW-KIND-SPELLING: state_view_tau_soft",
            ConsumptionFreshnessWindowKind::StateViewTauSoft,
            "state_view_tau_soft",
        ),
        (
            "BRANCH-FRESHNESS-WINDOW-KIND-SPELLING: wallet_assertion_tau_wallet",
            ConsumptionFreshnessWindowKind::WalletAssertionTauWallet,
            "wallet_assertion_tau_wallet",
        ),
    ];

    // Act
    let actual: Vec<(&str, &str, &str)> = cases
        .iter()
        .map(|&(label, kind, expected)| (label, kind.name(), expected))
        .collect();

    // Assert
    for (label, got, expected) in actual {
        assert_eq!(got, expected, "case failed: {label}");
    }
} // freshness_window_kind_name_returns_canonical_snake_case_spellings

/// Covers: IC-05, EC-03, EC-06, EC-08, BRANCH-INPUT-FORMS-OPERATION
/// Contract: ConsumptionStageInputForms::operation maps each input-form variant onto its matching ConsumptionOperationKind.
/// Arrange: table of all three ConsumptionStageInputForms variants and expected ConsumptionOperationKind values.
/// Act: invoke operation() on each row.
/// Assert: every variant projects onto its exact matching ConsumptionOperationKind.
#[test]
fn input_forms_operation_projects_every_variant_onto_matching_operation_kind() {
    // Arrange
    let cases = [
        (
            "BRANCH-INPUT-FORMS-OPERATION: authorize_attempt",
            ConsumptionStageInputForms::AuthorizeAttempt(build_authorize_attempt_input_forms(
                AuthorizeAttemptInputFormsOverrides::default(),
            )),
            ConsumptionOperationKind::AuthorizeAttempt,
        ),
        (
            "BRANCH-INPUT-FORMS-OPERATION: unwrap_credential_and_decrypt_group",
            ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(
                build_unwrap_and_decrypt_group_input_forms(
                    UnwrapAndDecryptGroupInputFormsOverrides::default(),
                ),
            ),
            ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup,
        ),
        (
            "BRANCH-INPUT-FORMS-OPERATION: evaluate_interval_zeroization",
            ConsumptionStageInputForms::EvaluateIntervalZeroization(
                build_evaluate_interval_zeroization_input_forms(
                    EvaluateIntervalZeroizationInputFormsOverrides::default(),
                ),
            ),
            ConsumptionOperationKind::EvaluateIntervalZeroization,
        ),
    ];

    // Act
    let actual: Vec<(&str, ConsumptionOperationKind, ConsumptionOperationKind)> = cases
        .iter()
        .map(|(label, forms, expected)| (*label, forms.operation(), *expected))
        .collect();

    // Assert
    for (label, got, expected) in actual {
        assert_eq!(got, expected, "case failed: {label}");
    }
} // input_forms_operation_projects_every_variant_onto_matching_operation_kind

/// Covers: IC-05, EC-01, EC-02, EC-06, EC-07, EC-08, CR-01, CR-04, CR-08, BRANCH-ACCEPT-UNWRAP-AND-DECRYPT-ADMITTED
/// Contract: both admit_consumption_stage_composition and mock_admit_consumption_stage_composition conform to AdmitConsumptionStageCompositionFn and yield identical DecryptedPieceGroup outputs on default unwrap fixtures.
/// Arrange: default declaration, default UnwrapCredentialAndDecryptGroup plan params, default unwrap input forms, and fn pointers typed as AdmitConsumptionStageCompositionFn.
/// Act: invoke both fn pointers over the default fixtures.
/// Assert: both return identical Ok(ConsumptionOutputFormDescriptor::DecryptedPieceGroup { .. }) outputs.
#[test]
fn mock_admit_consumption_stage_composition_matches_fn_alias_and_real_default_output() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(
        ConsumptionStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let plan_params = build_consumption_stage_plan_params(
        ConsumptionStagePlanParamsConstructorParamsOverrides::default(),
    );
    let input_forms = ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(
        build_unwrap_and_decrypt_group_input_forms(
            UnwrapAndDecryptGroupInputFormsOverrides::default(),
        ),
    );
    let real_fn: AdmitConsumptionStageCompositionFn = admit_consumption_stage_composition;
    let mock_fn: AdmitConsumptionStageCompositionFn = mock_admit_consumption_stage_composition;

    // Act
    let real_result = real_fn(&declaration, &plan_params, &input_forms);
    let mock_result = mock_fn(&declaration, &plan_params, &input_forms);

    // Assert
    assert!(real_result.is_ok());
    assert_eq!(mock_result, real_result);
} // mock_admit_consumption_stage_composition_matches_fn_alias_and_real_default_output

/// Covers: IC-05, EC-03, EC-04, EC-05, XA-06, BRANCH-ACCEPT-AUTHORIZE-ATTEMPT-ADMITTED
/// Contract: admit_consumption_stage_composition computes AttemptAuthorization with AttemptContext deployment/parameter inheritance and Option C1 plaintext_outboard_slot presence matching acquisition_form.
/// Arrange: table of AuthorizeAttempt compositions for Public (multi-context batch) and Absent (None outboard slot) disclosure modes.
/// Act: invoke admit_consumption_stage_composition for each row.
/// Assert: every row returns the exact expected Ok(ConsumptionOutputFormDescriptor::AttemptAuthorization { .. }).
#[test]
fn admit_authorize_attempt_computes_attempt_authorization_output_and_inheritance() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(
        ConsumptionStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let public_plan =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
            ..Default::default()
        });
    let public_inputs = ConsumptionStageInputForms::AuthorizeAttempt(
        build_authorize_attempt_input_forms(AuthorizeAttemptInputFormsOverrides {
            attempt_context_forms: Some(BTreeSet::from([
                build_attempt_context_form_summary(AttemptContextFormSummaryOverrides {
                    interval_index_form: Some(IntervalIndexFormDescriptor::UnconstrainedU64),
                    declared_tier: Some(SettlementTierIdentifier::Soft),
                    ..Default::default()
                }),
                build_attempt_context_form_summary(AttemptContextFormSummaryOverrides {
                    interval_index_form: Some(IntervalIndexFormDescriptor::UnconstrainedU64),
                    declared_tier: Some(SettlementTierIdentifier::Hard),
                    ..Default::default()
                }),
            ])),
        }),
    );
    let absent_plan =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
            pre_decapsulation_form: Some(build_pre_decapsulation_receipt_form_descriptor(
                PreDecapsulationReceiptFormParamsOverrides {
                    hash_card_form: Some(
                        DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                    ),
                    ..Default::default()
                },
            )),
            acquisition_form: Some(build_piece_acquisition_receipt_form_descriptor(
                PieceAcquisitionReceiptFormParamsOverrides {
                    plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Absent),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let absent_inputs = ConsumptionStageInputForms::AuthorizeAttempt(
        build_authorize_attempt_input_forms(AuthorizeAttemptInputFormsOverrides::default()),
    );
    let cases = [
        (
            "BRANCH-ACCEPT-AUTHORIZE-ATTEMPT-ADMITTED: public multi-context batch",
            &public_plan,
            &public_inputs,
            ConsumptionOutputFormDescriptor::AttemptAuthorization {
                authorization_form: public_plan.authorization_form(),
                inheritance: ConsumptionOutputInheritance {
                    deployment_id_slot: ConsumptionInputSlot::AttemptContext,
                    parameter_set_slot: ConsumptionInputSlot::AttemptContext,
                    piece_geometry_slot: ConsumptionInputSlot::PieceGeometry,
                    credential_slot: ConsumptionInputSlot::Credential,
                    attempt_context_slot: ConsumptionInputSlot::AttemptContext,
                    plaintext_root_slot: ConsumptionInputSlot::MerkleRoot,
                    plaintext_outboard_slot: Some(ConsumptionInputSlot::PlaintextOutboard),
                },
            },
        ),
        (
            "BRANCH-ACCEPT-AUTHORIZE-ATTEMPT-ADMITTED: absent disclosure clears outboard slot",
            &absent_plan,
            &absent_inputs,
            ConsumptionOutputFormDescriptor::AttemptAuthorization {
                authorization_form: absent_plan.authorization_form(),
                inheritance: ConsumptionOutputInheritance {
                    deployment_id_slot: ConsumptionInputSlot::AttemptContext,
                    parameter_set_slot: ConsumptionInputSlot::AttemptContext,
                    piece_geometry_slot: ConsumptionInputSlot::PieceGeometry,
                    credential_slot: ConsumptionInputSlot::Credential,
                    attempt_context_slot: ConsumptionInputSlot::AttemptContext,
                    plaintext_root_slot: ConsumptionInputSlot::MerkleRoot,
                    plaintext_outboard_slot: None,
                },
            },
        ),
    ];

    // Act & Assert
    for (label, plan, inputs, expected) in cases {
        let result = admit_consumption_stage_composition(&declaration, plan, inputs);
        assert_eq!(result, Ok(expected), "case failed: {label}");
    }
} // admit_authorize_attempt_computes_attempt_authorization_output_and_inheritance

/// Covers: IC-05, EC-01, EC-02, EC-06, EC-07, EC-08, CR-01, CR-04, CR-08, BRANCH-ACCEPT-UNWRAP-AND-DECRYPT-ADMITTED
/// Contract: admit_consumption_stage_composition admits UnwrapCredentialAndDecryptGroup across Public (with and without pre-derived single-use handles), Keyed (without PlaintextCasCommit), and Absent (without PlaintextCasCommit and with plaintext_outboard_slot None).
/// Arrange: table of valid declaration, plan, and input-form combinations across Public, Keyed, and Absent disclosure modes.
/// Act: invoke admit_consumption_stage_composition for each row.
/// Assert: every row returns the exact expected DecryptedPieceGroup descriptor with matching plaintext_output_form and inheritance.
#[test]
fn admit_unwrap_credential_and_decrypt_group_across_option_c1_modes() {
    // Arrange
    let full_decl = build_consumption_stage_member_declaration(
        ConsumptionStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let mut no_cas_families: BTreeSet<ConsumptionInnerFamilyKind> =
        ConsumptionInnerFamilyKind::ALL.into_iter().collect();
    no_cas_families.remove(&ConsumptionInnerFamilyKind::PlaintextCasCommit);
    let no_cas_decl = build_consumption_stage_member_declaration(
        ConsumptionStageMemberDeclarationConstructorParamsOverrides {
            fixed_inner_families: Some(no_cas_families),
            ..Default::default()
        },
    );

    let public_plan = build_consumption_stage_plan_params(
        ConsumptionStagePlanParamsConstructorParamsOverrides::default(),
    );
    let public_empty_su_inputs = ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(
        build_unwrap_and_decrypt_group_input_forms(UnwrapAndDecryptGroupInputFormsOverrides {
            single_use_decrypt_forms: Some(BTreeSet::new()),
            ..Default::default()
        }),
    );

    let keyed_plan =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            pre_decapsulation_form: Some(build_pre_decapsulation_receipt_form_descriptor(
                PreDecapsulationReceiptFormParamsOverrides {
                    hash_card_form: Some(
                        DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                    ),
                    ..Default::default()
                },
            )),
            acquisition_form: Some(build_piece_acquisition_receipt_form_descriptor(
                PieceAcquisitionReceiptFormParamsOverrides {
                    plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let keyed_inputs = ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(
        build_unwrap_and_decrypt_group_input_forms(UnwrapAndDecryptGroupInputFormsOverrides {
            hash_card_form: Some(DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential),
            plaintext_root_form: Some(MerkleRootForm::PlaintextKeyed {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
            plaintext_outboard_form: Some(Some(MerkleOutboardForm::PlaintextKeyed {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            })),
            verification_secret_form: Some(Some(MerkleVerificationSecretForm {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            })),
            ..Default::default()
        }),
    );

    let absent_plan =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            pre_decapsulation_form: Some(build_pre_decapsulation_receipt_form_descriptor(
                PreDecapsulationReceiptFormParamsOverrides {
                    hash_card_form: Some(
                        DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                    ),
                    ..Default::default()
                },
            )),
            acquisition_form: Some(build_piece_acquisition_receipt_form_descriptor(
                PieceAcquisitionReceiptFormParamsOverrides {
                    plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Absent),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let absent_inputs = ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(
        build_unwrap_and_decrypt_group_input_forms(UnwrapAndDecryptGroupInputFormsOverrides {
            hash_card_form: Some(DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential),
            plaintext_root_form: Some(MerkleRootForm::PlaintextAbsent {
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
            plaintext_outboard_form: Some(None),
            verification_secret_form: Some(None),
            ..Default::default()
        }),
    );

    let cases = [
        (
            "BRANCH-ACCEPT-UNWRAP-AND-DECRYPT-ADMITTED: public empty single-use set",
            &full_decl,
            &public_plan,
            &public_empty_su_inputs,
            ConsumptionOutputFormDescriptor::DecryptedPieceGroup {
                acquisition_form: public_plan.acquisition_form(),
                decrypt_form: public_plan.decrypt_form(),
                piece_geometry_form: public_plan.pre_decapsulation_form().piece_geometry_form(),
                plaintext_output_form: DecryptedPlaintextOutputForm::VerifiedPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                inheritance: ConsumptionOutputInheritance {
                    deployment_id_slot: ConsumptionInputSlot::HashCard,
                    parameter_set_slot: ConsumptionInputSlot::ParameterSet,
                    piece_geometry_slot: ConsumptionInputSlot::PieceGeometry,
                    credential_slot: ConsumptionInputSlot::Credential,
                    attempt_context_slot: ConsumptionInputSlot::AttemptContext,
                    plaintext_root_slot: ConsumptionInputSlot::MerkleRoot,
                    plaintext_outboard_slot: Some(ConsumptionInputSlot::PlaintextOutboard),
                },
            },
        ),
        (
            "BRANCH-ACCEPT-UNWRAP-AND-DECRYPT-ADMITTED: keyed without PlaintextCasCommit",
            &no_cas_decl,
            &keyed_plan,
            &keyed_inputs,
            ConsumptionOutputFormDescriptor::DecryptedPieceGroup {
                acquisition_form: keyed_plan.acquisition_form(),
                decrypt_form: keyed_plan.decrypt_form(),
                piece_geometry_form: keyed_plan.pre_decapsulation_form().piece_geometry_form(),
                plaintext_output_form: DecryptedPlaintextOutputForm::VerifiedKeyed {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                inheritance: ConsumptionOutputInheritance {
                    deployment_id_slot: ConsumptionInputSlot::HashCard,
                    parameter_set_slot: ConsumptionInputSlot::ParameterSet,
                    piece_geometry_slot: ConsumptionInputSlot::PieceGeometry,
                    credential_slot: ConsumptionInputSlot::Credential,
                    attempt_context_slot: ConsumptionInputSlot::AttemptContext,
                    plaintext_root_slot: ConsumptionInputSlot::MerkleRoot,
                    plaintext_outboard_slot: Some(ConsumptionInputSlot::PlaintextOutboard),
                },
            },
        ),
        (
            "BRANCH-ACCEPT-UNWRAP-AND-DECRYPT-ADMITTED: absent without PlaintextCasCommit",
            &no_cas_decl,
            &absent_plan,
            &absent_inputs,
            ConsumptionOutputFormDescriptor::DecryptedPieceGroup {
                acquisition_form: absent_plan.acquisition_form(),
                decrypt_form: absent_plan.decrypt_form(),
                piece_geometry_form: absent_plan.pre_decapsulation_form().piece_geometry_form(),
                plaintext_output_form: DecryptedPlaintextOutputForm::UnverifiedAbsent,
                inheritance: ConsumptionOutputInheritance {
                    deployment_id_slot: ConsumptionInputSlot::HashCard,
                    parameter_set_slot: ConsumptionInputSlot::ParameterSet,
                    piece_geometry_slot: ConsumptionInputSlot::PieceGeometry,
                    credential_slot: ConsumptionInputSlot::Credential,
                    attempt_context_slot: ConsumptionInputSlot::AttemptContext,
                    plaintext_root_slot: ConsumptionInputSlot::MerkleRoot,
                    plaintext_outboard_slot: None,
                },
            },
        ),
    ];

    // Act & Assert
    for (label, decl, plan, inputs, expected) in cases {
        let result = admit_consumption_stage_composition(decl, plan, inputs);
        assert_eq!(result, Ok(expected), "case failed: {label}");
    }
} // admit_unwrap_credential_and_decrypt_group_across_option_c1_modes

/// Covers: IC-05, EC-04, EC-08, XA-06, BRANCH-ACCEPT-INTERVAL-ZEROIZATION-ADMITTED
/// Contract: admit_consumption_stage_composition computes IntervalZeroization carrying stop_attempts_tier and Hard zeroization_tier while admitting heterogeneous member-accepted MemoryOnly live single-use forms simultaneously.
/// Arrange: EvaluateIntervalZeroization plans across Public (with both PieceGroupKey and DerivedKeyMaterial live single-use forms) and Absent (with empty live single-use forms).
/// Act: invoke admit_consumption_stage_composition for each row.
/// Assert: every row returns Ok(ConsumptionOutputFormDescriptor::IntervalZeroization { .. }) with matching tiers and inheritance.
#[test]
fn admit_evaluate_interval_zeroization_admits_heterogeneous_memory_only_live_forms() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(
        ConsumptionStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let public_plan =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            operation: Some(ConsumptionOperationKind::EvaluateIntervalZeroization),
            ..Default::default()
        });
    let heterogeneous_forms = BTreeSet::from([
        SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
            },
        },
        SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES,
            },
        },
    ]);
    let public_inputs = ConsumptionStageInputForms::EvaluateIntervalZeroization(
        build_evaluate_interval_zeroization_input_forms(
            EvaluateIntervalZeroizationInputFormsOverrides {
                live_single_use_forms: Some(heterogeneous_forms),
                ..Default::default()
            },
        ),
    );
    let absent_plan =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            operation: Some(ConsumptionOperationKind::EvaluateIntervalZeroization),
            pre_decapsulation_form: Some(build_pre_decapsulation_receipt_form_descriptor(
                PreDecapsulationReceiptFormParamsOverrides {
                    hash_card_form: Some(
                        DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                    ),
                    ..Default::default()
                },
            )),
            acquisition_form: Some(build_piece_acquisition_receipt_form_descriptor(
                PieceAcquisitionReceiptFormParamsOverrides {
                    plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Absent),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let absent_inputs = ConsumptionStageInputForms::EvaluateIntervalZeroization(
        build_evaluate_interval_zeroization_input_forms(
            EvaluateIntervalZeroizationInputFormsOverrides {
                live_single_use_forms: Some(BTreeSet::new()),
                ..Default::default()
            },
        ),
    );
    let cases = [
        (
            "BRANCH-ACCEPT-INTERVAL-ZEROIZATION-ADMITTED: public heterogeneous live forms",
            &public_plan,
            &public_inputs,
            ConsumptionOutputFormDescriptor::IntervalZeroization {
                stop_attempts_tier: SettlementTierIdentifier::Soft,
                zeroization_tier: SettlementTierIdentifier::Hard,
                inheritance: ConsumptionOutputInheritance {
                    deployment_id_slot: ConsumptionInputSlot::AttemptContext,
                    parameter_set_slot: ConsumptionInputSlot::AttemptContext,
                    piece_geometry_slot: ConsumptionInputSlot::PieceGeometry,
                    credential_slot: ConsumptionInputSlot::Credential,
                    attempt_context_slot: ConsumptionInputSlot::AttemptContext,
                    plaintext_root_slot: ConsumptionInputSlot::MerkleRoot,
                    plaintext_outboard_slot: Some(ConsumptionInputSlot::PlaintextOutboard),
                },
            },
        ),
        (
            "BRANCH-ACCEPT-INTERVAL-ZEROIZATION-ADMITTED: absent empty live forms",
            &absent_plan,
            &absent_inputs,
            ConsumptionOutputFormDescriptor::IntervalZeroization {
                stop_attempts_tier: SettlementTierIdentifier::Soft,
                zeroization_tier: SettlementTierIdentifier::Hard,
                inheritance: ConsumptionOutputInheritance {
                    deployment_id_slot: ConsumptionInputSlot::AttemptContext,
                    parameter_set_slot: ConsumptionInputSlot::AttemptContext,
                    piece_geometry_slot: ConsumptionInputSlot::PieceGeometry,
                    credential_slot: ConsumptionInputSlot::Credential,
                    attempt_context_slot: ConsumptionInputSlot::AttemptContext,
                    plaintext_root_slot: ConsumptionInputSlot::MerkleRoot,
                    plaintext_outboard_slot: None,
                },
            },
        ),
    ];

    // Act & Assert
    for (label, plan, inputs, expected) in cases {
        let result = admit_consumption_stage_composition(&declaration, plan, inputs);
        assert_eq!(result, Ok(expected), "case failed: {label}");
    }
} // admit_evaluate_interval_zeroization_admits_heterogeneous_memory_only_live_forms
