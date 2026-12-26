//! Unit tests for deterministic closed-set and value ordering of `ML-DSA-87` declaration types (`CR-03`).

use std::cmp::Ordering;
use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use entropy_port::declaration::{
    EntropyDrawFormDescriptorOverrides, EntropyIdentifier, EntropyInputFormsOverrides,
    EntropyOutputFormsOverrides, EntropyPlanParamsOverrides, EntropyRequestFormDescriptorOverrides,
    build_entropy_draw_form_descriptor, build_entropy_input_forms, build_entropy_output_forms,
    build_entropy_plan_params, build_entropy_request_form_descriptor,
};

use crate::declaration::{
    ML_DSA_87_INNER_ENTROPY_INPUT_FORMS, ML_DSA_87_INNER_ENTROPY_OUTPUT_FORMS,
    ML_DSA_87_INNER_ENTROPY_PLAN_PARAMS, ML_DSA_87_INNER_ENTROPY_SECRET_FORM,
    MlDsa87DeclarationFromSettingsParamsOverrides, MlDsa87DeclarationParamsOverrides,
    MlDsa87OperationEntropyRequirement, build_ml_dsa_87_declaration,
    build_ml_dsa_87_declaration_from_settings_params, build_ml_dsa_87_declaration_params,
};

/// Covers: CR-03@v2, BRANCH-CLOSED-SET-AND-VALUE-ORDER
/// Contract: derived PartialOrd and Ord order MlDsa87OperationEntropyRequirement::DeterministicVerification strictly before HedgedRandomnessDraw, order HedgedRandomnessDraw single-field variations by declared field order, and order MlDsa87DeclarationParams, MlDsa87DeclarationFromSettingsParams, and MlDsa87Declaration deterministically in BTreeSet.
/// Arrange: DeterministicVerification, baseline 32-byte HedgedRandomnessDraw, single-field HedgedRandomnessDraw variations across plan_params, expected_input_forms, expected_output_forms, and secret_form, and built MlDsa87DeclarationParams, MlDsa87DeclarationFromSettingsParams, and MlDsa87Declaration pairs.
/// Act: compare variant and single-field pairs with cmp and partial_cmp and collect reverse/duplicate sequences into BTreeSet instances.
/// Assert: DeterministicVerification < HedgedRandomnessDraw, every single-field variation orders strictly by that field, BTreeSet deduplicates and iterates strictly ascending, and declaration parameter/value sets deduplicate equal values with Ordering::Equal.
#[test]
fn closed_set_and_declaration_value_types_order_deterministically_under_ord_and_btreeset() {
    // Arrange
    let deterministic = MlDsa87OperationEntropyRequirement::DeterministicVerification;
    let plan_16 = MlDsa87OperationEntropyRequirement::HedgedRandomnessDraw {
        inner_identifier: EntropyIdentifier::Os,
        plan_params: build_entropy_plan_params(EntropyPlanParamsOverrides {
            draw_byte_length: Some(16),
        }),
        expected_input_forms: ML_DSA_87_INNER_ENTROPY_INPUT_FORMS,
        expected_output_forms: ML_DSA_87_INNER_ENTROPY_OUTPUT_FORMS,
        secret_form: ML_DSA_87_INNER_ENTROPY_SECRET_FORM,
    };
    let input_24 = MlDsa87OperationEntropyRequirement::HedgedRandomnessDraw {
        inner_identifier: EntropyIdentifier::Os,
        plan_params: ML_DSA_87_INNER_ENTROPY_PLAN_PARAMS,
        expected_input_forms: build_entropy_input_forms(EntropyInputFormsOverrides {
            request: Some(build_entropy_request_form_descriptor(
                EntropyRequestFormDescriptorOverrides {
                    draw_byte_length: Some(24),
                },
            )),
        }),
        expected_output_forms: ML_DSA_87_INNER_ENTROPY_OUTPUT_FORMS,
        secret_form: ML_DSA_87_INNER_ENTROPY_SECRET_FORM,
    };
    let output_28 = MlDsa87OperationEntropyRequirement::HedgedRandomnessDraw {
        inner_identifier: EntropyIdentifier::Os,
        plan_params: ML_DSA_87_INNER_ENTROPY_PLAN_PARAMS,
        expected_input_forms: ML_DSA_87_INNER_ENTROPY_INPUT_FORMS,
        expected_output_forms: build_entropy_output_forms(EntropyOutputFormsOverrides {
            random_bytes: Some(build_entropy_draw_form_descriptor(
                EntropyDrawFormDescriptorOverrides {
                    draw_byte_length: Some(28),
                },
            )),
        }),
        secret_form: ML_DSA_87_INNER_ENTROPY_SECRET_FORM,
    };
    let secret_identity_32 = MlDsa87OperationEntropyRequirement::HedgedRandomnessDraw {
        inner_identifier: EntropyIdentifier::Os,
        plan_params: ML_DSA_87_INNER_ENTROPY_PLAN_PARAMS,
        expected_input_forms: ML_DSA_87_INNER_ENTROPY_INPUT_FORMS,
        expected_output_forms: ML_DSA_87_INNER_ENTROPY_OUTPUT_FORMS,
        secret_form: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 32,
        },
    };
    let secret_draw_30 = MlDsa87OperationEntropyRequirement::HedgedRandomnessDraw {
        inner_identifier: EntropyIdentifier::Os,
        plan_params: ML_DSA_87_INNER_ENTROPY_PLAN_PARAMS,
        expected_input_forms: ML_DSA_87_INNER_ENTROPY_INPUT_FORMS,
        expected_output_forms: ML_DSA_87_INNER_ENTROPY_OUTPUT_FORMS,
        secret_form: SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 30,
        },
    };
    let baseline_hedged = MlDsa87OperationEntropyRequirement::HedgedRandomnessDraw {
        inner_identifier: EntropyIdentifier::Os,
        plan_params: ML_DSA_87_INNER_ENTROPY_PLAN_PARAMS,
        expected_input_forms: ML_DSA_87_INNER_ENTROPY_INPUT_FORMS,
        expected_output_forms: ML_DSA_87_INNER_ENTROPY_OUTPUT_FORMS,
        secret_form: ML_DSA_87_INNER_ENTROPY_SECRET_FORM,
    };
    let params_a = build_ml_dsa_87_declaration_params(MlDsa87DeclarationParamsOverrides);
    let params_b = build_ml_dsa_87_declaration_params(MlDsa87DeclarationParamsOverrides);
    let from_settings_a = build_ml_dsa_87_declaration_from_settings_params(
        MlDsa87DeclarationFromSettingsParamsOverrides::default(),
    );
    let from_settings_b = build_ml_dsa_87_declaration_from_settings_params(
        MlDsa87DeclarationFromSettingsParamsOverrides::default(),
    );
    let declaration_a =
        build_ml_dsa_87_declaration(MlDsa87DeclarationFromSettingsParamsOverrides::default());
    let declaration_b =
        build_ml_dsa_87_declaration(MlDsa87DeclarationFromSettingsParamsOverrides::default());

    // Act
    let requirement_set = BTreeSet::from([
        baseline_hedged,
        secret_draw_30,
        secret_identity_32,
        output_28,
        input_24,
        plan_16,
        deterministic,
        baseline_hedged,
    ]);
    let ordered_requirements: Vec<MlDsa87OperationEntropyRequirement> =
        requirement_set.into_iter().collect();
    let params_set = BTreeSet::from([params_a, params_b]);
    let from_settings_set = BTreeSet::from([from_settings_a, from_settings_b]);
    let declaration_set = BTreeSet::from([declaration_a.clone(), declaration_b.clone()]);

    // Assert
    assert!(deterministic < plan_16);
    assert!(plan_16 < input_24);
    assert!(input_24 < output_28);
    assert!(output_28 < secret_identity_32);
    assert!(secret_identity_32 < secret_draw_30);
    assert!(secret_draw_30 < baseline_hedged);
    assert_eq!(
        ordered_requirements,
        vec![
            deterministic,
            plan_16,
            input_24,
            output_28,
            secret_identity_32,
            secret_draw_30,
            baseline_hedged,
        ],
    );
    assert!(
        ordered_requirements
            .windows(2)
            .all(|pair| pair[0].partial_cmp(&pair[1]) == Some(Ordering::Less)),
    );
    assert_eq!(params_a.cmp(&params_b), Ordering::Equal);
    assert_eq!(params_set.len(), 1);
    assert_eq!(from_settings_a.cmp(&from_settings_b), Ordering::Equal);
    assert_eq!(from_settings_set.len(), 1);
    assert_eq!(declaration_a.cmp(&declaration_b), Ordering::Equal);
    assert_eq!(declaration_set.len(), 1);
} // closed_set_and_declaration_value_types_order_deterministically_under_ord_and_btreeset
