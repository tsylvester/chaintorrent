//! Unit tests for [`super::FilesystemRecoveredInputs`] move-only pre-custody input recovery in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, DeploymentIdView,
    SingleUseDeploymentIdConstructorParamsOverrides, build_single_use_deployment_id,
};

use super::{
    FilesystemErrorConstructionReason, FilesystemRecoveredInputs,
    FilesystemRecoveredInputsConstructorParamsOverrides, FilesystemRecoveredInputsOverrides,
    MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS, build_filesystem_recovered_inputs,
    build_filesystem_recovered_inputs_constructor_params,
};

/// Covers: SI-05, BRANCH-RECOVERED-INPUTS-EMPTY-REFUSED
/// Contract: FilesystemRecoveredInputs::try_new refuses vacuous all-empty wrapper bundles with EmptyRecoveredInputs and empty unconsumed_inputs.
/// Arrange: FilesystemRecoveredInputsConstructorParams with empty single_use_wrappers, empty single_use_deployment_ids, and None optional_custody_secret_payload.
/// Act: invoke FilesystemRecoveredInputs::try_new.
/// Assert: returns Err(FilesystemErrorConstructionError) with reason EmptyRecoveredInputs and all three unconsumed_inputs fields empty.
#[test]
fn recovered_inputs_refuses_vacuous_all_empty_bundle() {
    // Arrange
    let params = build_filesystem_recovered_inputs_constructor_params(
        FilesystemRecoveredInputsConstructorParamsOverrides {
            single_use_wrappers: Some(Vec::new()),
            single_use_deployment_ids: Some(Vec::new()),
            optional_custody_secret_payload: Some(None),
        },
    );

    // Act
    let err = FilesystemRecoveredInputs::try_new(params)
        .expect_err("all-empty recovered inputs must fail closed");
    let reason = err.reason().clone();
    let unconsumed = err.into_unconsumed_inputs();

    // Assert
    assert_eq!(
        reason,
        FilesystemErrorConstructionReason::EmptyRecoveredInputs
    );
    assert!(unconsumed.single_use_wrappers.is_empty());
    assert!(unconsumed.single_use_deployment_ids.is_empty());
    assert!(unconsumed.optional_custody_secret_payload.is_none());
} // recovered_inputs_refuses_vacuous_all_empty_bundle

/// Covers: SI-05, BRANCH-RECOVERED-INPUTS-WRAPPERS-EXCEED-MAXIMUM
/// Contract: FilesystemRecoveredInputs::try_new refuses single_use_wrappers exceeding MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS (16) and returns all passed wrappers unconsumed by move.
/// Arrange: 17 SingleUseWrapper instances, 1 SingleUseDeploymentId, and 1 SecretWrapper alongside identical expected copies.
/// Act: invoke FilesystemRecoveredInputs::try_new and extract into_unconsumed_inputs from the returned FilesystemErrorConstructionError.
/// Assert: reason equals SingleUseWrapperCountExceedsMaximum { actual_count: 17, max_count: 16 } and all 17 wrappers, 1 deployment id, and 1 secret payload match intact.
#[test]
fn recovered_inputs_refuses_oversized_single_use_wrappers_and_preserves_all_unconsumed() {
    // Arrange
    let over_count = MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS.saturating_add(1);
    let wrappers: Vec<_> = (0..over_count)
        .map(|_| build_single_use_wrapper(Default::default()))
        .collect();
    let expected_wrappers: Vec<_> = (0..over_count)
        .map(|_| build_single_use_wrapper(Default::default()))
        .collect();
    let deployment_id = build_single_use_deployment_id(Default::default());
    let expected_deployment_id = build_single_use_deployment_id(Default::default());
    let secret = build_secret_wrapper(Default::default());
    let expected_secret = build_secret_wrapper(Default::default());
    let params = build_filesystem_recovered_inputs_constructor_params(
        FilesystemRecoveredInputsConstructorParamsOverrides {
            single_use_wrappers: Some(wrappers),
            single_use_deployment_ids: Some(vec![deployment_id]),
            optional_custody_secret_payload: Some(Some(secret)),
        },
    );

    // Act
    let err = FilesystemRecoveredInputs::try_new(params)
        .expect_err("17 single-use wrappers must exceed ceiling 16");
    let reason = err.reason().clone();
    let unconsumed = err.into_unconsumed_inputs();

    // Assert
    assert_eq!(
        reason,
        FilesystemErrorConstructionReason::SingleUseWrapperCountExceedsMaximum {
            actual_count: over_count,
            max_count: MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS,
        }
    );
    assert_eq!(unconsumed.single_use_wrappers, expected_wrappers);
    assert_eq!(
        unconsumed.single_use_deployment_ids,
        vec![expected_deployment_id]
    );
    assert_eq!(
        unconsumed.optional_custody_secret_payload,
        Some(expected_secret)
    );
} // recovered_inputs_refuses_oversized_single_use_wrappers_and_preserves_all_unconsumed

/// Covers: SI-05, BRANCH-RECOVERED-INPUTS-DEPLOYMENT-IDS-EXCEED-MAXIMUM
/// Contract: FilesystemRecoveredInputs::try_new refuses single_use_deployment_ids exceeding MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS (16) and returns all passed wrappers unconsumed by move.
/// Arrange: 1 SingleUseWrapper, 17 SingleUseDeploymentId instances, and 1 SecretWrapper alongside identical expected copies.
/// Act: invoke FilesystemRecoveredInputs::try_new and extract into_unconsumed_inputs from the returned FilesystemErrorConstructionError.
/// Assert: reason equals SingleUseDeploymentIdCountExceedsMaximum { actual_count: 17, max_count: 16 } and all 1 wrapper, 17 deployment ids, and 1 secret payload match intact.
#[test]
fn recovered_inputs_refuses_oversized_deployment_ids_and_preserves_all_unconsumed() {
    // Arrange
    let over_count = MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS.saturating_add(1);
    let wrapper = build_single_use_wrapper(Default::default());
    let expected_wrapper = build_single_use_wrapper(Default::default());
    let deployment_ids: Vec<_> = (0..over_count)
        .map(|_| build_single_use_deployment_id(Default::default()))
        .collect();
    let expected_deployment_ids: Vec<_> = (0..over_count)
        .map(|_| build_single_use_deployment_id(Default::default()))
        .collect();
    let secret = build_secret_wrapper(Default::default());
    let expected_secret = build_secret_wrapper(Default::default());
    let params = build_filesystem_recovered_inputs_constructor_params(
        FilesystemRecoveredInputsConstructorParamsOverrides {
            single_use_wrappers: Some(vec![wrapper]),
            single_use_deployment_ids: Some(deployment_ids),
            optional_custody_secret_payload: Some(Some(secret)),
        },
    );

    // Act
    let err = FilesystemRecoveredInputs::try_new(params)
        .expect_err("17 single-use deployment ids must exceed ceiling 16");
    let reason = err.reason().clone();
    let unconsumed = err.into_unconsumed_inputs();

    // Assert
    assert_eq!(
        reason,
        FilesystemErrorConstructionReason::SingleUseDeploymentIdCountExceedsMaximum {
            actual_count: over_count,
            max_count: MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS,
        }
    );
    assert_eq!(unconsumed.single_use_wrappers, vec![expected_wrapper]);
    assert_eq!(
        unconsumed.single_use_deployment_ids,
        expected_deployment_ids
    );
    assert_eq!(
        unconsumed.optional_custody_secret_payload,
        Some(expected_secret)
    );
} // recovered_inputs_refuses_oversized_deployment_ids_and_preserves_all_unconsumed

/// Covers: SI-05, BRANCH-RECOVERED-INPUTS-VALID-INSPECT-AND-INTO-PARTS
/// Contract: FilesystemRecoveredInputs::try_new admits up to 16 single-use wrappers and 16 deployment ids alongside MemoryOnly or CustodyProtected SecretWrapper payloads, exposes non-consuming inspectors, and moves all three fields out intact on into_parts.
/// Arrange: 16 SingleUseWrapper items, 16 SingleUseDeploymentId items, and 1 MemoryOnly SecretWrapper payload.
/// Act: construct FilesystemRecoveredInputs via try_new, inspect slices and counts, and decompose via into_parts.
/// Assert: single_use_input_count equals 32, has_single_use_inputs and has_custody_secret_payload are true, and into_parts yields all 16 wrappers, 16 deployment ids, and the MemoryOnly SecretWrapper intact.
#[test]
fn recovered_inputs_admits_bounded_wrappers_and_decomposes_by_move() {
    // Arrange
    let max = MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS;
    let wrappers: Vec<_> = (0..max)
        .map(|_| build_single_use_wrapper(Default::default()))
        .collect();
    let expected_wrappers: Vec<_> = (0..max)
        .map(|_| build_single_use_wrapper(Default::default()))
        .collect();
    let deployment_ids: Vec<_> = (0..max)
        .map(|_| build_single_use_deployment_id(Default::default()))
        .collect();
    let expected_deployment_ids: Vec<_> = (0..max)
        .map(|_| build_single_use_deployment_id(Default::default()))
        .collect();
    let memory_only_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 16,
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(memory_only_form),
        secret_bytes: Some(vec![0x7E_u8; 16]),
    });
    let expected_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(memory_only_form),
        secret_bytes: Some(vec![0x7E_u8; 16]),
    });
    let params = build_filesystem_recovered_inputs_constructor_params(
        FilesystemRecoveredInputsConstructorParamsOverrides {
            single_use_wrappers: Some(wrappers),
            single_use_deployment_ids: Some(deployment_ids),
            optional_custody_secret_payload: Some(Some(secret)),
        },
    );

    // Act
    let recovered = FilesystemRecoveredInputs::try_new(params)
        .expect("16 wrappers + 16 deployment ids + MemoryOnly secret is valid");
    let wrapper_len = recovered.single_use_wrappers().len();
    let deployment_len = recovered.single_use_deployment_ids().len();
    let has_single_use = recovered.has_single_use_inputs();
    let total_single_use = recovered.single_use_input_count();
    let has_secret = recovered.has_custody_secret_payload();
    let borrowed_secret_matches =
        recovered.optional_custody_secret_payload() == Some(&expected_secret);
    let parts = recovered.into_parts();

    // Assert
    assert_eq!(wrapper_len, 16);
    assert_eq!(deployment_len, 16);
    assert!(has_single_use);
    assert_eq!(total_single_use, 32);
    assert!(has_secret);
    assert!(borrowed_secret_matches);
    assert_eq!(parts.single_use_wrappers, expected_wrappers);
    assert_eq!(parts.single_use_deployment_ids, expected_deployment_ids);
    assert_eq!(parts.optional_custody_secret_payload, Some(expected_secret));
} // recovered_inputs_admits_bounded_wrappers_and_decomposes_by_move

/// Covers: SI-05, BRANCH-RECOVERED-INPUTS-DEBUG-AND-DISPLAY-FORM-DESCRIPTOR-ONLY
/// Contract: FilesystemRecoveredInputs Debug and Display format only wrapper form-descriptor metadata and never emit raw secret or single-use payload bytes.
/// Arrange: FilesystemRecoveredInputs holding ASCII marker bytes in SingleUseWrapper ("RAW_SU_MARKER_16"), SingleUseDeploymentId ("RAW_DEPLOY_ID_64..."), and SecretWrapper ("RAW_SECRET_KEY16").
/// Act: format FilesystemRecoveredInputs via std::fmt::Debug and std::fmt::Display.
/// Assert: both Debug and Display outputs include form-descriptor metadata while omitting every raw payload marker string.
#[test]
fn recovered_inputs_debug_and_display_emit_only_form_descriptors_without_secret_bytes() {
    // Arrange
    let su_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 16,
        }),
        material: Some(SingleUseMaterial::Public(b"RAW_SU_MARKER_16".to_vec())),
    });
    let deploy_id =
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            view: Some(DeploymentIdView {
                bytes: [b'Z'; BYTES64_IDENTIFIER_BYTES],
            }),
        });
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: 16,
        }),
        secret_bytes: Some(b"RAW_SECRET_KEY16".to_vec()),
    });
    let recovered = build_filesystem_recovered_inputs(FilesystemRecoveredInputsOverrides {
        single_use_wrappers: Some(vec![su_wrapper]),
        single_use_deployment_ids: Some(vec![deploy_id]),
        optional_custody_secret_payload: Some(Some(secret)),
    });
    let repeated_z = "ZZZZZZZZZZZZZZZZ";

    // Act
    let debug_out = format!("{recovered:?}");
    let display_out = format!("{recovered}");

    // Assert
    assert!(display_out.contains("wrapping_key"));
    assert!(!debug_out.contains("RAW_SU_MARKER_16"));
    assert!(!display_out.contains("RAW_SU_MARKER_16"));
    assert!(!debug_out.contains("RAW_SECRET_KEY16"));
    assert!(!display_out.contains("RAW_SECRET_KEY16"));
    assert!(!debug_out.contains(repeated_z));
    assert!(!display_out.contains(repeated_z));
} // recovered_inputs_debug_and_display_emit_only_form_descriptors_without_secret_bytes

/// Covers: SI-05, BRANCH-RECOVERED-INPUTS-EQUALITY
/// Contract: FilesystemRecoveredInputs PartialEq compares single_use_wrappers, single_use_deployment_ids, and optional_custody_secret_payload using constant-time wrapper equality under test-support.
/// Arrange: two identical FilesystemRecoveredInputs instances and a third instance whose SecretWrapper has identical form descriptor but different secret bytes.
/// Act: compare equal and unequal pairs via PartialEq::eq.
/// Assert: identical wrappers compare equal and divergent secret payload bytes compare unequal.
#[test]
fn recovered_inputs_equality_compares_wrappers_and_distinguishes_divergent_material() {
    // Arrange
    let form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 16,
    };
    let lhs = build_filesystem_recovered_inputs(FilesystemRecoveredInputsOverrides {
        optional_custody_secret_payload: Some(Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(form),
                secret_bytes: Some(vec![0x11_u8; 16]),
            },
        ))),
        ..Default::default()
    });
    let rhs_equal = build_filesystem_recovered_inputs(FilesystemRecoveredInputsOverrides {
        optional_custody_secret_payload: Some(Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(form),
                secret_bytes: Some(vec![0x11_u8; 16]),
            },
        ))),
        ..Default::default()
    });
    let rhs_different = build_filesystem_recovered_inputs(FilesystemRecoveredInputsOverrides {
        optional_custody_secret_payload: Some(Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(form),
                secret_bytes: Some(vec![0x22_u8; 16]),
            },
        ))),
        ..Default::default()
    });

    // Act
    let matches = lhs == rhs_equal;
    let diverges = lhs != rhs_different;

    // Assert
    assert!(matches);
    assert!(diverges);
} // recovered_inputs_equality_compares_wrappers_and_distinguishes_divergent_material
