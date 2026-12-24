//! Unit tests for `CompensationStageFailure` and move-only `RecoveredSingleUseInput`.

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use super::interface::{
    ErrorPrimitiveValidationError, OrchestratorFamilyIdentifier, RecoveredInputOrigin,
};
use super::interface_runtime::{CompensationStageFailure, RecoveredSingleUseInput};
use super::mock::{
    SampleOpaqueFamilyError, SampleOpaqueFamilyErrorOverrides, SlotNameConstructorParamsOverrides,
    StageIdConstructorParamsOverrides, build_sample_opaque_family_error, build_slot_name,
    build_stage_id,
};
use super::mock_runtime::{
    CompensationStageFailureParamsOverrides, RecoveredSingleUseInputParamsOverrides,
    build_compensation_stage_failure, build_compensation_stage_failure_params,
    build_recovered_single_use_input, build_recovered_single_use_input_params,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AlternateCompensationError {
    code: u8,
}

impl Display for AlternateCompensationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "alternate compensation error ({})", self.code)
    }
}

impl Error for AlternateCompensationError {}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SI-10@v2, XA-04@v3, BRANCH-COMPENSATION-FAILURE-INVALID-SCOPE, BRANCH-COMPENSATION-FAILURE-VALID, BRANCH-COMPENSATION-FAILURE-ACCESSORS, BRANCH-COMPENSATION-FAILURE-DOWNCAST-MATCH, BRANCH-COMPENSATION-FAILURE-DOWNCAST-MISMATCH, BRANCH-COMPENSATION-FAILURE-OUTER-EQ, BRANCH-COMPENSATION-FAILURE-DEBUG-AND-DISPLAY
/// Contract: CompensationStageFailure::try_new accepts None or SagaCompensation keys and rejects every other IdempotencyScopeKind, exposes accessors and reference downcasting without altering the opaque source, ignores opaque source contents in outer equality, and emits secret-free Debug/Display output.
/// Arrange: invalid non-compensation keys, a None-key compensation failure, and two SagaCompensation failures carrying distinct opaque sources.
/// Act: invoke try_new across invalid and valid scopes, read accessors, downcast matching and mismatched types, compare via PartialEq, and render Debug/Display strings.
/// Assert: non-compensation scopes return InvalidCompensationIdempotencyScopeKind, valid instances expose exact metadata and downcast targets, outer equality ignores opaque source contents, and Debug/Display include attribution.
#[test]
fn compensation_stage_failure_validates_scope_and_preserves_opaque_source() {
    // Arrange
    assert_send_sync_static::<CompensationStageFailure>();
    let disallowed_scopes = [
        IdempotencyScopeKind::SagaRun,
        IdempotencyScopeKind::StageExecution,
        IdempotencyScopeKind::InnerFamilyCall,
        IdempotencyScopeKind::SagaFinalizer,
    ];
    let stage = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_refund".to_owned()),
    });
    let comp_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
        ..Default::default()
    });
    let expected_source = build_sample_opaque_family_error(SampleOpaqueFamilyErrorOverrides {
        family: Some(OrchestratorFamilyIdentifier::Payment),
        code: Some(91),
    });

    // Act & Assert (invalid scopes)
    for scope in disallowed_scopes {
        let bad_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(scope),
            ..Default::default()
        });
        let refused = CompensationStageFailure::try_new(build_compensation_stage_failure_params(
            CompensationStageFailureParamsOverrides {
                stage_idempotency_key: Some(Some(bad_key)),
                ..Default::default()
            },
        ));
        assert_eq!(
            refused,
            Err(
                ErrorPrimitiveValidationError::InvalidCompensationIdempotencyScopeKind {
                    actual_scope_kind: scope,
                }
            )
        );
    }

    // Arrange (valid cases)
    let failure_a = build_compensation_stage_failure(CompensationStageFailureParamsOverrides {
        stage_id: Some(stage.clone()),
        family: Some(OrchestratorFamilyIdentifier::Payment),
        stage_idempotency_key: Some(Some(comp_key)),
        source: Some(Box::new(expected_source)),
    });
    let failure_b = build_compensation_stage_failure(CompensationStageFailureParamsOverrides {
        stage_id: Some(stage.clone()),
        family: Some(OrchestratorFamilyIdentifier::Payment),
        stage_idempotency_key: Some(Some(comp_key)),
        source: Some(Box::new(AlternateCompensationError { code: 4 })),
    });
    let failure_no_key =
        build_compensation_stage_failure(CompensationStageFailureParamsOverrides {
            stage_id: Some(stage.clone()),
            family: Some(OrchestratorFamilyIdentifier::Payment),
            stage_idempotency_key: Some(None),
            source: None,
        });

    // Act
    let downcast_hit = failure_a.downcast_ref::<SampleOpaqueFamilyError>();
    let downcast_miss = failure_a.downcast_ref::<AlternateCompensationError>();
    let debug_text = format!("{failure_a:?}");
    let display_text = failure_a.to_string();

    // Assert
    assert_eq!(failure_a.stage_id(), &stage);
    assert_eq!(failure_a.family(), OrchestratorFamilyIdentifier::Payment);
    assert_eq!(failure_a.stage_idempotency_key(), Some(&comp_key));
    assert_eq!(failure_no_key.stage_idempotency_key(), None);
    assert_eq!(failure_a.source().to_string(), expected_source.to_string());
    assert_eq!(downcast_hit, Some(&expected_source));
    assert_eq!(downcast_miss, None);
    assert_eq!(failure_a, failure_b);
    assert_ne!(failure_a, failure_no_key);
    assert!(debug_text.contains("CompensationStageFailure"));
    assert!(display_text.contains("stage_refund"));
    assert!(display_text.contains("payment"));
} // compensation_stage_failure_validates_scope_and_preserves_opaque_source

/// Covers: XA-04@v3, BRANCH-RECOVERED-INPUT-NEW, BRANCH-RECOVERED-INPUT-ACCESSORS, BRANCH-RECOVERED-INPUT-INTO-WRAPPER, BRANCH-RECOVERED-INPUT-OUTER-EQ, BRANCH-RECOVERED-INPUT-DEBUG-AND-DISPLAY
/// Contract: RecoveredSingleUseInput moves a SingleUseWrapper into ownership without cloning or reading raw secret bytes, exposes metadata and form_descriptor, compares by metadata and form descriptor alone, emits form-descriptor-only Debug/Display output, and moves the exact wrapper out via into_wrapper.
/// Arrange: two RecoveredSingleUseInput instances with matching metadata/form descriptors and distinct secret bytes carrying a sentinel marker, one instance differing only in form descriptor, and one instance differing only in origin.
/// Act: inspect accessors, compare via PartialEq, render Debug/Display strings, and extract the wrapper via into_wrapper.
/// Assert: accessors match, outer equality compares metadata and form descriptor independently without reading bytes, Debug/Display omit raw secret sentinel bytes while including the form descriptor, and into_wrapper returns the exact moved SingleUseWrapper.
#[test]
fn recovered_single_use_input_moves_wrapper_without_exposing_secret_bytes() {
    // Arrange
    assert_send_sync_static::<RecoveredSingleUseInput>();
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 16,
    };
    let form_descriptor = SingleUseFormDescriptor::AssetScoped { secret_form };
    let sentinel_bytes = b"SECRET_SENTINEL!".to_vec();
    let expected_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(sentinel_bytes.clone()),
            },
        ))),
    });
    let wrapper_for_input_a =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(sentinel_bytes),
                },
            ))),
        });
    let wrapper_for_input_b =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(b"OTHER_SECRET_VAL".to_vec()),
                },
            ))),
        });
    let wrapper_for_different_origin =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(b"ORIGIN_SECRET_VL".to_vec()),
                },
            ))),
        });
    let stage = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_claim".to_owned()),
    });
    let slot = build_slot_name(SlotNameConstructorParamsOverrides {
        raw: Some("holder_credential".to_owned()),
    });
    let recovered_a = RecoveredSingleUseInput::new(build_recovered_single_use_input_params(
        RecoveredSingleUseInputParamsOverrides {
            stage_id: Some(stage.clone()),
            slot_name: Some(slot.clone()),
            origin: Some(RecoveredInputOrigin::TriggeringStage),
            wrapper: Some(wrapper_for_input_a),
        },
    ));
    let recovered_b = build_recovered_single_use_input(RecoveredSingleUseInputParamsOverrides {
        stage_id: Some(stage.clone()),
        slot_name: Some(slot.clone()),
        origin: Some(RecoveredInputOrigin::TriggeringStage),
        wrapper: Some(wrapper_for_input_b),
    });
    let recovered_different_form =
        build_recovered_single_use_input(RecoveredSingleUseInputParamsOverrides {
            stage_id: Some(stage.clone()),
            slot_name: Some(slot.clone()),
            origin: Some(RecoveredInputOrigin::TriggeringStage),
            wrapper: None,
        });
    let recovered_different_origin =
        build_recovered_single_use_input(RecoveredSingleUseInputParamsOverrides {
            stage_id: Some(stage.clone()),
            slot_name: Some(slot.clone()),
            origin: Some(RecoveredInputOrigin::UnexecutedDownstreamStage),
            wrapper: Some(wrapper_for_different_origin),
        });

    // Act
    let debug_text = format!("{recovered_a:?}");
    let display_text = recovered_a.to_string();
    let equal_same_form = recovered_a == recovered_b;
    let equal_different_form = recovered_a == recovered_different_form;
    let equal_different_origin = recovered_a == recovered_different_origin;
    let observed_stage = recovered_a.stage_id().clone();
    let observed_slot = recovered_a.slot_name().clone();
    let observed_origin = recovered_a.origin();
    let observed_form = recovered_a.form_descriptor();
    let extracted_wrapper = recovered_a.into_wrapper();

    // Assert
    assert_eq!(observed_stage, stage);
    assert_eq!(observed_slot, slot);
    assert_eq!(observed_origin, RecoveredInputOrigin::TriggeringStage);
    assert_eq!(observed_form, form_descriptor);
    assert!(equal_same_form);
    assert!(!equal_different_form);
    assert!(!equal_different_origin);
    assert!(!debug_text.contains("SECRET_SENTINEL!"));
    assert!(!display_text.contains("SECRET_SENTINEL!"));
    assert!(debug_text.contains("RecoveredSingleUseInput"));
    assert!(display_text.contains("stage_claim"));
    assert!(display_text.contains("holder_credential"));
    assert!(display_text.contains("triggering_stage"));
    assert!(display_text.contains(&form_descriptor.to_string()));
    assert_eq!(extracted_wrapper, expected_wrapper);
} // recovered_single_use_input_moves_wrapper_without_exposing_secret_bytes
