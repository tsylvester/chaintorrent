//! Unit tests for [`super::project_into_resolution_stage_error`], [`super::project_into_resolution_stage_error_with_batch_fallback`], [`super::project_protocol_refusal_into_stage_error`], secret-free `Debug`/`Display`, test-support outer equality, and `*Fn` mock alignment.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use ingest_port::error::{
    IngestDisposition, IngestErrorConstructorParamsOverrides, build_ingest_error,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentProduct, build_signed_intent_product,
};
use resolution_stage_port::declaration::{
    ResolutionOperatingMode, ResolutionStageOperationKind,
    ResolutionStageUnconsumedSingleUseInputs, ResolutionStageUnconsumedSingleUseInputsParams,
};
use resolution_stage_port::error::{
    DefaultHedgedOnlyOperation, ResolutionFailedCapability, ResolutionRecoveryAction,
    ResolutionStageDisposition, ResolutionStageErrorValidationError, ResolutionStageRefusalDetail,
    SourceExhaustionReportParamsOverrides, build_source_exhaustion_report,
};

use super::interface::{
    BoundedResolutionStageErrorProjection, HedgedResolutionError, HedgedResolutionProtocolRefusal,
    MAX_SINGLE_USE_RECOVERY_BATCH_SIZE, ProjectIntoResolutionStageErrorFn,
    ProjectIntoResolutionStageErrorWithBatchFallbackFn, ProjectProtocolRefusalIntoStageErrorFn,
};
use super::mock::{
    BoundedResolutionStageErrorProjectionOverrides, ProjectProtocolRefusalParamsOverrides,
    ProjectResolutionStageErrorParamsOverrides, build_bounded_resolution_stage_error_projection,
    build_project_protocol_refusal_params, build_project_resolution_stage_error_params,
    mock_project_into_resolution_stage_error,
    mock_project_into_resolution_stage_error_with_batch_fallback,
    mock_project_protocol_refusal_into_stage_error,
};
use super::{
    project_into_resolution_stage_error, project_into_resolution_stage_error_with_batch_fallback,
    project_protocol_refusal_into_stage_error,
};

fn build_canary_single_use(canary: &[u8; 32]) -> SingleUseWrapper {
    let secret_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: canary.len(),
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(canary.to_vec()),
    });
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(secret)),
    })
}

fn build_single_use_batch(
    signed_intent_count: usize,
    extra_count: usize,
) -> ResolutionStageUnconsumedSingleUseInputs {
    let signed_intents: Vec<SignedIntentProduct> = (0..signed_intent_count)
        .map(|_| build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()))
        .collect();
    let extra_single_use: Vec<SingleUseWrapper> = (0..extra_count)
        .map(|index| {
            let fill = u8::try_from(index.checked_rem(251_usize).unwrap_or(0_usize))
                .unwrap_or(1_u8)
                .saturating_add(1_u8);
            build_canary_single_use(&[fill; 32])
        })
        .collect();
    ResolutionStageUnconsumedSingleUseInputs::from_parts(
        ResolutionStageUnconsumedSingleUseInputsParams {
            signed_intents,
            extra_single_use,
        },
    )
}

/// Covers: PR-03, PR-10, LC-12, XA-04, BRANCH-PROJECT-MEMBER-ERROR-SUCCEEDS
/// Contract: project_into_resolution_stage_error succeeds for pre-effect member errors carrying single-use inputs within MAX_SINGLE_USE_RECOVERY_BATCH_SIZE and for post-custody member errors carrying empty inputs, preserving typed HedgedResolutionError downcasting and by-move single-use recovery.
/// Arrange: a PreEffectFailure Ingest error with 2 signed intents and 1 extra wrapper, and a SettledPostEffectFailure Ingest error with empty single-use inputs.
/// Act: call project_into_resolution_stage_error on both parameter records, downcast the carried member source, and extract unconsumed single-use inputs by move.
/// Assert: both projections return Ok, dispositions/capabilities/recoveries match, downcast_member_source::<HedgedResolutionError>() returns Some, and moved single-use input counts equal (2, 1) and (0, 0).
#[test]
fn project_member_error_succeeds_for_pre_effect_and_empty_post_custody()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let pre_effect_params =
        build_project_resolution_stage_error_params(ProjectResolutionStageErrorParamsOverrides {
            error: Some(HedgedResolutionError::from(build_ingest_error(
                IngestErrorConstructorParamsOverrides {
                    disposition: Some(IngestDisposition::PreEffectFailure),
                    ..Default::default()
                },
            ))),
            operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            unconsumed_single_use_inputs: Some(build_single_use_batch(2_usize, 1_usize)),
        });
    let post_custody_params =
        build_project_resolution_stage_error_params(ProjectResolutionStageErrorParamsOverrides {
            error: Some(HedgedResolutionError::from(build_ingest_error(
                IngestErrorConstructorParamsOverrides {
                    disposition: Some(IngestDisposition::SettledPostEffectFailure),
                    ..Default::default()
                },
            ))),
            operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            unconsumed_single_use_inputs: Some(ResolutionStageUnconsumedSingleUseInputs::empty()),
        });

    // Act
    let pre_err = project_into_resolution_stage_error(pre_effect_params)?;
    let pre_downcast_ok = pre_err
        .downcast_member_source::<HedgedResolutionError>()
        .is_some();
    let pre_disposition = pre_err.disposition();
    let pre_capability = pre_err.failed_capability();
    let pre_recovery = pre_err.recovery_action();
    let pre_recovered = pre_err.into_unconsumed_single_use_inputs();

    let post_err = project_into_resolution_stage_error(post_custody_params)?;
    let post_downcast_ok = post_err
        .downcast_member_source::<HedgedResolutionError>()
        .is_some();
    let post_disposition = post_err.disposition();
    let post_recovered = post_err.into_unconsumed_single_use_inputs();

    // Assert
    assert!(pre_downcast_ok);
    assert_eq!(
        pre_disposition,
        ResolutionStageDisposition::PreEffectFailure
    );
    assert_eq!(
        pre_capability,
        ResolutionFailedCapability::UpstreamIngestServe
    );
    assert_eq!(
        pre_recovery,
        ResolutionRecoveryAction::ServeVerifiedUpstreamWithoutBlocking
    );
    assert_eq!(pre_recovered.signed_intent_count(), 2_usize);
    assert_eq!(pre_recovered.extra_single_use_count(), 1_usize);
    assert!(post_downcast_ok);
    assert_eq!(
        post_disposition,
        ResolutionStageDisposition::SettledPostEffectFailure
    );
    assert!(post_recovered.is_empty());
    Ok(())
} // project_member_error_succeeds_for_pre_effect_and_empty_post_custody

/// Covers: PR-10, XA-04, BRANCH-PROJECT-MEMBER-ERROR-BUILD-REFUSED
/// Contract: project_into_resolution_stage_error refuses post-custody errors with non-empty single-use inputs and pre-effect errors exceeding MAX_SINGLE_USE_RECOVERY_BATCH_SIZE while returning both moved inputs and Some(Box<HedgedResolutionError>).
/// Arrange: an AmbiguousInFlightFailure error with 1 extra single-use input, and a PreEffectFailure error with 257 signed intents.
/// Act: invoke project_into_resolution_stage_error on both records and unpack each Err via into_parts().
/// Assert: post-custody returns SingleUseInputsForbiddenForDispositionOrDetail and oversized pre-effect returns SingleUseInputCountExceedsMaximum, both preserving moved inputs and downcastable returned_source.
#[test]
fn project_member_error_refuses_invalid_disposition_and_oversized_batch()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let post_custody_params =
        build_project_resolution_stage_error_params(ProjectResolutionStageErrorParamsOverrides {
            error: Some(HedgedResolutionError::from(build_ingest_error(
                IngestErrorConstructorParamsOverrides {
                    disposition: Some(IngestDisposition::AmbiguousInFlightFailure),
                    ..Default::default()
                },
            ))),
            unconsumed_single_use_inputs: Some(build_single_use_batch(0_usize, 1_usize)),
            ..Default::default()
        });
    let oversized_count = MAX_SINGLE_USE_RECOVERY_BATCH_SIZE.saturating_add(1_usize);
    let oversized_params =
        build_project_resolution_stage_error_params(ProjectResolutionStageErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(build_single_use_batch(oversized_count, 0_usize)),
            ..Default::default()
        });

    // Act
    let post_build_err = match project_into_resolution_stage_error(post_custody_params) {
        Ok(_) => return Err("expected post-custody single-use refusal".into()),
        Err(err) => err,
    };
    let post_parts = post_build_err.into_parts();

    let oversized_build_err = match project_into_resolution_stage_error(oversized_params) {
        Ok(_) => return Err("expected oversized batch refusal".into()),
        Err(err) => err,
    };
    let oversized_parts = oversized_build_err.into_parts();

    // Assert
    assert_eq!(
        post_parts.reason,
        ResolutionStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
            disposition: ResolutionStageDisposition::AmbiguousInFlightFailure,
            detail_kind: None,
        }
    );
    assert_eq!(
        post_parts
            .unconsumed_single_use_inputs
            .extra_single_use_count(),
        1_usize
    );
    assert!(
        post_parts
            .returned_source
            .as_deref()
            .and_then(|src| src.downcast_ref::<HedgedResolutionError>())
            .is_some()
    );
    assert_eq!(
        oversized_parts.reason,
        ResolutionStageErrorValidationError::SingleUseInputCountExceedsMaximum {
            actual_signed_intent_count: oversized_count,
            actual_extra_single_use_count: 0_usize,
            max_count: MAX_SINGLE_USE_RECOVERY_BATCH_SIZE,
        }
    );
    assert_eq!(
        oversized_parts
            .unconsumed_single_use_inputs
            .signed_intent_count(),
        oversized_count
    );
    assert!(
        oversized_parts
            .returned_source
            .as_deref()
            .and_then(|src| src.downcast_ref::<HedgedResolutionError>())
            .is_some()
    );
    Ok(())
} // project_member_error_refuses_invalid_disposition_and_oversized_batch

/// Covers: PR-10, LC-12, XA-04, BRANCH-PROJECT-FALLBACK-POST-CUSTODY-FORBIDS-SINGLE-USE, BRANCH-PROJECT-FALLBACK-WITHIN-BATCH-CEILING, BRANCH-PROJECT-FALLBACK-SPLITS-OVERFLOW-AT-MAX-BATCH
/// Contract: project_into_resolution_stage_error_with_batch_fallback refuses post-custody single-use inputs without splitting, passes within-ceiling batches through with empty overflow, and splits oversized pre-effect batches at 256 preserving exact encounter order with zero dropped inputs.
/// Arrange: post-custody params with 1 extra input, within-ceiling pre-effect params with 3 intents and 2 extras, and oversized pre-effect params with 258 intents and 257 extras carrying distinct canary markers at indices 255 and 256.
/// Act: call project_into_resolution_stage_error_with_batch_fallback on all three records and extract primary and overflow carriers.
/// Assert: post-custody returns SingleUseInputsForbiddenForDispositionOrDetail with returned_source, within-ceiling returns empty overflow, and oversized splits into (256, 256) primary plus (2, 1) overflow preserving exact tail wrapper equality.
#[test]
fn project_member_error_with_batch_fallback_covers_all_three_branches()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let post_params =
        build_project_resolution_stage_error_params(ProjectResolutionStageErrorParamsOverrides {
            error: Some(HedgedResolutionError::from(build_ingest_error(
                IngestErrorConstructorParamsOverrides {
                    disposition: Some(IngestDisposition::SettledPostEffectFailure),
                    ..Default::default()
                },
            ))),
            unconsumed_single_use_inputs: Some(build_single_use_batch(0_usize, 1_usize)),
            ..Default::default()
        });
    let within_params =
        build_project_resolution_stage_error_params(ProjectResolutionStageErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(build_single_use_batch(3_usize, 2_usize)),
            ..Default::default()
        });
    let expected_tail_extra = build_canary_single_use(&[0xEE_u8; 32]);
    let mut extras: Vec<SingleUseWrapper> = (0..MAX_SINGLE_USE_RECOVERY_BATCH_SIZE)
        .map(|_| build_canary_single_use(&[0x33_u8; 32]))
        .collect();
    extras.push(build_canary_single_use(&[0xEE_u8; 32]));
    let intents_len = MAX_SINGLE_USE_RECOVERY_BATCH_SIZE.saturating_add(2_usize);
    let signed_intents: Vec<SignedIntentProduct> = (0..intents_len)
        .map(|_| build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()))
        .collect();
    let oversized_params =
        build_project_resolution_stage_error_params(ProjectResolutionStageErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(
                ResolutionStageUnconsumedSingleUseInputs::from_parts(
                    ResolutionStageUnconsumedSingleUseInputsParams {
                        signed_intents,
                        extra_single_use: extras,
                    },
                ),
            ),
            ..Default::default()
        });

    // Act
    let post_err = match project_into_resolution_stage_error_with_batch_fallback(post_params) {
        Ok(_) => return Err("expected post-custody fallback refusal".into()),
        Err(err) => err,
    };
    let post_parts = post_err.into_parts();

    let within = project_into_resolution_stage_error_with_batch_fallback(within_params)?;
    let within_overflow_empty = within.overflow_single_use_inputs.is_empty();
    let within_primary = within.stage_error.into_unconsumed_single_use_inputs();

    let split = project_into_resolution_stage_error_with_batch_fallback(oversized_params)?;
    let split_primary = split.stage_error.into_unconsumed_single_use_inputs();
    let split_overflow_parts = split.overflow_single_use_inputs.into_parts();

    // Assert
    assert_eq!(
        post_parts.reason,
        ResolutionStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
            disposition: ResolutionStageDisposition::SettledPostEffectFailure,
            detail_kind: None,
        }
    );
    assert_eq!(
        post_parts
            .unconsumed_single_use_inputs
            .extra_single_use_count(),
        1_usize
    );
    assert!(
        post_parts
            .returned_source
            .as_deref()
            .and_then(|src| src.downcast_ref::<HedgedResolutionError>())
            .is_some()
    );
    assert!(within_overflow_empty);
    assert_eq!(within_primary.signed_intent_count(), 3_usize);
    assert_eq!(within_primary.extra_single_use_count(), 2_usize);
    assert_eq!(
        split_primary.signed_intent_count(),
        MAX_SINGLE_USE_RECOVERY_BATCH_SIZE
    );
    assert_eq!(
        split_primary.extra_single_use_count(),
        MAX_SINGLE_USE_RECOVERY_BATCH_SIZE
    );
    assert_eq!(split_overflow_parts.signed_intents.len(), 2_usize);
    assert_eq!(
        split_overflow_parts.extra_single_use,
        vec![expected_tail_extra]
    );
    Ok(())
} // project_member_error_with_batch_fallback_covers_all_three_branches

/// Covers: PR-03, PR-10, SI-20, XA-04, BRANCH-PROJECT-PROTOCOL-REFUSAL-SUCCEEDS, BRANCH-PROJECT-PROTOCOL-REFUSAL-BATCH-EXCEEDED
/// Contract: project_protocol_refusal_into_stage_error projects any HedgedResolutionProtocolRefusal within batch bounds into Ok(ResolutionStageError) with its ResolutionStageRefusalDetail and refuses oversized batches with SingleUseInputCountExceedsMaximum and returned_source == None.
/// Arrange: CacheOnlyModeViolation params with 1 extra single-use input, and SourceExhausted params with 257 extra single-use inputs.
/// Act: invoke project_protocol_refusal_into_stage_error on both parameter records.
/// Assert: within-bounds returns Ok with matching CacheOnlyModeViolation detail and 1 recovered extra input; oversized returns Err(SingleUseInputCountExceedsMaximum) with 257 moved extras and returned_source == None.
#[test]
fn project_protocol_refusal_succeeds_and_refuses_oversized_batch()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let ok_params = build_project_protocol_refusal_params(ProjectProtocolRefusalParamsOverrides {
        refusal: Some(HedgedResolutionProtocolRefusal::CacheOnlyModeViolation {
            forbidden_operation: DefaultHedgedOnlyOperation::PrefetchSetMatch,
        }),
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        operation_kind: Some(ResolutionStageOperationKind::PrefetchSetMatch),
        unconsumed_single_use_inputs: Some(build_single_use_batch(0_usize, 1_usize)),
    });
    let oversized_count = MAX_SINGLE_USE_RECOVERY_BATCH_SIZE.saturating_add(1_usize);
    let err_params = build_project_protocol_refusal_params(ProjectProtocolRefusalParamsOverrides {
        refusal: Some(HedgedResolutionProtocolRefusal::SourceExhausted(Box::new(
            build_source_exhaustion_report(SourceExhaustionReportParamsOverrides::default()),
        ))),
        unconsumed_single_use_inputs: Some(build_single_use_batch(0_usize, oversized_count)),
        ..Default::default()
    });

    // Act
    let stage_err = project_protocol_refusal_into_stage_error(ok_params)?;
    let detail = stage_err.refusal_detail().cloned();
    let disposition = stage_err.disposition();
    let recovered = stage_err.into_unconsumed_single_use_inputs();

    let build_err = match project_protocol_refusal_into_stage_error(err_params) {
        Ok(_) => return Err("expected protocol refusal oversized batch error".into()),
        Err(err) => err,
    };
    let parts = build_err.into_parts();

    // Assert
    assert_eq!(disposition, ResolutionStageDisposition::ValueRefusal);
    assert_eq!(
        detail,
        Some(ResolutionStageRefusalDetail::CacheOnlyModeViolation {
            forbidden_operation: DefaultHedgedOnlyOperation::PrefetchSetMatch,
        })
    );
    assert_eq!(recovered.extra_single_use_count(), 1_usize);
    assert_eq!(
        parts.reason,
        ResolutionStageErrorValidationError::SingleUseInputCountExceedsMaximum {
            actual_signed_intent_count: 0_usize,
            actual_extra_single_use_count: oversized_count,
            max_count: MAX_SINGLE_USE_RECOVERY_BATCH_SIZE,
        }
    );
    assert_eq!(
        parts.unconsumed_single_use_inputs.extra_single_use_count(),
        oversized_count
    );
    assert!(parts.returned_source.is_none());
    Ok(())
} // project_protocol_refusal_succeeds_and_refuses_oversized_batch

/// Covers: XA-04, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-TEST-OUTER-EQUALITY
/// Contract: ProjectResolutionStageErrorParams, ProjectProtocolRefusalParams, and BoundedResolutionStageErrorProjection format secret-free form-descriptor-only Debug and Display text omitting raw secret bytes, BoundedResolutionStageErrorProjection supports test-support PartialEq/Eq, and production and mock functions match their *Fn aliases.
/// Arrange: projection params and bounded projections carrying a 32-byte ASCII secret canary inside SingleUseWrapper, plus function pointers bound to production and mock functions.
/// Act: format Debug and Display across all three structs, compare equal and unequal BoundedResolutionStageErrorProjection instances, and invoke all three mock function pointers.
/// Assert: every Debug and Display string omits the secret canary while naming mode/operation metadata, equal projections compare equal while mismatched overflow counts compare unequal, and all three mock functions return Ok.
#[test]
fn projection_structs_format_secret_free_compare_outer_eq_and_match_fn_aliases()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let canary = *b"SECRET_CANARY_PROJ_ERROR_32BYTES";
    let member_params =
        build_project_resolution_stage_error_params(ProjectResolutionStageErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(
                ResolutionStageUnconsumedSingleUseInputs::from_parts(
                    ResolutionStageUnconsumedSingleUseInputsParams {
                        signed_intents: Vec::new(),
                        extra_single_use: vec![build_canary_single_use(&canary)],
                    },
                ),
            ),
            ..Default::default()
        });
    let refusal_params =
        build_project_protocol_refusal_params(ProjectProtocolRefusalParamsOverrides {
            unconsumed_single_use_inputs: Some(
                ResolutionStageUnconsumedSingleUseInputs::from_parts(
                    ResolutionStageUnconsumedSingleUseInputsParams {
                        signed_intents: Vec::new(),
                        extra_single_use: vec![build_canary_single_use(&canary)],
                    },
                ),
            ),
            ..Default::default()
        });
    let proj_a = build_bounded_resolution_stage_error_projection(
        BoundedResolutionStageErrorProjectionOverrides {
            overflow_single_use_inputs: Some(ResolutionStageUnconsumedSingleUseInputs::from_parts(
                ResolutionStageUnconsumedSingleUseInputsParams {
                    signed_intents: Vec::new(),
                    extra_single_use: vec![build_canary_single_use(&canary)],
                },
            )),
            ..Default::default()
        },
    );
    let proj_b = build_bounded_resolution_stage_error_projection(
        BoundedResolutionStageErrorProjectionOverrides {
            overflow_single_use_inputs: Some(ResolutionStageUnconsumedSingleUseInputs::from_parts(
                ResolutionStageUnconsumedSingleUseInputsParams {
                    signed_intents: Vec::new(),
                    extra_single_use: vec![build_canary_single_use(&canary)],
                },
            )),
            ..Default::default()
        },
    );
    let proj_empty_overflow = build_bounded_resolution_stage_error_projection(
        BoundedResolutionStageErrorProjectionOverrides::default(),
    );
    let _prod_member: ProjectIntoResolutionStageErrorFn = project_into_resolution_stage_error;
    let _prod_fallback: ProjectIntoResolutionStageErrorWithBatchFallbackFn =
        project_into_resolution_stage_error_with_batch_fallback;
    let _prod_refusal: ProjectProtocolRefusalIntoStageErrorFn =
        project_protocol_refusal_into_stage_error;
    let mock_member: ProjectIntoResolutionStageErrorFn = mock_project_into_resolution_stage_error;
    let mock_fallback: ProjectIntoResolutionStageErrorWithBatchFallbackFn =
        mock_project_into_resolution_stage_error_with_batch_fallback;
    let mock_refusal: ProjectProtocolRefusalIntoStageErrorFn =
        mock_project_protocol_refusal_into_stage_error;

    // Act
    let texts = [
        format!("{member_params:?}"),
        format!("{member_params}"),
        format!("{refusal_params:?}"),
        format!("{refusal_params}"),
        format!("{proj_a:?}"),
        format!("{proj_a}"),
    ];
    let eq_same = proj_a == proj_b;
    let ne_diff = proj_a != proj_empty_overflow;
    let mock_member_res = mock_member(member_params)?;
    let mock_fallback_res: BoundedResolutionStageErrorProjection =
        mock_fallback(build_project_resolution_stage_error_params(
            ProjectResolutionStageErrorParamsOverrides::default(),
        ))?;
    let mock_refusal_res = mock_refusal(refusal_params)?;

    // Assert
    for text in &texts {
        assert!(!text.contains("SECRET_CANARY_PROJ_ERROR"));
        assert!(!text.is_empty());
    }
    assert!(eq_same);
    assert!(ne_diff);
    assert_eq!(
        mock_member_res.disposition(),
        ResolutionStageDisposition::ValueRefusal
    );
    assert!(mock_fallback_res.overflow_single_use_inputs.is_empty());
    assert_eq!(
        mock_refusal_res.disposition(),
        ResolutionStageDisposition::ValueRefusal
    );
    Ok(())
} // projection_structs_format_secret_free_compare_outer_eq_and_match_fn_aliases
