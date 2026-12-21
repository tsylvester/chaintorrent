//! Unit tests for closed-set ordering, identifier admission, and [`RedirectPortParams::validate_payload`] in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingTokenConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_fencing_token,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};

use crate::declaration::{
    RedirectConsentInput, RedirectDeclarationError, RedirectExecutionPayloadOverrides,
    RedirectInputOverrides, RedirectInvocationEnvelope, RedirectOperationKind, RedirectScope,
    RedirectScopeFormOverrides, RedirectScopedBindingForm, RedirectStagePlanParamsOverrides,
    build_redirect_execution_payload, build_redirect_input, build_redirect_scope_form,
    build_redirect_stage_plan_params,
};
use crate::error::RedirectReceiptSlot;

use super::interface::{
    RedirectPortAdmissionError, RedirectPortDomain, RedirectSettlementObservationKind,
};
use super::interface_port::{
    RedirectObserveParams, RedirectPortParams, RedirectPortValidationError,
};
use super::mock::{
    RedirectObserveParamsOverrides, RedirectPortParamsOverrides, build_redirect_observe_params,
    build_redirect_port_params,
};

fn assert_unit_closed_set_order<T>(all: &[T], tag_fn: fn(T) -> u8)
where
    T: Copy + Ord + std::fmt::Debug,
{
    for (index, &item) in all.iter().enumerate() {
        let expected_tag = u8::try_from(index.saturating_add(1));
        assert_eq!(Ok(tag_fn(item)), expected_tag);
    }
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(tag_fn(pair[0]) < tag_fn(pair[1]));
    }
    let ordered: Vec<T> = all
        .iter()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(ordered.as_slice(), all);
}

fn assert_unit_identifier_admission<T>(
    all: &[T],
    domain: RedirectPortDomain,
    expected_names: &[&str],
    name_fn: fn(T) -> &'static str,
    tag_fn: fn(T) -> u8,
    from_name_fn: fn(&str) -> Result<T, RedirectPortAdmissionError>,
    from_tag_fn: fn(u8) -> Result<T, RedirectPortAdmissionError>,
) where
    T: Copy
        + Eq
        + std::fmt::Debug
        + TryFrom<&'static str, Error = RedirectPortAdmissionError>
        + TryFrom<u8, Error = RedirectPortAdmissionError>,
{
    assert_eq!(all.len(), expected_names.len());
    let mut seen_names = BTreeSet::new();
    let mut seen_tags = BTreeSet::new();
    for (&variant, &expected_name) in all.iter().zip(expected_names.iter()) {
        let spelling = name_fn(variant);
        let tag = tag_fn(variant);
        assert_eq!(spelling, expected_name);
        assert!(seen_names.insert(spelling));
        assert!(seen_tags.insert(tag));
        assert_eq!(from_name_fn(spelling), Ok(variant));
        assert_eq!(T::try_from(spelling), Ok(variant));
        assert_eq!(from_tag_fn(tag), Ok(variant));
        assert_eq!(T::try_from(tag), Ok(variant));
    }
    assert_eq!(
        from_name_fn("unrecognized_port_spelling"),
        Err(RedirectPortAdmissionError::UnrecognizedIdentifierName {
            domain,
            unrecognized_name: "unrecognized_port_spelling".to_owned(),
        })
    );
    assert_eq!(
        T::try_from("unrecognized_port_spelling"),
        Err(RedirectPortAdmissionError::UnrecognizedIdentifierName {
            domain,
            unrecognized_name: "unrecognized_port_spelling".to_owned(),
        })
    );
    assert_eq!(
        from_tag_fn(0_u8),
        Err(RedirectPortAdmissionError::OutOfRangeIdentifierTag { domain, tag: 0_u8 })
    );
    assert_eq!(
        T::try_from(0_u8),
        Err(RedirectPortAdmissionError::OutOfRangeIdentifierTag { domain, tag: 0_u8 })
    );
    let next_tag = u8::try_from(all.len().saturating_add(1)).unwrap_or(u8::MAX);
    assert_eq!(
        from_tag_fn(next_tag),
        Err(RedirectPortAdmissionError::OutOfRangeIdentifierTag {
            domain,
            tag: next_tag,
        })
    );
    assert_eq!(
        T::try_from(next_tag),
        Err(RedirectPortAdmissionError::OutOfRangeIdentifierTag {
            domain,
            tag: next_tag,
        })
    );
    assert_eq!(
        from_tag_fn(u8::MAX),
        Err(RedirectPortAdmissionError::OutOfRangeIdentifierTag {
            domain,
            tag: u8::MAX,
        })
    );
}

/// Covers: SI-07, IC-06, BRANCH-CLOSED-SET-ORDER
/// Contract: RedirectPortDomain::ALL and RedirectSettlementObservationKind::ALL follow strictly ascending derived Ord and nonzero u8 tag order, and RedirectPortParams and RedirectObserveParams sort lexicographically by declared field order.
/// Arrange: ALL arrays for both unit identifiers plus unsorted arrays of distinct RedirectPortParams and RedirectObserveParams values.
/// Act: inspect adjacent pairs and tags on both ALL arrays and sort both parameter arrays via BTreeSet insertion.
/// Assert: both unit identifiers match BTreeSet order with tags 1..=N and both parameter structs sort lexicographically by plan_params, scope form, and fencing token.
#[test]
fn closed_set_identifiers_and_port_params_follow_deterministic_ascending_order() {
    // Arrange
    let token_one =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(1) });
    let token_two =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let apply_plan = build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides {
        operation: Some(RedirectOperationKind::BackupAndApply),
        scope: Some(RedirectScope::User),
        ..Default::default()
    });
    let restore_plan = build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides {
        operation: Some(RedirectOperationKind::CompensateRestore),
        scope: Some(RedirectScope::User),
        ..Default::default()
    });
    let port_a = build_redirect_port_params(RedirectPortParamsOverrides {
        plan_params: Some(apply_plan),
        reclaimed_lease_token: Some(None),
    });
    let port_b = build_redirect_port_params(RedirectPortParamsOverrides {
        plan_params: Some(apply_plan),
        reclaimed_lease_token: Some(Some(token_one)),
    });
    let port_c = build_redirect_port_params(RedirectPortParamsOverrides {
        plan_params: Some(apply_plan),
        reclaimed_lease_token: Some(Some(token_two)),
    });
    let port_d = build_redirect_port_params(RedirectPortParamsOverrides {
        plan_params: Some(restore_plan),
        reclaimed_lease_token: Some(None),
    });

    let user_form = build_redirect_scope_form(RedirectScopeFormOverrides {
        scoped_binding: Some(RedirectScopedBindingForm::User),
        ..Default::default()
    });
    let project_form = build_redirect_scope_form(RedirectScopeFormOverrides::default());
    let obs_a = build_redirect_observe_params(RedirectObserveParamsOverrides {
        plan_params: Some(apply_plan),
        expected_active_scope_form: Some(user_form),
        reclaimed_lease_token: Some(token_one),
    });
    let obs_b = build_redirect_observe_params(RedirectObserveParamsOverrides {
        plan_params: Some(apply_plan),
        expected_active_scope_form: Some(user_form),
        reclaimed_lease_token: Some(token_two),
    });
    let obs_c = build_redirect_observe_params(RedirectObserveParamsOverrides {
        plan_params: Some(apply_plan),
        expected_active_scope_form: Some(project_form),
        reclaimed_lease_token: Some(token_one),
    });
    let obs_d = build_redirect_observe_params(RedirectObserveParamsOverrides {
        plan_params: Some(restore_plan),
        expected_active_scope_form: Some(user_form),
        reclaimed_lease_token: Some(token_one),
    });

    // Act
    let sorted_port: Vec<RedirectPortParams> = [port_d, port_b, port_c, port_a]
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_obs: Vec<RedirectObserveParams> = [obs_d, obs_c, obs_b, obs_a]
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_unit_closed_set_order(&RedirectPortDomain::ALL, RedirectPortDomain::tag);
    assert_unit_closed_set_order(
        &RedirectSettlementObservationKind::ALL,
        RedirectSettlementObservationKind::tag,
    );
    assert_eq!(sorted_port, vec![port_a, port_b, port_c, port_d]);
    assert_eq!(sorted_obs, vec![obs_a, obs_b, obs_c, obs_d]);
} // closed_set_identifiers_and_port_params_follow_deterministic_ascending_order

/// Covers: SI-07, IC-06, BRANCH-IDENTIFIER-SPELLING-AND-TAG, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-TAG, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-TAG
/// Contract: RedirectPortDomain and RedirectSettlementObservationKind expose distinct canonical snake-case names and nonzero u8 tags, admit known names and tags via from_name/from_tag/TryFrom, and fail closed on unknown spellings, tag 0, and out-of-range tags.
/// Arrange: expected canonical name tables for RedirectPortDomain and RedirectSettlementObservationKind.
/// Act: evaluate name(), tag(), from_name(), TryFrom<&str>, from_tag(), and TryFrom<u8> across valid and invalid inputs for both identifiers.
/// Assert: every valid spelling and tag round-trips identically and every invalid input returns the exact RedirectPortAdmissionError naming the owning RedirectPortDomain.
#[test]
fn unit_identifiers_admit_canonical_names_and_tags_and_refuse_unknown_inputs() {
    // Arrange
    let domain_names = ["domain", "observation_kind"];
    let observation_kind_names = [
        "unapplied_on_host",
        "committed_output",
        "observed_service_state",
    ];

    // Act
    let actual_domain_names = RedirectPortDomain::ALL.map(RedirectPortDomain::name);
    let actual_observation_kind_names =
        RedirectSettlementObservationKind::ALL.map(RedirectSettlementObservationKind::name);

    // Assert
    assert_eq!(actual_domain_names, domain_names);
    assert_eq!(actual_observation_kind_names, observation_kind_names);
    assert_unit_identifier_admission(
        &RedirectPortDomain::ALL,
        RedirectPortDomain::Domain,
        &domain_names,
        RedirectPortDomain::name,
        RedirectPortDomain::tag,
        RedirectPortDomain::from_name,
        RedirectPortDomain::from_tag,
    );
    assert_unit_identifier_admission(
        &RedirectSettlementObservationKind::ALL,
        RedirectPortDomain::ObservationKind,
        &observation_kind_names,
        RedirectSettlementObservationKind::name,
        RedirectSettlementObservationKind::tag,
        RedirectSettlementObservationKind::from_name,
        RedirectSettlementObservationKind::from_tag,
    );
} // unit_identifiers_admit_canonical_names_and_tags_and_refuse_unknown_inputs

/// Covers: SI-07, IC-06, BRANCH-PORT-PARAMS-DISALLOWED-EXECUTION-SCOPE
/// Contract: RedirectPortParams::validate_payload rejects disallowed (operation, execution_scope_kind) pairs under DeclarationReceipt { expected_slot: ExecutionIdempotencyScope, .. } without consuming the payload's SingleUseWrapper.
/// Arrange: all five disallowed (RedirectOperationKind, ExecutionIdempotencyScopeKind) combinations paired with Fresh payloads carrying a distinct 16-byte presence nonce.
/// Act: call RedirectPortParams::validate_payload on each payload and recover its unconsumed SingleUseWrapper afterward.
/// Assert: every combination returns the exact boxed ExecutionScopeDisallowedForOperation error under ExecutionIdempotencyScope and leaves the original SingleUseWrapper intact for recovery.
#[test]
fn port_params_validate_payload_refuses_disallowed_execution_scopes_without_consuming_single_use() {
    // Arrange
    let cases = [
        (
            RedirectOperationKind::BackupAndApply,
            ExecutionIdempotencyScopeKind::SagaCompensation,
        ),
        (
            RedirectOperationKind::BackupAndApply,
            ExecutionIdempotencyScopeKind::SagaFinalizer,
        ),
        (
            RedirectOperationKind::CompensateRestore,
            ExecutionIdempotencyScopeKind::SagaFinalizer,
        ),
        (
            RedirectOperationKind::FinalizeRedirect,
            ExecutionIdempotencyScopeKind::StageExecution,
        ),
        (
            RedirectOperationKind::FinalizeRedirect,
            ExecutionIdempotencyScopeKind::SagaCompensation,
        ),
    ];

    for (operation, scope_kind) in cases {
        let params = build_redirect_port_params(RedirectPortParamsOverrides {
            plan_params: Some(build_redirect_stage_plan_params(
                RedirectStagePlanParamsOverrides {
                    operation: Some(operation),
                    ..Default::default()
                },
            )),
            reclaimed_lease_token: Some(None),
        });
        let descriptor = SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: 16,
        };
        let expected_nonce =
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(descriptor),
                material: Some(SingleUseMaterial::Public(vec![0x4B_u8; 16])),
            });
        let nonce_for_payload =
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(descriptor),
                material: Some(SingleUseMaterial::Public(vec![0x4B_u8; 16])),
            });
        let payload = build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
            idempotency_key: Some(build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(scope_kind),
                    ..Default::default()
                },
            )),
            envelope: Some(RedirectInvocationEnvelope::Fresh(Box::new(
                build_redirect_input(RedirectInputOverrides {
                    consent: Some(RedirectConsentInput::PresenceConfirmed {
                        presence_nonce: nonce_for_payload,
                    }),
                    ..Default::default()
                }),
            ))),
        });

        // Act
        let outcome = params.validate_payload(&payload);
        let recovered = payload.into_unconsumed_single_use();

        // Assert
        assert_eq!(
            outcome,
            Err(RedirectPortValidationError::DeclarationReceipt {
                expected_slot: RedirectReceiptSlot::ExecutionIdempotencyScope,
                source: Box::new(
                    RedirectDeclarationError::ExecutionScopeDisallowedForOperation {
                        operation,
                        scope_kind,
                    }
                ),
            })
        );
        assert_eq!(recovered, Some(expected_nonce));
    }
} // port_params_validate_payload_refuses_disallowed_execution_scopes_without_consuming_single_use

/// Covers: SI-07, IC-06, BRANCH-PORT-PARAMS-RECLAIMED-LEASE-FRESH-REFUSED
/// Contract: RedirectPortParams::validate_payload refuses pairing a reclaimed lease FencingToken with a Fresh envelope while leaving the payload unconsumed for single-use recovery.
/// Arrange: BackupAndApply RedirectPortParams carrying Some(FencingToken(9)) and a valid StageExecution Fresh payload carrying a 16-byte presence nonce.
/// Act: invoke validate_payload and recover the unconsumed SingleUseWrapper from payload afterward.
/// Assert: validate_payload returns Err(ReclaimedLeaseRequiresResumeByKey { fencing_token: token }) and payload yields the intact SingleUseWrapper.
#[test]
fn port_params_validate_payload_refuses_reclaimed_lease_with_fresh_envelope() {
    // Arrange
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(9) });
    let params = build_redirect_port_params(RedirectPortParamsOverrides {
        reclaimed_lease_token: Some(Some(token)),
        ..Default::default()
    });
    let descriptor = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 16,
    };
    let expected_nonce =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(descriptor),
            material: Some(SingleUseMaterial::Public(vec![0x7E_u8; 16])),
        });
    let payload_nonce =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(descriptor),
            material: Some(SingleUseMaterial::Public(vec![0x7E_u8; 16])),
        });
    let payload = build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
        envelope: Some(RedirectInvocationEnvelope::Fresh(Box::new(
            build_redirect_input(RedirectInputOverrides {
                consent: Some(RedirectConsentInput::PresenceConfirmed {
                    presence_nonce: payload_nonce,
                }),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });

    // Act
    let outcome = params.validate_payload(&payload);
    let recovered = payload.into_unconsumed_single_use();

    // Assert
    assert_eq!(
        outcome,
        Err(
            RedirectPortValidationError::ReclaimedLeaseRequiresResumeByKey {
                fencing_token: token,
            }
        )
    );
    assert_eq!(recovered, Some(expected_nonce));
} // port_params_validate_payload_refuses_reclaimed_lease_with_fresh_envelope

/// Covers: SI-07, IC-06, BRANCH-PORT-PARAMS-VALID
/// Contract: RedirectPortParams::validate_payload admits valid (None, Fresh), (None, ResumeByKey), and (Some(FencingToken), ResumeByKey) pairings across admitted execution scopes without consuming payload.
/// Arrange: three valid RedirectPortParams/RedirectExecutionPayload pairs covering Fresh without reclaimed lease, ResumeByKey without reclaimed lease, and ResumeByKey with reclaimed lease across BackupAndApply, CompensateRestore, and FinalizeRedirect.
/// Act: invoke validate_payload on each pair and check Fresh payload single-use retention.
/// Assert: each call returns Ok(expected_scope_kind) and the Fresh payload still retains its unconsumed SingleUseWrapper.
#[test]
fn port_params_validate_payload_admits_all_valid_lease_and_envelope_combinations() {
    // Arrange
    let fresh_params = build_redirect_port_params(RedirectPortParamsOverrides::default());
    let fresh_payload =
        build_redirect_execution_payload(RedirectExecutionPayloadOverrides::default());

    let resume_no_lease_params = build_redirect_port_params(RedirectPortParamsOverrides {
        plan_params: Some(build_redirect_stage_plan_params(
            RedirectStagePlanParamsOverrides {
                operation: Some(RedirectOperationKind::CompensateRestore),
                ..Default::default()
            },
        )),
        reclaimed_lease_token: Some(None),
    });
    let resume_no_lease_payload =
        build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
            idempotency_key: Some(build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                    ..Default::default()
                },
            )),
            envelope: Some(RedirectInvocationEnvelope::ResumeByKey),
        });

    let token = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(4) });
    let resume_reclaimed_params = build_redirect_port_params(RedirectPortParamsOverrides {
        plan_params: Some(build_redirect_stage_plan_params(
            RedirectStagePlanParamsOverrides {
                operation: Some(RedirectOperationKind::FinalizeRedirect),
                ..Default::default()
            },
        )),
        reclaimed_lease_token: Some(Some(token)),
    });
    let resume_reclaimed_payload =
        build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
            idempotency_key: Some(build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                    ..Default::default()
                },
            )),
            envelope: Some(RedirectInvocationEnvelope::ResumeByKey),
        });

    // Act
    let fresh_outcome = fresh_params.validate_payload(&fresh_payload);
    let fresh_retained = fresh_payload.into_unconsumed_single_use().is_some();
    let resume_no_lease_outcome = resume_no_lease_params.validate_payload(&resume_no_lease_payload);
    let resume_reclaimed_outcome =
        resume_reclaimed_params.validate_payload(&resume_reclaimed_payload);

    // Assert
    assert_eq!(
        fresh_outcome,
        Ok(ExecutionIdempotencyScopeKind::StageExecution)
    );
    assert!(fresh_retained);
    assert_eq!(
        resume_no_lease_outcome,
        Ok(ExecutionIdempotencyScopeKind::SagaCompensation)
    );
    assert_eq!(
        resume_reclaimed_outcome,
        Ok(ExecutionIdempotencyScopeKind::SagaFinalizer)
    );
} // port_params_validate_payload_admits_all_valid_lease_and_envelope_combinations
