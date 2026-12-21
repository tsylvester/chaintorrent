//! Unit tests covering [`super::call_lifecycle`] member lookup, pre-dispatch acceptance refusal, and port error propagation (`SI-06`, `IC-03`).

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};

use crate::declaration::{
    LifecycleAuthorizationKind, LifecycleAuthorizationViewOverrides, LifecycleFamilyInputOverrides,
    LifecycleHostPlatform, LifecycleIdentifier, LifecycleInvocationEnvelope,
    LifecycleMemberDeclarationParamsOverrides, LifecycleOperationKind,
    LifecyclePrimaryMutationOperation, LifecycleSlotRelation, LifecycleStageAuthorizationSpec,
    LifecycleStageEffectSpec, LifecycleStagePlanVerifiedParamsOverrides,
    SingleUseLifecycleAuthorizationConstructorParamsOverrides, build_lifecycle_authorization_view,
    build_lifecycle_family_input, build_lifecycle_member_declaration,
    build_lifecycle_stage_plan_params,
    build_memory_only_single_use_lifecycle_authorization_product,
    build_single_use_lifecycle_authorization_product,
};
use crate::error::{
    LIFECYCLE_CAPABILITY_NAME, LifecycleDisposition, LifecycleError, LifecycleErrorSpec,
    LifecycleErrorVerifiedParams, LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
    LifecycleReceiptSlot, LifecycleVerifiedPreCustodyRefusalDetail, SampleLifecycleMemberError,
    SampleLifecycleMemberErrorOverrides, build_sample_lifecycle_member_error,
};
use crate::port::{LifecyclePayloadOverrides, build_lifecycle_payload};

use super::test_call_outcomes::{TelemetryCapture, capture_telemetry, find_field};
use super::test_harness::{
    HarnessLifecyclePort, HarnessMode, HarnessPortFault, build_single_member_deps, poll_ready,
    pre_custody_refusal,
};
use super::{
    LifecycleCallDepsOverrides, LifecycleCallFn, LifecycleCallParamsOverrides,
    LifecycleRegisteredMemberOverrides, build_lifecycle_call_deps, build_lifecycle_call_params,
    build_lifecycle_registered_member, call_lifecycle,
};

/// Covers: SI-06, IC-03, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// Contract: call_lifecycle refuses both missing and miskeyed LifecycleIdentifier entries ahead of acceptance or port dispatch with ValueRefusal UnselectedIdentifier, returning any Fresh single-use authorization unconsumed and emitting secret-free error telemetry.
/// Arrange: empty LifecycleCallDeps and miskeyed LifecycleCallDeps (Launchd declaration registered under Systemd key), two Fresh payloads carrying a marker-nonce single-use authorization, and a ResumeByKey payload.
/// Act: invoke call_lifecycle under a recording tracing subscriber on missing identifier (Fresh), and invoke call_lifecycle on miskeyed identifier (Fresh) and missing identifier (ResumeByKey).
/// Assert: every call returns whole-equal UnselectedIdentifier ValueRefusal LifecycleError, Fresh calls return the intact single-use authorization ready for DurableStoreCustody commit, ResumeByKey carries None, and telemetry records canonical identifiers without raw nonce bytes.
#[test]
fn call_lifecycle_refuses_missing_and_miskeyed_identifier_and_recovers_authorization()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let call_fn: LifecycleCallFn = call_lifecycle;
    let empty_deps = build_lifecycle_call_deps(LifecycleCallDepsOverrides::default());
    let launchd_decl =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
            identifier: Some(LifecycleIdentifier::Launchd),
            host_platform: Some(LifecycleHostPlatform::MacOs),
            ..Default::default()
        });
    let mut miskeyed_map = BTreeMap::new();
    let _ = miskeyed_map.insert(
        LifecycleIdentifier::Systemd,
        build_lifecycle_registered_member(
            Box::new(HarnessLifecyclePort::new(
                launchd_decl.clone(),
                HarnessMode::Normal,
            )),
            LifecycleRegisteredMemberOverrides {
                declaration: Some(launchd_decl),
            },
        ),
    );
    let miskeyed_deps = build_lifecycle_call_deps(LifecycleCallDepsOverrides {
        members: Some(miskeyed_map),
    });
    let params = build_lifecycle_call_params(LifecycleCallParamsOverrides::default());
    let nonce_marker = *b"UNSELECTED_NONCE_SECRET_01234567";
    let missing_fresh_payload = build_lifecycle_payload(LifecyclePayloadOverrides {
        envelope: Some(LifecycleInvocationEnvelope::Fresh(
            build_lifecycle_family_input(LifecycleFamilyInputOverrides {
                authorization: Some(Some(build_single_use_lifecycle_authorization_product(
                    SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                        view: Some(build_lifecycle_authorization_view(
                            LifecycleAuthorizationViewOverrides {
                                confirmation_nonce: Some(nonce_marker),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let miskeyed_fresh_payload = build_lifecycle_payload(LifecyclePayloadOverrides {
        envelope: Some(LifecycleInvocationEnvelope::Fresh(
            build_lifecycle_family_input(LifecycleFamilyInputOverrides {
                authorization: Some(Some(build_single_use_lifecycle_authorization_product(
                    SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                        view: Some(build_lifecycle_authorization_view(
                            LifecycleAuthorizationViewOverrides {
                                confirmation_nonce: Some(nonce_marker),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let expected_missing_fresh_error = LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PreCustodyRefusal {
            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
            detail: LifecycleVerifiedPreCustodyRefusalDetail::UnselectedIdentifier {
                identifier: LifecycleIdentifier::Systemd,
            },
            unconsumed_authorization: Some(build_single_use_lifecycle_authorization_product(
                SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                    view: Some(build_lifecycle_authorization_view(
                        LifecycleAuthorizationViewOverrides {
                            confirmation_nonce: Some(nonce_marker),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
        },
    });
    let expected_miskeyed_fresh_error = LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PreCustodyRefusal {
            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
            detail: LifecycleVerifiedPreCustodyRefusalDetail::UnselectedIdentifier {
                identifier: LifecycleIdentifier::Systemd,
            },
            unconsumed_authorization: Some(build_single_use_lifecycle_authorization_product(
                SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                    view: Some(build_lifecycle_authorization_view(
                        LifecycleAuthorizationViewOverrides {
                            confirmation_nonce: Some(nonce_marker),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
        },
    });
    let resume_payload = build_lifecycle_payload(LifecyclePayloadOverrides {
        envelope: Some(LifecycleInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let expected_resume_error = LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PreCustodyRefusal {
            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
            detail: LifecycleVerifiedPreCustodyRefusalDetail::UnselectedIdentifier {
                identifier: LifecycleIdentifier::Systemd,
            },
            unconsumed_authorization: None,
        },
    });

    // Act
    let TelemetryCapture {
        output: missing_res,
        telemetry,
    } = capture_telemetry(|| poll_ready(call_fn(&empty_deps, params, missing_fresh_payload)));
    let Err(missing_err) = missing_res? else {
        return Err("missing identifier must fail".into());
    };
    let Err(miskeyed_err) = poll_ready(call_fn(&miskeyed_deps, params, miskeyed_fresh_payload))?
    else {
        return Err("miskeyed identifier must fail".into());
    };
    let Err(resume_err) = poll_ready(call_fn(&empty_deps, params, resume_payload))? else {
        return Err("missing identifier on ResumeByKey must fail".into());
    };

    // Assert
    assert_eq!(missing_err, expected_missing_fresh_error);
    assert_eq!(miskeyed_err, expected_miskeyed_fresh_error);
    let Some(recovered) = missing_err.into_unconsumed_authorization() else {
        return Err("missing identifier must recover unconsumed authorization".into());
    };
    assert_eq!(
        recovered,
        build_single_use_lifecycle_authorization_product(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                view: Some(build_lifecycle_authorization_view(
                    LifecycleAuthorizationViewOverrides {
                        confirmation_nonce: Some(nonce_marker),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        )
    );
    assert_eq!(
        miskeyed_err.into_unconsumed_authorization(),
        Some(build_single_use_lifecycle_authorization_product(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                view: Some(build_lifecycle_authorization_view(
                    LifecycleAuthorizationViewOverrides {
                        confirmation_nonce: Some(nonce_marker),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        ))
    );
    let commit_outcome = recovered
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        })
        .map_err(|err| err.to_string())?;
    assert_eq!(resume_err, expected_resume_error);
    assert_eq!(resume_err.into_unconsumed_authorization(), None);
    assert_eq!(
        commit_outcome.commit_receipt.commit_mode,
        SingleUseCommitMode::DurableStoreCustody
    );
    assert_eq!(
        telemetry.span_names.first().map(String::as_str),
        Some("lifecycle_call")
    );
    assert_eq!(
        find_field(&telemetry.span_fields, "capability"),
        Some(LIFECYCLE_CAPABILITY_NAME)
    );
    assert_eq!(find_field(&telemetry.event_fields, "outcome"), Some("err"));
    assert_eq!(
        find_field(&telemetry.event_fields, "disposition"),
        Some(LifecycleDisposition::ValueRefusal.name())
    );
    assert_eq!(
        find_field(&telemetry.event_fields, "refusal_kind"),
        Some("unselected_identifier")
    );
    assert_eq!(
        find_field(&telemetry.event_fields, "has_unconsumed_authorization"),
        Some("true")
    );
    assert!(
        telemetry
            .event_fields
            .iter()
            .all(|(_, value)| !value.contains("UNSELECTED_NONCE_SECRET"))
    );
    Ok(())
} // call_lifecycle_refuses_missing_and_miskeyed_identifier_and_recovers_authorization

/// Covers: SI-06, IC-03, BRANCH-CALL-PRE-DISPATCH-FORM-REFUSAL
/// Contract: call_lifecycle runs accept_lifecycle before port dispatch, attributing command/declaration refusals to Command and authorization/memory-only/slot-relation/incompatible-authorization-kind refusals to Authorization while preserving any unconsumed single-use authorization intact.
/// Arrange: a registered Linux Systemd member, plus four pre-dispatch refusal cases: MacOs host platform mismatch, IncompatibleAuthorizationKindForOperation (LockLeaseRelease on InstallService), MissingRequiredSlotRelation, and MemoryOnly single-use authorization wrapper.
/// Act: invoke call_lifecycle on all four cases and inspect whole LifecycleError values and recovered single-use authorizations.
/// Assert: platform mismatch attributes expected_slot = Command, while incompatible authorization kind, missing slot relation, and memory-only wrapper each attribute expected_slot = Authorization and return the supplied authorization unconsumed.
#[test]
fn call_lifecycle_refuses_pre_dispatch_acceptance_violations_with_slot_attribution()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let declaration =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides::default());
    let deps = build_single_member_deps(declaration, HarnessMode::Normal);

    let macos_params = build_lifecycle_call_params(LifecycleCallParamsOverrides {
        plan_params: Some(build_lifecycle_stage_plan_params(
            LifecycleStagePlanVerifiedParamsOverrides {
                host_platform: Some(LifecycleHostPlatform::MacOs),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let incompat_auth_params = build_lifecycle_call_params(LifecycleCallParamsOverrides {
        plan_params: Some(build_lifecycle_stage_plan_params(
            LifecycleStagePlanVerifiedParamsOverrides {
                effect_spec: Some(LifecycleStageEffectSpec::CompensableMutation {
                    operation: LifecyclePrimaryMutationOperation::InstallService,
                    authorization: LifecycleStageAuthorizationSpec::Required {
                        authorization_kind: LifecycleAuthorizationKind::LockLeaseRelease,
                        slot_relation: Some(
                            LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor,
                        ),
                    },
                    crash_repetition_admitted: false,
                }),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let missing_rel_params = build_lifecycle_call_params(LifecycleCallParamsOverrides {
        plan_params: Some(build_lifecycle_stage_plan_params(
            LifecycleStagePlanVerifiedParamsOverrides {
                effect_spec: Some(LifecycleStageEffectSpec::CompensableMutation {
                    operation: LifecyclePrimaryMutationOperation::InstallService,
                    authorization: LifecycleStageAuthorizationSpec::Required {
                        authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
                        slot_relation: None,
                    },
                    crash_repetition_admitted: false,
                }),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let default_params = build_lifecycle_call_params(LifecycleCallParamsOverrides::default());
    let base_auth_view =
        build_lifecycle_authorization_view(LifecycleAuthorizationViewOverrides::default());
    let memory_only_auth =
        build_memory_only_single_use_lifecycle_authorization_product(&base_auth_view);
    let memory_only_payload = build_lifecycle_payload(LifecyclePayloadOverrides {
        envelope: Some(LifecycleInvocationEnvelope::Fresh(
            build_lifecycle_family_input(LifecycleFamilyInputOverrides {
                authorization: Some(Some(memory_only_auth)),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let cases = [
        (
            "BRANCH-CALL-PRE-DISPATCH-FORM-REFUSAL: macos host platform mismatch",
            macos_params,
            build_lifecycle_payload(LifecyclePayloadOverrides::default()),
            LifecycleReceiptSlot::Command,
            Some(build_single_use_lifecycle_authorization_product(
                SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
            )),
            Some(build_single_use_lifecycle_authorization_product(
                SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
            )),
        ),
        (
            "BRANCH-CALL-PRE-DISPATCH-FORM-REFUSAL: LockLeaseRelease on InstallService",
            incompat_auth_params,
            build_lifecycle_payload(LifecyclePayloadOverrides {
                envelope: Some(LifecycleInvocationEnvelope::ResumeByKey),
                ..Default::default()
            }),
            LifecycleReceiptSlot::Authorization,
            None,
            None,
        ),
        (
            "BRANCH-CALL-PRE-DISPATCH-FORM-REFUSAL: missing required slot relation",
            missing_rel_params,
            build_lifecycle_payload(LifecyclePayloadOverrides::default()),
            LifecycleReceiptSlot::Authorization,
            Some(build_single_use_lifecycle_authorization_product(
                SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
            )),
            Some(build_single_use_lifecycle_authorization_product(
                SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
            )),
        ),
        (
            "BRANCH-CALL-PRE-DISPATCH-FORM-REFUSAL: MemoryOnly single-use authorization",
            default_params,
            memory_only_payload,
            LifecycleReceiptSlot::Authorization,
            Some(build_memory_only_single_use_lifecycle_authorization_product(&base_auth_view)),
            Some(build_memory_only_single_use_lifecycle_authorization_product(&base_auth_view)),
        ),
    ];

    for (case_name, call_params, payload, expected_slot, expected_err_auth, expected_extracted) in
        cases
    {
        // Act
        let Err(error) = poll_ready(call_lifecycle(&deps, call_params, payload))? else {
            return Err(format!("{case_name} must be refused pre-dispatch").into());
        };

        // Assert
        assert_eq!(
            error,
            pre_custody_refusal(expected_slot, expected_err_auth),
            "{case_name}"
        );
        assert_eq!(
            error.into_unconsumed_authorization(),
            expected_extracted,
            "{case_name}"
        );
    }
    Ok(())
} // call_lifecycle_refuses_pre_dispatch_acceptance_violations_with_slot_attribution

/// Covers: SI-06, IC-03, BRANCH-CALL-PORT-ERROR-PROPAGATED
/// Contract: call_lifecycle propagates port errors intact across all LifecycleDisposition variants, preserving opaque member-source downcasting, refusal details, and any unconsumed single-use authorization while emitting structured error telemetry.
/// Arrange: registered members returning PreEffectFailure (SampleLifecycleMemberError + authorization), SettledPostEffectFailure (SampleLifecycleMemberError), AmbiguousInFlightFailure (LiveLeaseConflict), ReplayedFailure, KeyPayloadMismatch, and AlreadyClaimedSingleUseOutput.
/// Act: invoke call_lifecycle across all six fault modes and inspect whole outer LifecycleError equality, opaque downcasts, extracted unconsumed authorizations, and telemetry fields.
/// Assert: every returned LifecycleError equals the whole expected outer error, preserves opaque member source downcast or refusal detail, recovery action, and extracted single-use authorization custody, and error telemetry reports matching fields.
#[test]
fn call_lifecycle_propagates_port_errors_intact_across_dispositions()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let declaration =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides::default());
    let sample_err = build_sample_lifecycle_member_error(SampleLifecycleMemberErrorOverrides {
        adapter: Some(LifecycleIdentifier::Systemd),
        operation: Some(LifecycleOperationKind::InstallService),
    });
    let params = build_lifecycle_call_params(LifecycleCallParamsOverrides::default());
    let cases = [
        (
            "BRANCH-CALL-PORT-ERROR-PROPAGATED: pre-effect member source",
            HarnessPortFault::PreEffectMember(sample_err),
            LifecycleError::new(LifecycleErrorVerifiedParams {
                spec: LifecycleErrorSpec::PreCustodyMemberSource {
                    disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                    member_source: Box::new(sample_err),
                    unconsumed_authorization: Some(
                        build_single_use_lifecycle_authorization_product(
                            SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
                        ),
                    ),
                },
            }),
            Some(&sample_err),
            Some(build_single_use_lifecycle_authorization_product(
                SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
            )),
            "none",
        ),
        (
            "BRANCH-CALL-PORT-ERROR-PROPAGATED: settled post-effect member source",
            HarnessPortFault::SettledPostEffectMember(sample_err),
            LifecycleError::new(LifecycleErrorVerifiedParams {
                spec: LifecycleErrorSpec::PostCustodyMemberSource {
                    disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
                    member_source: Box::new(sample_err),
                },
            }),
            Some(&sample_err),
            None,
            "none",
        ),
        (
            "BRANCH-CALL-PORT-ERROR-PROPAGATED: ambiguous in-flight live lease",
            HarnessPortFault::AmbiguousInFlightLiveLease,
            LifecycleError::new(LifecycleErrorVerifiedParams {
                spec: LifecycleErrorSpec::PostCustodyRefusal {
                    disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                    detail: LifecycleVerifiedPreCustodyRefusalDetail::LiveLeaseConflict,
                },
            }),
            None,
            None,
            "live_lease_conflict",
        ),
        (
            "BRANCH-CALL-PORT-ERROR-PROPAGATED: replayed failure",
            HarnessPortFault::ReplayedFailure,
            LifecycleError::new(LifecycleErrorVerifiedParams {
                spec: LifecycleErrorSpec::ReplayedFailure {
                    disposition: LifecycleDisposition::SettledPostEffectFailure,
                    outcome: build_observed_settlement_outcome(
                        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                    ),
                },
            }),
            None,
            None,
            "replayed_failure",
        ),
        (
            "BRANCH-CALL-PORT-ERROR-PROPAGATED: key-payload mismatch",
            HarnessPortFault::KeyPayloadMismatch,
            LifecycleError::new(LifecycleErrorVerifiedParams {
                spec: LifecycleErrorSpec::PreCustodyRefusal {
                    disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                    detail: LifecycleVerifiedPreCustodyRefusalDetail::KeyPayloadMismatch,
                    unconsumed_authorization: Some(
                        build_single_use_lifecycle_authorization_product(
                            SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
                        ),
                    ),
                },
            }),
            None,
            Some(build_single_use_lifecycle_authorization_product(
                SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
            )),
            "key_payload_mismatch",
        ),
        (
            "BRANCH-CALL-PORT-ERROR-PROPAGATED: already-claimed single-use output",
            HarnessPortFault::AlreadyClaimedSingleUseOutput,
            LifecycleError::new(LifecycleErrorVerifiedParams {
                spec: LifecycleErrorSpec::PreCustodyRefusal {
                    disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                    detail: LifecycleVerifiedPreCustodyRefusalDetail::AlreadyClaimedSingleUseOutput,
                    unconsumed_authorization: Some(
                        build_single_use_lifecycle_authorization_product(
                            SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
                        ),
                    ),
                },
            }),
            None,
            Some(build_single_use_lifecycle_authorization_product(
                SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
            )),
            "already_claimed_single_use_output",
        ),
    ];

    for (
        case_name,
        fault,
        expected_error,
        expected_downcast,
        expected_unconsumed,
        expected_refusal_kind,
    ) in cases
    {
        let deps = build_single_member_deps(declaration.clone(), HarnessMode::FixedError(fault));

        // Act
        let TelemetryCapture {
            output: result,
            telemetry,
        } = capture_telemetry(|| {
            poll_ready(call_lifecycle(
                &deps,
                params,
                build_lifecycle_payload(LifecyclePayloadOverrides::default()),
            ))
        });
        let Err(error) = result? else {
            return Err(format!("{case_name} must return Err").into());
        };

        // Assert
        assert_eq!(error, expected_error, "{case_name}");
        assert_eq!(
            error.downcast_member_source::<SampleLifecycleMemberError>(),
            expected_downcast,
            "{case_name}"
        );
        assert_eq!(
            find_field(&telemetry.event_fields, "disposition"),
            Some(expected_error.disposition().name()),
            "{case_name}"
        );
        assert_eq!(
            find_field(&telemetry.event_fields, "cause_kind"),
            Some(expected_error.cause_kind().name()),
            "{case_name}"
        );
        assert_eq!(
            find_field(&telemetry.event_fields, "refusal_kind"),
            Some(expected_refusal_kind),
            "{case_name}"
        );
        assert_eq!(
            find_field(&telemetry.event_fields, "recovery_action"),
            Some(expected_error.recovery_action().name()),
            "{case_name}"
        );
        assert_eq!(
            error.into_unconsumed_authorization(),
            expected_unconsumed,
            "{case_name}"
        );
    }
    Ok(())
} // call_lifecycle_propagates_port_errors_intact_across_dispositions
