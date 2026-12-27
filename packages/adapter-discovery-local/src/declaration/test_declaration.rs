//! Unit tests covering [`LocalDiscoveryDeclaration::try_new`], accessors, monotonic
//! [`LocalDiscoveryDeclaration::narrow_for_settings`], and pre-fold
//! [`LocalDiscoveryDeclaration::admits_plan_params`] for [`super`].

use std::collections::BTreeSet;

use discovery_port::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryDeclarationOverrides, DiscoveryIdentifier,
    DiscoveryLocatorQueryForm, DiscoveryPerSourceCandidateLimitOverrides,
    DiscoveryStagePlanParamsOverrides, build_discovery_declaration,
    build_discovery_per_source_candidate_limit, build_discovery_stage_plan_params,
};
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind};

use crate::settings::{
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_MAX_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF_CEILING_MILLIS,
    DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS, LocalDiscoverySettingsOverrides, LocalInterfaceScope,
    MAX_CALL_DEADLINE_MILLIS, MAX_MAX_RETRY_ATTEMPTS, MAX_RETRY_BACKOFF_CEILING_MILLIS,
    MAX_RETRY_INITIAL_BACKOFF_MILLIS, MIN_CALL_DEADLINE_MILLIS, MIN_MAX_RETRY_ATTEMPTS,
    MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS,
    build_local_discovery_settings,
};

use super::{
    LocalDiscoveryDeclaration, LocalDiscoveryDeclarationConstructorParamsOverrides,
    LocalDiscoveryDeclarationError, LocalDiscoveryDeclarationScopeKind,
    build_local_discovery_declaration, build_local_discovery_declaration_constructor_params,
};

/// Covers: SW-02@v2, BRANCH-DECLARATION-TRY-NEW-MEMBER-OR-FORMS-INVALID
/// Contract: LocalDiscoveryDeclaration::try_new refuses any DiscoveryDeclaration with non-Local identifier, missing accepted query form, non-ObservedUnfiltered emission policy, or missing supported output codec.
/// Arrange: four DiscoveryDeclaration fixtures each violating one invariant (Dht identifier, missing first query form, LocalNetworkAdmitted emission, and missing EvmAbi codec).
/// Act: invoke LocalDiscoveryDeclaration::try_new on each mutated constructor params fixture.
/// Assert: each call returns the exact expected refusal variant (UnexpectedMemberIdentifier, MissingAcceptedQueryForm, UnexpectedEmissionPolicy, MissingSupportedOutputCodec).
#[test]
fn try_new_refuses_invalid_member_forms_emission_and_codecs() {
    // Arrange
    let all_forms: BTreeSet<_> = DiscoveryLocatorQueryForm::ALL.into_iter().collect();
    let wrong_member = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        accepted_query_forms: Some(all_forms.clone()),
        emission_policy: Some(CandidatePeerPolicy::ObservedUnfiltered),
        ..Default::default()
    });
    let omitted_form = DiscoveryLocatorQueryForm::ALL[0];
    let mut partial_forms = all_forms.clone();
    partial_forms.remove(&omitted_form);
    let missing_form = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Local),
        accepted_query_forms: Some(partial_forms),
        emission_policy: Some(CandidatePeerPolicy::ObservedUnfiltered),
        ..Default::default()
    });
    let wrong_emission = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Local),
        accepted_query_forms: Some(all_forms.clone()),
        emission_policy: Some(CandidatePeerPolicy::LocalNetworkAdmitted),
        ..Default::default()
    });
    let missing_codec = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Local),
        accepted_query_forms: Some(all_forms),
        emission_policy: Some(CandidatePeerPolicy::ObservedUnfiltered),
        supported_output_codecs: Some(BTreeSet::from([SwarmCodecKind::FieldFrame])),
        ..Default::default()
    });

    // Act
    let member_err =
        LocalDiscoveryDeclaration::try_new(build_local_discovery_declaration_constructor_params(
            LocalDiscoveryDeclarationConstructorParamsOverrides {
                member_declaration: Some(wrong_member),
                ..Default::default()
            },
        ));
    let form_err =
        LocalDiscoveryDeclaration::try_new(build_local_discovery_declaration_constructor_params(
            LocalDiscoveryDeclarationConstructorParamsOverrides {
                member_declaration: Some(missing_form),
                ..Default::default()
            },
        ));
    let emission_err =
        LocalDiscoveryDeclaration::try_new(build_local_discovery_declaration_constructor_params(
            LocalDiscoveryDeclarationConstructorParamsOverrides {
                member_declaration: Some(wrong_emission),
                ..Default::default()
            },
        ));
    let codec_err =
        LocalDiscoveryDeclaration::try_new(build_local_discovery_declaration_constructor_params(
            LocalDiscoveryDeclarationConstructorParamsOverrides {
                member_declaration: Some(missing_codec),
                ..Default::default()
            },
        ));

    // Assert
    assert_eq!(
        member_err,
        Err(LocalDiscoveryDeclarationError::UnexpectedMemberIdentifier {
            actual_identifier: DiscoveryIdentifier::Dht,
        })
    );
    assert_eq!(
        form_err,
        Err(LocalDiscoveryDeclarationError::MissingAcceptedQueryForm {
            missing_form: omitted_form,
        })
    );
    assert_eq!(
        emission_err,
        Err(LocalDiscoveryDeclarationError::UnexpectedEmissionPolicy {
            actual_policy: CandidatePeerPolicy::LocalNetworkAdmitted,
        })
    );
    assert_eq!(
        codec_err,
        Err(
            LocalDiscoveryDeclarationError::MissingSupportedOutputCodec {
                missing_codec: SwarmCodecKind::EvmAbi,
            }
        )
    );
} // try_new_refuses_invalid_member_forms_emission_and_codecs

/// Covers: SW-02@v2, BRANCH-DECLARATION-TRY-NEW-BOUNDS-OR-SCOPE-MISMATCH
/// Contract: LocalDiscoveryDeclaration::try_new refuses out-of-bounds call deadline, initial backoff, backoff ceiling, inverted backoff window, out-of-bounds retry attempts, and StaticFullCapability with non-ceiling bounds or non-AllLocalInterfaces scope.
/// Arrange: constructor params violating each operational bound and two StaticFullCapability scope-consistency invariants (narrowed interface scope and lowered candidate ceiling).
/// Act: invoke LocalDiscoveryDeclaration::try_new on each invalid params instance.
/// Assert: each call returns the exact expected bound or ScopeBoundsMismatch refusal.
#[test]
fn try_new_refuses_out_of_bounds_and_scope_mismatches() {
    // Arrange
    let low_deadline = build_local_discovery_declaration_constructor_params(
        LocalDiscoveryDeclarationConstructorParamsOverrides {
            call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS - 1),
            ..Default::default()
        },
    );
    let high_initial = build_local_discovery_declaration_constructor_params(
        LocalDiscoveryDeclarationConstructorParamsOverrides {
            retry_initial_backoff_millis: Some(MAX_RETRY_INITIAL_BACKOFF_MILLIS + 1),
            ..Default::default()
        },
    );
    let high_ceiling = build_local_discovery_declaration_constructor_params(
        LocalDiscoveryDeclarationConstructorParamsOverrides {
            retry_backoff_ceiling_millis: Some(MAX_RETRY_BACKOFF_CEILING_MILLIS + 1),
            ..Default::default()
        },
    );
    let inverted_backoff = build_local_discovery_declaration_constructor_params(
        LocalDiscoveryDeclarationConstructorParamsOverrides {
            scope_kind: Some(LocalDiscoveryDeclarationScopeKind::SettingsScoped),
            retry_initial_backoff_millis: Some(500),
            retry_backoff_ceiling_millis: Some(400),
            ..Default::default()
        },
    );
    let high_retries = build_local_discovery_declaration_constructor_params(
        LocalDiscoveryDeclarationConstructorParamsOverrides {
            max_retry_attempts: Some(MAX_MAX_RETRY_ATTEMPTS + 1),
            ..Default::default()
        },
    );
    let static_narrow_iface = build_local_discovery_declaration_constructor_params(
        LocalDiscoveryDeclarationConstructorParamsOverrides {
            interface_scope: Some(LocalInterfaceScope::LoopbackOnly),
            ..Default::default()
        },
    );
    let lowered_candidates = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Local),
        accepted_query_forms: Some(DiscoveryLocatorQueryForm::ALL.into_iter().collect()),
        emission_policy: Some(CandidatePeerPolicy::ObservedUnfiltered),
        max_candidates_per_query: Some(64),
        ..Default::default()
    });
    let static_narrow_candidates = build_local_discovery_declaration_constructor_params(
        LocalDiscoveryDeclarationConstructorParamsOverrides {
            member_declaration: Some(lowered_candidates),
            ..Default::default()
        },
    );

    // Act
    let deadline_err = LocalDiscoveryDeclaration::try_new(low_deadline);
    let initial_err = LocalDiscoveryDeclaration::try_new(high_initial);
    let ceiling_err = LocalDiscoveryDeclaration::try_new(high_ceiling);
    let inverted_err = LocalDiscoveryDeclaration::try_new(inverted_backoff);
    let retries_err = LocalDiscoveryDeclaration::try_new(high_retries);
    let static_iface_err = LocalDiscoveryDeclaration::try_new(static_narrow_iface);
    let static_cand_err = LocalDiscoveryDeclaration::try_new(static_narrow_candidates);

    // Assert
    assert_eq!(
        deadline_err,
        Err(LocalDiscoveryDeclarationError::CallDeadlineOutOfBounds {
            actual_millis: MIN_CALL_DEADLINE_MILLIS - 1,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        initial_err,
        Err(
            LocalDiscoveryDeclarationError::RetryInitialBackoffOutOfBounds {
                actual_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS + 1,
                min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
                max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
            }
        )
    );
    assert_eq!(
        ceiling_err,
        Err(
            LocalDiscoveryDeclarationError::RetryBackoffCeilingOutOfBounds {
                actual_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS + 1,
                min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
                max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
            }
        )
    );
    assert_eq!(
        inverted_err,
        Err(
            LocalDiscoveryDeclarationError::BackoffCeilingBelowInitialDelay {
                initial_millis: 500,
                ceiling_millis: 400,
            }
        )
    );
    assert_eq!(
        retries_err,
        Err(
            LocalDiscoveryDeclarationError::MaxRetryAttemptsOutOfBounds {
                actual_attempts: MAX_MAX_RETRY_ATTEMPTS + 1,
                min_attempts: MIN_MAX_RETRY_ATTEMPTS,
                max_attempts: MAX_MAX_RETRY_ATTEMPTS,
            }
        )
    );
    assert_eq!(
        static_iface_err,
        Err(LocalDiscoveryDeclarationError::ScopeBoundsMismatch {
            scope_kind: LocalDiscoveryDeclarationScopeKind::StaticFullCapability,
        })
    );
    assert_eq!(
        static_cand_err,
        Err(LocalDiscoveryDeclarationError::ScopeBoundsMismatch {
            scope_kind: LocalDiscoveryDeclarationScopeKind::StaticFullCapability,
        })
    );
} // try_new_refuses_out_of_bounds_and_scope_mismatches

/// Covers: SW-02@v2, BRANCH-DECLARATION-TRY-NEW-VALID-AND-ACCESSORS
/// Contract: LocalDiscoveryDeclaration::try_new constructs an immutable declaration when all invariants hold and exposes exact values through every read-only accessor including accepts_query_form.
/// Arrange: valid StaticFullCapability constructor params built via build_local_discovery_declaration_constructor_params.
/// Act: construct LocalDiscoveryDeclaration::try_new and read all nine accessors.
/// Assert: every accessor returns its exact stored value and accepts_query_form returns true across all 24 forms.
#[test]
fn try_new_valid_exposes_all_accessors() {
    // Arrange
    let params = build_local_discovery_declaration_constructor_params(Default::default());
    let expected_member = params.member_declaration.clone();

    // Act
    let result = LocalDiscoveryDeclaration::try_new(params);

    // Assert
    let Ok(decl) = result else {
        panic!("valid constructor params must succeed");
    };
    assert_eq!(
        decl.scope_kind(),
        LocalDiscoveryDeclarationScopeKind::StaticFullCapability
    );
    assert_eq!(decl.member_id(), DiscoveryIdentifier::Local);
    assert_eq!(decl.member_declaration(), &expected_member);
    assert_eq!(
        decl.interface_scope(),
        LocalInterfaceScope::AllLocalInterfaces
    );
    assert_eq!(decl.call_deadline_millis(), MAX_CALL_DEADLINE_MILLIS);
    assert_eq!(
        decl.retry_initial_backoff_millis(),
        MAX_RETRY_INITIAL_BACKOFF_MILLIS
    );
    assert_eq!(
        decl.retry_backoff_ceiling_millis(),
        MAX_RETRY_BACKOFF_CEILING_MILLIS
    );
    assert_eq!(decl.max_retry_attempts(), MAX_MAX_RETRY_ATTEMPTS);
    for form in DiscoveryLocatorQueryForm::ALL {
        assert!(decl.accepts_query_form(form));
    }
} // try_new_valid_exposes_all_accessors

/// Covers: SW-02@v2, BRANCH-NARROW-FOR-SETTINGS-WIDENING-REFUSED, BRANCH-NARROW-FOR-SETTINGS-VALID
/// Contract: narrow_for_settings enforces monotonic least-authority narrowing across interface_scope, max_candidates_per_query, call_deadline_millis, retry_initial_backoff_millis, retry_backoff_ceiling_millis, and max_retry_attempts, and succeeds when every bound is monotonically within parent.
/// Arrange: a SettingsScoped parent declaration with PrivateLanInterfaces and DEFAULT bounds, six child settings each widening one dimension, and one valid monotonically narrowed child on LoopbackOnly.
/// Act: invoke parent.narrow_for_settings on each of the seven child settings fixtures.
/// Assert: each widening attempt returns its exact *WideningRefused variant and the valid child returns Ok(SettingsScoped) with narrowed bounds.
#[test]
fn narrow_for_settings_enforces_monotonic_least_authority() {
    // Arrange
    let static_decl = build_local_discovery_declaration(Default::default());
    let parent_settings = build_local_discovery_settings(LocalDiscoverySettingsOverrides {
        schema_version: None,
        interface_scope: Some(LocalInterfaceScope::PrivateLanInterfaces),
        max_candidates_per_query: Some(build_discovery_per_source_candidate_limit(
            DiscoveryPerSourceCandidateLimitOverrides { limit: Some(64) },
        )),
        call_deadline_millis: Some(DEFAULT_CALL_DEADLINE_MILLIS),
        retry_initial_backoff_millis: Some(DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS),
        retry_backoff_ceiling_millis: Some(DEFAULT_RETRY_BACKOFF_CEILING_MILLIS),
        max_retry_attempts: Some(DEFAULT_MAX_RETRY_ATTEMPTS),
    });
    let Ok(parent) = static_decl.narrow_for_settings(&parent_settings) else {
        panic!("parent settings narrowing must succeed");
    };

    let widen_iface = build_local_discovery_settings(LocalDiscoverySettingsOverrides {
        interface_scope: Some(LocalInterfaceScope::AllLocalInterfaces),
        ..Default::default()
    });
    let widen_candidates = build_local_discovery_settings(LocalDiscoverySettingsOverrides {
        max_candidates_per_query: Some(build_discovery_per_source_candidate_limit(
            DiscoveryPerSourceCandidateLimitOverrides { limit: Some(128) },
        )),
        ..Default::default()
    });
    let widen_deadline = build_local_discovery_settings(LocalDiscoverySettingsOverrides {
        call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
        ..Default::default()
    });
    let widen_initial = build_local_discovery_settings(LocalDiscoverySettingsOverrides {
        retry_initial_backoff_millis: Some(DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS + 100),
        ..Default::default()
    });
    let widen_ceiling = build_local_discovery_settings(LocalDiscoverySettingsOverrides {
        retry_backoff_ceiling_millis: Some(MAX_RETRY_BACKOFF_CEILING_MILLIS),
        ..Default::default()
    });
    let widen_retries = build_local_discovery_settings(LocalDiscoverySettingsOverrides {
        max_retry_attempts: Some(MAX_MAX_RETRY_ATTEMPTS),
        ..Default::default()
    });
    let valid_child = build_local_discovery_settings(LocalDiscoverySettingsOverrides {
        schema_version: None,
        interface_scope: Some(LocalInterfaceScope::LoopbackOnly),
        max_candidates_per_query: Some(build_discovery_per_source_candidate_limit(
            DiscoveryPerSourceCandidateLimitOverrides { limit: Some(32) },
        )),
        call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS),
        retry_initial_backoff_millis: Some(MIN_RETRY_INITIAL_BACKOFF_MILLIS),
        retry_backoff_ceiling_millis: Some(MIN_RETRY_BACKOFF_CEILING_MILLIS),
        max_retry_attempts: Some(MIN_MAX_RETRY_ATTEMPTS),
    });

    // Act
    let iface_err = parent.narrow_for_settings(&widen_iface);
    let cand_err = parent.narrow_for_settings(&widen_candidates);
    let deadline_err = parent.narrow_for_settings(&widen_deadline);
    let initial_err = parent.narrow_for_settings(&widen_initial);
    let ceiling_err = parent.narrow_for_settings(&widen_ceiling);
    let retries_err = parent.narrow_for_settings(&widen_retries);
    let child_ok = parent.narrow_for_settings(&valid_child);

    // Assert
    assert_eq!(
        iface_err,
        Err(
            LocalDiscoveryDeclarationError::InterfaceScopeWideningRefused {
                parent_scope: LocalInterfaceScope::PrivateLanInterfaces,
                requested_scope: LocalInterfaceScope::AllLocalInterfaces,
            }
        )
    );
    assert_eq!(
        cand_err,
        Err(
            LocalDiscoveryDeclarationError::CandidateLimitWideningRefused {
                parent_limit: 64,
                requested_limit: 128,
            }
        )
    );
    assert_eq!(
        deadline_err,
        Err(
            LocalDiscoveryDeclarationError::CallDeadlineWideningRefused {
                parent_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS,
                requested_deadline_millis: MAX_CALL_DEADLINE_MILLIS,
            }
        )
    );
    assert_eq!(
        initial_err,
        Err(
            LocalDiscoveryDeclarationError::RetryInitialBackoffWideningRefused {
                parent_millis: DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
                requested_millis: DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS + 100,
            }
        )
    );
    assert_eq!(
        ceiling_err,
        Err(
            LocalDiscoveryDeclarationError::RetryBackoffCeilingWideningRefused {
                parent_millis: DEFAULT_RETRY_BACKOFF_CEILING_MILLIS,
                requested_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
            }
        )
    );
    assert_eq!(
        retries_err,
        Err(
            LocalDiscoveryDeclarationError::MaxRetryAttemptsWideningRefused {
                parent_attempts: DEFAULT_MAX_RETRY_ATTEMPTS,
                requested_attempts: MAX_MAX_RETRY_ATTEMPTS,
            }
        )
    );
    let Ok(narrowed) = child_ok else {
        panic!("monotonic child narrowing must succeed");
    };
    assert_eq!(
        narrowed.scope_kind(),
        LocalDiscoveryDeclarationScopeKind::SettingsScoped
    );
    assert_eq!(
        narrowed.interface_scope(),
        LocalInterfaceScope::LoopbackOnly
    );
    assert_eq!(narrowed.member_declaration().max_candidates_per_query(), 32);
    assert_eq!(narrowed.call_deadline_millis(), MIN_CALL_DEADLINE_MILLIS);
    assert_eq!(
        narrowed.retry_initial_backoff_millis(),
        MIN_RETRY_INITIAL_BACKOFF_MILLIS
    );
    assert_eq!(
        narrowed.retry_backoff_ceiling_millis(),
        MIN_RETRY_BACKOFF_CEILING_MILLIS
    );
    assert_eq!(narrowed.max_retry_attempts(), MIN_MAX_RETRY_ATTEMPTS);
} // narrow_for_settings_enforces_monotonic_least_authority

/// Covers: SW-02@v2, BRANCH-ADMITS-PLAN-PARAMS-REFUSED, BRANCH-ADMITS-PLAN-PARAMS-VALID
/// Contract: admits_plan_params admits both LocalNetwork and GlobalUnicast stage plans including Local within max_candidates_per_query across both codecs, and refuses plans excluding Local or exceeding max_candidates_per_query.
/// Arrange: a SettingsScoped declaration capped at 32 candidates per query, two valid plans (LocalNetwork+FieldFrame at 32 and GlobalUnicast+EvmAbi at 16), one plan excluding Local, and one plan requesting 64 candidates per source.
/// Act: invoke admits_plan_params on all four stage plans.
/// Assert: both valid plans return Ok(()), the non-Local plan returns PlanExcludesLocalSource, and the oversized plan returns PlanCandidatesPerSourceExceedsDeclaration.
#[test]
fn admits_plan_params_enforces_source_inclusion_and_candidate_ceiling() {
    // Arrange
    let static_decl = build_local_discovery_declaration(Default::default());
    let settings = build_local_discovery_settings(LocalDiscoverySettingsOverrides {
        max_candidates_per_query: Some(build_discovery_per_source_candidate_limit(
            DiscoveryPerSourceCandidateLimitOverrides { limit: Some(32) },
        )),
        ..Default::default()
    });
    let Ok(scoped_decl) = static_decl.narrow_for_settings(&settings) else {
        panic!("settings narrowing must succeed");
    };

    let valid_local_net = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Local])),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::LocalNetwork),
        output_codec_kind: Some(SwarmCodecKind::FieldFrame),
        max_candidates_per_source: Some(32),
        max_aggregated_candidates: Some(32),
        ..Default::default()
    });
    let valid_global = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Local,
            DiscoveryIdentifier::Dht,
        ])),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::GlobalUnicast),
        output_codec_kind: Some(SwarmCodecKind::EvmAbi),
        max_candidates_per_source: Some(16),
        max_aggregated_candidates: Some(16),
        ..Default::default()
    });
    let excludes_local = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Dht])),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::GlobalUnicast),
        output_codec_kind: Some(SwarmCodecKind::FieldFrame),
        max_candidates_per_source: Some(16),
        max_aggregated_candidates: Some(16),
        ..Default::default()
    });
    let exceeds_limit = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Local])),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::LocalNetwork),
        output_codec_kind: Some(SwarmCodecKind::FieldFrame),
        max_candidates_per_source: Some(64),
        max_aggregated_candidates: Some(64),
        ..Default::default()
    });

    // Act
    let local_net_res = scoped_decl.admits_plan_params(&valid_local_net);
    let global_res = scoped_decl.admits_plan_params(&valid_global);
    let excluded_res = scoped_decl.admits_plan_params(&excludes_local);
    let exceeds_res = scoped_decl.admits_plan_params(&exceeds_limit);

    // Assert
    assert_eq!(local_net_res, Ok(()));
    assert_eq!(global_res, Ok(()));
    assert_eq!(
        excluded_res,
        Err(LocalDiscoveryDeclarationError::PlanExcludesLocalSource)
    );
    assert_eq!(
        exceeds_res,
        Err(
            LocalDiscoveryDeclarationError::PlanCandidatesPerSourceExceedsDeclaration {
                requested_limit: 64,
                declared_limit: 32,
            }
        )
    );
} // admits_plan_params_enforces_source_inclusion_and_candidate_ceiling
