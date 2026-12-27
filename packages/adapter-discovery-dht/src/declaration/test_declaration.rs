//! Unit tests covering [`DhtDiscoveryDeclaration::try_new`] and read-only accessors for [`super`].

use std::collections::BTreeSet;

use discovery_port::declaration::{
    DiscoveryDeclarationOverrides, DiscoveryIdentifier, DiscoveryLocatorQueryForm,
    build_discovery_declaration,
};
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind};

use crate::settings::{
    DhtUdpBindScope, MAX_CALL_DEADLINE_MILLIS, MAX_MAX_CONCURRENT_LOOKUPS, MAX_MAX_RETRY_ATTEMPTS,
    MAX_QUERY_FAN_OUT, MAX_RETRY_BACKOFF_CEILING_MILLIS, MAX_RETRY_INITIAL_BACKOFF_MILLIS,
    MAX_UDP_DATAGRAM_BYTES, MIN_CALL_DEADLINE_MILLIS, MIN_MAX_CONCURRENT_LOOKUPS,
    MIN_MAX_RETRY_ATTEMPTS, MIN_QUERY_FAN_OUT, MIN_RETRY_BACKOFF_CEILING_MILLIS,
    MIN_RETRY_INITIAL_BACKOFF_MILLIS, MIN_UDP_DATAGRAM_BYTES,
};

use super::{
    DhtDiscoveryDeclaration, DhtDiscoveryDeclarationConstructorParamsOverrides,
    DhtDiscoveryDeclarationError, DhtDiscoveryDeclarationScopeKind,
    build_dht_discovery_declaration_constructor_params,
};

/// Covers: SW-02@v2, BRANCH-DECLARATION-TRY-NEW-MEMBER-OR-FORMS-INVALID
/// Contract: DhtDiscoveryDeclaration::try_new refuses any DiscoveryDeclaration with a non-Dht identifier, a missing DiscoveryLocatorQueryForm, a non-ObservedUnfiltered emission policy, or a missing SwarmCodecKind.
/// Arrange: four DiscoveryDeclaration fixtures each violating one invariant (identifier Local, missing ALL[0] query form, GlobalUnicastAdmitted emission policy, and missing EvmAbi codec).
/// Act: invoke DhtDiscoveryDeclaration::try_new on each mutated constructor params fixture.
/// Assert: each call returns the exact expected refusal variant (UnexpectedMemberIdentifier, MissingAcceptedQueryForm, UnexpectedEmissionPolicy, MissingSupportedOutputCodec).
#[test]
fn try_new_refuses_invalid_member_forms_emission_and_codecs() {
    // Arrange
    let wrong_id_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Local),
        ..Default::default()
    });
    let missing_form = DiscoveryLocatorQueryForm::ALL[0];
    let missing_form_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        accepted_query_forms: Some(
            DiscoveryLocatorQueryForm::ALL
                .into_iter()
                .filter(|form| *form != missing_form)
                .collect(),
        ),
        ..Default::default()
    });
    let wrong_policy_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        accepted_query_forms: Some(DiscoveryLocatorQueryForm::ALL.into_iter().collect()),
        emission_policy: Some(CandidatePeerPolicy::GlobalUnicastAdmitted),
        ..Default::default()
    });
    let missing_codec = SwarmCodecKind::EvmAbi;
    let missing_codec_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        accepted_query_forms: Some(DiscoveryLocatorQueryForm::ALL.into_iter().collect()),
        emission_policy: Some(CandidatePeerPolicy::ObservedUnfiltered),
        supported_output_codecs: Some(BTreeSet::from([SwarmCodecKind::FieldFrame])),
        ..Default::default()
    });

    // Act
    let id_err =
        DhtDiscoveryDeclaration::try_new(build_dht_discovery_declaration_constructor_params(
            DhtDiscoveryDeclarationConstructorParamsOverrides {
                member_declaration: Some(wrong_id_decl),
                ..Default::default()
            },
        ));
    let form_err =
        DhtDiscoveryDeclaration::try_new(build_dht_discovery_declaration_constructor_params(
            DhtDiscoveryDeclarationConstructorParamsOverrides {
                member_declaration: Some(missing_form_decl),
                ..Default::default()
            },
        ));
    let policy_err =
        DhtDiscoveryDeclaration::try_new(build_dht_discovery_declaration_constructor_params(
            DhtDiscoveryDeclarationConstructorParamsOverrides {
                member_declaration: Some(wrong_policy_decl),
                ..Default::default()
            },
        ));
    let codec_err =
        DhtDiscoveryDeclaration::try_new(build_dht_discovery_declaration_constructor_params(
            DhtDiscoveryDeclarationConstructorParamsOverrides {
                member_declaration: Some(missing_codec_decl),
                ..Default::default()
            },
        ));

    // Assert
    assert_eq!(
        id_err,
        Err(DhtDiscoveryDeclarationError::UnexpectedMemberIdentifier {
            actual_identifier: DiscoveryIdentifier::Local,
        })
    );
    assert_eq!(
        form_err,
        Err(DhtDiscoveryDeclarationError::MissingAcceptedQueryForm { missing_form })
    );
    assert_eq!(
        policy_err,
        Err(DhtDiscoveryDeclarationError::UnexpectedEmissionPolicy {
            actual_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
        })
    );
    assert_eq!(
        codec_err,
        Err(DhtDiscoveryDeclarationError::MissingSupportedOutputCodec { missing_codec })
    );
} // try_new_refuses_invalid_member_forms_emission_and_codecs

/// Covers: SW-02@v2, BRANCH-DECLARATION-TRY-NEW-BOUNDS-OR-SCOPE-MISMATCH
/// Contract: DhtDiscoveryDeclaration::try_new refuses out-of-bounds fan-out, lookup concurrency, UDP datagram ceiling, call deadline, retry initial backoff, retry backoff ceiling, inverted backoff windows, retry attempt count, and StaticFullCapability non-ceiling bounds or non-DualStackUnspecified bind scope.
/// Arrange: constructor params violating each operational bound, inverted backoff window, and StaticFullCapability ceiling invariants (non-ceiling candidate limit and LoopbackOnly bind scope).
/// Act: invoke DhtDiscoveryDeclaration::try_new on each invalid params fixture.
/// Assert: each call returns its exact expected refusal variant with offending actual and min/max bounds or ScopeBoundsMismatch(StaticFullCapability).
#[test]
fn try_new_refuses_out_of_bounds_and_scope_mismatches() {
    // Arrange
    let bad_fan_out = build_dht_discovery_declaration_constructor_params(
        DhtDiscoveryDeclarationConstructorParamsOverrides {
            scope_kind: Some(DhtDiscoveryDeclarationScopeKind::SettingsScoped),
            query_fan_out: Some(MAX_QUERY_FAN_OUT + 1),
            ..Default::default()
        },
    );
    let bad_lookups = build_dht_discovery_declaration_constructor_params(
        DhtDiscoveryDeclarationConstructorParamsOverrides {
            scope_kind: Some(DhtDiscoveryDeclarationScopeKind::SettingsScoped),
            max_concurrent_lookups: Some(0),
            ..Default::default()
        },
    );
    let bad_datagram = build_dht_discovery_declaration_constructor_params(
        DhtDiscoveryDeclarationConstructorParamsOverrides {
            scope_kind: Some(DhtDiscoveryDeclarationScopeKind::SettingsScoped),
            max_udp_datagram_bytes: Some(MIN_UDP_DATAGRAM_BYTES - 1),
            ..Default::default()
        },
    );
    let bad_deadline = build_dht_discovery_declaration_constructor_params(
        DhtDiscoveryDeclarationConstructorParamsOverrides {
            scope_kind: Some(DhtDiscoveryDeclarationScopeKind::SettingsScoped),
            call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS + 1),
            ..Default::default()
        },
    );
    let bad_initial_backoff = build_dht_discovery_declaration_constructor_params(
        DhtDiscoveryDeclarationConstructorParamsOverrides {
            scope_kind: Some(DhtDiscoveryDeclarationScopeKind::SettingsScoped),
            retry_initial_backoff_millis: Some(MIN_RETRY_INITIAL_BACKOFF_MILLIS - 1),
            ..Default::default()
        },
    );
    let bad_ceiling_backoff = build_dht_discovery_declaration_constructor_params(
        DhtDiscoveryDeclarationConstructorParamsOverrides {
            scope_kind: Some(DhtDiscoveryDeclarationScopeKind::SettingsScoped),
            retry_backoff_ceiling_millis: Some(MAX_RETRY_BACKOFF_CEILING_MILLIS + 1),
            ..Default::default()
        },
    );
    let inverted_backoff = build_dht_discovery_declaration_constructor_params(
        DhtDiscoveryDeclarationConstructorParamsOverrides {
            scope_kind: Some(DhtDiscoveryDeclarationScopeKind::SettingsScoped),
            retry_initial_backoff_millis: Some(500),
            retry_backoff_ceiling_millis: Some(250),
            ..Default::default()
        },
    );
    let bad_retries = build_dht_discovery_declaration_constructor_params(
        DhtDiscoveryDeclarationConstructorParamsOverrides {
            scope_kind: Some(DhtDiscoveryDeclarationScopeKind::SettingsScoped),
            max_retry_attempts: Some(MAX_MAX_RETRY_ATTEMPTS + 1),
            ..Default::default()
        },
    );
    let static_narrow_scope = build_dht_discovery_declaration_constructor_params(
        DhtDiscoveryDeclarationConstructorParamsOverrides {
            udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
            ..Default::default()
        },
    );
    let static_narrow_candidates = build_dht_discovery_declaration_constructor_params(
        DhtDiscoveryDeclarationConstructorParamsOverrides {
            member_declaration: Some(build_discovery_declaration(DiscoveryDeclarationOverrides {
                accepted_query_forms: Some(DiscoveryLocatorQueryForm::ALL.into_iter().collect()),
                emission_policy: Some(CandidatePeerPolicy::ObservedUnfiltered),
                max_candidates_per_query: Some(64),
                ..Default::default()
            })),
            ..Default::default()
        },
    );

    // Act
    let fan_out_err = DhtDiscoveryDeclaration::try_new(bad_fan_out);
    let lookups_err = DhtDiscoveryDeclaration::try_new(bad_lookups);
    let datagram_err = DhtDiscoveryDeclaration::try_new(bad_datagram);
    let deadline_err = DhtDiscoveryDeclaration::try_new(bad_deadline);
    let initial_err = DhtDiscoveryDeclaration::try_new(bad_initial_backoff);
    let ceiling_err = DhtDiscoveryDeclaration::try_new(bad_ceiling_backoff);
    let inverted_err = DhtDiscoveryDeclaration::try_new(inverted_backoff);
    let retries_err = DhtDiscoveryDeclaration::try_new(bad_retries);
    let static_scope_err = DhtDiscoveryDeclaration::try_new(static_narrow_scope);
    let static_candidates_err = DhtDiscoveryDeclaration::try_new(static_narrow_candidates);

    // Assert
    assert_eq!(
        fan_out_err,
        Err(DhtDiscoveryDeclarationError::QueryFanOutOutOfBounds {
            actual_fan_out: MAX_QUERY_FAN_OUT + 1,
            min_fan_out: MIN_QUERY_FAN_OUT,
            max_fan_out: MAX_QUERY_FAN_OUT,
        })
    );
    assert_eq!(
        lookups_err,
        Err(
            DhtDiscoveryDeclarationError::MaxConcurrentLookupsOutOfBounds {
                actual_lookups: 0,
                min_lookups: MIN_MAX_CONCURRENT_LOOKUPS,
                max_lookups: MAX_MAX_CONCURRENT_LOOKUPS,
            }
        )
    );
    assert_eq!(
        datagram_err,
        Err(
            DhtDiscoveryDeclarationError::MaxUdpDatagramBytesOutOfBounds {
                actual_bytes: MIN_UDP_DATAGRAM_BYTES - 1,
                min_bytes: MIN_UDP_DATAGRAM_BYTES,
                max_bytes: MAX_UDP_DATAGRAM_BYTES,
            }
        )
    );
    assert_eq!(
        deadline_err,
        Err(DhtDiscoveryDeclarationError::CallDeadlineOutOfBounds {
            actual_millis: MAX_CALL_DEADLINE_MILLIS + 1,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        initial_err,
        Err(
            DhtDiscoveryDeclarationError::RetryInitialBackoffOutOfBounds {
                actual_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS - 1,
                min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
                max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
            }
        )
    );
    assert_eq!(
        ceiling_err,
        Err(
            DhtDiscoveryDeclarationError::RetryBackoffCeilingOutOfBounds {
                actual_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS + 1,
                min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
                max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
            }
        )
    );
    assert_eq!(
        inverted_err,
        Err(
            DhtDiscoveryDeclarationError::BackoffCeilingBelowInitialDelay {
                initial_millis: 500,
                ceiling_millis: 250,
            }
        )
    );
    assert_eq!(
        retries_err,
        Err(DhtDiscoveryDeclarationError::MaxRetryAttemptsOutOfBounds {
            actual_attempts: MAX_MAX_RETRY_ATTEMPTS + 1,
            min_attempts: MIN_MAX_RETRY_ATTEMPTS,
            max_attempts: MAX_MAX_RETRY_ATTEMPTS,
        })
    );
    assert_eq!(
        static_scope_err,
        Err(DhtDiscoveryDeclarationError::ScopeBoundsMismatch {
            scope_kind: DhtDiscoveryDeclarationScopeKind::StaticFullCapability,
        })
    );
    assert_eq!(
        static_candidates_err,
        Err(DhtDiscoveryDeclarationError::ScopeBoundsMismatch {
            scope_kind: DhtDiscoveryDeclarationScopeKind::StaticFullCapability,
        })
    );
} // try_new_refuses_out_of_bounds_and_scope_mismatches

/// Covers: SW-02@v2, BRANCH-DECLARATION-TRY-NEW-VALID-AND-ACCESSORS
/// Contract: DhtDiscoveryDeclaration::try_new constructs an immutable declaration when all invariants hold and exposes exact values through every read-only accessor including accepts_query_form across all 24 DiscoveryLocatorQueryForm::ALL variants.
/// Arrange: valid StaticFullCapability constructor params built via build_dht_discovery_declaration_constructor_params.
/// Act: construct DhtDiscoveryDeclaration::try_new and read every accessor plus accepts_query_form for all 24 forms.
/// Assert: every accessor returns its exact stored value and accepts_query_form returns true for all 24 closed locator query forms.
#[test]
fn try_new_valid_exposes_all_accessors() {
    // Arrange
    let params = build_dht_discovery_declaration_constructor_params(Default::default());
    let expected_member = params.member_declaration.clone();

    // Act
    let result = DhtDiscoveryDeclaration::try_new(params);

    // Assert
    let Ok(decl) = result else {
        panic!("valid constructor params must succeed");
    };
    assert_eq!(
        decl.scope_kind(),
        DhtDiscoveryDeclarationScopeKind::StaticFullCapability
    );
    assert_eq!(decl.member_id(), DiscoveryIdentifier::Dht);
    assert_eq!(decl.member_declaration(), &expected_member);
    assert_eq!(decl.udp_bind_scope(), DhtUdpBindScope::DualStackUnspecified);
    assert_eq!(decl.query_fan_out(), MAX_QUERY_FAN_OUT);
    assert_eq!(decl.max_concurrent_lookups(), MAX_MAX_CONCURRENT_LOOKUPS);
    assert_eq!(decl.max_udp_datagram_bytes(), MAX_UDP_DATAGRAM_BYTES);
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
