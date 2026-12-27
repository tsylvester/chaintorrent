//! Unit tests for [`RqbitTransportAdapter::try_new`], read-only accessors, port-handle
//! conversions, `Send + Sync`, and secret-free `Debug` in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use clock_port::call::{
    CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_wired_clock_member,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
    ClockRequestForm,
};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use hashing_port::call::HashingCallDeps;
use hashing_port::declaration::{
    HashingIdentifier, HashingMemberDeclarationConstructorParamsOverrides,
    build_hashing_member_declaration,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleObjectRole};
use transport_port::error::TransportDisposition;

use crate::declaration::RqbitTransportDeclarationError;
use crate::error::{
    RqbitEngineFaultKind, RqbitFailureCategory, RqbitRecoveryAction, RqbitTransportErrorCause,
};
use crate::settings::{ListenPortPolicy, RqbitTransportSettingsOverrides};

use super::test_fixtures::{
    build_clock_deps_for_settings, build_loopback_settings, build_real_hashing_deps,
};
use super::{
    RQBIT_TRANSPORT_TELEMETRY_TARGET, RqbitTransportAdapter,
    RqbitTransportAdapterConstructorParams, RqbitTransportAdapterConstructorParamsOverrides,
    build_rqbit_transport_adapter, build_rqbit_transport_adapter_constructor_params,
};

fn assert_send_sync<T: Send + Sync>() {}

/// Covers: SW-01@v3, EC-02@v3, BRANCH-ADAPTER-NEW-INNER-HASHING-UNWIRED-OR-INCOMPATIBLE
/// Contract: RqbitTransportAdapter::try_new refuses unwired CtMerkle or Blake3Bao members with Hashing(UnselectedIdentifier) and refuses incompatible member declarations with Declaration(RqbitTransportDeclarationError) ahead of binding any socket.
/// Arrange: valid loopback settings and clock_deps paired with (a) empty HashingCallDeps, (b) CtMerkle-only HashingCallDeps, and (c) a HashingCallDeps whose CtMerkle member omits MerkleObjectRole::Sidecar.
/// Act: invoke RqbitTransportAdapter::try_new on all three configurations.
/// Assert: unwired cases return RqbitFailureCategory::HashingFailure with ValueRefusal, and incompatible declaration returns RqbitFailureCategory::DeclarationRefusal with HashingRoleMissing { missing_role: Sidecar }.
#[test]
fn try_new_refuses_unwired_or_incompatible_hashing_deps() -> Result<(), Box<dyn std::error::Error>>
{
    // Arrange
    let settings = build_loopback_settings(RqbitTransportSettingsOverrides::default());
    let empty_hashing = HashingCallDeps {
        members: BTreeMap::new(),
    };
    let mut missing_bao = build_real_hashing_deps()?;
    missing_bao.members.remove(&HashingIdentifier::Blake3Bao);

    let mut incompatible_hashing = build_real_hashing_deps()?;
    if let Some(ct_member) = incompatible_hashing
        .members
        .get_mut(&HashingIdentifier::CtMerkle)
    {
        ct_member.declaration =
            build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
                identifier: Some(HashingIdentifier::CtMerkle),
                commitment_scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                accepted_object_roles: Some(BTreeSet::from([MerkleObjectRole::Ciphertext])),
                ..Default::default()
            });
    }

    // Act
    let err_empty = RqbitTransportAdapter::try_new(RqbitTransportAdapterConstructorParams {
        settings: settings.clone(),
        hashing_deps: empty_hashing,
        clock_deps: build_clock_deps_for_settings(&settings, 1)?,
    })
    .err();
    let err_missing_bao = RqbitTransportAdapter::try_new(RqbitTransportAdapterConstructorParams {
        settings: settings.clone(),
        hashing_deps: missing_bao,
        clock_deps: build_clock_deps_for_settings(&settings, 1)?,
    })
    .err();
    let err_incompatible = RqbitTransportAdapter::try_new(RqbitTransportAdapterConstructorParams {
        settings: settings.clone(),
        hashing_deps: incompatible_hashing,
        clock_deps: build_clock_deps_for_settings(&settings, 1)?,
    })
    .err();

    // Assert
    let Some(err_empty) = err_empty else {
        return Err("expected empty hashing_deps refusal".into());
    };
    assert_eq!(err_empty.category(), RqbitFailureCategory::HashingFailure);
    assert_eq!(err_empty.disposition(), TransportDisposition::ValueRefusal);
    assert!(err_empty.hashing_error().is_some());

    let Some(err_missing_bao) = err_missing_bao else {
        return Err("expected missing Blake3Bao refusal".into());
    };
    assert_eq!(
        err_missing_bao.category(),
        RqbitFailureCategory::HashingFailure
    );
    assert!(err_missing_bao.hashing_error().is_some());

    let Some(err_incompatible) = err_incompatible else {
        return Err("expected incompatible hashing member refusal".into());
    };
    assert_eq!(
        err_incompatible.category(),
        RqbitFailureCategory::DeclarationRefusal
    );
    assert_eq!(
        err_incompatible.declaration_error(),
        Some(&RqbitTransportDeclarationError::HashingRoleMissing {
            missing_role: MerkleObjectRole::Sidecar,
        })
    );
    Ok(())
}

/// Covers: XA-10@v3, BRANCH-ADAPTER-NEW-INNER-CLOCK-UNWIRED-OR-SCOPE-REFUSED
/// Contract: RqbitTransportAdapter::try_new refuses unwired OsClock or insufficient ClockAuthorityScope / unaccepted RetryBackoffWait bounds with RqbitFailureCategory::ClockFault carrying intact ClockError.
/// Arrange: valid loopback settings (max_retry_attempts == 4) and real hashing_deps paired with (a) empty CallClockDeps and (b) MonotonicReadOnly CallClockDeps refusing RetryBackoffWait.
/// Act: invoke RqbitTransportAdapter::try_new on both configurations.
/// Assert: both return Err(RqbitTransportError) with RqbitFailureCategory::ClockFault, ValueRefusal, RqbitRecoveryAction::InspectClockService, and clock_error().is_some().
#[test]
fn try_new_refuses_unwired_or_insufficient_clock_deps() -> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let settings = build_loopback_settings(RqbitTransportSettingsOverrides::default());
    let empty_clock = build_call_clock_deps(BTreeMap::new(), CallClockDepsOverrides::default());

    let read_only_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
        identifier: ClockIdentifier::OsClock,
        granted_authority_scope: ClockAuthorityScope::MonotonicReadOnly,
        accepted_request_forms: BTreeSet::from([ClockRequestForm::MonotonicSample]),
        can_raise_post_admission_refusal_or_failure: true,
    })?;
    let read_only_sub =
        build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
            declaration: Some(read_only_decl.clone()),
            ..Default::default()
        });
    let read_only_clock = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(read_only_sub),
                WiredClockMemberOverrides {
                    declaration: Some(read_only_decl),
                },
            ),
        )]),
        CallClockDepsOverrides::default(),
    );

    // Act
    let err_empty = RqbitTransportAdapter::try_new(RqbitTransportAdapterConstructorParams {
        settings: settings.clone(),
        hashing_deps: build_real_hashing_deps()?,
        clock_deps: empty_clock,
    })
    .err();
    let err_scope = RqbitTransportAdapter::try_new(RqbitTransportAdapterConstructorParams {
        settings,
        hashing_deps: build_real_hashing_deps()?,
        clock_deps: read_only_clock,
    })
    .err();

    // Assert
    for err in [err_empty, err_scope] {
        let Some(err) = err else {
            return Err("expected clock refusal".into());
        };
        assert_eq!(err.category(), RqbitFailureCategory::ClockFault);
        assert_eq!(err.disposition(), TransportDisposition::ValueRefusal);
        assert_eq!(
            err.recovery_action(),
            RqbitRecoveryAction::InspectClockService
        );
        assert!(err.clock_error().is_some());
    }
    Ok(())
}

/// Covers: SW-01@v3, XA-04@v4, RO-05@v2, BRANCH-ADAPTER-NEW-VALID-AND-PROJECTIONS
/// Contract: RqbitTransportAdapter::try_new succeeds with valid hashing and clock deps, satisfies Send + Sync, exposes read-only settings and holder-scoped declaration, formats secret-free Debug without private handles, converts cleanly into OwnedTransportPort and SharedTransportPort, and test-support builders construct matching params and adapters.
/// Arrange: valid loopback settings (including max_retry_attempts == 0 MonotonicReadOnly case), real hashing_deps, and matching clock_deps.
/// Act: construct RqbitTransportAdapter via try_new and via build_rqbit_transport_adapter, inspect accessors and Debug, and convert into OwnedTransportPort and SharedTransportPort.
/// Assert: settings and declaration match, Debug includes declaration and settings without leaking secrets, Send + Sync holds, and both port-handle conversions succeed.
#[test]
fn try_new_valid_projections_debug_and_builders() -> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    assert_send_sync::<RqbitTransportAdapter>();
    assert_eq!(
        RQBIT_TRANSPORT_TELEMETRY_TARGET,
        "adapter_transport_rqbit::adapter"
    );
    let settings_zero_retry = build_loopback_settings(RqbitTransportSettingsOverrides {
        max_retry_attempts: Some(0),
        ..Default::default()
    });
    let params = build_rqbit_transport_adapter_constructor_params(
        build_real_hashing_deps()?,
        build_clock_deps_for_settings(&settings_zero_retry, 1)?,
        RqbitTransportAdapterConstructorParamsOverrides {
            settings: Some(settings_zero_retry.clone()),
        },
    );

    // Act
    let adapter = RqbitTransportAdapter::try_new(params)?;
    let debug_text = format!("{adapter:?}");
    let settings_ref = adapter.settings().clone();
    let decl_scope = adapter.declaration().holder_scope().clone();
    let _owned_port = adapter.into_owned_port();

    let default_settings = build_loopback_settings(RqbitTransportSettingsOverrides::default());
    let built_adapter = build_rqbit_transport_adapter(
        build_real_hashing_deps()?,
        build_clock_deps_for_settings(&default_settings, 1)?,
        RqbitTransportAdapterConstructorParamsOverrides::default(),
    );
    let _shared_port = built_adapter.into_shared_port();

    // Assert
    assert_eq!(settings_ref, settings_zero_retry);
    assert_eq!(&decl_scope, settings_zero_retry.holder_scope());
    assert!(debug_text.contains("RqbitTransportAdapter"));
    assert!(debug_text.contains("declaration"));
    assert!(debug_text.contains("settings"));
    assert!(debug_text.contains(".."));
    Ok(())
}

/// Covers: XA-04@v4, BRANCH-ADAPTER-NEW-ENGINE-BIND-OR-SESSION-FAILED
/// Contract: RqbitTransportAdapter::try_new confines private librqbit listen-port bind failure into RqbitTransportError::Engine(BindPortRefused) with secret-free summary and RestartTransportSession recovery.
/// Arrange: an already-bound TCP listener on 127.0.0.1 holding an ephemeral non-privileged port, and loopback settings configured with FixedPort on that occupied port.
/// Act: invoke RqbitTransportAdapter::try_new against the occupied fixed port.
/// Assert: returns Err(RqbitTransportError) with RqbitFailureCategory::EngineOperation, PreEffectFailure, RestartTransportSession, and RqbitTransportErrorCause::Engine { fault: BindPortRefused, .. }.
#[test]
fn try_new_confines_occupied_listen_port_bind_failure() -> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let occupied = std::net::TcpListener::bind("127.0.0.1:0")?;
    let occupied_port = occupied.local_addr()?.port();
    let settings = build_loopback_settings(RqbitTransportSettingsOverrides {
        listen_port: Some(ListenPortPolicy::FixedPort {
            port: occupied_port,
        }),
        ..Default::default()
    });

    // Act
    let err = RqbitTransportAdapter::try_new(RqbitTransportAdapterConstructorParams {
        settings: settings.clone(),
        hashing_deps: build_real_hashing_deps()?,
        clock_deps: build_clock_deps_for_settings(&settings, 1)?,
    })
    .err();

    // Assert
    drop(occupied);
    let Some(err) = err else {
        return Err("expected occupied listen port bind refusal".into());
    };
    assert_eq!(err.category(), RqbitFailureCategory::EngineOperation);
    assert_eq!(err.disposition(), TransportDisposition::PreEffectFailure);
    assert_eq!(
        err.recovery_action(),
        RqbitRecoveryAction::RestartTransportSession
    );
    assert!(matches!(
        err.cause(),
        RqbitTransportErrorCause::Engine {
            fault: RqbitEngineFaultKind::BindPortRefused,
            ..
        }
    ));
    Ok(())
}
