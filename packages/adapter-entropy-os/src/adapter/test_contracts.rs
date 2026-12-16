//! Reusable producer, consumer, deterministic port-contract, and out-of-band `#[ignore]` live OS CSPRNG port-contract verification tests for [`OsEntropyAdapter`].

use std::sync::Arc;

use entropy_port::call::{
    EntropyCallDepsOverrides, EntropyConsumerContractSuccessReturnOverrides,
    EntropyContractParamsOverrides, EntropyContractPayloadOverrides, EntropyMemberMap,
    EntropyProducerContractSuccessReturnOverrides, build_entropy_call_deps,
    build_entropy_consumer_contract_success_return, build_entropy_contract_params,
    build_entropy_contract_payload, build_entropy_producer_contract_success_return,
    run_entropy_consumer_contract, run_entropy_producer_contract,
};
use entropy_port::declaration::{
    EntropyDrawBoundsConstructorParamsOverrides, EntropyIdentifier, build_entropy_draw_bounds,
};
use entropy_port::port::IEntropyPort;
use entropy_port::port_substitute::{
    EntropyPortContractDepsOverrides, EntropyPortContractParamsOverrides,
    EntropyPortContractPayloadOverrides, EntropyPortContractSuccessReturnOverrides,
    EntropyPortDeterminismMode, EntropyPortFaultContractMode, build_entropy_port_contract_deps,
    build_entropy_port_contract_params, build_entropy_port_contract_payload,
    build_entropy_port_contract_success_return, run_entropy_port_contract,
};

use crate::declaration::{
    OsEntropyDeclarationConstructorParamsOverrides, OsEntropyDeclarationScope,
    build_os_entropy_declaration,
};
use crate::settings::{OsEntropySettingsConstructorParamsOverrides, build_os_entropy_settings};

use super::interface::OsEntropyAdapter;
use super::mock::{OsEntropyAdapterConstructorParamsOverrides, build_os_entropy_adapter};
use super::test::poll_future_to_completion;
use super::test_invoke::ensure_persistent_telemetry_dispatch;

/// Covers: CR-05, BRANCH-INVOKE-DRAW-SUCCESS
/// Contract: run_entropy_producer_contract verifies that OsEntropyAdapter emits canonical memory-only SecretRandomBytes outputs passing decode_receipt and secret-free descriptor-only diagnostics across 1..=4096 full-domain and 32..=64 holder-scoped declarations.
/// Arrange: deterministic SeededStream OsEntropyAdapter registered in EntropyCallDeps for 1..=4096 FullMemberDomain and for narrowed 32..=64 holder scope, paired with built EntropyContractParams and EntropyContractPayload.
/// Act: poll run_entropy_producer_contract over both the 1..=4096 full-domain adapter and the 32..=64 narrowed adapter.
/// Assert: both runs resolve to Ok(EntropyProducerContractSuccessReturn { verified_sample_count: 10 }).
#[test]
fn producer_contract_runner_verifies_os_entropy_adapter_across_full_and_narrowed_scopes() {
    // Arrange
    let _ = ensure_persistent_telemetry_dispatch();
    let full_declaration =
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides {
            scope: Some(OsEntropyDeclarationScope::FullMemberDomain),
        });
    let narrowed_declaration =
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides::default());
    let mut full_members = EntropyMemberMap::new();
    full_members.insert(
        EntropyIdentifier::Os,
        Arc::new(OsEntropyAdapter::new_seeded_for_test(
            full_declaration,
            0xA11C_E001_0002_0003,
        )),
    );
    let full_deps = build_entropy_call_deps(full_members, EntropyCallDepsOverrides::default());

    let mut narrowed_members = EntropyMemberMap::new();
    narrowed_members.insert(
        EntropyIdentifier::Os,
        Arc::new(OsEntropyAdapter::new_seeded_for_test(
            narrowed_declaration,
            0xA11C_E001_0002_0003,
        )),
    );
    let narrowed_deps =
        build_entropy_call_deps(narrowed_members, EntropyCallDepsOverrides::default());

    let full_params = build_entropy_contract_params(EntropyContractParamsOverrides {
        declaration: Some(full_declaration.scoped_declaration()),
        ..Default::default()
    });
    let narrowed_params = build_entropy_contract_params(EntropyContractParamsOverrides {
        declaration: Some(narrowed_declaration.scoped_declaration()),
        ..Default::default()
    });
    let payload = build_entropy_contract_payload(EntropyContractPayloadOverrides::default());
    let expected = build_entropy_producer_contract_success_return(
        EntropyProducerContractSuccessReturnOverrides::default(),
    );

    // Act
    let full_outcome = poll_future_to_completion(run_entropy_producer_contract(
        &full_deps,
        full_params,
        payload,
    ));
    let narrowed_outcome = poll_future_to_completion(run_entropy_producer_contract(
        &narrowed_deps,
        narrowed_params,
        payload,
    ));

    // Assert
    assert_eq!(full_outcome, Ok(expected));
    assert_eq!(narrowed_outcome, Ok(expected));
} // producer_contract_runner_verifies_os_entropy_adapter_across_full_and_narrowed_scopes

/// Covers: CR-05, BRANCH-INVOKE-RECEIPT-FORM-REFUSAL, BRANCH-INVOKE-MALFORMED-REQUEST-RECEIPT, BRANCH-INVOKE-DRAW-SUCCESS
/// Contract: run_entropy_consumer_contract verifies accepted draw endpoints and seeded interior widths, ReceiptFormRefusal just outside declared bounds and on cross-slot mismatches, and ValueRefusal on persisted regression and seeded malformed EntropyRequestProduct encodings across 1..=4096 and narrowed 32..=64 OsEntropyAdapter handles.
/// Arrange: deterministic SeededStream OsEntropyAdapter handles registered in EntropyCallDeps for 1..=4096 FullMemberDomain and narrowed 32..=64 holder scope, paired with built EntropyContractParams and EntropyContractPayload.
/// Act: poll run_entropy_consumer_contract over both the 1..=4096 full-domain adapter and the 32..=64 narrowed adapter.
/// Assert: full-domain resolves to exact (10, 3, 13) tallies and narrowed 32..=64 resolves to Ok with 10 accepted samples, 3 boundary refusals, and at least 9 malformed-encoding refusals.
#[test]
fn consumer_contract_runner_verifies_os_entropy_adapter_boundaries_and_malformed_frames() {
    // Arrange
    let _ = ensure_persistent_telemetry_dispatch();
    let full_declaration =
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides {
            scope: Some(OsEntropyDeclarationScope::FullMemberDomain),
        });
    let narrowed_declaration =
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides::default());
    let mut full_members = EntropyMemberMap::new();
    full_members.insert(
        EntropyIdentifier::Os,
        Arc::new(OsEntropyAdapter::new_seeded_for_test(
            full_declaration,
            0xB22D_F004_0005_0006,
        )),
    );
    let full_deps = build_entropy_call_deps(full_members, EntropyCallDepsOverrides::default());

    let mut narrowed_members = EntropyMemberMap::new();
    narrowed_members.insert(
        EntropyIdentifier::Os,
        Arc::new(OsEntropyAdapter::new_seeded_for_test(
            narrowed_declaration,
            0xB22D_F004_0005_0006,
        )),
    );
    let narrowed_deps =
        build_entropy_call_deps(narrowed_members, EntropyCallDepsOverrides::default());

    let full_params = build_entropy_contract_params(EntropyContractParamsOverrides {
        declaration: Some(full_declaration.scoped_declaration()),
        ..Default::default()
    });
    let narrowed_params = build_entropy_contract_params(EntropyContractParamsOverrides {
        declaration: Some(narrowed_declaration.scoped_declaration()),
        ..Default::default()
    });
    let payload = build_entropy_contract_payload(EntropyContractPayloadOverrides::default());

    // Act
    let full_outcome = poll_future_to_completion(run_entropy_consumer_contract(
        &full_deps,
        full_params,
        payload,
    ));
    let narrowed_outcome = poll_future_to_completion(run_entropy_consumer_contract(
        &narrowed_deps,
        narrowed_params,
        payload,
    ));

    // Assert
    assert_eq!(
        full_outcome,
        Ok(build_entropy_consumer_contract_success_return(
            EntropyConsumerContractSuccessReturnOverrides::default()
        ))
    );
    let narrowed_summary = narrowed_outcome
        .expect("32..=64 consumer contract passes all boundary and malformed cases");
    assert_eq!(narrowed_summary.verified_accepted_sample_count, 10);
    assert_eq!(narrowed_summary.verified_boundary_refusal_count, 3);
    assert!(narrowed_summary.verified_malformed_refusal_count >= 9);
} // consumer_contract_runner_verifies_os_entropy_adapter_boundaries_and_malformed_frames

/// Covers: CR-05, BRANCH-ADAPTER-NARROW-VALID, BRANCH-INVOKE-RECEIPT-FORM-REFUSAL, BRANCH-INVOKE-MALFORMED-REQUEST-RECEIPT, BRANCH-INVOKE-CSPRNG-FAILURE, BRANCH-INVOKE-DRAW-SUCCESS
/// Contract: run_entropy_port_contract verifies OsEntropyAdapter against deterministic local SeededStream replay peers (VerifySeededReplayParity), monotonically narrowed 32..=64 EntropyHandleScope least authority, and InjectedFailure PreEffectFailure opaque member-source preservation (VerifyPreEffectMemberFault) with zero live OS kernel coupling.
/// Arrange: identically seeded 1..=4096 SeededStream active and replay-peer OsEntropyAdapter handles, a 32..=64 handle narrowed via try_narrow_handle_scope, a 1..=4096 InjectedFailure handle, and aligned EntropyPortContractParams and EntropyPortContractPayload.
/// Act: poll run_entropy_port_contract to completion.
/// Assert: resolves to Ok(EntropyPortContractSuccessReturn) with exact tallies (10, 10, 3, 13, 2, 4, 2, 2).
#[test]
fn deterministic_port_contract_runner_verifies_seeded_replay_narrowed_scope_and_injected_faults() {
    // Arrange
    let _ = ensure_persistent_telemetry_dispatch();
    let full_declaration =
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides {
            scope: Some(OsEntropyDeclarationScope::FullMemberDomain),
        });
    let narrowed_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(32),
        max_draw_byte_length: Some(64),
    });
    let primary_seeded =
        OsEntropyAdapter::new_seeded_for_test(full_declaration, 0x5EED_AE00_0000_0042);
    let narrowed_adapter = primary_seeded
        .try_narrow_handle_scope(narrowed_bounds)
        .expect("32..=64 narrows 1..=4096 cleanly");
    let narrowed_scope = narrowed_adapter.handle_scope();
    let active_handle: Arc<dyn IEntropyPort> = Arc::new(primary_seeded);
    let replay_peer_handle: Arc<dyn IEntropyPort> = Arc::new(
        OsEntropyAdapter::new_seeded_for_test(full_declaration, 0x5EED_AE00_0000_0042),
    );
    let narrowed_handle: Arc<dyn IEntropyPort> = Arc::new(narrowed_adapter);
    let fault_handle: Arc<dyn IEntropyPort> = Arc::new(
        OsEntropyAdapter::new_injected_failure_for_test(full_declaration, 55),
    );
    let deps = build_entropy_port_contract_deps(
        active_handle,
        EntropyPortContractDepsOverrides {
            narrowed_scope_member: Some(narrowed_handle),
            pre_effect_fault_member: Some(fault_handle),
            deterministic_replay_peer: Some(replay_peer_handle),
        },
    );
    let params = build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
        declaration: Some(full_declaration.member_declaration()),
        narrowed_handle_scope: Some(narrowed_scope),
        determinism_mode: Some(EntropyPortDeterminismMode::VerifySeededReplayParity),
        fault_mode: Some(EntropyPortFaultContractMode::VerifyPreEffectMemberFault),
        ..Default::default()
    });
    let payload =
        build_entropy_port_contract_payload(EntropyPortContractPayloadOverrides::default());

    // Act
    let outcome = poll_future_to_completion(run_entropy_port_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        outcome,
        Ok(build_entropy_port_contract_success_return(
            EntropyPortContractSuccessReturnOverrides {
                verified_narrowed_scope_checks: Some(4),
                verified_pre_effect_fault_checks: Some(2),
                verified_replay_parity_draws: Some(2),
                ..Default::default()
            }
        ))
    );
} // deterministic_port_contract_runner_verifies_seeded_replay_narrowed_scope_and_injected_faults

/// Covers: CR-05, BRANCH-ADAPTER-TRY-NEW-VALID, BRANCH-ADAPTER-NARROW-VALID, BRANCH-CSPRNG-FILL-SUCCESS, BRANCH-INVOKE-DRAW-SUCCESS
/// Contract: out-of-band live port verification runs run_entropy_port_contract over real OsEntropyAdapter::try_new kernel CSPRNG handles (1..=4096 active handle and 32..=64 narrowed handle) under LiveNonRepeatingEntropy and OmitLiveFaultInjection.
/// Arrange: real 1..=4096 OsEntropyAdapter constructed via build_os_entropy_adapter, a real 32..=64 narrowed handle derived via try_narrow_handle_scope, and aligned LiveNonRepeatingEntropy / OmitLiveFaultInjection EntropyPortContractParams and EntropyPortContractPayload.
/// Act: poll run_entropy_port_contract to completion against the live operating-system kernel CSPRNG.
/// Assert: resolves to Ok(EntropyPortContractSuccessReturn) with exact tallies (10, 10, 3, 13, 2, 4, 0, 0).
#[test]
#[ignore = "out-of-band live OS CSPRNG port-contract verification executed by orchestrate"]
fn live_os_csprng_port_contract_runner_verifies_full_and_narrowed_kernel_handles() {
    // Arrange
    let _ = ensure_persistent_telemetry_dispatch();
    let full_settings = build_os_entropy_settings(OsEntropySettingsConstructorParamsOverrides {
        min_draw_byte_length: Some(1),
        max_draw_byte_length: Some(4096),
    });
    let full_declaration =
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides {
            scope: Some(OsEntropyDeclarationScope::FullMemberDomain),
        });
    let live_full_adapter = build_os_entropy_adapter(OsEntropyAdapterConstructorParamsOverrides {
        settings: Some(full_settings),
        declaration: Some(full_declaration),
    });
    let narrowed_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(32),
        max_draw_byte_length: Some(64),
    });
    let live_narrowed_adapter = live_full_adapter
        .try_narrow_handle_scope(narrowed_bounds)
        .expect("32..=64 narrows live 1..=4096 handle cleanly");
    let narrowed_scope = live_narrowed_adapter.handle_scope();
    let active_handle: Arc<dyn IEntropyPort> = Arc::new(live_full_adapter);
    let narrowed_handle: Arc<dyn IEntropyPort> = Arc::new(live_narrowed_adapter);
    let deps = build_entropy_port_contract_deps(
        active_handle,
        EntropyPortContractDepsOverrides {
            narrowed_scope_member: Some(narrowed_handle),
            pre_effect_fault_member: None,
            deterministic_replay_peer: None,
        },
    );
    let params = build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
        declaration: Some(full_declaration.member_declaration()),
        narrowed_handle_scope: Some(narrowed_scope),
        determinism_mode: Some(EntropyPortDeterminismMode::LiveNonRepeatingEntropy),
        fault_mode: Some(EntropyPortFaultContractMode::OmitLiveFaultInjection),
        ..Default::default()
    });
    let payload =
        build_entropy_port_contract_payload(EntropyPortContractPayloadOverrides::default());

    // Act
    let outcome = poll_future_to_completion(run_entropy_port_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        outcome,
        Ok(build_entropy_port_contract_success_return(
            EntropyPortContractSuccessReturnOverrides {
                verified_narrowed_scope_checks: Some(4),
                verified_pre_effect_fault_checks: Some(0),
                verified_replay_parity_draws: Some(0),
                ..Default::default()
            }
        ))
    );
} // live_os_csprng_port_contract_runner_verifies_full_and_narrowed_kernel_handles
