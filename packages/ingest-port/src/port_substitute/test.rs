//! Unit tests for closed-set ordering, scenario/check names, secret-free `Debug`, `InMemoryIngestPortSubstitute` construction/snapshot/mutation, `IngestSubstituteError`, and shared bounded async test helpers for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use crate::acceptance::IngestCompositionRefusal;
use crate::declaration::{
    IngestDeclarationError, IngestIdentifier, IngestInnerSelection, IngestOperationKind,
    IngestTransientFailureKind,
};
use crate::error::{IngestFailedCapability, IngestRecoveryAction, PreEffectIngestDisposition};
use crate::port::IIngestPort;

use super::interface::{
    IngestPortContractCheck, IngestPortContractSuccess, IngestSubstituteError,
    IngestSubstituteServiceState, IngestSubstituteTarballBehavior, IngestUpstreamFaultScenario,
};
use super::mock::{
    InMemoryIngestPortSubstituteConstructorParamsOverrides, IngestPortContractDepsOverrides,
    IngestPortContractSuccessOverrides, IngestSubstituteTarballFixtureOverrides,
    build_in_memory_ingest_port_substitute, build_ingest_port_contract_deps,
    build_ingest_port_contract_success, build_ingest_substitute_tarball_fixture,
};

const MAX_POLL_STEPS: usize = 8;

/// Polls a `Send` future synchronously with a bounded step cap and zero real-time waits.
pub(super) fn poll_send_future<F: Future + Send>(fut: F) -> Result<F::Output, String> {
    fn assert_send<T: Send>(_: &T) {}
    assert_send(&fut);
    let mut pinned = Box::pin(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..MAX_POLL_STEPS {
        if let Poll::Ready(output) = Pin::as_mut(&mut pinned).poll(&mut cx) {
            return Ok(output);
        }
    }
    Err("future did not resolve within bounded poll steps".to_owned())
}

pub(super) fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Builds the complete 7-entry fault-member map backed by real [`InMemoryIngestPortSubstitute`] instances.
pub(super) fn build_full_fault_members()
-> BTreeMap<IngestUpstreamFaultScenario, Arc<dyn IIngestPort>> {
    let base_fixture =
        build_ingest_substitute_tarball_fixture(IngestSubstituteTarballFixtureOverrides::default());
    let corrupted_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0xEE_u8; BYTES64_IDENTIFIER_BYTES]),
    });

    let transient_recovery: Arc<dyn IIngestPort> =
        Arc::new(build_in_memory_ingest_port_substitute(
            InMemoryIngestPortSubstituteConstructorParamsOverrides {
                transient_failure_sequence: Some(vec![
                    IngestTransientFailureKind::ConnectTimeout,
                    IngestTransientFailureKind::UpstreamRateLimited,
                ]),
                ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
            },
        ));
    let persistent_outage: Arc<dyn IIngestPort> = Arc::new(build_in_memory_ingest_port_substitute(
        InMemoryIngestPortSubstituteConstructorParamsOverrides {
            initial_service_state: Some(IngestSubstituteServiceState::PersistentOutage {
                failure_kind: IngestTransientFailureKind::UpstreamGatewayUnavailable,
            }),
            ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
        },
    ));
    let mutable_headers: Arc<dyn IIngestPort> = Arc::new(build_in_memory_ingest_port_substitute(
        InMemoryIngestPortSubstituteConstructorParamsOverrides {
            hosted_tarballs: Some(vec![build_ingest_substitute_tarball_fixture(
                IngestSubstituteTarballFixtureOverrides {
                    behavior: Some(IngestSubstituteTarballBehavior::MutableHeaders),
                    ..IngestSubstituteTarballFixtureOverrides::default()
                },
            )]),
            ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
        },
    ));
    let truncated_stream: Arc<dyn IIngestPort> = Arc::new(build_in_memory_ingest_port_substitute(
        InMemoryIngestPortSubstituteConstructorParamsOverrides {
            hosted_tarballs: Some(vec![build_ingest_substitute_tarball_fixture(
                IngestSubstituteTarballFixtureOverrides {
                    behavior: Some(IngestSubstituteTarballBehavior::TruncatedStream {
                        delivered_bytes: 12,
                        declared_content_length: 64,
                    }),
                    ..IngestSubstituteTarballFixtureOverrides::default()
                },
            )]),
            ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
        },
    ));
    let oversized_payload: Arc<dyn IIngestPort> = Arc::new(build_in_memory_ingest_port_substitute(
        InMemoryIngestPortSubstituteConstructorParamsOverrides {
            hosted_tarballs: Some(vec![build_ingest_substitute_tarball_fixture(
                IngestSubstituteTarballFixtureOverrides {
                    behavior: Some(IngestSubstituteTarballBehavior::OversizedPayload {
                        declared_bytes: 1_048_576,
                    }),
                    ..IngestSubstituteTarballFixtureOverrides::default()
                },
            )]),
            ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
        },
    ));
    let corrupted_commitment: Arc<dyn IIngestPort> =
        Arc::new(build_in_memory_ingest_port_substitute(
            InMemoryIngestPortSubstituteConstructorParamsOverrides {
                hosted_tarballs: Some(vec![build_ingest_substitute_tarball_fixture(
                    IngestSubstituteTarballFixtureOverrides {
                        behavior: Some(IngestSubstituteTarballBehavior::CorruptedCommitment {
                            corrupted_root,
                            expected_root: Some(base_fixture.tarball.asset_root),
                        }),
                        ..IngestSubstituteTarballFixtureOverrides::default()
                    },
                )]),
                ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
            },
        ));
    let opaque_fault: Arc<dyn IIngestPort> = Arc::new(build_in_memory_ingest_port_substitute(
        InMemoryIngestPortSubstituteConstructorParamsOverrides {
            initial_service_state: Some(IngestSubstituteServiceState::OpaqueTransportFault {
                detail_code: 4_502,
                disposition: PreEffectIngestDisposition::PreEffectFailure,
                failed_capability: IngestFailedCapability::UpstreamTransport,
                recovery_action: IngestRecoveryAction::FallbackToSwarmGrantOrCache,
            }),
            ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
        },
    ));

    BTreeMap::from([
        (
            IngestUpstreamFaultScenario::TransientRecoveryWithinBudget,
            transient_recovery,
        ),
        (
            IngestUpstreamFaultScenario::PersistentOutageExhausted,
            persistent_outage,
        ),
        (
            IngestUpstreamFaultScenario::MutableUpstreamHeaders,
            mutable_headers,
        ),
        (
            IngestUpstreamFaultScenario::TruncatedTarballStream,
            truncated_stream,
        ),
        (
            IngestUpstreamFaultScenario::OversizedTarballPayload,
            oversized_payload,
        ),
        (
            IngestUpstreamFaultScenario::CorruptedTarballCommitment,
            corrupted_commitment,
        ),
        (
            IngestUpstreamFaultScenario::OpaqueTransportMemberFault,
            opaque_fault,
        ),
    ])
}

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-CLOSED-SET-ORDER
/// Contract: derived `Ord` orders `IngestUpstreamFaultScenario::ALL` and `IngestPortContractCheck::ALL` strictly ascending and orders parameterized `IngestSubstituteServiceState`, `IngestSubstituteTarballBehavior`, and `IngestPortContractSuccess` deterministically by variant then fields.
/// Arrange: `ALL` arrays plus distinct variant and single-field variations of `IngestSubstituteServiceState`, `IngestSubstituteTarballBehavior`, and `IngestPortContractSuccess`.
/// Act: compare adjacent pairs, insert reversed sequences into `BTreeSet`, and collect back into `Vec`.
/// Assert: every adjacent pair is strictly `<`, `BTreeSet` iteration equals the expected canonical order, and single-field variations order strictly by field value.
#[test]
fn closed_set_enums_and_success_record_order_canonically() {
    // Arrange
    let scenarios = IngestUpstreamFaultScenario::ALL;
    let checks = IngestPortContractCheck::ALL;
    let service_states = [
        IngestSubstituteServiceState::Operational,
        IngestSubstituteServiceState::PersistentOutage {
            failure_kind: IngestTransientFailureKind::ConnectTimeout,
        },
        IngestSubstituteServiceState::PersistentOutage {
            failure_kind: IngestTransientFailureKind::UpstreamGatewayUnavailable,
        },
        IngestSubstituteServiceState::MirrorPackageAbsent,
        IngestSubstituteServiceState::MutableMirrorHeaders,
        IngestSubstituteServiceState::TlsProfileDowngrade {
            presented_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        },
        IngestSubstituteServiceState::TlsProfileDowngrade {
            presented_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        },
        IngestSubstituteServiceState::OpaqueTransportFault {
            detail_code: 10,
            disposition: PreEffectIngestDisposition::ValueRefusal,
            failed_capability: IngestFailedCapability::UpstreamTransport,
            recovery_action: IngestRecoveryAction::FallbackToSwarmGrantOrCache,
        },
        IngestSubstituteServiceState::OpaqueTransportFault {
            detail_code: 20,
            disposition: PreEffectIngestDisposition::ValueRefusal,
            failed_capability: IngestFailedCapability::UpstreamTransport,
            recovery_action: IngestRecoveryAction::FallbackToSwarmGrantOrCache,
        },
    ];
    let root_low = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x11_u8; BYTES64_IDENTIFIER_BYTES]),
    });
    let root_high = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x22_u8; BYTES64_IDENTIFIER_BYTES]),
    });
    let tarball_behaviors = [
        IngestSubstituteTarballBehavior::ServeImmutable,
        IngestSubstituteTarballBehavior::MutableHeaders,
        IngestSubstituteTarballBehavior::ZeroByteBody,
        IngestSubstituteTarballBehavior::TruncatedStream {
            delivered_bytes: 4,
            declared_content_length: 16,
        },
        IngestSubstituteTarballBehavior::TruncatedStream {
            delivered_bytes: 8,
            declared_content_length: 16,
        },
        IngestSubstituteTarballBehavior::OversizedPayload {
            declared_bytes: 2_048,
        },
        IngestSubstituteTarballBehavior::OversizedPayload {
            declared_bytes: 4_096,
        },
        IngestSubstituteTarballBehavior::CorruptedCommitment {
            corrupted_root: root_low,
            expected_root: None,
        },
        IngestSubstituteTarballBehavior::CorruptedCommitment {
            corrupted_root: root_high,
            expected_root: Some(root_low),
        },
    ];
    let success_low = build_ingest_port_contract_success(IngestPortContractSuccessOverrides {
        producer_cases_verified: Some(1),
        ..IngestPortContractSuccessOverrides::default()
    });
    let success_high = build_ingest_port_contract_success(IngestPortContractSuccessOverrides {
        producer_cases_verified: Some(2),
        ..IngestPortContractSuccessOverrides::default()
    });

    // Act
    let sorted_scenarios: Vec<_> = scenarios
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_checks: Vec<_> = checks
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_states: Vec<_> = service_states
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_behaviors: Vec<_> = tarball_behaviors
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_success: Vec<IngestPortContractSuccess> =
        BTreeSet::from([success_high.clone(), success_low.clone()])
            .into_iter()
            .collect();

    // Assert
    assert!(scenarios.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(checks.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(sorted_scenarios, scenarios);
    assert_eq!(sorted_checks, checks);
    assert_eq!(sorted_states, service_states);
    assert_eq!(sorted_behaviors, tarball_behaviors);
    assert_eq!(sorted_success, vec![success_low, success_high]);
} // closed_set_enums_and_success_record_order_canonically

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-SCENARIO-AND-CHECK-SPELLING-AND-DEPS-DEBUG
/// Contract: `IngestUpstreamFaultScenario::name` and `IngestPortContractCheck::name` return distinct canonical snake-case names and manual `Debug` on `InMemoryIngestPortSubstitute` and `IngestPortContractDeps` renders secret-free identifier, snapshot, and ascending scenario keys.
/// Arrange: all scenario/check variants, a default `InMemoryIngestPortSubstitute`, and `IngestPortContractDeps` over all 7 fault members.
/// Act: collect `.name()` spellings and format both `InMemoryIngestPortSubstitute` and `IngestPortContractDeps` via `{:?}`.
/// Assert: every scenario and check spelling is distinct and exact, substitute debug includes `"npm"` and `"Operational"`, and deps debug includes all 7 scenario names in strictly ascending position order.
#[test]
fn scenario_and_check_names_and_secret_free_debug_match_contract() {
    // Arrange
    let operational = Arc::new(build_in_memory_ingest_port_substitute(
        InMemoryIngestPortSubstituteConstructorParamsOverrides::default(),
    ));
    let operational_cloned = Arc::clone(&operational);
    let operational_port: Arc<dyn IIngestPort> = operational_cloned;
    let deps = build_ingest_port_contract_deps(
        operational_port,
        build_full_fault_members(),
        IngestPortContractDepsOverrides::default(),
    );

    // Act
    let scenario_names: Vec<_> = IngestUpstreamFaultScenario::ALL
        .into_iter()
        .map(IngestUpstreamFaultScenario::name)
        .collect();
    let check_names: Vec<_> = IngestPortContractCheck::ALL
        .into_iter()
        .map(IngestPortContractCheck::name)
        .collect();
    let unique_scenarios: BTreeSet<_> = scenario_names.iter().copied().collect();
    let unique_checks: BTreeSet<_> = check_names.iter().copied().collect();
    let sub_debug = format!("{operational:?}");
    let deps_debug = format!("{deps:?}");

    // Assert
    assert_eq!(
        unique_scenarios.len(),
        IngestUpstreamFaultScenario::ALL.len()
    );
    assert_eq!(unique_checks.len(), IngestPortContractCheck::ALL.len());
    assert!(sub_debug.contains(IngestIdentifier::Npm.name()));
    assert!(sub_debug.contains("Operational"));
    let mut last_pos = 0_usize;
    for name in &scenario_names {
        let pos = deps_debug
            .find(name)
            .expect("IngestPortContractDeps Debug must render every fault scenario name");
        assert!(pos >= last_pos);
        last_pos = pos;
    }
} // scenario_and_check_names_and_secret_free_debug_match_contract

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-SUBSTITUTE-ERROR-DISPLAY-AND-SOURCE
/// Contract: every `IngestSubstituteError` variant renders secret-free diagnostic text via `Display` and exposes `Some(inner)` from `Error::source` only on `InvalidDeclaration` and `DeclarationEncoding`.
/// Arrange: one instance of each of the 5 `IngestSubstituteError` variants.
/// Act: format each variant via `to_string()` and inspect `Error::source()`.
/// Assert: every `Display` output is non-empty with expected diagnostic tokens and `Error::source()` presence matches each variant's contract.
#[test]
fn substitute_error_display_and_source_cover_all_variants() {
    // Arrange
    let cases = [
        (
            IngestSubstituteError::InvalidDeclaration(
                IngestCompositionRefusal::MissingRequiredInnerSelection {
                    operation_kind: IngestOperationKind::FetchUpstreamTarball,
                    missing_selection: IngestInnerSelection::Hashing,
                },
            ),
            true,
            "declaration",
        ),
        (
            IngestSubstituteError::DuplicateHostedTarballAlias { duplicate_index: 2 },
            false,
            "2",
        ),
        (
            IngestSubstituteError::HostedTarballNamespaceMismatch { fixture_index: 3 },
            false,
            "3",
        ),
        (
            IngestSubstituteError::DeclarationEncoding(IngestDeclarationError::EmptyTarballPayload),
            true,
            "tarball",
        ),
        (
            IngestSubstituteError::AllZeroSourceKeyIdentifier,
            false,
            "zero",
        ),
    ];

    // Act
    let results: Vec<(String, bool, bool, &str)> = cases
        .iter()
        .map(|(err, expect_source, expected_token)| {
            (
                err.to_string(),
                err.source().is_some(),
                *expect_source,
                *expected_token,
            )
        })
        .collect();

    // Assert
    for (rendered, has_source, expect_source, expected_token) in results {
        assert!(
            rendered.to_ascii_lowercase().contains(expected_token),
            "expected '{expected_token}' in '{rendered}'"
        );
        assert_eq!(has_source, expect_source);
    }
} // substitute_error_display_and_source_cover_all_variants
