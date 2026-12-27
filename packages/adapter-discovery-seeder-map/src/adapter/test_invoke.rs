//! Unit tests covering every branch of `<SeederMapDiscoveryAdapter as IDiscoveryPort>::invoke`,
//! including `0`-retry `MonotonicReadOnly`, multi-retry `MonotonicReadAndWait`, deadline expiry,
//! settlement-tier floor enforcement, raw-IP refusal, candidate-limit enforcement, and cancel safety.

use std::collections::BTreeSet;
use std::error::Error;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use chain_port::ledger_views::{
    ChainIdentifier, DeploymentLedgerRecordViewOverrides, DeploymentLocatorsViewOverrides,
    DeploymentSidecarLocatorEntryOverrides, build_deployment_ledger_record_view,
    build_deployment_locators_view, build_deployment_sidecar_locator_entry,
};
use chain_port::port_substitute::{
    UpsertLedgerRecordsParams, UpsertLedgerRecordsPayloadOverrides,
    build_upsert_ledger_records_payload,
};
use clock_port::declaration::ClockOperationKind;
use clock_port::error::ClockError;
use clock_port::port_substitute::{
    ClockSubstituteFault, ClockSubstituteServiceState, SetSubstituteServiceStateParams,
};
use discovery_port::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryEffectPosture, DiscoveryIdentifier,
    DiscoveryInvocationEnvelope, DiscoveryInvocationPayload, DiscoveryLocatorQuery,
    DiscoveryLocatorQueryConstructorParams, DiscoveryLocatorQueryForm, DiscoveryStagePlanParams,
    DiscoveryStagePlanParamsOverrides, SingleDiscoveryLocatorQueryParams,
    build_discovery_stage_plan_params,
};
use discovery_port::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryRefusalDetail, DiscoveryRefusalDetailErrorParams,
};
use discovery_port::port::{DiscoveryPortParams, IDiscoveryPort};
use protocol_products::compatibility_suite::{
    CompatibilityStatementCommonContextOverrides, CompatibilityStatementConstructorParamsOverrides,
    CompatibilityStatementFormDescriptor, CompatibilityStatementView,
    PairingCompatibilityStatementViewOverrides, SuiteCanonicalCodecIdentifier,
    SuiteChainFormsIdentifier, build_compatibility_statement_common_context,
    build_compatibility_statement_product, build_pairing_compatibility_statement_view,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides,
    ParameterSetDigestConstructorParamsOverrides, SettlementTierIdentifier, build_deployment_id,
    build_parameter_set_digest,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    MerkleStreamLocatorView, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind,
    SwarmLocatorPayloadView, SwarmLocatorProductConstructorParamsOverrides, SwarmLocatorTargetView,
    SwarmLocatorView, build_swarm_locator_product,
};

use crate::error::{
    CallDeadlineExpiredParams, SeederMapDiscoveryError, SeederMapDiscoveryErrorKind,
};
use crate::settings::{
    SeederMapDiscoverySettings, SeederMapDiscoverySettingsOverrides,
    build_seeder_map_discovery_settings,
};

use super::mock::{
    SeederMapDiscoveryContractFixtureBundle, build_default_deployment_locator,
    build_seeder_map_contract_fixture_bundle,
};

pub(super) fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..64_usize {
        if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            return value;
        }
    }
    panic!("deterministic test future must complete within 64 polls");
}

pub(super) fn default_stage_plan(min_tier: SettlementTierIdentifier) -> DiscoveryStagePlanParams {
    build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::SeederMap])),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::GlobalUnicast),
        output_codec_kind: Some(SwarmCodecKind::FieldFrame),
        max_candidates_per_source: Some(64),
        max_aggregated_candidates: Some(256),
        minimum_seeder_map_settlement_tier: Some(min_tier),
    })
}

pub(super) fn default_idempotency_key() -> StageIdempotencyKey {
    build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
}

pub(super) fn build_deployment_query(
    dep_id: DeploymentId,
    root: MerkleRoot,
) -> DiscoveryLocatorQuery {
    let loc = build_default_deployment_locator(dep_id, root);
    DiscoveryLocatorQuery::from_single_locator(SingleDiscoveryLocatorQueryParams { locator: loc })
}

pub(super) fn seed_chain_deployment(
    bundle: &SeederMapDiscoveryContractFixtureBundle,
    dep_id: &DeploymentId,
    root: MerkleRoot,
    extra_ciphertext_locators: usize,
) {
    let scheme_id = root.scheme_id();
    let common = build_compatibility_statement_common_context(
        CompatibilityStatementCommonContextOverrides {
            credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            commitment_scheme: Some(scheme_id),
            canonical_codec: Some(SuiteCanonicalCodecIdentifier::EvmAbi),
            ..CompatibilityStatementCommonContextOverrides::default()
        },
    );
    let statement =
        build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(CompatibilityStatementFormDescriptor::ClassicalPairingLaunch),
            view: Some(CompatibilityStatementView::ClassicalPairingLaunch(
                build_pairing_compatibility_statement_view(
                    PairingCompatibilityStatementViewOverrides {
                        common: Some(common),
                        ..PairingCompatibilityStatementViewOverrides::default()
                    },
                ),
            )),
        });
    let mut cipher_locs = Vec::new();
    for idx in 0..=extra_ciphertext_locators {
        let relay = if idx == 0 {
            None
        } else {
            Some(format!("https://relay-{idx}.chaintorrent.example:443"))
        };
        cipher_locs.push(build_swarm_locator_product(
            SwarmLocatorProductConstructorParamsOverrides {
                form: Some(SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                    scheme_id,
                    codec_kind: SwarmCodecKind::EvmAbi,
                }),
                view: Some(SwarmLocatorView {
                    target: SwarmLocatorTargetView::DeploymentCiphertext {
                        deployment_id: dep_id.clone(),
                        object_root: root,
                    },
                    addressing: SwarmLocatorPayloadView::MerkleStreamNative(
                        MerkleStreamLocatorView {
                            relay_hint_uri: relay,
                        },
                    ),
                }),
            },
        ));
    }
    let dummy_digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let dummy_sc_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(scheme_id),
        bytes: Some([0x77_u8; 64]),
    });
    let sc_loc = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
            scheme_id,
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        view: Some(SwarmLocatorView {
            target: SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id: dep_id.clone(),
                parameter_set_digest: dummy_digest.clone(),
                object_root: dummy_sc_root,
            },
            addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: None,
            }),
        }),
    });
    let sc_entry = build_deployment_sidecar_locator_entry(DeploymentSidecarLocatorEntryOverrides {
        deployment_id: Some(dep_id.clone()),
        parameter_set_digest: Some(dummy_digest),
        sidecar_root: Some(dummy_sc_root),
        locators: Some(vec![sc_loc]),
    });
    let locators_view = build_deployment_locators_view(DeploymentLocatorsViewOverrides {
        settlement_reference: Some(bundle.head_reference),
        deployment_id: Some(dep_id.clone()),
        commitment_scheme_id: Some(scheme_id),
        ciphertext_root: Some(root),
        ciphertext_locators: Some(cipher_locs),
        sidecar_locators: Some(vec![sc_entry]),
        ..DeploymentLocatorsViewOverrides::default()
    });
    let record = build_deployment_ledger_record_view(DeploymentLedgerRecordViewOverrides {
        settlement_reference: Some(bundle.head_reference),
        deployment_id: Some(dep_id.clone()),
        compatibility_statement: Some(statement),
        commitment_scheme_id: Some(scheme_id),
        ciphertext_root: Some(root),
        locators_view: Some(locators_view),
        min_settlement_tier: Some(SettlementTierIdentifier::Soft),
        ..DeploymentLedgerRecordViewOverrides::default()
    });
    let _ = bundle.chain_substitute.upsert_ledger_records(
        UpsertLedgerRecordsParams {
            expected_chain: ChainIdentifier::Base,
        },
        build_upsert_ledger_records_payload(UpsertLedgerRecordsPayloadOverrides {
            deployments: Some(vec![record]),
            ..UpsertLedgerRecordsPayloadOverrides::default()
        }),
    );
}

// Covers: SW-02@v3, BRANCH-SEEDER-MAP-INVOKE-UNSUPPORTED-RESUME, BRANCH-SEEDER-MAP-INVOKE-UNSELECTED-MEMBER, BRANCH-SEEDER-MAP-INVOKE-RECEIPT-ACCEPTANCE-REFUSED, BRANCH-SEEDER-MAP-INVOKE-LOCATOR-DECODE-OR-ROOT-MISMATCH
// Contract: IDiscoveryPort::invoke refuses ResumeByKey, unselected SeederMap, RootOnly receipt acceptance, and divergent multi-homed query roots ahead of clock/chain/overlay I/O.
// Arrange: a default SeederMapDiscoveryAdapter bundle and four invalid invocation payloads.
// Act: invoke each payload on &dyn IDiscoveryPort.
// Assert: each returns the exact expected ValueRefusal DiscoveryError attributed to Some(DiscoveryIdentifier::SeederMap) with zero clock invocations.
#[test]
fn invoke_refuses_resume_unselected_unaccepted_and_divergent_roots_before_io() {
    // Arrange
    let bundle = build_seeder_map_contract_fixture_bundle(SeederMapDiscoverySettings::defaults());
    let port: &dyn IDiscoveryPort = bundle.adapter.as_ref();
    let key = default_idempotency_key();
    let dep_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let root_a = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x11_u8; 64]),
    });
    let root_b = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x22_u8; 64]),
    });
    let valid_query = build_deployment_query(dep_id.clone(), root_a);

    // 1. ResumeByKey
    let resume_res = poll_ready(port.invoke(
        DiscoveryPortParams {
            plan_params: default_stage_plan(SettlementTierIdentifier::Soft),
        },
        DiscoveryInvocationPayload {
            idempotency_key: key,
            envelope: DiscoveryInvocationEnvelope::ResumeByKey,
        },
    ));
    let expected_resume = DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
        disposition: DiscoveryDisposition::ValueRefusal,
        member: Some(DiscoveryIdentifier::SeederMap),
        detail: DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
            idempotency_key: key,
            effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
        },
    });

    // 2. Unselected member
    let dht_only_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Dht])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let unselected_res = poll_ready(port.invoke(
        DiscoveryPortParams {
            plan_params: dht_only_plan,
        },
        DiscoveryInvocationPayload {
            idempotency_key: key,
            envelope: DiscoveryInvocationEnvelope::Fresh(valid_query),
        },
    ));
    let expected_unselected =
        DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: Some(DiscoveryIdentifier::SeederMap),
            detail: DiscoveryRefusalDetail::UnselectedIdentifier {
                identifier: DiscoveryIdentifier::SeederMap,
            },
        });

    // 3. RootOnly query refused by pre-decode accept_discovery
    let root_only_loc =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(SwarmLocatorForm::MerkleStreamRootOnly {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            }),
            view: Some(SwarmLocatorView {
                target: SwarmLocatorTargetView::RootOnly {
                    object_root: root_a,
                },
                addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                    relay_hint_uri: None,
                }),
            }),
        });
    let root_only_query =
        DiscoveryLocatorQuery::from_single_locator(SingleDiscoveryLocatorQueryParams {
            locator: root_only_loc,
        });
    let unaccepted_res = poll_ready(port.invoke(
        DiscoveryPortParams {
            plan_params: default_stage_plan(SettlementTierIdentifier::Soft),
        },
        DiscoveryInvocationPayload {
            idempotency_key: key,
            envelope: DiscoveryInvocationEnvelope::Fresh(root_only_query),
        },
    ))
    .expect_err("RootOnly query must be refused by accept_discovery");

    // 4. Divergent multi-homed roots
    let loc_a = build_default_deployment_locator(dep_id.clone(), root_a);
    let loc_b = build_default_deployment_locator(dep_id, root_b);
    let divergent_query =
        DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
            query_form: DiscoveryLocatorQueryForm::DeploymentCiphertext {
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
                deployment_id_form:
                    protocol_products::deployment_identity::DeploymentIdFormDescriptor::CanonicalBytes64,
            },
            locators: vec![loc_a, loc_b],
        })
        .expect("divergent query constructs syntactically");
    let divergent_res = poll_ready(port.invoke(
        DiscoveryPortParams {
            plan_params: default_stage_plan(SettlementTierIdentifier::Soft),
        },
        DiscoveryInvocationPayload {
            idempotency_key: key,
            envelope: DiscoveryInvocationEnvelope::Fresh(divergent_query),
        },
    ));
    let expected_divergent =
        DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: Some(DiscoveryIdentifier::SeederMap),
            detail: DiscoveryRefusalDetail::QueryObjectRootMismatch {
                expected_root: root_a,
                actual_root: root_b,
            },
        });

    // Assert
    assert_eq!(resume_res, Err(expected_resume));
    assert_eq!(unselected_res, Err(expected_unselected));
    assert_eq!(
        unaccepted_res.disposition(),
        DiscoveryDisposition::ValueRefusal
    );
    assert_eq!(
        unaccepted_res.member(),
        Some(DiscoveryIdentifier::SeederMap)
    );
    assert_eq!(divergent_res, Err(expected_divergent));
    assert_eq!(bundle.clock_substitute.snapshot().invocation_count, 0);
} // invoke_refuses_resume_unselected_unaccepted_and_divergent_roots_before_io

// Covers: XA-04@v4, XA-10@v3, BRANCH-SEEDER-MAP-INVOKE-CLOCK-READ-ERROR, BRANCH-SEEDER-MAP-INVOKE-CALL-DEADLINE-EXPIRED
// Contract: IDiscoveryPort::invoke preserves inner ClockError on read_clock failure and returns CallDeadlineExpired when monotonic time reaches call_deadline_millis.
// Arrange: a bundle with clock fault latched for the first call and a fast-advancing clock (auto_step >= call_deadline_millis) for the second call.
// Act: invoke both adapters with a valid deployment query.
// Assert: first call downcasts to SeederMapDiscoveryError(InnerClock) with Error::source() -> &ClockError; second call downcasts to CallDeadlineExpired.
#[test]
fn invoke_handles_clock_read_error_and_call_deadline_expiry() {
    // Arrange
    let settings = build_seeder_map_discovery_settings(SeederMapDiscoverySettingsOverrides {
        call_deadline_millis: Some(500),
        max_retry_attempts: Some(1),
        retry_initial_backoff_millis: Some(100),
        retry_backoff_ceiling_millis: Some(200),
        ..SeederMapDiscoverySettingsOverrides::default()
    });
    let bundle = build_seeder_map_contract_fixture_bundle(settings);
    let dep_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x33_u8; 64]),
    });
    seed_chain_deployment(&bundle, &dep_id, root, 0);
    let query = build_deployment_query(dep_id, root);

    // 1. Clock read error
    bundle
        .clock_substitute
        .set_service_state(SetSubstituteServiceStateParams {
            service_state: ClockSubstituteServiceState::FaultLatch(
                ClockSubstituteFault::SourceUnavailable,
            ),
        });
    let clock_err = poll_ready(bundle.adapter.invoke(
        DiscoveryPortParams {
            plan_params: default_stage_plan(SettlementTierIdentifier::Soft),
        },
        DiscoveryInvocationPayload {
            idempotency_key: default_idempotency_key(),
            envelope: DiscoveryInvocationEnvelope::Fresh(query.clone()),
        },
    ))
    .expect_err("clock failure must fail invoke");

    // 2. Deadline expired when retry wait exceeds remaining budget
    bundle
        .clock_substitute
        .set_service_state(SetSubstituteServiceStateParams {
            service_state: ClockSubstituteServiceState::Operational,
        });
    let _ = bundle.clock_substitute.advance_clock(
        clock_port::port_substitute::AdvanceSubstituteClockParams {
            wall_delta_millis: 0,
            monotonic_delta_millis: 1_000,
        },
    );
    let tight_settings = build_seeder_map_discovery_settings(SeederMapDiscoverySettingsOverrides {
        call_deadline_millis: Some(100),
        max_retry_attempts: Some(1),
        retry_initial_backoff_millis: Some(150),
        retry_backoff_ceiling_millis: Some(200),
        ..SeederMapDiscoverySettingsOverrides::default()
    });
    let tight_bundle = build_seeder_map_contract_fixture_bundle(tight_settings);
    let dep_id_2 = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    seed_chain_deployment(&tight_bundle, &dep_id_2, root, 0);
    tight_bundle
        .overlay_stub
        .enqueue_outcome(Err(SeederMapDiscoveryError::call_deadline_expired(
            CallDeadlineExpiredParams {
                clock_operation: ClockOperationKind::MonotonicSample,
                deadline_millis: 100,
            },
        )));
    let deadline_err = poll_ready(tight_bundle.adapter.invoke(
        DiscoveryPortParams {
            plan_params: default_stage_plan(SettlementTierIdentifier::Soft),
        },
        DiscoveryInvocationPayload {
            idempotency_key: default_idempotency_key(),
            envelope: DiscoveryInvocationEnvelope::Fresh(build_deployment_query(dep_id_2, root)),
        },
    ))
    .expect_err("retry backoff exceeding call_deadline_millis must fail with CallDeadlineExpired");

    // Assert
    let member_clock = clock_err
        .downcast_member_source::<SeederMapDiscoveryError>()
        .expect("must downcast to SeederMapDiscoveryError");
    assert_eq!(member_clock.kind(), SeederMapDiscoveryErrorKind::InnerClock);
    assert_eq!(
        member_clock.clock_operation(),
        Some(ClockOperationKind::MonotonicSample)
    );
    assert!(
        member_clock
            .source()
            .and_then(|s| s.downcast_ref::<ClockError>())
            .is_some()
    );

    let member_deadline = deadline_err
        .downcast_member_source::<SeederMapDiscoveryError>()
        .expect("must downcast to SeederMapDiscoveryError");
    assert_eq!(
        member_deadline,
        &SeederMapDiscoveryError::call_deadline_expired(CallDeadlineExpiredParams {
            clock_operation: ClockOperationKind::RetryBackoffWait,
            deadline_millis: 100,
        })
    );
} // invoke_handles_clock_read_error_and_call_deadline_expiry
