//! Unit tests proving `check_declaration_graph_cycles`, `AcyclicDeclarationGraph`, and `tracing` instrumentation via `telemetry_capture::capture` for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use chain_port::ledger_views::ChainIdentifier;
use clock_port::declaration::ClockIdentifier;
use entropy_port::declaration::EntropyIdentifier;
use hashing_port::declaration::HashingIdentifier;
use ingest_port::declaration::IngestIdentifier;
use signature_port::declaration::SignatureIdentifier;
use telemetry_capture::capture::{ArmCaptureParamsOverrides, arm, build_arm_capture_params};
use wallet_port::declaration::WalletIdentifier;

use crate::error::{
    BoundedFamilyCyclePath, CompositionRefusal, OrchestratorFamilyIdentifier,
    OrchestratorRecoveryAction, SimpleFamilyCycleParams, StageId,
    StageIdConstructorParamsOverrides, ValidatedFoldCompositionRefusalDetail,
    ValidatedFoldCompositionRefusalParams, build_stage_id,
};
use crate::plan_intake::{
    AdmittedMemberSelection, AdmittedPlanDocument, AdmittedPlanDocumentOverrides,
    AdmittedPlanStageOverrides, build_admitted_plan_document, build_admitted_plan_stage,
};

use super::check_declaration_graph_cycles;
use super::interface::CheckDeclarationGraphCyclesFn;
use super::mock::{
    CheckDeclarationGraphCyclesDepsOverrides, CheckDeclarationGraphCyclesParamsOverrides,
    CheckDeclarationGraphCyclesPayloadOverrides, DeclaredInnerSelectionsOverrides,
    build_check_declaration_graph_cycles_deps, build_check_declaration_graph_cycles_params,
    build_check_declaration_graph_cycles_payload, build_declared_inner_selections,
    mock_check_declaration_graph_cycles,
};

const DECLARATION_GRAPH_TELEMETRY_TARGET: &str = "plan_orchestrator::declaration_graph";

fn plan_with_stages(entries: Vec<(&str, AdmittedMemberSelection)>) -> AdmittedPlanDocument {
    let mut stages = BTreeMap::new();
    for (raw_id, selection) in entries {
        let stage_id = build_stage_id(StageIdConstructorParamsOverrides {
            raw: Some(raw_id.to_owned()),
        });
        let stage = build_admitted_plan_stage(AdmittedPlanStageOverrides {
            stage_id: Some(stage_id.clone()),
            selection: Some(selection),
            parameters: Some(BTreeMap::new()),
        });
        stages.insert(stage_id, stage);
    }
    build_admitted_plan_document(AdmittedPlanDocumentOverrides {
        stages: Some(stages),
        ..AdmittedPlanDocumentOverrides::default()
    })
}

fn stage_id(raw: &str) -> StageId {
    build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some(raw.to_owned()),
    })
}

/// Covers: IC-05, SI-10, BRANCH-CYCLE-CHECK-SELF-LOOP
/// Contract: check_declaration_graph_cycles refuses both direct self-loops (M -> M) and distinct same-family loops (M1 -> M2) with CompositionRefusal carrying [F, F] and emits a secret-free WARN event.
/// Arrange: two admitted plans (one with Hashing -> Hashing self-loop and one with Signature(MlDsa87) -> Signature(Ed25519) same-family loop) and armed telemetry_capture::capture.
/// Act: invoke check_declaration_graph_cycles on both plans while capture is armed.
/// Assert: both return Err(CompositionRefusal) matching [Hashing, Hashing] and [Signature, Signature], and capture records INFO spans and WARN refusal events with recovery_action.
#[test]
fn check_declaration_graph_cycles_refuses_direct_and_same_family_self_loops() {
    // Arrange
    let deps = build_check_declaration_graph_cycles_deps(
        CheckDeclarationGraphCyclesDepsOverrides::default(),
    );
    let hashing = AdmittedMemberSelection::Hashing(HashingIdentifier::CtMerkle);
    let plan_direct = plan_with_stages(vec![("stage_hash", hashing)]);
    let mut direct_edges = BTreeMap::new();
    direct_edges.insert(hashing, BTreeSet::from([hashing]));
    let params_direct =
        build_check_declaration_graph_cycles_params(CheckDeclarationGraphCyclesParamsOverrides {
            inner_selections: Some(build_declared_inner_selections(
                DeclaredInnerSelectionsOverrides {
                    edges: Some(direct_edges),
                },
            )),
        });

    let sig_a = AdmittedMemberSelection::Signature(SignatureIdentifier::MlDsa87);
    let sig_b = AdmittedMemberSelection::Signature(SignatureIdentifier::Ed25519);
    let plan_same_family = plan_with_stages(vec![("stage_sig", sig_a)]);
    let mut same_family_edges = BTreeMap::new();
    same_family_edges.insert(sig_a, BTreeSet::from([sig_b]));
    let params_same_family =
        build_check_declaration_graph_cycles_params(CheckDeclarationGraphCyclesParamsOverrides {
            inner_selections: Some(build_declared_inner_selections(
                DeclaredInnerSelectionsOverrides {
                    edges: Some(same_family_edges),
                },
            )),
        });

    let expected_direct =
        CompositionRefusal::from_fold_violation(ValidatedFoldCompositionRefusalParams {
            detail: ValidatedFoldCompositionRefusalDetail::DeclarationGraphCycle {
                family_cycle: BoundedFamilyCyclePath::from_simple_cycle(SimpleFamilyCycleParams {
                    closing_family: OrchestratorFamilyIdentifier::Hashing,
                    intermediate_families: vec![],
                }),
            },
        });
    let expected_same_family =
        CompositionRefusal::from_fold_violation(ValidatedFoldCompositionRefusalParams {
            detail: ValidatedFoldCompositionRefusalDetail::DeclarationGraphCycle {
                family_cycle: BoundedFamilyCyclePath::from_simple_cycle(SimpleFamilyCycleParams {
                    closing_family: OrchestratorFamilyIdentifier::Signature,
                    intermediate_families: vec![],
                }),
            },
        });

    let guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![DECLARATION_GRAPH_TELEMETRY_TARGET.to_owned()]),
        max_records: Some(16),
    }));

    // Act
    let direct_res = check_declaration_graph_cycles(
        &deps,
        params_direct,
        build_check_declaration_graph_cycles_payload(
            &plan_direct,
            CheckDeclarationGraphCyclesPayloadOverrides::default(),
        ),
    );
    let same_family_res = check_declaration_graph_cycles(
        &deps,
        params_same_family,
        build_check_declaration_graph_cycles_payload(
            &plan_same_family,
            CheckDeclarationGraphCyclesPayloadOverrides::default(),
        ),
    );
    let captured = guard.finish();

    // Assert
    assert_eq!(direct_res, Err(expected_direct));
    assert_eq!(same_family_res, Err(expected_same_family));
    assert_eq!(captured.spans.len(), 2);
    assert_eq!(captured.events.len(), 2);
    for event in &captured.events {
        assert_eq!(event.level, tracing::Level::WARN);
        assert_eq!(event.field("cycle_length"), Some("2"));
        assert_eq!(
            event.field("recovery_action"),
            Some(OrchestratorRecoveryAction::ResolveIncompatibleCompositionAndRetry.name())
        );
    }
} // check_declaration_graph_cycles_refuses_direct_and_same_family_self_loops

/// Covers: IC-05, SI-10, BRANCH-CYCLE-CHECK-MULTI-HOP-OR-CROSS-MEMBER-FAMILY-CYCLE
/// Contract: check_declaration_graph_cycles refuses both direct multi-hop cycles (A -> B -> C -> A) and cross-member same-family cycles traversing an already-completed member (F(m1) -> V -> F(m2)).
/// Arrange: one 3-hop cycle plan (Wallet -> Signature -> Entropy -> Wallet) and one two-stage plan where stage_a completes V(Wallet) -> Signature(Ed25519) before stage_b visits Signature(MlDsa87) -> V(Wallet).
/// Act: call check_declaration_graph_cycles on both plans.
/// Assert: multi-hop returns Err(CompositionRefusal) with [Wallet, Signature, Entropy, Wallet] and cross-member returns Err(CompositionRefusal) with [Signature, Wallet, Signature].
#[test]
fn check_declaration_graph_cycles_refuses_multi_hop_and_cross_member_family_cycles() {
    // Arrange
    let deps = build_check_declaration_graph_cycles_deps(
        CheckDeclarationGraphCyclesDepsOverrides::default(),
    );
    let wallet = AdmittedMemberSelection::Wallet(WalletIdentifier::Eip1193);
    let sig_ed = AdmittedMemberSelection::Signature(SignatureIdentifier::Ed25519);
    let sig_ml = AdmittedMemberSelection::Signature(SignatureIdentifier::MlDsa87);
    let entropy = AdmittedMemberSelection::Entropy(EntropyIdentifier::Os);

    let multi_hop_plan = plan_with_stages(vec![("stage_wallet", wallet)]);
    let mut multi_hop_edges = BTreeMap::new();
    multi_hop_edges.insert(wallet, BTreeSet::from([sig_ml]));
    multi_hop_edges.insert(sig_ml, BTreeSet::from([entropy]));
    multi_hop_edges.insert(entropy, BTreeSet::from([wallet]));
    let multi_hop_params =
        build_check_declaration_graph_cycles_params(CheckDeclarationGraphCyclesParamsOverrides {
            inner_selections: Some(build_declared_inner_selections(
                DeclaredInnerSelectionsOverrides {
                    edges: Some(multi_hop_edges),
                },
            )),
        });

    let cross_member_plan = plan_with_stages(vec![
        ("stage_a_completes_wallet", wallet),
        ("stage_b_closes_signature", sig_ml),
    ]);
    let mut cross_edges = BTreeMap::new();
    cross_edges.insert(wallet, BTreeSet::from([sig_ed]));
    cross_edges.insert(sig_ml, BTreeSet::from([wallet]));
    let cross_params =
        build_check_declaration_graph_cycles_params(CheckDeclarationGraphCyclesParamsOverrides {
            inner_selections: Some(build_declared_inner_selections(
                DeclaredInnerSelectionsOverrides {
                    edges: Some(cross_edges),
                },
            )),
        });

    let expected_multi_hop =
        CompositionRefusal::from_fold_violation(ValidatedFoldCompositionRefusalParams {
            detail: ValidatedFoldCompositionRefusalDetail::DeclarationGraphCycle {
                family_cycle: BoundedFamilyCyclePath::from_simple_cycle(SimpleFamilyCycleParams {
                    closing_family: OrchestratorFamilyIdentifier::Wallet,
                    intermediate_families: vec![
                        OrchestratorFamilyIdentifier::Signature,
                        OrchestratorFamilyIdentifier::Entropy,
                    ],
                }),
            },
        });
    let expected_cross =
        CompositionRefusal::from_fold_violation(ValidatedFoldCompositionRefusalParams {
            detail: ValidatedFoldCompositionRefusalDetail::DeclarationGraphCycle {
                family_cycle: BoundedFamilyCyclePath::from_simple_cycle(SimpleFamilyCycleParams {
                    closing_family: OrchestratorFamilyIdentifier::Signature,
                    intermediate_families: vec![OrchestratorFamilyIdentifier::Wallet],
                }),
            },
        });

    // Act
    let multi_hop_res = check_declaration_graph_cycles(
        &deps,
        multi_hop_params,
        build_check_declaration_graph_cycles_payload(
            &multi_hop_plan,
            CheckDeclarationGraphCyclesPayloadOverrides::default(),
        ),
    );
    let cross_res = check_declaration_graph_cycles(
        &deps,
        cross_params,
        build_check_declaration_graph_cycles_payload(
            &cross_member_plan,
            CheckDeclarationGraphCyclesPayloadOverrides::default(),
        ),
    );

    // Assert
    assert_eq!(multi_hop_res, Err(expected_multi_hop));
    assert_eq!(cross_res, Err(expected_cross));
} // check_declaration_graph_cycles_refuses_multi_hop_and_cross_member_family_cycles

/// Covers: IC-05, SI-10, BRANCH-CYCLE-CHECK-ACYCLIC-ADMITTED, BRANCH-ACYCLIC-GRAPH-ACCESSORS
/// Contract: check_declaration_graph_cycles admits acyclic multi-stage DAGs (including two distinct members of one acyclic inner family), drops unreachable edges, attributes each reachable member to the lowest ascending StageId, outputs post-order deepest_first_construction_order, partitions static vs chain members, and emits an INFO admission event.
/// Arrange: a two-stage plan (stage_a -> Ingest, stage_b -> Chain(Base)) where Ingest selects Hashing + two distinct Signature schemes, Signature(MlDsa87) selects Entropy, an unreachable Clock self-loop sits outside the plan, and telemetry capture is armed.
/// Act: invoke check_declaration_graph_cycles (also verified against CheckDeclarationGraphCyclesFn and mock_check_declaration_graph_cycles) and inspect all AcyclicDeclarationGraph accessors and captured telemetry.
/// Assert: returns Ok, unreachable Clock is excluded, deepest_first_construction_order places every callee ahead of its caller without duplicates, attributing_stage_for_member matches lowest StageId, required_static_members and required_chain_service_members partition reachable_members cleanly, and one INFO span + INFO event record exact counts.
#[test]
fn check_declaration_graph_cycles_admits_acyclic_dag_and_emits_telemetry() {
    // Arrange
    let fn_ptr: CheckDeclarationGraphCyclesFn = check_declaration_graph_cycles;
    let mock_ptr: CheckDeclarationGraphCyclesFn = mock_check_declaration_graph_cycles;
    let deps = build_check_declaration_graph_cycles_deps(
        CheckDeclarationGraphCyclesDepsOverrides::default(),
    );
    let ingest = AdmittedMemberSelection::Ingest(IngestIdentifier::Npm);
    let hashing = AdmittedMemberSelection::Hashing(HashingIdentifier::CtMerkle);
    let sig_ed = AdmittedMemberSelection::Signature(SignatureIdentifier::Ed25519);
    let sig_ml = AdmittedMemberSelection::Signature(SignatureIdentifier::MlDsa87);
    let entropy = AdmittedMemberSelection::Entropy(EntropyIdentifier::Os);
    let chain_base = AdmittedMemberSelection::Chain(ChainIdentifier::Base);
    let unreachable_clock = AdmittedMemberSelection::Clock(ClockIdentifier::OsClock);

    let plan = plan_with_stages(vec![
        ("stage_a", ingest),
        ("stage_b", chain_base),
        ("stage_c", sig_ml),
    ]);
    let mut edges = BTreeMap::new();
    edges.insert(ingest, BTreeSet::from([hashing, sig_ed, sig_ml]));
    edges.insert(sig_ml, BTreeSet::from([entropy]));
    // Unreachable self-loop must not poison the reachable graph
    edges.insert(unreachable_clock, BTreeSet::from([unreachable_clock]));

    let params =
        build_check_declaration_graph_cycles_params(CheckDeclarationGraphCyclesParamsOverrides {
            inner_selections: Some(build_declared_inner_selections(
                DeclaredInnerSelectionsOverrides { edges: Some(edges) },
            )),
        });
    let guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![DECLARATION_GRAPH_TELEMETRY_TARGET.to_owned()]),
        max_records: Some(16),
    }));

    // Act
    let graph = fn_ptr(
        &deps,
        params.clone(),
        build_check_declaration_graph_cycles_payload(
            &plan,
            CheckDeclarationGraphCyclesPayloadOverrides::default(),
        ),
    )
    .expect("acyclic multi-member graph must admit");
    let captured = guard.finish();
    let mock_graph = mock_ptr(
        &deps,
        params,
        build_check_declaration_graph_cycles_payload(
            &plan,
            CheckDeclarationGraphCyclesPayloadOverrides::default(),
        ),
    )
    .expect("function mock must return Ok");

    // Assert
    assert_eq!(mock_graph.reachable_members().len(), 1);
    assert_eq!(graph.selected_stage_members().len(), 3);
    assert_eq!(
        graph.reachable_members(),
        &BTreeSet::from([chain_base, entropy, hashing, ingest, sig_ed, sig_ml])
    );
    assert!(
        !graph
            .inner_selections_by_member()
            .contains_key(&unreachable_clock)
    );
    assert_eq!(
        graph.inner_selections_by_member().get(&ingest),
        Some(&BTreeSet::from([hashing, sig_ed, sig_ml]))
    );
    assert_eq!(
        graph.attributing_stage_for_member(sig_ml),
        Some(&stage_id("stage_a"))
    );
    assert_eq!(
        graph.attributing_stage_for_member(chain_base),
        Some(&stage_id("stage_b"))
    );
    assert_eq!(graph.attributing_stage_for_member(unreachable_clock), None);
    assert_eq!(
        graph.required_static_members(),
        BTreeSet::from([entropy, hashing, ingest, sig_ed, sig_ml])
    );
    assert_eq!(
        graph.required_chain_service_members(),
        BTreeSet::from([ChainIdentifier::Base])
    );

    let order = graph.deepest_first_construction_order();
    assert_eq!(order.len(), 6);
    let pos = |m: AdmittedMemberSelection| {
        order
            .iter()
            .position(|&item| item == m)
            .expect("reachable member must appear in construction order")
    };
    assert!(pos(entropy) < pos(sig_ml));
    assert!(pos(sig_ml) < pos(ingest));
    assert!(pos(sig_ed) < pos(ingest));
    assert!(pos(hashing) < pos(ingest));

    assert_eq!(captured.spans.len(), 1);
    assert_eq!(captured.spans[0].name, "check_declaration_graph_cycles");
    assert_eq!(captured.spans[0].level, tracing::Level::INFO);
    assert_eq!(captured.events.len(), 1);
    assert_eq!(captured.events[0].level, tracing::Level::INFO);
    assert_eq!(captured.events[0].field("stage_count"), Some("3"));
    assert_eq!(
        captured.events[0].field("reachable_member_count"),
        Some("6")
    );
} // check_declaration_graph_cycles_admits_acyclic_dag_and_emits_telemetry
