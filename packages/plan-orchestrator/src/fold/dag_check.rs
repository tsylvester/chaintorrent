//! DAG endpoint verification, deterministic three-color DFS cycle detection, canonical Kahn topological sorting, and transitive downstream reachability closure for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{
    BoundedStageCyclePath, BoundedStageCyclePrefixParams, CompositionRefusal, StageId,
    ValidatedFoldCompositionRefusalDetail, ValidatedFoldCompositionRefusalParams,
};
use crate::plan_intake::{AdmittedPlanDocument, AdmittedPlanEdge};

use super::interface::{StageDownstreamMap, StageFoldSpecMap};

#[derive(Clone, Copy, PartialEq, Eq)]
enum VisitColor {
    Visiting,
    Visited,
}

pub(super) struct AnalyzedPlanDag {
    pub(super) topological_stage_order: Vec<StageId>,
    pub(super) incoming_edges_by_stage: BTreeMap<StageId, Vec<AdmittedPlanEdge>>,
    pub(super) strictly_downstream_by_stage: StageDownstreamMap,
}

pub(super) fn analyze_plan_dag(
    admitted_plan: &AdmittedPlanDocument,
    stage_specs: &StageFoldSpecMap,
) -> Result<AnalyzedPlanDag, CompositionRefusal> {
    let stages = admitted_plan.stages();
    let mut outgoing: BTreeMap<StageId, BTreeSet<StageId>> = BTreeMap::new();
    let mut incoming_edges_by_stage: BTreeMap<StageId, Vec<AdmittedPlanEdge>> = BTreeMap::new();
    let mut in_degree: BTreeMap<StageId, usize> = BTreeMap::new();

    for stage_id in stages.keys() {
        outgoing.insert(stage_id.clone(), BTreeSet::new());
        incoming_edges_by_stage.insert(stage_id.clone(), Vec::new());
        in_degree.insert(stage_id.clone(), 0);
    }

    for edge in admitted_plan.edges() {
        if !stages.contains_key(&edge.from_stage) {
            return Err(CompositionRefusal::from_fold_violation(
                ValidatedFoldCompositionRefusalParams {
                    detail: ValidatedFoldCompositionRefusalDetail::MissingStageDependency {
                        stage_id: edge.to_stage.clone(),
                        missing_upstream_stage: edge.from_stage.clone(),
                    },
                },
            ));
        }
        if !stages.contains_key(&edge.to_stage) {
            return Err(CompositionRefusal::from_fold_violation(
                ValidatedFoldCompositionRefusalParams {
                    detail: ValidatedFoldCompositionRefusalDetail::MissingStageDependency {
                        stage_id: edge.to_stage.clone(),
                        missing_upstream_stage: edge.to_stage.clone(),
                    },
                },
            ));
        }
        if let Some(targets) = outgoing.get_mut(&edge.from_stage)
            && targets.insert(edge.to_stage.clone())
            && let Some(deg) = in_degree.get_mut(&edge.to_stage)
        {
            *deg = deg.checked_add(1).unwrap_or(usize::MAX);
        }
        if let Some(incoming) = incoming_edges_by_stage.get_mut(&edge.to_stage) {
            incoming.push(edge.clone());
        }
    }

    for spec_stage_id in stage_specs.keys() {
        if !stages.contains_key(spec_stage_id) {
            return Err(CompositionRefusal::from_fold_violation(
                ValidatedFoldCompositionRefusalParams {
                    detail: ValidatedFoldCompositionRefusalDetail::MissingStageDependency {
                        stage_id: spec_stage_id.clone(),
                        missing_upstream_stage: spec_stage_id.clone(),
                    },
                },
            ));
        }
    }

    // Deterministic three-color DFS cycle detection in ascending StageId and outgoing-neighbor order
    let mut colors: BTreeMap<StageId, VisitColor> = BTreeMap::new();
    let mut active_stack: Vec<StageId> = Vec::new();
    for stage_id in stages.keys() {
        if !colors.contains_key(stage_id) {
            dfs_detect_cycle(stage_id, &outgoing, &mut colors, &mut active_stack)?;
        }
    }

    // Canonical Kahn topological order using BTreeSet ready queue and checked degree arithmetic
    let mut ready: BTreeSet<StageId> = BTreeSet::new();
    for (stage_id, &deg) in &in_degree {
        if deg == 0 {
            ready.insert(stage_id.clone());
        }
    }
    let mut topological_stage_order = Vec::with_capacity(stages.len());
    while let Some(current) = ready.pop_first() {
        if let Some(neighbors) = outgoing.get(&current) {
            for neighbor in neighbors {
                if let Some(deg) = in_degree.get_mut(neighbor) {
                    *deg = deg.checked_sub(1).unwrap_or(0);
                    if *deg == 0 {
                        ready.insert(neighbor.clone());
                    }
                }
            }
        }
        topological_stage_order.push(current);
    }

    // Compute strictly downstream closure in reverse topological order
    let mut strictly_downstream_by_stage: StageDownstreamMap = BTreeMap::new();
    for stage_id in topological_stage_order.iter().rev() {
        let mut downstream = BTreeSet::new();
        if let Some(neighbors) = outgoing.get(stage_id) {
            for neighbor in neighbors {
                downstream.insert(neighbor.clone());
                if let Some(sub) = strictly_downstream_by_stage.get(neighbor) {
                    for s in sub {
                        downstream.insert(s.clone());
                    }
                }
            }
        }
        strictly_downstream_by_stage.insert(stage_id.clone(), downstream);
    }

    Ok(AnalyzedPlanDag {
        topological_stage_order,
        incoming_edges_by_stage,
        strictly_downstream_by_stage,
    })
}

fn dfs_detect_cycle(
    current: &StageId,
    outgoing: &BTreeMap<StageId, BTreeSet<StageId>>,
    colors: &mut BTreeMap<StageId, VisitColor>,
    active_stack: &mut Vec<StageId>,
) -> Result<(), CompositionRefusal> {
    colors.insert(current.clone(), VisitColor::Visiting);
    active_stack.push(current.clone());

    if let Some(neighbors) = outgoing.get(current) {
        for neighbor in neighbors {
            match colors.get(neighbor).copied() {
                Some(VisitColor::Visiting) => {
                    let start_pos = active_stack.iter().position(|s| s == neighbor).unwrap_or(0);
                    let intermediate_stages = active_stack
                        .get(start_pos.saturating_add(1)..)
                        .map(<[StageId]>::to_vec)
                        .unwrap_or_default();
                    let stage_cycle =
                        BoundedStageCyclePath::from_cycle_prefix(BoundedStageCyclePrefixParams {
                            closing_stage: neighbor.clone(),
                            intermediate_stages,
                        });
                    return Err(CompositionRefusal::from_fold_violation(
                        ValidatedFoldCompositionRefusalParams {
                            detail: ValidatedFoldCompositionRefusalDetail::PlanDagCycle {
                                stage_cycle,
                            },
                        },
                    ));
                }
                Some(VisitColor::Visited) => {}
                None => {
                    dfs_detect_cycle(neighbor, outgoing, colors, active_stack)?;
                }
            }
        }
    }

    active_stack.pop();
    colors.insert(current.clone(), VisitColor::Visited);
    Ok(())
}
