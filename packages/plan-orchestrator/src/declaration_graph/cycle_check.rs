//! Pre-fold declaration-graph inner-selection cycle checking and [`AcyclicDeclarationGraph`] accessors for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use chain_port::ledger_views::ChainIdentifier;

use crate::error::{
    BoundedFamilyCyclePath, CompositionRefusal, OrchestratorFamilyIdentifier,
    SimpleFamilyCycleParams, StageId, ValidatedFoldCompositionRefusalDetail,
    ValidatedFoldCompositionRefusalParams,
};
use crate::plan_intake::AdmittedMemberSelection;

use super::interface::{
    AcyclicDeclarationGraph, CheckDeclarationGraphCyclesInnerReturn,
    CheckDeclarationGraphCyclesParams, CheckDeclarationGraphCyclesPayload,
    CompletedActiveFamilyPath, CycleVisitReturn, DeclarationOriginKind, DeclaredInnerSelections,
    MemberInnerSelectionMap, MemberInnerSelectionSet, MemberStageAttributionMap,
    StageMemberSelectionMap,
};

struct CycleWalkState<'a> {
    inner_selections: &'a DeclaredInnerSelections,
    reachable_members: MemberInnerSelectionSet,
    scoped_inner_selections: MemberInnerSelectionMap,
    attributing_stages: MemberStageAttributionMap,
    deepest_first_order: Vec<AdmittedMemberSelection>,
    completed_reachable_families:
        BTreeMap<AdmittedMemberSelection, BTreeSet<OrchestratorFamilyIdentifier>>,
    active_family_stack: Vec<OrchestratorFamilyIdentifier>,
    active_family_set: BTreeSet<OrchestratorFamilyIdentifier>,
}

impl<'a> CycleWalkState<'a> {
    fn new(inner_selections: &'a DeclaredInnerSelections) -> Self {
        Self {
            inner_selections,
            reachable_members: BTreeSet::new(),
            scoped_inner_selections: BTreeMap::new(),
            attributing_stages: BTreeMap::new(),
            deepest_first_order: Vec::new(),
            completed_reachable_families: BTreeMap::new(),
            active_family_stack: Vec::new(),
            active_family_set: BTreeSet::new(),
        }
    }

    fn build_cycle_refusal(
        &self,
        closing_family: OrchestratorFamilyIdentifier,
        suffix_families: &[OrchestratorFamilyIdentifier],
    ) -> CompositionRefusal {
        let mut intermediate_families = Vec::new();
        if let Some(tail) = self
            .active_family_stack
            .iter()
            .position(|&fam| fam == closing_family)
            .and_then(|start_idx| start_idx.checked_add(1))
            .and_then(|next_idx| self.active_family_stack.get(next_idx..))
        {
            intermediate_families.extend_from_slice(tail);
        }
        intermediate_families.extend_from_slice(suffix_families);
        let family_cycle = BoundedFamilyCyclePath::from_simple_cycle(SimpleFamilyCycleParams {
            closing_family,
            intermediate_families,
        });
        CompositionRefusal::from_fold_violation(ValidatedFoldCompositionRefusalParams {
            detail: ValidatedFoldCompositionRefusalDetail::DeclarationGraphCycle { family_cycle },
        })
    }

    fn find_completed_path_to_active_family(
        &self,
        start: AdmittedMemberSelection,
    ) -> Option<CompletedActiveFamilyPath> {
        let mut visited = BTreeSet::new();
        let mut path_families = Vec::new();
        self.trace_completed_path(start, &mut visited, &mut path_families)
    }

    fn trace_completed_path(
        &self,
        current: AdmittedMemberSelection,
        visited: &mut BTreeSet<AdmittedMemberSelection>,
        path_families: &mut Vec<OrchestratorFamilyIdentifier>,
    ) -> Option<CompletedActiveFamilyPath> {
        if !visited.insert(current) {
            return None;
        }
        let current_family = current.family();
        if self.active_family_set.contains(&current_family) {
            return Some(CompletedActiveFamilyPath {
                closing_family: current_family,
                suffix_families: path_families.clone(),
            });
        }
        let has_active_reachable = self
            .completed_reachable_families
            .get(&current)
            .is_some_and(|fams| fams.iter().any(|f| self.active_family_set.contains(f)));
        if !has_active_reachable {
            return None;
        }
        path_families.push(current_family);
        if let Some(targets) = self.inner_selections.inner_selections_for(current) {
            for &target in targets {
                if let Some(found) = self.trace_completed_path(target, visited, path_families) {
                    return Some(found);
                }
            }
        }
        path_families.pop();
        None
    }

    fn visit(
        &mut self,
        member: AdmittedMemberSelection,
        root_stage_id: &StageId,
    ) -> CycleVisitReturn {
        if self.completed_reachable_families.contains_key(&member) {
            return Ok(());
        }

        let member_family = member.family();
        self.reachable_members.insert(member);
        self.attributing_stages
            .entry(member)
            .or_insert_with(|| root_stage_id.clone());
        self.active_family_stack.push(member_family);
        self.active_family_set.insert(member_family);

        let mut reachable_families = BTreeSet::from([member_family]);
        let targets: Vec<AdmittedMemberSelection> = self
            .inner_selections
            .inner_selections_for(member)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default();

        if !targets.is_empty() {
            self.scoped_inner_selections
                .insert(member, targets.iter().copied().collect());
        }

        for target in targets {
            let target_family = target.family();
            if self.active_family_set.contains(&target_family) {
                return Err(self.build_cycle_refusal(target_family, &[]));
            }
            if let Some(target_reachable) = self.completed_reachable_families.get(&target) {
                if target_reachable
                    .iter()
                    .any(|fam| self.active_family_set.contains(fam))
                    && let Some(found) = self.find_completed_path_to_active_family(target)
                {
                    return Err(
                        self.build_cycle_refusal(found.closing_family, &found.suffix_families)
                    );
                }
                for &fam in target_reachable {
                    reachable_families.insert(fam);
                }
            } else {
                self.visit(target, root_stage_id)?;
                if let Some(target_reachable) = self.completed_reachable_families.get(&target) {
                    for &fam in target_reachable {
                        reachable_families.insert(fam);
                    }
                }
            }
        }

        self.active_family_stack.pop();
        self.active_family_set.remove(&member_family);
        self.completed_reachable_families
            .insert(member, reachable_families);
        self.deepest_first_order.push(member);
        Ok(())
    }
}

pub(super) fn check_declaration_graph_cycles_inner(
    params: CheckDeclarationGraphCyclesParams,
    payload: CheckDeclarationGraphCyclesPayload<'_>,
) -> CheckDeclarationGraphCyclesInnerReturn {
    let mut selected_stage_members = StageMemberSelectionMap::new();
    let mut state = CycleWalkState::new(&params.inner_selections);

    for (stage_id, stage) in payload.admitted_plan.stages() {
        selected_stage_members.insert(stage_id.clone(), stage.selection);
        state.visit(stage.selection, stage_id).map_err(Box::new)?;
    }

    Ok(AcyclicDeclarationGraph {
        selected_stage_members,
        reachable_members: state.reachable_members,
        inner_selections_by_member: state.scoped_inner_selections,
        attributing_stages: state.attributing_stages,
        deepest_first_construction_order: state.deepest_first_order,
    })
}

impl AcyclicDeclarationGraph {
    /// Borrows the admitted map from workflow [`StageId`] to its selected [`AdmittedMemberSelection`].
    #[must_use]
    pub fn selected_stage_members(&self) -> &StageMemberSelectionMap {
        &self.selected_stage_members
    }

    /// Borrows the transitive set of all member selections reachable from the admitted plan.
    #[must_use]
    pub fn reachable_members(&self) -> &MemberInnerSelectionSet {
        &self.reachable_members
    }

    /// Borrows the outer-to-inner member selection map scoped strictly to [`Self::reachable_members`].
    #[must_use]
    pub fn inner_selections_by_member(&self) -> &MemberInnerSelectionMap {
        &self.inner_selections_by_member
    }

    /// Borrows the post-order topological construction sequence placing deepest inner selections before their callers.
    #[must_use]
    pub fn deepest_first_construction_order(&self) -> &[AdmittedMemberSelection] {
        &self.deepest_first_construction_order
    }

    /// Looks up the lowest ascending [`StageId`] whose selected member transitively reaches `member`.
    #[must_use]
    pub fn attributing_stage_for_member(
        &self,
        member: AdmittedMemberSelection,
    ) -> Option<&StageId> {
        self.attributing_stages.get(&member)
    }

    /// Projects the deterministic subset of reachable members whose [`DeclarationOriginKind`] is `StaticPackage`.
    #[must_use]
    pub fn required_static_members(&self) -> MemberInnerSelectionSet {
        let mut required = BTreeSet::new();
        for &member in &self.reachable_members {
            if DeclarationOriginKind::for_family(member.family())
                == DeclarationOriginKind::StaticPackage
            {
                required.insert(member);
            }
        }
        required
    }

    /// Projects the deterministic set of reachable `chain-port` [`ChainIdentifier`] members requiring pre-fold service reads.
    #[must_use]
    pub fn required_chain_service_members(&self) -> BTreeSet<ChainIdentifier> {
        let mut required = BTreeSet::new();
        for &member in &self.reachable_members {
            if let AdmittedMemberSelection::Chain(chain_id) = member {
                required.insert(chain_id);
            }
        }
        required
    }
}
