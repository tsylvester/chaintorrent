//! Reusable `test-support` builders and standalone function mock for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use chain_port::error::{
    ServiceDeclarationRefusal as ChainServiceDeclarationRefusal,
    ServiceDeclarationRefusalOverrides as ChainServiceDeclarationRefusalOverrides,
    build_service_declaration_refusal as build_chain_service_declaration_refusal,
};
use chain_port::ledger_views::ChainIdentifier;
use chain_port::port::{
    ReadServiceDeclarationOutput, ReadServiceDeclarationOutputOverrides,
    ReadServiceDeclarationReturn, build_read_service_declaration_output,
};
use clock_port::declaration::ClockIdentifier;

use crate::error::{StageId, StageIdConstructorParamsOverrides, build_stage_id};
use crate::plan_intake::{AdmittedMemberSelection, AdmittedPlanDocument};

use super::interface::{
    AcyclicDeclarationGraph, ChainServiceDeclarationMap, CheckDeclarationGraphCyclesDeps,
    CheckDeclarationGraphCyclesParams, CheckDeclarationGraphCyclesPayload,
    CheckDeclarationGraphCyclesReturn, DeclaredInnerSelections,
    DeclaredInnerSelectionsConstructorParams, EmptyDeclaredInnerSelectionsParams,
    MemberInnerSelectionMap, MemberInnerSelectionSet, MemberStageAttributionMap,
    StageMemberSelectionMap, StaticMemberDeclarationMap,
};
use super::interface_envelope::{
    ChainServiceReadResultParams, CollectedChainServiceDeclaration,
    CollectedChainServiceDeclarationConstructorParams, CollectedChainServiceDeclarations,
    CollectedChainServiceDeclarationsConstructorParams, DeclarationCollectionEnvelope,
    DeclarationCollectionEnvelopeConstructorParams, EmptyCollectedChainServiceDeclarationsParams,
    LiftChainServiceRefusalParams,
};
use super::interface_static::{
    EmptyStaticMemberDeclarationSetParams, StaticMemberDeclaration, StaticMemberDeclarationSet,
    StaticMemberDeclarationSetConstructorParams,
};
use super::mock_fixtures::{
    build_collected_chain_service_declaration_for_chain,
    build_static_member_declaration_for_selection,
};

const DEFAULT_LEAF_STATIC_SELECTION: AdmittedMemberSelection =
    AdmittedMemberSelection::Clock(ClockIdentifier::OsClock);

/// Optional field overrides for [`build_declared_inner_selections_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclaredInnerSelectionsConstructorParamsOverrides {
    /// Optional replacement outer-to-inner member selection map.
    pub edges: Option<MemberInnerSelectionMap>,
}

/// Builds valid [`DeclaredInnerSelectionsConstructorParams`] with documented defaults and overrides.
#[must_use]
pub fn build_declared_inner_selections_constructor_params(
    overrides: DeclaredInnerSelectionsConstructorParamsOverrides,
) -> DeclaredInnerSelectionsConstructorParams {
    DeclaredInnerSelectionsConstructorParams {
        edges: overrides.edges.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_empty_declared_inner_selections_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyDeclaredInnerSelectionsParamsOverrides {}

/// Builds valid [`EmptyDeclaredInnerSelectionsParams`].
#[must_use]
pub fn build_empty_declared_inner_selections_params(
    _overrides: EmptyDeclaredInnerSelectionsParamsOverrides,
) -> EmptyDeclaredInnerSelectionsParams {
    EmptyDeclaredInnerSelectionsParams {}
}

/// Optional field overrides for [`build_declared_inner_selections`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclaredInnerSelectionsOverrides {
    /// Optional replacement outer-to-inner member selection map.
    pub edges: Option<MemberInnerSelectionMap>,
}

/// Builds a valid [`DeclaredInnerSelections`] instance via [`DeclaredInnerSelections::try_new`].
#[must_use]
pub fn build_declared_inner_selections(
    overrides: DeclaredInnerSelectionsOverrides,
) -> DeclaredInnerSelections {
    DeclaredInnerSelections::try_new(build_declared_inner_selections_constructor_params(
        DeclaredInnerSelectionsConstructorParamsOverrides {
            edges: overrides.edges,
        },
    ))
    .expect("built DeclaredInnerSelectionsConstructorParams satisfy fan-out bounds")
}

/// Optional field overrides for [`build_check_declaration_graph_cycles_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CheckDeclarationGraphCyclesDepsOverrides {}

/// Builds valid [`CheckDeclarationGraphCyclesDeps`].
#[must_use]
pub fn build_check_declaration_graph_cycles_deps(
    _overrides: CheckDeclarationGraphCyclesDepsOverrides,
) -> CheckDeclarationGraphCyclesDeps {
    CheckDeclarationGraphCyclesDeps {}
}

/// Optional field overrides for [`build_check_declaration_graph_cycles_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CheckDeclarationGraphCyclesParamsOverrides {
    /// Optional replacement [`DeclaredInnerSelections`].
    pub inner_selections: Option<DeclaredInnerSelections>,
}

/// Builds valid [`CheckDeclarationGraphCyclesParams`].
#[must_use]
pub fn build_check_declaration_graph_cycles_params(
    overrides: CheckDeclarationGraphCyclesParamsOverrides,
) -> CheckDeclarationGraphCyclesParams {
    CheckDeclarationGraphCyclesParams {
        inner_selections: overrides.inner_selections.unwrap_or_else(|| {
            build_declared_inner_selections(DeclaredInnerSelectionsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_check_declaration_graph_cycles_payload`] (excluding borrowed `admitted_plan`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CheckDeclarationGraphCyclesPayloadOverrides {}

/// Builds valid [`CheckDeclarationGraphCyclesPayload`] taking the borrowed `admitted_plan` ahead of overrides.
#[must_use]
pub fn build_check_declaration_graph_cycles_payload<'a>(
    admitted_plan: &'a AdmittedPlanDocument,
    _overrides: CheckDeclarationGraphCyclesPayloadOverrides,
) -> CheckDeclarationGraphCyclesPayload<'a> {
    CheckDeclarationGraphCyclesPayload { admitted_plan }
}

/// Optional field overrides for [`build_acyclic_declaration_graph`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AcyclicDeclarationGraphOverrides {
    /// Optional replacement `selected_stage_members`.
    pub selected_stage_members: Option<StageMemberSelectionMap>,
    /// Optional replacement `reachable_members`.
    pub reachable_members: Option<MemberInnerSelectionSet>,
    /// Optional replacement `inner_selections_by_member`.
    pub inner_selections_by_member: Option<MemberInnerSelectionMap>,
    /// Optional replacement `attributing_stages`.
    pub attributing_stages: Option<MemberStageAttributionMap>,
    /// Optional replacement `deepest_first_construction_order`.
    pub deepest_first_construction_order: Option<Vec<AdmittedMemberSelection>>,
}

/// Builds a valid [`AcyclicDeclarationGraph`] defaulting to a single-stage leaf `Clock` graph.
#[must_use]
pub fn build_acyclic_declaration_graph(
    overrides: AcyclicDeclarationGraphOverrides,
) -> AcyclicDeclarationGraph {
    let default_stage_id = build_stage_id(StageIdConstructorParamsOverrides::default());
    let selected_stage_members = overrides.selected_stage_members.unwrap_or_else(|| {
        let mut map = BTreeMap::new();
        map.insert(default_stage_id.clone(), DEFAULT_LEAF_STATIC_SELECTION);
        map
    });
    let reachable_members = overrides.reachable_members.unwrap_or_else(|| {
        let mut set = BTreeSet::new();
        for &selection in selected_stage_members.values() {
            set.insert(selection);
        }
        set
    });
    let attributing_stages = overrides.attributing_stages.unwrap_or_else(|| {
        let mut map = BTreeMap::new();
        for (stage_id, &selection) in &selected_stage_members {
            map.entry(selection).or_insert_with(|| stage_id.clone());
        }
        for &selection in &reachable_members {
            map.entry(selection)
                .or_insert_with(|| default_stage_id.clone());
        }
        map
    });
    let deepest_first_construction_order = overrides
        .deepest_first_construction_order
        .unwrap_or_else(|| reachable_members.iter().copied().collect());
    AcyclicDeclarationGraph {
        selected_stage_members,
        reachable_members,
        inner_selections_by_member: overrides.inner_selections_by_member.unwrap_or_default(),
        attributing_stages,
        deepest_first_construction_order,
    }
}

/// Standalone function mock matching [`super::CheckDeclarationGraphCyclesFn`] with zero extra parameters.
pub fn mock_check_declaration_graph_cycles(
    _deps: &CheckDeclarationGraphCyclesDeps,
    _params: CheckDeclarationGraphCyclesParams,
    _payload: CheckDeclarationGraphCyclesPayload<'_>,
) -> CheckDeclarationGraphCyclesReturn {
    Ok(build_acyclic_declaration_graph(
        AcyclicDeclarationGraphOverrides::default(),
    ))
}

/// Optional field overrides for [`build_static_member_declaration_set_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StaticMemberDeclarationSetConstructorParamsOverrides {
    /// Optional replacement static declaration vector.
    pub declarations: Option<Vec<StaticMemberDeclaration>>,
}

/// Builds valid [`StaticMemberDeclarationSetConstructorParams`] defaulting to one leaf `Clock` declaration.
#[must_use]
pub fn build_static_member_declaration_set_constructor_params(
    overrides: StaticMemberDeclarationSetConstructorParamsOverrides,
) -> StaticMemberDeclarationSetConstructorParams {
    let declarations = overrides.declarations.unwrap_or_else(|| {
        vec![
            build_static_member_declaration_for_selection(DEFAULT_LEAF_STATIC_SELECTION)
                .expect("Clock is a static family with a built declaration"),
        ]
    });
    StaticMemberDeclarationSetConstructorParams { declarations }
}

/// Optional field overrides for [`build_empty_static_member_declaration_set_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyStaticMemberDeclarationSetParamsOverrides {}

/// Builds valid [`EmptyStaticMemberDeclarationSetParams`].
#[must_use]
pub fn build_empty_static_member_declaration_set_params(
    _overrides: EmptyStaticMemberDeclarationSetParamsOverrides,
) -> EmptyStaticMemberDeclarationSetParams {
    EmptyStaticMemberDeclarationSetParams {}
}

/// Optional field overrides for [`build_static_member_declaration_set`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StaticMemberDeclarationSetOverrides {
    /// Optional replacement static declaration vector.
    pub declarations: Option<Vec<StaticMemberDeclaration>>,
}

/// Builds a valid [`StaticMemberDeclarationSet`] via [`StaticMemberDeclarationSet::try_new`].
#[must_use]
pub fn build_static_member_declaration_set(
    overrides: StaticMemberDeclarationSetOverrides,
) -> StaticMemberDeclarationSet {
    StaticMemberDeclarationSet::try_new(build_static_member_declaration_set_constructor_params(
        StaticMemberDeclarationSetConstructorParamsOverrides {
            declarations: overrides.declarations,
        },
    ))
    .expect("built StaticMemberDeclarationSetConstructorParams satisfy validation and uniqueness")
}

/// Optional field overrides for [`build_collected_chain_service_declaration_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CollectedChainServiceDeclarationConstructorParamsOverrides {
    /// Optional replacement `Option<StageId>`.
    pub stage_id: Option<Option<StageId>>,
    /// Optional replacement expected [`ChainIdentifier`].
    pub expected_chain: Option<ChainIdentifier>,
    /// Optional replacement [`ReadServiceDeclarationOutput`].
    pub output: Option<ReadServiceDeclarationOutput>,
}

/// Builds valid [`CollectedChainServiceDeclarationConstructorParams`].
#[must_use]
pub fn build_collected_chain_service_declaration_constructor_params(
    overrides: CollectedChainServiceDeclarationConstructorParamsOverrides,
) -> CollectedChainServiceDeclarationConstructorParams {
    let expected_chain = overrides.expected_chain.unwrap_or(ChainIdentifier::Base);
    let output = overrides.output.unwrap_or_else(|| {
        let collected = build_collected_chain_service_declaration_for_chain(expected_chain);
        build_read_service_declaration_output(ReadServiceDeclarationOutputOverrides {
            member_declaration: Some(collected.member_declaration().clone()),
            observed_head_reference: Some(*collected.observed_head_reference()),
        })
    });
    CollectedChainServiceDeclarationConstructorParams {
        stage_id: overrides.stage_id.unwrap_or(None),
        expected_chain,
        output,
    }
}

/// Optional field overrides for [`build_lift_chain_service_refusal_params`].
#[derive(Debug, Default)]
pub struct LiftChainServiceRefusalParamsOverrides {
    /// Optional replacement `Option<StageId>`.
    pub stage_id: Option<Option<StageId>>,
    /// Optional replacement upstream `chain-port` service-declaration refusal.
    pub chain_refusal: Option<ChainServiceDeclarationRefusal>,
}

/// Builds valid [`LiftChainServiceRefusalParams`].
#[must_use]
pub fn build_lift_chain_service_refusal_params(
    overrides: LiftChainServiceRefusalParamsOverrides,
) -> LiftChainServiceRefusalParams {
    LiftChainServiceRefusalParams {
        stage_id: overrides.stage_id.unwrap_or(None),
        chain_refusal: overrides.chain_refusal.unwrap_or_else(|| {
            build_chain_service_declaration_refusal(
                ChainServiceDeclarationRefusalOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_chain_service_read_result_params`].
#[derive(Debug, Default)]
pub struct ChainServiceReadResultParamsOverrides {
    /// Optional replacement `Option<StageId>`.
    pub stage_id: Option<Option<StageId>>,
    /// Optional replacement expected [`ChainIdentifier`].
    pub expected_chain: Option<ChainIdentifier>,
    /// Optional replacement [`ReadServiceDeclarationReturn`].
    pub read_result: Option<ReadServiceDeclarationReturn>,
}

/// Builds valid [`ChainServiceReadResultParams`].
#[must_use]
pub fn build_chain_service_read_result_params(
    overrides: ChainServiceReadResultParamsOverrides,
) -> ChainServiceReadResultParams {
    let expected_chain = overrides.expected_chain.unwrap_or(ChainIdentifier::Base);
    let read_result = match overrides.read_result {
        Some(explicit) => explicit,
        None => {
            let params = build_collected_chain_service_declaration_constructor_params(
                CollectedChainServiceDeclarationConstructorParamsOverrides {
                    expected_chain: Some(expected_chain),
                    ..CollectedChainServiceDeclarationConstructorParamsOverrides::default()
                },
            );
            Ok(params.output)
        }
    };
    ChainServiceReadResultParams {
        stage_id: overrides.stage_id.unwrap_or(None),
        expected_chain,
        read_result,
    }
}

/// Optional field overrides for [`build_collected_chain_service_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CollectedChainServiceDeclarationOverrides {
    /// Optional replacement `Option<StageId>`.
    pub stage_id: Option<Option<StageId>>,
    /// Optional replacement expected [`ChainIdentifier`].
    pub expected_chain: Option<ChainIdentifier>,
    /// Optional replacement [`ReadServiceDeclarationOutput`].
    pub output: Option<ReadServiceDeclarationOutput>,
}

/// Builds a valid [`CollectedChainServiceDeclaration`] via [`CollectedChainServiceDeclaration::try_new`].
#[must_use]
pub fn build_collected_chain_service_declaration(
    overrides: CollectedChainServiceDeclarationOverrides,
) -> CollectedChainServiceDeclaration {
    CollectedChainServiceDeclaration::try_new(
        build_collected_chain_service_declaration_constructor_params(
            CollectedChainServiceDeclarationConstructorParamsOverrides {
                stage_id: overrides.stage_id,
                expected_chain: overrides.expected_chain,
                output: overrides.output,
            },
        ),
    )
    .expect("built CollectedChainServiceDeclarationConstructorParams satisfy chain identity match")
}

/// Optional field overrides for [`build_collected_chain_service_declarations_constructor_params`] (excluding borrowed `acyclic_graph`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CollectedChainServiceDeclarationsConstructorParamsOverrides {
    /// Optional replacement collected chain declarations vector.
    pub declarations: Option<Vec<CollectedChainServiceDeclaration>>,
}

/// Builds valid [`CollectedChainServiceDeclarationsConstructorParams`] taking borrowed `acyclic_graph` ahead of overrides.
#[must_use]
pub fn build_collected_chain_service_declarations_constructor_params<'a>(
    acyclic_graph: &'a AcyclicDeclarationGraph,
    overrides: CollectedChainServiceDeclarationsConstructorParamsOverrides,
) -> CollectedChainServiceDeclarationsConstructorParams<'a> {
    let declarations = overrides.declarations.unwrap_or_else(|| {
        acyclic_graph
            .required_chain_service_members()
            .into_iter()
            .map(build_collected_chain_service_declaration_for_chain)
            .collect()
    });
    CollectedChainServiceDeclarationsConstructorParams {
        acyclic_graph,
        declarations,
    }
}

/// Optional field overrides for [`build_empty_collected_chain_service_declarations_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyCollectedChainServiceDeclarationsParamsOverrides {}

/// Builds valid [`EmptyCollectedChainServiceDeclarationsParams`].
#[must_use]
pub fn build_empty_collected_chain_service_declarations_params(
    _overrides: EmptyCollectedChainServiceDeclarationsParamsOverrides,
) -> EmptyCollectedChainServiceDeclarationsParams {
    EmptyCollectedChainServiceDeclarationsParams {}
}

/// Optional field overrides for [`build_collected_chain_service_declarations`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CollectedChainServiceDeclarationsOverrides {
    /// Optional replacement map of collected chain service declarations.
    pub declarations: Option<ChainServiceDeclarationMap>,
}

/// Builds a valid [`CollectedChainServiceDeclarations`] defaulting to an empty collection.
#[must_use]
pub fn build_collected_chain_service_declarations(
    overrides: CollectedChainServiceDeclarationsOverrides,
) -> CollectedChainServiceDeclarations {
    CollectedChainServiceDeclarations {
        declarations: overrides.declarations.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_declaration_collection_envelope_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclarationCollectionEnvelopeConstructorParamsOverrides {
    /// Optional replacement [`AcyclicDeclarationGraph`].
    pub acyclic_graph: Option<AcyclicDeclarationGraph>,
    /// Optional replacement [`StaticMemberDeclarationSet`].
    pub static_declarations: Option<StaticMemberDeclarationSet>,
    /// Optional replacement [`CollectedChainServiceDeclarations`].
    pub chain_service_declarations: Option<CollectedChainServiceDeclarations>,
}

/// Builds valid [`DeclarationCollectionEnvelopeConstructorParams`] with matching static and chain declarations.
#[must_use]
pub fn build_declaration_collection_envelope_constructor_params(
    overrides: DeclarationCollectionEnvelopeConstructorParamsOverrides,
) -> DeclarationCollectionEnvelopeConstructorParams {
    let acyclic_graph = overrides.acyclic_graph.unwrap_or_else(|| {
        build_acyclic_declaration_graph(AcyclicDeclarationGraphOverrides::default())
    });
    let static_declarations = overrides.static_declarations.unwrap_or_else(|| {
        let decls: Vec<StaticMemberDeclaration> = acyclic_graph
            .required_static_members()
            .into_iter()
            .filter_map(build_static_member_declaration_for_selection)
            .collect();
        build_static_member_declaration_set(StaticMemberDeclarationSetOverrides {
            declarations: Some(decls),
        })
    });
    let chain_service_declarations = overrides.chain_service_declarations.unwrap_or_else(|| {
        CollectedChainServiceDeclarations::try_new(
            build_collected_chain_service_declarations_constructor_params(
                &acyclic_graph,
                CollectedChainServiceDeclarationsConstructorParamsOverrides::default(),
            ),
        )
        .expect("built chain declarations match acyclic_graph required chain set")
    });
    DeclarationCollectionEnvelopeConstructorParams {
        acyclic_graph,
        static_declarations,
        chain_service_declarations,
    }
}

/// Optional field overrides for [`build_declaration_collection_envelope`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclarationCollectionEnvelopeOverrides {
    /// Optional replacement [`AcyclicDeclarationGraph`].
    pub acyclic_graph: Option<AcyclicDeclarationGraph>,
    /// Optional replacement [`StaticMemberDeclarationMap`].
    pub static_declarations: Option<StaticMemberDeclarationMap>,
    /// Optional replacement [`ChainServiceDeclarationMap`].
    pub chain_service_declarations: Option<ChainServiceDeclarationMap>,
}

/// Builds a valid [`DeclarationCollectionEnvelope`] via [`DeclarationCollectionEnvelope::try_new`] when no raw map overrides are supplied, or with explicit map overrides.
#[must_use]
pub fn build_declaration_collection_envelope(
    overrides: DeclarationCollectionEnvelopeOverrides,
) -> DeclarationCollectionEnvelope {
    let params = build_declaration_collection_envelope_constructor_params(
        DeclarationCollectionEnvelopeConstructorParamsOverrides {
            acyclic_graph: overrides.acyclic_graph,
            static_declarations: None,
            chain_service_declarations: None,
        },
    );
    let default_envelope = DeclarationCollectionEnvelope::try_new(params)
        .expect("built DeclarationCollectionEnvelopeConstructorParams satisfy envelope invariants");
    DeclarationCollectionEnvelope {
        acyclic_graph: default_envelope.acyclic_graph,
        static_declarations: overrides
            .static_declarations
            .unwrap_or(default_envelope.static_declarations),
        chain_service_declarations: overrides
            .chain_service_declarations
            .unwrap_or(default_envelope.chain_service_declarations),
    }
}
