//! Unit tests proving `MemberDeclarationRef` and `DeclarationCollectionEnvelope` assembly, intrinsic-inner coverage, and cycle refusal for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use chain_port::ledger_views::ChainIdentifier;
use clock_port::declaration::ClockIdentifier;
use discovery_port::declaration::DiscoveryIdentifier;
use entropy_port::declaration::EntropyIdentifier;
use protocol_products::key_commitment::SignatureSchemeId;
use signature_port::declaration::{
    SignatureCollaboratorSet, SignatureIdentifier, SignatureMemberDeclarationParamsOverrides,
    build_signature_member_declaration,
};
use wallet_port::declaration::WalletIdentifier;

use crate::error::{
    BoundedFamilyCyclePath, CompositionRefusal, OrchestratorFamilyIdentifier,
    SimpleFamilyCycleParams, StageId, StageIdConstructorParamsOverrides,
    ValidatedFoldCompositionRefusalDetail, ValidatedFoldCompositionRefusalParams, build_stage_id,
};
use crate::plan_intake::{
    AdmittedMemberSelection, AdmittedPlanDocument, AdmittedPlanDocumentOverrides,
    AdmittedPlanStageOverrides, build_admitted_plan_document, build_admitted_plan_stage,
};

use super::check_declaration_graph_cycles;
use super::interface_envelope::{
    CollectedChainServiceDeclarations, DeclarationCollectionEnvelope, MemberDeclarationRef,
};
use super::interface_static::{StaticMemberDeclaration, StaticMemberDeclarationSet};
use super::mock::{
    CheckDeclarationGraphCyclesDepsOverrides, CheckDeclarationGraphCyclesParamsOverrides,
    CheckDeclarationGraphCyclesPayloadOverrides,
    CollectedChainServiceDeclarationsConstructorParamsOverrides,
    DeclarationCollectionEnvelopeConstructorParamsOverrides, DeclaredInnerSelectionsOverrides,
    EmptyCollectedChainServiceDeclarationsParamsOverrides,
    EmptyStaticMemberDeclarationSetParamsOverrides, StaticMemberDeclarationSetOverrides,
    build_check_declaration_graph_cycles_deps, build_check_declaration_graph_cycles_params,
    build_check_declaration_graph_cycles_payload,
    build_collected_chain_service_declarations_constructor_params,
    build_declaration_collection_envelope_constructor_params, build_declared_inner_selections,
    build_empty_collected_chain_service_declarations_params,
    build_empty_static_member_declaration_set_params, build_static_member_declaration_set,
};
use super::mock_fixtures::{
    build_collected_chain_service_declaration_for_chain,
    build_static_member_declaration_for_selection,
};

fn stage_id(raw: &str) -> StageId {
    build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some(raw.to_owned()),
    })
}

fn plan_with_stages(entries: Vec<(&str, AdmittedMemberSelection)>) -> AdmittedPlanDocument {
    let mut stages = BTreeMap::new();
    for (raw_id, selection) in entries {
        let id = stage_id(raw_id);
        let stage = build_admitted_plan_stage(AdmittedPlanStageOverrides {
            stage_id: Some(id.clone()),
            selection: Some(selection),
            parameters: Some(BTreeMap::new()),
        });
        stages.insert(id, stage);
    }
    build_admitted_plan_document(AdmittedPlanDocumentOverrides {
        stages: Some(stages),
        ..AdmittedPlanDocumentOverrides::default()
    })
}

/// Covers: IC-05@v2, BRANCH-MEMBER-DECL-REF-PROJECTIONS
/// Contract: MemberDeclarationRef projects selection, family, intrinsic_inner_families, as_static, and as_chain_service across both Static and ChainServiceRead arms.
/// Arrange: one StaticMemberDeclaration (Wallet) and one CollectedChainServiceDeclaration (Base).
/// Act: wrap each in MemberDeclarationRef and invoke selection(), family(), intrinsic_inner_families(), as_static(), and as_chain_service().
/// Assert: Static arm delegates to StaticMemberDeclaration with as_static == Some and as_chain_service == None; ChainServiceRead arm projects Chain(Base), Chain, empty inners, as_static == None, and as_chain_service == Some.
#[test]
fn member_declaration_ref_projects_static_and_chain_service_variants() {
    // Arrange
    let wallet_sel = AdmittedMemberSelection::Wallet(WalletIdentifier::Eip1193);
    let wallet_decl = build_static_member_declaration_for_selection(wallet_sel).expect("Wallet");
    let chain_decl = build_collected_chain_service_declaration_for_chain(ChainIdentifier::Base);
    let static_ref = MemberDeclarationRef::Static(&wallet_decl);
    let chain_ref = MemberDeclarationRef::ChainServiceRead(&chain_decl);

    // Act
    let s_sel = static_ref.selection();
    let s_fam = static_ref.family();
    let s_inners = static_ref.intrinsic_inner_families();
    let c_sel = chain_ref.selection();
    let c_fam = chain_ref.family();
    let c_inners = chain_ref.intrinsic_inner_families();

    // Assert
    assert_eq!(s_sel, wallet_sel);
    assert_eq!(s_fam, OrchestratorFamilyIdentifier::Wallet);
    assert_eq!(
        s_inners,
        BTreeSet::from([OrchestratorFamilyIdentifier::Signature])
    );
    assert_eq!(static_ref.as_static(), Some(&wallet_decl));
    assert_eq!(static_ref.as_chain_service(), None);

    assert_eq!(c_sel, AdmittedMemberSelection::Chain(ChainIdentifier::Base));
    assert_eq!(c_fam, OrchestratorFamilyIdentifier::Chain);
    assert!(c_inners.is_empty());
    assert_eq!(chain_ref.as_static(), None);
    assert_eq!(chain_ref.as_chain_service(), Some(&chain_decl));
} // member_declaration_ref_projects_static_and_chain_service_variants

/// Covers: IC-05@v2, SI-10@v2, BRANCH-ENVELOPE-MISSING-STATIC-OR-CHAIN-DECLARATION@v2
/// Contract: DeclarationCollectionEnvelope::try_new refuses missing required static declarations or missing required chain service declarations with CompositionRefusal::from_fold_violation(MissingMemberDeclaration) attributed to the lowest ascending StageId.
/// Arrange: an AcyclicDeclarationGraph requiring both Clock (static) and Base (chain), first missing Clock from static_declarations and second missing Base from chain_service_declarations.
/// Act: invoke DeclarationCollectionEnvelope::try_new on both incomplete inputs.
/// Assert: first returns Err(MissingMemberDeclaration { stage_id: stage_clock, family: Clock }), second returns Err(MissingMemberDeclaration { stage_id: stage_chain, family: Chain }).
#[test]
fn declaration_collection_envelope_refuses_missing_static_or_chain_declarations() {
    // Arrange
    let deps = build_check_declaration_graph_cycles_deps(
        CheckDeclarationGraphCyclesDepsOverrides::default(),
    );
    let clock_sel = AdmittedMemberSelection::Clock(ClockIdentifier::OsClock);
    let chain_sel = AdmittedMemberSelection::Chain(ChainIdentifier::Base);
    let plan = plan_with_stages(vec![("stage_chain", chain_sel), ("stage_clock", clock_sel)]);
    let graph = check_declaration_graph_cycles(
        &deps,
        build_check_declaration_graph_cycles_params(
            CheckDeclarationGraphCyclesParamsOverrides::default(),
        ),
        build_check_declaration_graph_cycles_payload(
            &plan,
            CheckDeclarationGraphCyclesPayloadOverrides::default(),
        ),
    )
    .expect("acyclic graph must admit");

    let empty_static =
        StaticMemberDeclarationSet::empty(build_empty_static_member_declaration_set_params(
            EmptyStaticMemberDeclarationSetParamsOverrides::default(),
        ));
    let valid_static = build_static_member_declaration_set(StaticMemberDeclarationSetOverrides {
        declarations: Some(vec![
            build_static_member_declaration_for_selection(clock_sel).expect("Clock"),
        ]),
    });
    let valid_chain = CollectedChainServiceDeclarations::try_new(
        build_collected_chain_service_declarations_constructor_params(
            &graph,
            CollectedChainServiceDeclarationsConstructorParamsOverrides::default(),
        ),
    )
    .expect("chain set must admit");
    let empty_chain = CollectedChainServiceDeclarations::empty(
        build_empty_collected_chain_service_declarations_params(
            EmptyCollectedChainServiceDeclarationsParamsOverrides::default(),
        ),
    );

    let expected_missing_static =
        CompositionRefusal::from_fold_violation(ValidatedFoldCompositionRefusalParams {
            detail: ValidatedFoldCompositionRefusalDetail::MissingMemberDeclaration {
                stage_id: stage_id("stage_clock"),
                family: OrchestratorFamilyIdentifier::Clock,
            },
        });
    let expected_missing_chain =
        CompositionRefusal::from_fold_violation(ValidatedFoldCompositionRefusalParams {
            detail: ValidatedFoldCompositionRefusalDetail::MissingMemberDeclaration {
                stage_id: stage_id("stage_chain"),
                family: OrchestratorFamilyIdentifier::Chain,
            },
        });

    // Act
    let missing_static_res = DeclarationCollectionEnvelope::try_new(
        build_declaration_collection_envelope_constructor_params(
            DeclarationCollectionEnvelopeConstructorParamsOverrides {
                acyclic_graph: Some(graph.clone()),
                static_declarations: Some(empty_static),
                chain_service_declarations: Some(valid_chain),
            },
        ),
    );
    let missing_chain_res = DeclarationCollectionEnvelope::try_new(
        build_declaration_collection_envelope_constructor_params(
            DeclarationCollectionEnvelopeConstructorParamsOverrides {
                acyclic_graph: Some(graph),
                static_declarations: Some(valid_static),
                chain_service_declarations: Some(empty_chain),
            },
        ),
    );

    // Assert
    assert_eq!(missing_static_res, Err(expected_missing_static));
    assert_eq!(missing_chain_res, Err(expected_missing_chain));
} // declaration_collection_envelope_refuses_missing_static_or_chain_declarations

/// Covers: IC-05@v2, SI-10@v2, BRANCH-ENVELOPE-UNCOVERED-INTRINSIC-INNER-FAMILY-CYCLE@v2, BRANCH-ENVELOPE-UNCOVERED-INTRINSIC-INNER-FAMILY-MISSING@v2
/// Contract: DeclarationCollectionEnvelope::try_new refuses uncovered intrinsic inner families with DeclarationGraphCycle when adding member.family() -> inner_family closes a cycle over the reachable family graph, and with MissingMemberDeclaration otherwise.
/// Arrange: (1) an acyclic graph Signature(Ed25519) -> Wallet where Wallet's intrinsic inner family Signature is uncovered (closing Signature -> Wallet -> Signature), and (2) a standalone Wallet stage where intrinsic inner family Signature is uncovered without closing a cycle.
/// Act: call DeclarationCollectionEnvelope::try_new on both scenarios.
/// Assert: scenario (1) returns Err(DeclarationGraphCycle([Signature, Wallet, Signature])), and scenario (2) returns Err(MissingMemberDeclaration { stage_id: stage_wallet, family: Signature }).
#[test]
fn declaration_collection_envelope_refuses_uncovered_intrinsic_cycle_and_missing() {
    // Arrange
    let deps = build_check_declaration_graph_cycles_deps(
        CheckDeclarationGraphCyclesDepsOverrides::default(),
    );
    let sig_ed = AdmittedMemberSelection::Signature(SignatureIdentifier::Ed25519);
    let wallet = AdmittedMemberSelection::Wallet(WalletIdentifier::Eip1193);

    // Scenario 1: declared edge Signature -> Wallet is acyclic, but Wallet intrinsically needs Signature -> cycle!
    let cycle_plan = plan_with_stages(vec![("stage_sig", sig_ed)]);
    let mut cycle_edges = BTreeMap::new();
    cycle_edges.insert(sig_ed, BTreeSet::from([wallet]));
    let cycle_graph = check_declaration_graph_cycles(
        &deps,
        build_check_declaration_graph_cycles_params(CheckDeclarationGraphCyclesParamsOverrides {
            inner_selections: Some(build_declared_inner_selections(
                DeclaredInnerSelectionsOverrides {
                    edges: Some(cycle_edges),
                },
            )),
        }),
        build_check_declaration_graph_cycles_payload(
            &cycle_plan,
            CheckDeclarationGraphCyclesPayloadOverrides::default(),
        ),
    )
    .expect("declared edge alone is acyclic");
    let sig_none_decl = StaticMemberDeclaration::Signature(Box::new(
        build_signature_member_declaration(SignatureMemberDeclarationParamsOverrides {
            member_identifier: Some(SignatureIdentifier::Ed25519),
            scheme_id: Some(SignatureSchemeId::Ed25519),
            collaborator_set: Some(SignatureCollaboratorSet::None),
            ..SignatureMemberDeclarationParamsOverrides::default()
        }),
    ));
    let wallet_decl = build_static_member_declaration_for_selection(wallet).expect("Wallet");
    let cycle_static_set =
        build_static_member_declaration_set(StaticMemberDeclarationSetOverrides {
            declarations: Some(vec![sig_none_decl, wallet_decl.clone()]),
        });

    // Scenario 2: standalone Wallet stage with zero declared inner selections -> missing Signature (no cycle)
    let missing_plan = plan_with_stages(vec![("stage_wallet", wallet)]);
    let missing_graph = check_declaration_graph_cycles(
        &deps,
        build_check_declaration_graph_cycles_params(
            CheckDeclarationGraphCyclesParamsOverrides::default(),
        ),
        build_check_declaration_graph_cycles_payload(
            &missing_plan,
            CheckDeclarationGraphCyclesPayloadOverrides::default(),
        ),
    )
    .expect("single-node graph is acyclic");
    let missing_static_set =
        build_static_member_declaration_set(StaticMemberDeclarationSetOverrides {
            declarations: Some(vec![wallet_decl]),
        });

    let expected_cycle =
        CompositionRefusal::from_fold_violation(ValidatedFoldCompositionRefusalParams {
            detail: ValidatedFoldCompositionRefusalDetail::DeclarationGraphCycle {
                family_cycle: BoundedFamilyCyclePath::from_simple_cycle(SimpleFamilyCycleParams {
                    closing_family: OrchestratorFamilyIdentifier::Signature,
                    intermediate_families: vec![OrchestratorFamilyIdentifier::Wallet],
                }),
            },
        });
    let expected_missing =
        CompositionRefusal::from_fold_violation(ValidatedFoldCompositionRefusalParams {
            detail: ValidatedFoldCompositionRefusalDetail::MissingMemberDeclaration {
                stage_id: stage_id("stage_wallet"),
                family: OrchestratorFamilyIdentifier::Signature,
            },
        });

    let cycle_params = build_declaration_collection_envelope_constructor_params(
        DeclarationCollectionEnvelopeConstructorParamsOverrides {
            acyclic_graph: Some(cycle_graph),
            static_declarations: Some(cycle_static_set),
            chain_service_declarations: None,
        },
    );
    let missing_params = build_declaration_collection_envelope_constructor_params(
        DeclarationCollectionEnvelopeConstructorParamsOverrides {
            acyclic_graph: Some(missing_graph),
            static_declarations: Some(missing_static_set),
            chain_service_declarations: None,
        },
    );

    // Act
    let cycle_res = DeclarationCollectionEnvelope::try_new(cycle_params);
    let missing_res = DeclarationCollectionEnvelope::try_new(missing_params);

    // Assert
    assert_eq!(cycle_res, Err(expected_cycle));
    assert_eq!(missing_res, Err(expected_missing));
} // declaration_collection_envelope_refuses_uncovered_intrinsic_cycle_and_missing

/// Covers: IC-05@v2, SI-10@v2, BRANCH-ENVELOPE-VALID-AND-ACCESSORS@v2
/// Contract: DeclarationCollectionEnvelope::try_new admits complete covered graphs spanning both static and chain declarations, prunes unrequested static declarations, and exposes all seven accessors deterministically.
/// Arrange: a plan selecting Discovery(SeederMap) -> Chain(Base) and Wallet -> Signature(MlDsa87) -> Entropy, supplied with all required static declarations plus one extraneous Clock declaration and matching Base chain declaration.
/// Act: assemble DeclarationCollectionEnvelope::try_new and query every accessor.
/// Assert: returns Ok, extraneous Clock is pruned from static_declarations(), chain_service_declarations() retains Base, declaration_for_member and declaration_for_stage resolve static and chain views, and deepest_first_construction_order matches acyclic_graph.
#[test]
fn declaration_collection_envelope_seals_required_declarations() {
    // Arrange
    let deps = build_check_declaration_graph_cycles_deps(
        CheckDeclarationGraphCyclesDepsOverrides::default(),
    );
    let seeder = AdmittedMemberSelection::Discovery(DiscoveryIdentifier::SeederMap);
    let chain_base = AdmittedMemberSelection::Chain(ChainIdentifier::Base);
    let wallet = AdmittedMemberSelection::Wallet(WalletIdentifier::Eip1193);
    let sig_ml = AdmittedMemberSelection::Signature(SignatureIdentifier::MlDsa87);
    let entropy = AdmittedMemberSelection::Entropy(EntropyIdentifier::Os);
    let extra_clock = AdmittedMemberSelection::Clock(ClockIdentifier::OsClock);

    let plan = plan_with_stages(vec![("stage_seeder", seeder), ("stage_wallet", wallet)]);
    let mut edges = BTreeMap::new();
    edges.insert(seeder, BTreeSet::from([chain_base]));
    edges.insert(wallet, BTreeSet::from([sig_ml]));
    edges.insert(sig_ml, BTreeSet::from([entropy]));

    let graph = check_declaration_graph_cycles(
        &deps,
        build_check_declaration_graph_cycles_params(CheckDeclarationGraphCyclesParamsOverrides {
            inner_selections: Some(build_declared_inner_selections(
                DeclaredInnerSelectionsOverrides { edges: Some(edges) },
            )),
        }),
        build_check_declaration_graph_cycles_payload(
            &plan,
            CheckDeclarationGraphCyclesPayloadOverrides::default(),
        ),
    )
    .expect("complete acyclic graph must admit");

    let static_set = build_static_member_declaration_set(StaticMemberDeclarationSetOverrides {
        declarations: Some(vec![
            build_static_member_declaration_for_selection(seeder).expect("SeederMap"),
            build_static_member_declaration_for_selection(wallet).expect("Wallet"),
            build_static_member_declaration_for_selection(sig_ml).expect("MlDsa87"),
            build_static_member_declaration_for_selection(entropy).expect("Entropy"),
            build_static_member_declaration_for_selection(extra_clock).expect("Extra Clock"),
        ]),
    });
    let chain_set = CollectedChainServiceDeclarations::try_new(
        build_collected_chain_service_declarations_constructor_params(
            &graph,
            CollectedChainServiceDeclarationsConstructorParamsOverrides::default(),
        ),
    )
    .expect("Base chain declaration must admit");

    // Act
    let envelope = DeclarationCollectionEnvelope::try_new(
        build_declaration_collection_envelope_constructor_params(
            DeclarationCollectionEnvelopeConstructorParamsOverrides {
                acyclic_graph: Some(graph.clone()),
                static_declarations: Some(static_set),
                chain_service_declarations: Some(chain_set),
            },
        ),
    )
    .expect("complete covered envelope must seal");

    // Assert
    assert_eq!(envelope.acyclic_graph(), &graph);
    assert_eq!(envelope.static_declarations().len(), 4);
    assert!(!envelope.static_declarations().contains_key(&extra_clock));
    assert_eq!(envelope.chain_service_declarations().len(), 1);
    assert!(
        envelope
            .chain_service_declaration(ChainIdentifier::Base)
            .is_some()
    );
    assert!(
        envelope
            .chain_service_declaration(ChainIdentifier::ChainPq)
            .is_none()
    );
    assert_eq!(
        envelope
            .declaration_for_member(chain_base)
            .map(|r| r.family()),
        Some(OrchestratorFamilyIdentifier::Chain)
    );
    assert_eq!(envelope.declaration_for_member(extra_clock), None);
    assert_eq!(
        envelope
            .declaration_for_stage(&stage_id("stage_wallet"))
            .map(|r| r.selection()),
        Some(wallet)
    );
    assert_eq!(
        envelope.declaration_for_stage(&stage_id("missing_stage")),
        None
    );
    assert_eq!(
        envelope.deepest_first_construction_order(),
        graph.deepest_first_construction_order()
    );
} // declaration_collection_envelope_seals_required_declarations
