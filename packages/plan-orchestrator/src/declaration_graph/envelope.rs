//! Unified [`MemberDeclarationRef`] projections and sealed [`DeclarationCollectionEnvelope`] assembly and accessors for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use chain_port::ledger_views::ChainIdentifier;

use crate::error::{
    BoundedFamilyCyclePath, CompositionRefusal, OrchestratorFamilyIdentifier,
    SimpleFamilyCycleParams, StageId, ValidatedFoldCompositionRefusalDetail,
    ValidatedFoldCompositionRefusalParams,
};
use crate::plan_intake::AdmittedMemberSelection;

use super::interface::{
    AcyclicDeclarationGraph, ChainServiceDeclarationMap, DeclarationOriginKind, FamilyAdjacencyMap,
    StaticMemberDeclarationMap,
};
use super::interface_envelope::{
    CollectedChainServiceDeclaration, DeclarationCollectionEnvelope,
    DeclarationCollectionEnvelopeConstructorParams, DeclarationCollectionEnvelopeReturn,
    MemberDeclarationRef,
};
use super::interface_static::StaticMemberDeclaration;

impl<'a> MemberDeclarationRef<'a> {
    /// Projects the [`AdmittedMemberSelection`] of the referenced declaration.
    #[must_use]
    pub fn selection(&self) -> AdmittedMemberSelection {
        match self {
            Self::Static(static_decl) => static_decl.selection(),
            Self::ChainServiceRead(chain_decl) => chain_decl.selection(),
        }
    }

    /// Returns the owning [`OrchestratorFamilyIdentifier`] of the referenced declaration.
    #[must_use]
    pub const fn family(&self) -> OrchestratorFamilyIdentifier {
        match self {
            Self::Static(static_decl) => static_decl.family(),
            Self::ChainServiceRead(_) => OrchestratorFamilyIdentifier::Chain,
        }
    }

    /// Projects the intrinsic inner family set of the referenced declaration (empty on `ChainServiceRead`).
    #[must_use]
    pub fn intrinsic_inner_families(&self) -> BTreeSet<OrchestratorFamilyIdentifier> {
        match self {
            Self::Static(static_decl) => static_decl.intrinsic_inner_families(),
            Self::ChainServiceRead(_) => BTreeSet::new(),
        }
    }

    /// Extracts the underlying [`StaticMemberDeclaration`] reference when this view is `Static`.
    #[must_use]
    pub const fn as_static(&self) -> Option<&'a StaticMemberDeclaration> {
        match self {
            Self::Static(static_decl) => Some(static_decl),
            Self::ChainServiceRead(_) => None,
        }
    }

    /// Extracts the underlying [`CollectedChainServiceDeclaration`] reference when this view is `ChainServiceRead`.
    #[must_use]
    pub const fn as_chain_service(&self) -> Option<&'a CollectedChainServiceDeclaration> {
        match self {
            Self::Static(_) => None,
            Self::ChainServiceRead(chain_decl) => Some(chain_decl),
        }
    }
}

fn find_family_path(
    adjacency: &FamilyAdjacencyMap,
    current: OrchestratorFamilyIdentifier,
    target: OrchestratorFamilyIdentifier,
    visited: &mut BTreeSet<OrchestratorFamilyIdentifier>,
    path: &mut Vec<OrchestratorFamilyIdentifier>,
) -> bool {
    if !visited.insert(current) {
        return false;
    }
    path.push(current);
    if current == target {
        return true;
    }
    if let Some(neighbors) = adjacency.get(&current) {
        for &next in neighbors {
            if find_family_path(adjacency, next, target, visited, path) {
                return true;
            }
        }
    }
    path.pop();
    false
}

fn closing_cycle_if_edge_added(
    adjacency: &FamilyAdjacencyMap,
    from_family: OrchestratorFamilyIdentifier,
    to_family: OrchestratorFamilyIdentifier,
) -> Option<BoundedFamilyCyclePath> {
    if from_family == to_family {
        return Some(BoundedFamilyCyclePath::from_simple_cycle(
            SimpleFamilyCycleParams {
                closing_family: to_family,
                intermediate_families: Vec::new(),
            },
        ));
    }
    let mut visited = BTreeSet::new();
    let mut path = Vec::new();
    if find_family_path(adjacency, to_family, from_family, &mut visited, &mut path) {
        let intermediate_families = path.get(1..).map_or_else(Vec::new, |slice| slice.to_vec());
        return Some(BoundedFamilyCyclePath::from_simple_cycle(
            SimpleFamilyCycleParams {
                closing_family: to_family,
                intermediate_families,
            },
        ));
    }
    None
}

impl DeclarationCollectionEnvelope {
    /// Verifies complete static and chain coverage across `params.acyclic_graph`, checks every declaration's `intrinsic_inner_families()`, and seals the envelope.
    pub fn try_new(
        params: DeclarationCollectionEnvelopeConstructorParams,
    ) -> DeclarationCollectionEnvelopeReturn {
        let mut retained_static = StaticMemberDeclarationMap::new();
        for (&member, stage_id) in &params.acyclic_graph.attributing_stages {
            if DeclarationOriginKind::for_family(member.family())
                != DeclarationOriginKind::StaticPackage
            {
                continue;
            }
            if let Some(static_decl) = params.static_declarations.get(member) {
                retained_static.insert(member, static_decl.clone());
            } else {
                return Err(CompositionRefusal::from_fold_violation(
                    ValidatedFoldCompositionRefusalParams {
                        detail: ValidatedFoldCompositionRefusalDetail::MissingMemberDeclaration {
                            stage_id: stage_id.clone(),
                            family: member.family(),
                        },
                    },
                ));
            }
        }

        let mut retained_chain = ChainServiceDeclarationMap::new();
        for (&member, stage_id) in &params.acyclic_graph.attributing_stages {
            if let AdmittedMemberSelection::Chain(chain_id) = member {
                if let Some(chain_decl) = params.chain_service_declarations.get(chain_id) {
                    retained_chain.insert(chain_id, chain_decl.clone());
                } else {
                    return Err(CompositionRefusal::from_fold_violation(
                        ValidatedFoldCompositionRefusalParams {
                            detail:
                                ValidatedFoldCompositionRefusalDetail::MissingMemberDeclaration {
                                    stage_id: stage_id.clone(),
                                    family: OrchestratorFamilyIdentifier::Chain,
                                },
                        },
                    ));
                }
            }
        }

        let mut family_adjacency: FamilyAdjacencyMap = BTreeMap::new();
        for (source, targets) in params.acyclic_graph.inner_selections_by_member() {
            let entry = family_adjacency.entry(source.family()).or_default();
            for target in targets {
                entry.insert(target.family());
            }
        }

        for (&member, stage_id) in &params.acyclic_graph.attributing_stages {
            if let Some(static_decl) = retained_static.get(&member) {
                let covered_families: BTreeSet<OrchestratorFamilyIdentifier> = params
                    .acyclic_graph
                    .inner_selections_by_member()
                    .get(&member)
                    .map(|targets| targets.iter().map(|t| t.family()).collect())
                    .unwrap_or_default();

                for inner_family in static_decl.intrinsic_inner_families() {
                    if !covered_families.contains(&inner_family) {
                        if let Some(family_cycle) = closing_cycle_if_edge_added(
                            &family_adjacency,
                            member.family(),
                            inner_family,
                        ) {
                            return Err(CompositionRefusal::from_fold_violation(
                                ValidatedFoldCompositionRefusalParams {
                                    detail:
                                        ValidatedFoldCompositionRefusalDetail::DeclarationGraphCycle {
                                            family_cycle,
                                        },
                                },
                            ));
                        }
                        return Err(CompositionRefusal::from_fold_violation(
                            ValidatedFoldCompositionRefusalParams {
                                detail:
                                    ValidatedFoldCompositionRefusalDetail::MissingMemberDeclaration {
                                        stage_id: stage_id.clone(),
                                        family: inner_family,
                                    },
                            },
                        ));
                    }
                }
            }
        }

        Ok(Self {
            acyclic_graph: params.acyclic_graph,
            static_declarations: retained_static,
            chain_service_declarations: retained_chain,
        })
    }

    /// Borrows the validated [`AcyclicDeclarationGraph`].
    #[must_use]
    pub fn acyclic_graph(&self) -> &AcyclicDeclarationGraph {
        &self.acyclic_graph
    }

    /// Borrows the strictly required [`StaticMemberDeclarationMap`].
    #[must_use]
    pub fn static_declarations(&self) -> &StaticMemberDeclarationMap {
        &self.static_declarations
    }

    /// Borrows the strictly required [`ChainServiceDeclarationMap`].
    #[must_use]
    pub fn chain_service_declarations(&self) -> &ChainServiceDeclarationMap {
        &self.chain_service_declarations
    }

    /// Looks up a unified [`MemberDeclarationRef`] for `selection` across both static and pre-fold chain declarations.
    #[must_use]
    pub fn declaration_for_member(
        &self,
        selection: AdmittedMemberSelection,
    ) -> Option<MemberDeclarationRef<'_>> {
        match selection {
            AdmittedMemberSelection::Chain(chain_id) => self
                .chain_service_declarations
                .get(&chain_id)
                .map(MemberDeclarationRef::ChainServiceRead),
            AdmittedMemberSelection::ArtifactVerifier(_)
            | AdmittedMemberSelection::AtRestCipher(_)
            | AdmittedMemberSelection::Cas(_)
            | AdmittedMemberSelection::ChainForms(_)
            | AdmittedMemberSelection::Cipher(_)
            | AdmittedMemberSelection::ClaimStage(_)
            | AdmittedMemberSelection::ClaimVerifier(_)
            | AdmittedMemberSelection::Clock(_)
            | AdmittedMemberSelection::ConsumptionStage(_)
            | AdmittedMemberSelection::CredentialStore(_)
            | AdmittedMemberSelection::Custody(_)
            | AdmittedMemberSelection::DeliveryStage(_)
            | AdmittedMemberSelection::Discovery(_)
            | AdmittedMemberSelection::Entropy(_)
            | AdmittedMemberSelection::Envelope(_)
            | AdmittedMemberSelection::Filesystem(_)
            | AdmittedMemberSelection::Firewall(_)
            | AdmittedMemberSelection::FirstFinderStage(_)
            | AdmittedMemberSelection::Hashing(_)
            | AdmittedMemberSelection::IdempotencyStore(_)
            | AdmittedMemberSelection::Identity(_)
            | AdmittedMemberSelection::IdentityStage(_)
            | AdmittedMemberSelection::Ingest(_)
            | AdmittedMemberSelection::InstallStage(_)
            | AdmittedMemberSelection::Ipc(_)
            | AdmittedMemberSelection::Kdf(_)
            | AdmittedMemberSelection::Kem(_)
            | AdmittedMemberSelection::Lifecycle(_)
            | AdmittedMemberSelection::OperatorEscalation(_)
            | AdmittedMemberSelection::PackageHost(_)
            | AdmittedMemberSelection::PairingStage(_)
            | AdmittedMemberSelection::Payment(_)
            | AdmittedMemberSelection::PlatformPaths(_)
            | AdmittedMemberSelection::Proof(_)
            | AdmittedMemberSelection::PublishStage(_)
            | AdmittedMemberSelection::PublisherProof(_)
            | AdmittedMemberSelection::Redirect(_)
            | AdmittedMemberSelection::ResolutionStage(_)
            | AdmittedMemberSelection::SeedHost(_)
            | AdmittedMemberSelection::SidecarStage(_)
            | AdmittedMemberSelection::Signature(_)
            | AdmittedMemberSelection::Storage(_)
            | AdmittedMemberSelection::Submission(_)
            | AdmittedMemberSelection::Transport(_)
            | AdmittedMemberSelection::Wallet(_) => self
                .static_declarations
                .get(&selection)
                .map(MemberDeclarationRef::Static),
        }
    }

    /// Looks up the unified [`MemberDeclarationRef`] for the member selected by `stage_id`.
    #[must_use]
    pub fn declaration_for_stage(&self, stage_id: &StageId) -> Option<MemberDeclarationRef<'_>> {
        let &selection = self.acyclic_graph.selected_stage_members().get(stage_id)?;
        self.declaration_for_member(selection)
    }

    /// Looks up a collected pre-fold chain service declaration by [`ChainIdentifier`].
    #[must_use]
    pub fn chain_service_declaration(
        &self,
        chain_id: ChainIdentifier,
    ) -> Option<&CollectedChainServiceDeclaration> {
        self.chain_service_declarations.get(&chain_id)
    }

    /// Borrows the post-order topological construction sequence placing deepest inner selections before their callers.
    #[must_use]
    pub fn deepest_first_construction_order(&self) -> &[AdmittedMemberSelection] {
        self.acyclic_graph.deepest_first_construction_order()
    }
}
