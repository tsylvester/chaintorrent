//! Pre-fold `chain-port` service-declaration validation, opaque refusal lifting, and bijective collection enforcement for [`super`].

use std::collections::BTreeMap;

use chain_port::declaration::{ChainMemberDeclaration, ChainServiceCapabilities};
use chain_port::error::ServiceDeclarationFailureKind;
use chain_port::ledger_views::{ChainIdentifier, SettlementReference};

use crate::error::{
    OrchestratorFamilyIdentifier, ServiceDeclarationRefusal, ServiceDeclarationRefusalKind,
    ServiceDeclarationRefusalParams,
};
use crate::plan_intake::AdmittedMemberSelection;

use super::interface::ChainServiceDeclarationMap;
use super::interface_envelope::{
    ChainServiceReadResultParams, CollectedChainServiceDeclaration,
    CollectedChainServiceDeclarationConstructorParams, CollectedChainServiceDeclarationReturn,
    CollectedChainServiceDeclarations, CollectedChainServiceDeclarationsConstructorParams,
    CollectedChainServiceDeclarationsReturn, EmptyCollectedChainServiceDeclarationsParams,
    LiftChainServiceRefusalParams,
};

impl CollectedChainServiceDeclaration {
    /// Validates that both `member_declaration` and `observed_head_reference` match `expected_chain` and seals the declaration.
    pub fn try_new(
        params: CollectedChainServiceDeclarationConstructorParams,
    ) -> CollectedChainServiceDeclarationReturn {
        if params.output.member_declaration.identifier() != params.expected_chain
            || params.output.observed_head_reference.chain_identifier() != params.expected_chain
        {
            return Err(ServiceDeclarationRefusal::new(
                ServiceDeclarationRefusalParams {
                    family: OrchestratorFamilyIdentifier::Chain,
                    stage_id: params.stage_id,
                    kind: ServiceDeclarationRefusalKind::CapabilityReadFailed,
                    source: None,
                },
            ));
        }
        Ok(Self {
            member_declaration: params.output.member_declaration,
            observed_head_reference: params.output.observed_head_reference,
        })
    }

    /// Exhaustively lifts an upstream `chain-port` service-declaration refusal into [`ServiceDeclarationRefusal`] preserving the opaque source unchanged.
    #[must_use]
    pub fn lift_chain_refusal(params: LiftChainServiceRefusalParams) -> ServiceDeclarationRefusal {
        let kind = match params.chain_refusal.failure_kind() {
            ServiceDeclarationFailureKind::EndpointUnreachable
            | ServiceDeclarationFailureKind::TlsProfileRejected
            | ServiceDeclarationFailureKind::QuorumReadinessInsufficient => {
                ServiceDeclarationRefusalKind::ReadSessionFailed
            }
            ServiceDeclarationFailureKind::ChainIdMismatch
            | ServiceDeclarationFailureKind::ContractBindingInvalid
            | ServiceDeclarationFailureKind::CapabilityPolicyViolation => {
                ServiceDeclarationRefusalKind::CapabilityReadFailed
            }
            ServiceDeclarationFailureKind::DeclarationInvariantRejected => {
                ServiceDeclarationRefusalKind::DeclarationUnavailable
            }
        };
        ServiceDeclarationRefusal::new(ServiceDeclarationRefusalParams {
            family: OrchestratorFamilyIdentifier::Chain,
            stage_id: params.stage_id,
            kind,
            source: Some(Box::new(params.chain_refusal)),
        })
    }

    /// Converts a raw `chain-port` pre-fold `read_service_declaration` result into a validated [`CollectedChainServiceDeclaration`] or lifted [`ServiceDeclarationRefusal`].
    pub fn from_read_result(
        params: ChainServiceReadResultParams,
    ) -> CollectedChainServiceDeclarationReturn {
        match params.read_result {
            Ok(output) => Self::try_new(CollectedChainServiceDeclarationConstructorParams {
                stage_id: params.stage_id,
                expected_chain: params.expected_chain,
                output,
            }),
            Err(chain_refusal) => Err(Self::lift_chain_refusal(LiftChainServiceRefusalParams {
                stage_id: params.stage_id,
                chain_refusal,
            })),
        }
    }

    /// Returns the validated [`ChainIdentifier`] (`Base` or `ChainPq`).
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        self.member_declaration.identifier()
    }

    /// Returns the corresponding [`AdmittedMemberSelection::Chain`] selection.
    #[must_use]
    pub const fn selection(&self) -> AdmittedMemberSelection {
        AdmittedMemberSelection::Chain(self.chain_identifier())
    }

    /// Borrows the validated upstream [`ChainMemberDeclaration`].
    #[must_use]
    pub const fn member_declaration(&self) -> &ChainMemberDeclaration {
        &self.member_declaration
    }

    /// Borrows the validated upstream [`ChainServiceCapabilities`].
    #[must_use]
    pub const fn service_capabilities(&self) -> &ChainServiceCapabilities {
        self.member_declaration.service_capabilities()
    }

    /// Borrows the validated live monotonic head [`SettlementReference`] observed during pre-fold collection.
    #[must_use]
    pub const fn observed_head_reference(&self) -> &SettlementReference {
        &self.observed_head_reference
    }
}

impl CollectedChainServiceDeclarations {
    /// Enforces exact bijection between `params.declarations` and `params.acyclic_graph.required_chain_service_members()`.
    pub fn try_new(
        params: CollectedChainServiceDeclarationsConstructorParams<'_>,
    ) -> CollectedChainServiceDeclarationsReturn {
        let required_chains = params.acyclic_graph.required_chain_service_members();
        let span = tracing::info_span!(
            target: "plan_orchestrator::declaration_graph",
            "collect_chain_service_declarations",
            required_chain_count = required_chains.len(),
            supplied_chain_count = params.declarations.len(),
        );
        let _entered = span.enter();

        let mut declarations = BTreeMap::new();
        for decl in params.declarations {
            let chain_id = decl.chain_identifier();
            if !required_chains.contains(&chain_id) || declarations.contains_key(&chain_id) {
                let stage_id = params
                    .acyclic_graph
                    .attributing_stage_for_member(AdmittedMemberSelection::Chain(chain_id))
                    .cloned();
                let refusal = ServiceDeclarationRefusal::new(ServiceDeclarationRefusalParams {
                    family: OrchestratorFamilyIdentifier::Chain,
                    stage_id,
                    kind: ServiceDeclarationRefusalKind::DeclarationUnavailable,
                    source: None,
                });
                tracing::warn!(
                    target: "plan_orchestrator::declaration_graph",
                    family = refusal.family().name(),
                    kind = refusal.kind().name(),
                    recovery_action = refusal.recovery_action().name(),
                    reason = "duplicate_or_unexpected_chain_declaration",
                    "chain service declaration collection refused"
                );
                return Err(refusal);
            }
            declarations.insert(chain_id, decl);
        }

        for required_chain in &required_chains {
            if !declarations.contains_key(required_chain) {
                let stage_id = params
                    .acyclic_graph
                    .attributing_stage_for_member(AdmittedMemberSelection::Chain(*required_chain))
                    .cloned();
                let refusal = ServiceDeclarationRefusal::new(ServiceDeclarationRefusalParams {
                    family: OrchestratorFamilyIdentifier::Chain,
                    stage_id,
                    kind: ServiceDeclarationRefusalKind::MissingServiceDeclaration,
                    source: None,
                });
                tracing::warn!(
                    target: "plan_orchestrator::declaration_graph",
                    family = refusal.family().name(),
                    kind = refusal.kind().name(),
                    recovery_action = refusal.recovery_action().name(),
                    reason = "missing_required_chain_declaration",
                    "chain service declaration collection refused"
                );
                return Err(refusal);
            }
        }

        tracing::info!(
            target: "plan_orchestrator::declaration_graph",
            collected_chain_count = declarations.len(),
            required_chain_count = required_chains.len(),
            "chain service declarations collected"
        );
        Ok(Self { declarations })
    }

    /// Infallibly constructs an empty [`CollectedChainServiceDeclarations`] collection with zero runtime checks.
    #[must_use]
    pub const fn empty(_params: EmptyCollectedChainServiceDeclarationsParams) -> Self {
        Self {
            declarations: BTreeMap::new(),
        }
    }

    /// Borrows the validated map of pre-fold chain service declarations indexed by [`ChainIdentifier`].
    #[must_use]
    pub fn declarations(&self) -> &ChainServiceDeclarationMap {
        &self.declarations
    }

    /// Looks up a collected chain service declaration by [`ChainIdentifier`].
    #[must_use]
    pub fn get(&self, chain_id: ChainIdentifier) -> Option<&CollectedChainServiceDeclaration> {
        self.declarations.get(&chain_id)
    }
}
