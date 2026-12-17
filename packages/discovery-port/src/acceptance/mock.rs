//! Reusable `test-support` `<Type>Overrides`, `build_<type>` builders, and `mock_accept_discovery` function mock for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerForm, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind,
};

use crate::declaration::{
    DiscoveryCandidatePeerSetForm, DiscoveryDeclarationOverrides, DiscoveryIdentifier,
    DiscoveryInnerServiceExpectation, DiscoveryInputSlot, DiscoveryLocatorQueryForm,
    DiscoveryMemberOutputForm, DiscoveryOutputSlot, DiscoveryStagePlanParams,
    DiscoveryStagePlanParamsOverrides, MAX_AGGREGATED_CANDIDATE_PEERS,
    MAX_CANDIDATES_PER_SOURCE_LIMIT, build_discovery_declaration,
    build_discovery_stage_plan_params,
};

use super::interface::{
    AcceptDiscoveryDeps, AcceptDiscoveryParams, AcceptDiscoveryPayload, AcceptDiscoveryReturn,
    DiscoveryAcceptanceDeclarations, DiscoveryAcceptanceMode, DiscoveryAcceptedForms,
    DiscoveryMemberBatchReceiptDescriptors, DiscoveryQueryReceiptDescriptors,
    DiscoveryReceivedEnvelopeForms, SeederMapChainServiceForms,
};

const DEFAULT_ACCEPTANCE_QUERY_FORM: DiscoveryLocatorQueryForm =
    DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };

fn declarations_include_seeder_map_expectation(
    declarations: &DiscoveryAcceptanceDeclarations,
) -> bool {
    match declarations {
        DiscoveryAcceptanceDeclarations::SingleMember(declaration) => {
            match declaration.inner_service_expectation() {
                DiscoveryInnerServiceExpectation::None => false,
                DiscoveryInnerServiceExpectation::SeederMapChainLocators(_) => true,
            }
        }
        DiscoveryAcceptanceDeclarations::ConfiguredStage(map) => {
            map.values().any(
                |declaration| match declaration.inner_service_expectation() {
                    DiscoveryInnerServiceExpectation::None => false,
                    DiscoveryInnerServiceExpectation::SeederMapChainLocators(_) => true,
                },
            )
        }
    }
}

/// Optional field overrides for [`build_accept_discovery_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptDiscoveryDepsOverrides {}

/// Builds the fieldless [`AcceptDiscoveryDeps`] dependency value.
#[must_use]
pub const fn build_accept_discovery_deps(
    overrides: AcceptDiscoveryDepsOverrides,
) -> AcceptDiscoveryDeps {
    let AcceptDiscoveryDepsOverrides {} = overrides;
    AcceptDiscoveryDeps
}

/// Optional field overrides for [`build_seeder_map_chain_service_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeederMapChainServiceFormsOverrides {
    /// Optional replacement [`DeploymentIdFormDescriptor`].
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    /// Optional replacement supported [`SettlementTierIdentifier`] set.
    pub available_settlement_tiers: Option<BTreeSet<SettlementTierIdentifier>>,
    /// Optional replacement emitted `Deployment.locators` [`SwarmLocatorForm`] set.
    pub emitted_chain_locator_forms: Option<BTreeSet<SwarmLocatorForm>>,
}

/// Builds a valid [`SeederMapChainServiceForms`] aligned with default `SeederMap` declaration and stage-plan expectations.
#[must_use]
pub fn build_seeder_map_chain_service_forms(
    overrides: SeederMapChainServiceFormsOverrides,
) -> SeederMapChainServiceForms {
    SeederMapChainServiceForms {
        deployment_id_form: overrides
            .deployment_id_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
        available_settlement_tiers: overrides.available_settlement_tiers.unwrap_or_else(|| {
            BTreeSet::from([
                SettlementTierIdentifier::Soft,
                SettlementTierIdentifier::Hard,
                SettlementTierIdentifier::Settled,
            ])
        }),
        emitted_chain_locator_forms: overrides.emitted_chain_locator_forms.unwrap_or_else(|| {
            BTreeSet::from([DEFAULT_ACCEPTANCE_QUERY_FORM.swarm_locator_form()])
        }),
    }
}

/// Optional field overrides for [`build_accept_discovery_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptDiscoveryParamsOverrides {
    /// Optional replacement [`DiscoveryAcceptanceDeclarations`] scope.
    pub declarations: Option<DiscoveryAcceptanceDeclarations>,
    /// Optional replacement [`DiscoveryStagePlanParams`].
    pub stage_plan_params: Option<DiscoveryStagePlanParams>,
    /// Optional replacement `Option<SeederMapChainServiceForms>`.
    pub seeder_map_chain_service: Option<Option<SeederMapChainServiceForms>>,
}

/// Builds valid [`AcceptDiscoveryParams`] whose configured declarations, stage plan, and chain-service forms agree by default.
#[must_use]
pub fn build_accept_discovery_params(
    overrides: AcceptDiscoveryParamsOverrides,
) -> AcceptDiscoveryParams {
    let stage_plan_params = overrides.stage_plan_params.unwrap_or_else(|| {
        build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides::default())
    });
    let declarations = overrides.declarations.unwrap_or_else(|| {
        let mut stage_declarations = BTreeMap::new();
        for &member in stage_plan_params.configured_sources() {
            stage_declarations.insert(
                member,
                build_discovery_declaration(DiscoveryDeclarationOverrides {
                    identifier: Some(member),
                    accepted_query_forms: Some(BTreeSet::from([DEFAULT_ACCEPTANCE_QUERY_FORM])),
                    ..DiscoveryDeclarationOverrides::default()
                }),
            );
        }
        DiscoveryAcceptanceDeclarations::ConfiguredStage(stage_declarations)
    });
    let seeder_map_chain_service = overrides.seeder_map_chain_service.unwrap_or_else(|| {
        if declarations_include_seeder_map_expectation(&declarations) {
            Some(build_seeder_map_chain_service_forms(
                SeederMapChainServiceFormsOverrides::default(),
            ))
        } else {
            None
        }
    });
    AcceptDiscoveryParams {
        declarations,
        stage_plan_params,
        seeder_map_chain_service,
    }
}

/// Optional field overrides for [`build_discovery_query_receipt_descriptors`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryQueryReceiptDescriptorsOverrides {
    /// Optional replacement [`IdempotencyScopeKind`].
    pub idempotency_scope: Option<IdempotencyScopeKind>,
    /// Optional replacement [`DiscoveryReceivedEnvelopeForms`].
    pub envelope_forms: Option<DiscoveryReceivedEnvelopeForms>,
}

/// Builds valid [`DiscoveryQueryReceiptDescriptors`] defaulting to `StageExecution` and a `Fresh` single-locator envelope.
#[must_use]
pub fn build_discovery_query_receipt_descriptors(
    overrides: DiscoveryQueryReceiptDescriptorsOverrides,
) -> DiscoveryQueryReceiptDescriptors {
    DiscoveryQueryReceiptDescriptors {
        idempotency_scope: overrides
            .idempotency_scope
            .unwrap_or(IdempotencyScopeKind::StageExecution),
        envelope_forms: overrides.envelope_forms.unwrap_or_else(|| {
            DiscoveryReceivedEnvelopeForms::Fresh {
                declared_query_form: DEFAULT_ACCEPTANCE_QUERY_FORM,
                received_locator_forms: vec![DEFAULT_ACCEPTANCE_QUERY_FORM.swarm_locator_form()],
            }
        }),
    }
}

/// Optional field overrides for [`build_discovery_member_batch_receipt_descriptors`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryMemberBatchReceiptDescriptorsOverrides {
    /// Optional replacement emitting [`DiscoveryIdentifier`].
    pub member: Option<DiscoveryIdentifier>,
    /// Optional replacement [`DiscoveryMemberOutputForm`].
    pub received_output_form: Option<DiscoveryMemberOutputForm>,
    /// Optional replacement observation-ordered [`CandidatePeerForm`] vector.
    pub received_candidate_forms: Option<Vec<CandidatePeerForm>>,
}

/// Builds valid [`DiscoveryMemberBatchReceiptDescriptors`] defaulting to `DiscoveryIdentifier::Dht` and one matching candidate form.
#[must_use]
pub fn build_discovery_member_batch_receipt_descriptors(
    overrides: DiscoveryMemberBatchReceiptDescriptorsOverrides,
) -> DiscoveryMemberBatchReceiptDescriptors {
    let member = overrides.member.unwrap_or(DiscoveryIdentifier::Dht);
    let received_output_form =
        overrides
            .received_output_form
            .unwrap_or(DiscoveryMemberOutputForm::GlobalUnicast {
                source: member,
                scheme_id: DEFAULT_ACCEPTANCE_QUERY_FORM.scheme_id(),
                codec_kind: SwarmCodecKind::FieldFrame,
            });
    let received_candidate_forms = overrides
        .received_candidate_forms
        .unwrap_or_else(|| vec![received_output_form.candidate_peer_form()]);
    DiscoveryMemberBatchReceiptDescriptors {
        member,
        received_output_form,
        received_candidate_forms,
    }
}

/// Optional field overrides for [`build_accept_discovery_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptDiscoveryPayloadOverrides {
    /// Optional replacement [`DiscoveryLocatorQueryForm`].
    pub query_form: Option<DiscoveryLocatorQueryForm>,
    /// Optional replacement [`DiscoveryAcceptanceMode`].
    pub mode: Option<DiscoveryAcceptanceMode>,
}

/// Builds a valid [`AcceptDiscoveryPayload`] defaulting to deployment-ciphertext query form and [`DiscoveryAcceptanceMode::PreRunFold`].
#[must_use]
pub fn build_accept_discovery_payload(
    overrides: AcceptDiscoveryPayloadOverrides,
) -> AcceptDiscoveryPayload {
    AcceptDiscoveryPayload {
        query_form: overrides
            .query_form
            .unwrap_or(DEFAULT_ACCEPTANCE_QUERY_FORM),
        mode: overrides
            .mode
            .unwrap_or(DiscoveryAcceptanceMode::PreRunFold),
    }
}

/// Optional field overrides for [`build_discovery_accepted_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryAcceptedFormsOverrides {
    /// Optional replacement [`DiscoveryInputSlot`].
    pub input_slot: Option<DiscoveryInputSlot>,
    /// Optional replacement admitted [`DiscoveryLocatorQueryForm`].
    pub admitted_query_form: Option<DiscoveryLocatorQueryForm>,
    /// Optional replacement inherited [`CommitmentSchemeId`].
    pub inherited_scheme_id: Option<CommitmentSchemeId>,
    /// Optional replacement `Option<DeploymentIdFormDescriptor>`.
    pub deployment_id_form: Option<Option<DeploymentIdFormDescriptor>>,
    /// Optional replacement `Option<ParameterSetDigestFormDescriptor>`.
    pub parameter_set_digest_form: Option<Option<ParameterSetDigestFormDescriptor>>,
    /// Optional replacement per-member [`DiscoveryMemberOutputForm`] map.
    pub member_output_forms: Option<BTreeMap<DiscoveryIdentifier, DiscoveryMemberOutputForm>>,
    /// Optional replacement per-member effective candidate limit map.
    pub effective_member_candidate_limits: Option<BTreeMap<DiscoveryIdentifier, usize>>,
    /// Optional replacement [`DiscoveryOutputSlot`].
    pub output_slot: Option<DiscoveryOutputSlot>,
    /// Optional replacement stage [`DiscoveryCandidatePeerSetForm`].
    pub stage_output_form: Option<DiscoveryCandidatePeerSetForm>,
    /// Optional replacement effective stage aggregated candidate ceiling.
    pub effective_aggregated_candidate_limit: Option<usize>,
}

/// Builds a valid [`DiscoveryAcceptedForms`] aligned with the default multi-source stage plan and deployment-ciphertext query form.
#[must_use]
pub fn build_discovery_accepted_forms(
    overrides: DiscoveryAcceptedFormsOverrides,
) -> DiscoveryAcceptedForms {
    let admitted_query_form = overrides
        .admitted_query_form
        .unwrap_or(DEFAULT_ACCEPTANCE_QUERY_FORM);
    let inherited_scheme_id = overrides
        .inherited_scheme_id
        .unwrap_or_else(|| admitted_query_form.scheme_id());
    let deployment_id_form = overrides
        .deployment_id_form
        .unwrap_or_else(|| admitted_query_form.deployment_id_form());
    let parameter_set_digest_form = overrides
        .parameter_set_digest_form
        .unwrap_or_else(|| admitted_query_form.parameter_set_digest_form());
    let default_members = [
        DiscoveryIdentifier::Dht,
        DiscoveryIdentifier::Tracker,
        DiscoveryIdentifier::SeederMap,
    ];
    let member_output_forms = overrides.member_output_forms.unwrap_or_else(|| {
        default_members
            .into_iter()
            .map(|member| {
                (
                    member,
                    DiscoveryMemberOutputForm::GlobalUnicast {
                        source: member,
                        scheme_id: inherited_scheme_id,
                        codec_kind: SwarmCodecKind::FieldFrame,
                    },
                )
            })
            .collect()
    });
    let effective_member_candidate_limits = overrides
        .effective_member_candidate_limits
        .unwrap_or_else(|| {
            default_members
                .into_iter()
                .map(|member| (member, MAX_CANDIDATES_PER_SOURCE_LIMIT))
                .collect()
        });
    DiscoveryAcceptedForms {
        input_slot: overrides
            .input_slot
            .unwrap_or(DiscoveryInputSlot::LocatorQuery),
        admitted_query_form,
        inherited_scheme_id,
        deployment_id_form,
        parameter_set_digest_form,
        member_output_forms,
        effective_member_candidate_limits,
        output_slot: overrides
            .output_slot
            .unwrap_or(DiscoveryOutputSlot::CandidatePeerSet),
        stage_output_form: overrides.stage_output_form.unwrap_or(
            DiscoveryCandidatePeerSetForm::GlobalUnicast {
                scheme_id: inherited_scheme_id,
                codec_kind: SwarmCodecKind::FieldFrame,
            },
        ),
        effective_aggregated_candidate_limit: overrides
            .effective_aggregated_candidate_limit
            .unwrap_or(MAX_AGGREGATED_CANDIDATE_PEERS),
    }
}

/// Production-typed function mock matching [`super::AcceptDiscoveryFn`] and returning built default [`DiscoveryAcceptedForms`].
pub fn mock_accept_discovery(
    _deps: &AcceptDiscoveryDeps,
    _params: AcceptDiscoveryParams,
    _payload: AcceptDiscoveryPayload,
) -> AcceptDiscoveryReturn {
    Ok(build_discovery_accepted_forms(
        DiscoveryAcceptedFormsOverrides::default(),
    ))
}
