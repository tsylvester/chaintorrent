//! Thirteen-operation [`ChainInputForms`] and [`ChainOutputForms`] projections and canonical static [`CHAIN_OPERATION_DECLARATIONS`] table for [`super`].

use crate::ledger_views::ChainIdentifier;

use super::interface::{ChainCrossSlotRelation, ChainInputSlot, ChainOperation, ChainOutputSlot};
use super::interface_slot_tables::{
    ChainInputForms, ChainOperationSlotDeclaration, ChainOutputForms, ChainOutputSlotInheritance,
};

impl ChainInputForms {
    /// Projects the [`ChainOperation`] owning `self`.
    #[must_use]
    pub const fn operation(&self) -> ChainOperation {
        match self {
            Self::ReadServiceDeclaration(_) => ChainOperation::ReadServiceDeclaration,
            Self::CurrentSettlementReference(_) => ChainOperation::CurrentSettlementReference,
            Self::InspectReferenceTier(_) => ChainOperation::InspectReferenceTier,
            Self::EvaluateAuthorization(_) => ChainOperation::EvaluateAuthorization,
            Self::EvaluateAuthorizationBatch(_) => ChainOperation::EvaluateAuthorizationBatch,
            Self::ReadDeploymentAndLocators(_) => ChainOperation::ReadDeploymentAndLocators,
            Self::ReadAssetSupplyAndParameterSets(_) => {
                ChainOperation::ReadAssetSupplyAndParameterSets
            }
            Self::ReadEntitlementTransitionsAndLocks(_) => {
                ChainOperation::ReadEntitlementTransitionsAndLocks
            }
            Self::ReadGrantRequestsBatch(_) => ChainOperation::ReadGrantRequestsBatch,
            Self::ReadAccountAndEnvelopeKeys(_) => ChainOperation::ReadAccountAndEnvelopeKeys,
            Self::VerifyStateAndEventProofs(_) => ChainOperation::VerifyStateAndEventProofs,
            Self::RecoverArchiveEnvelope(_) => ChainOperation::RecoverArchiveEnvelope,
            Self::EstimateFeeAndResources(_) => ChainOperation::EstimateFeeAndResources,
        }
    }

    /// Projects the [`ChainIdentifier`] bound on `self`.
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        match self {
            Self::ReadServiceDeclaration(f) => f.chain_identifier,
            Self::CurrentSettlementReference(f) => f.chain_identifier,
            Self::InspectReferenceTier(f) => f.chain_identifier,
            Self::EvaluateAuthorization(f) => f.chain_identifier,
            Self::EvaluateAuthorizationBatch(f) => f.chain_identifier,
            Self::ReadDeploymentAndLocators(f) => f.chain_identifier,
            Self::ReadAssetSupplyAndParameterSets(f) => f.chain_identifier,
            Self::ReadEntitlementTransitionsAndLocks(f) => f.chain_identifier,
            Self::ReadGrantRequestsBatch(f) => f.chain_identifier,
            Self::ReadAccountAndEnvelopeKeys(f) => f.chain_identifier,
            Self::VerifyStateAndEventProofs(f) => f.chain_identifier,
            Self::RecoverArchiveEnvelope(f) => f.chain_identifier,
            Self::EstimateFeeAndResources(f) => f.chain_identifier,
        }
    }
}

impl ChainOutputForms {
    /// Projects the [`ChainOperation`] owning `self`.
    #[must_use]
    pub const fn operation(&self) -> ChainOperation {
        match self {
            Self::ReadServiceDeclaration(_) => ChainOperation::ReadServiceDeclaration,
            Self::CurrentSettlementReference(_) => ChainOperation::CurrentSettlementReference,
            Self::InspectReferenceTier(_) => ChainOperation::InspectReferenceTier,
            Self::EvaluateAuthorization(_) => ChainOperation::EvaluateAuthorization,
            Self::EvaluateAuthorizationBatch(_) => ChainOperation::EvaluateAuthorizationBatch,
            Self::ReadDeploymentAndLocators(_) => ChainOperation::ReadDeploymentAndLocators,
            Self::ReadAssetSupplyAndParameterSets(_) => {
                ChainOperation::ReadAssetSupplyAndParameterSets
            }
            Self::ReadEntitlementTransitionsAndLocks(_) => {
                ChainOperation::ReadEntitlementTransitionsAndLocks
            }
            Self::ReadGrantRequestsBatch(_) => ChainOperation::ReadGrantRequestsBatch,
            Self::ReadAccountAndEnvelopeKeys(_) => ChainOperation::ReadAccountAndEnvelopeKeys,
            Self::VerifyStateAndEventProofs(_) => ChainOperation::VerifyStateAndEventProofs,
            Self::RecoverArchiveEnvelope(_) => ChainOperation::RecoverArchiveEnvelope,
            Self::EstimateFeeAndResources(_) => ChainOperation::EstimateFeeAndResources,
        }
    }

    /// Projects the [`ChainIdentifier`] bound on `self`.
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        match self {
            Self::ReadServiceDeclaration(f) => f.chain_identifier,
            Self::CurrentSettlementReference(f) => f.chain_identifier,
            Self::InspectReferenceTier(f) => f.chain_identifier,
            Self::EvaluateAuthorization(f) => f.chain_identifier,
            Self::EvaluateAuthorizationBatch(f) => f.chain_identifier,
            Self::ReadDeploymentAndLocators(f) => f.chain_identifier,
            Self::ReadAssetSupplyAndParameterSets(f) => f.chain_identifier,
            Self::ReadEntitlementTransitionsAndLocks(f) => f.chain_identifier,
            Self::ReadGrantRequestsBatch(f) => f.chain_identifier,
            Self::ReadAccountAndEnvelopeKeys(f) => f.chain_identifier,
            Self::VerifyStateAndEventProofs(f) => f.chain_identifier,
            Self::RecoverArchiveEnvelope(f) => f.chain_identifier,
            Self::EstimateFeeAndResources(f) => f.chain_identifier,
        }
    }
}

const READ_SERVICE_DECLARATION_INHERITANCES: [ChainOutputSlotInheritance; 1] =
    [ChainOutputSlotInheritance {
        output_slot: ChainOutputSlot::ServiceDeclarationCapabilities,
        inherited_from_inputs: &[],
    }];

const CURRENT_SETTLEMENT_REFERENCE_INHERITANCES: [ChainOutputSlotInheritance; 1] =
    [ChainOutputSlotInheritance {
        output_slot: ChainOutputSlot::CurrentReference,
        inherited_from_inputs: &[ChainInputSlot::TargetSettlementTier],
    }];

const INSPECT_REFERENCE_TIER_INHERITANCES: [ChainOutputSlotInheritance; 1] =
    [ChainOutputSlotInheritance {
        output_slot: ChainOutputSlot::InspectedReferenceStatus,
        inherited_from_inputs: &[
            ChainInputSlot::TargetSettlementTier,
            ChainInputSlot::ReferenceCheckpoint,
        ],
    }];

const EVALUATE_AUTHORIZATION_INHERITANCES: [ChainOutputSlotInheritance; 1] =
    [ChainOutputSlotInheritance {
        output_slot: ChainOutputSlot::SingleAuthorizationEvaluation,
        inherited_from_inputs: &[
            ChainInputSlot::ReferenceCheckpoint,
            ChainInputSlot::SingleAttemptContext,
        ],
    }];

const EVALUATE_AUTHORIZATION_BATCH_INHERITANCES: [ChainOutputSlotInheritance; 1] =
    [ChainOutputSlotInheritance {
        output_slot: ChainOutputSlot::PaginatedAuthorizationBatch,
        inherited_from_inputs: &[
            ChainInputSlot::ReferenceCheckpoint,
            ChainInputSlot::AttemptContextBatch,
        ],
    }];

const READ_DEPLOYMENT_AND_LOCATORS_INHERITANCES: [ChainOutputSlotInheritance; 1] =
    [ChainOutputSlotInheritance {
        output_slot: ChainOutputSlot::DeploymentAndLocatorsRecord,
        inherited_from_inputs: &[
            ChainInputSlot::ReferenceCheckpoint,
            ChainInputSlot::DeploymentLookup,
        ],
    }];

const READ_ASSET_SUPPLY_INHERITANCES: [ChainOutputSlotInheritance; 1] =
    [ChainOutputSlotInheritance {
        output_slot: ChainOutputSlot::AssetSupplyAndParameterSetsRecord,
        inherited_from_inputs: &[
            ChainInputSlot::ReferenceCheckpoint,
            ChainInputSlot::AssetRootQuery,
            ChainInputSlot::AliasLookupQuery,
        ],
    }];

const READ_ENTITLEMENT_TRANSITIONS_INHERITANCES: [ChainOutputSlotInheritance; 1] =
    [ChainOutputSlotInheritance {
        output_slot: ChainOutputSlot::EntitlementTransitionsAndLocksRecord,
        inherited_from_inputs: &[
            ChainInputSlot::ReferenceCheckpoint,
            ChainInputSlot::EntitlementLookup,
        ],
    }];

const READ_GRANT_REQUESTS_BATCH_INHERITANCES: [ChainOutputSlotInheritance; 1] =
    [ChainOutputSlotInheritance {
        output_slot: ChainOutputSlot::PaginatedGrantRequests,
        inherited_from_inputs: &[
            ChainInputSlot::ReferenceCheckpoint,
            ChainInputSlot::GrantRequestFilter,
        ],
    }];

const READ_ACCOUNT_AND_ENVELOPE_KEYS_INHERITANCES: [ChainOutputSlotInheritance; 1] =
    [ChainOutputSlotInheritance {
        output_slot: ChainOutputSlot::AccountAndEnvelopeKeysRecord,
        inherited_from_inputs: &[
            ChainInputSlot::ReferenceCheckpoint,
            ChainInputSlot::AccountPrincipalQuery,
        ],
    }];

const VERIFY_STATE_AND_EVENT_PROOFS_INHERITANCES: [ChainOutputSlotInheritance; 1] =
    [ChainOutputSlotInheritance {
        output_slot: ChainOutputSlot::VerifiedStateAndEventProofs,
        inherited_from_inputs: &[
            ChainInputSlot::ReferenceCheckpoint,
            ChainInputSlot::StateAndEventProofQuery,
        ],
    }];

const RECOVER_ARCHIVE_ENVELOPE_INHERITANCES: [ChainOutputSlotInheritance; 1] =
    [ChainOutputSlotInheritance {
        output_slot: ChainOutputSlot::RecoveredEnvelopeRecord,
        inherited_from_inputs: &[
            ChainInputSlot::ReferenceCheckpoint,
            ChainInputSlot::ArchiveEnvelopeQuery,
        ],
    }];

const ESTIMATE_FEE_AND_RESOURCES_INHERITANCES: [ChainOutputSlotInheritance; 1] =
    [ChainOutputSlotInheritance {
        output_slot: ChainOutputSlot::ResourceAndSponsorshipEstimate,
        inherited_from_inputs: &[
            ChainInputSlot::ReferenceCheckpoint,
            ChainInputSlot::ResourceEstimationTarget,
        ],
    }];

/// Static thirteen-operation slot, single-use borrow/consumption, cross-slot relation, and output-inheritance declaration table for `chain-port`.
pub static CHAIN_OPERATION_DECLARATIONS: [ChainOperationSlotDeclaration; 13] = [
    ChainOperationSlotDeclaration {
        operation: ChainOperation::ReadServiceDeclaration,
        input_slots: &[],
        single_use_consumed_input_slots: &[],
        borrowed_single_use_inspection_slots: &[],
        output_slots: &[ChainOutputSlot::ServiceDeclarationCapabilities],
        cross_slot_relations: &[
            ChainCrossSlotRelation::HolderScopeContainsOperationAndTargets,
            ChainCrossSlotRelation::ChainFormsMatchesPrincipalAndEntitlementWidth,
            ChainCrossSlotRelation::BaseRestrictsToPublicOrProjectDogfoodPolicy,
            ChainCrossSlotRelation::ChainPqDisablesStandaloneClassicalAndRequiresProofs,
        ],
        output_inheritances: &READ_SERVICE_DECLARATION_INHERITANCES,
    },
    ChainOperationSlotDeclaration {
        operation: ChainOperation::CurrentSettlementReference,
        input_slots: &[ChainInputSlot::TargetSettlementTier],
        single_use_consumed_input_slots: &[],
        borrowed_single_use_inspection_slots: &[],
        output_slots: &[ChainOutputSlot::CurrentReference],
        cross_slot_relations: &[
            ChainCrossSlotRelation::HolderScopeContainsOperationAndTargets,
            ChainCrossSlotRelation::ChainFormsMatchesPrincipalAndEntitlementWidth,
        ],
        output_inheritances: &CURRENT_SETTLEMENT_REFERENCE_INHERITANCES,
    },
    ChainOperationSlotDeclaration {
        operation: ChainOperation::InspectReferenceTier,
        input_slots: &[
            ChainInputSlot::TargetSettlementTier,
            ChainInputSlot::ReferenceCheckpoint,
        ],
        single_use_consumed_input_slots: &[],
        borrowed_single_use_inspection_slots: &[],
        output_slots: &[ChainOutputSlot::InspectedReferenceStatus],
        cross_slot_relations: &[
            ChainCrossSlotRelation::HolderScopeContainsOperationAndTargets,
            ChainCrossSlotRelation::ChainFormsMatchesPrincipalAndEntitlementWidth,
            ChainCrossSlotRelation::PricedDeploymentRequiresSoftOrHigherTier,
            ChainCrossSlotRelation::ChainPqDisablesStandaloneClassicalAndRequiresProofs,
        ],
        output_inheritances: &INSPECT_REFERENCE_TIER_INHERITANCES,
    },
    ChainOperationSlotDeclaration {
        operation: ChainOperation::EvaluateAuthorization,
        input_slots: &[
            ChainInputSlot::ReferenceCheckpoint,
            ChainInputSlot::SingleAttemptContext,
        ],
        single_use_consumed_input_slots: &[],
        borrowed_single_use_inspection_slots: &[],
        output_slots: &[ChainOutputSlot::SingleAuthorizationEvaluation],
        cross_slot_relations: &[
            ChainCrossSlotRelation::HolderScopeContainsOperationAndTargets,
            ChainCrossSlotRelation::ChainFormsMatchesPrincipalAndEntitlementWidth,
            ChainCrossSlotRelation::PricedDeploymentRequiresSoftOrHigherTier,
            ChainCrossSlotRelation::AuthorizationPreservesCompleteAttemptContext,
            ChainCrossSlotRelation::EntitlementRemainsSingleAssetBound,
        ],
        output_inheritances: &EVALUATE_AUTHORIZATION_INHERITANCES,
    },
    ChainOperationSlotDeclaration {
        operation: ChainOperation::EvaluateAuthorizationBatch,
        input_slots: &[
            ChainInputSlot::ReferenceCheckpoint,
            ChainInputSlot::AttemptContextBatch,
        ],
        single_use_consumed_input_slots: &[],
        borrowed_single_use_inspection_slots: &[],
        output_slots: &[ChainOutputSlot::PaginatedAuthorizationBatch],
        cross_slot_relations: &[
            ChainCrossSlotRelation::HolderScopeContainsOperationAndTargets,
            ChainCrossSlotRelation::ChainFormsMatchesPrincipalAndEntitlementWidth,
            ChainCrossSlotRelation::PricedDeploymentRequiresSoftOrHigherTier,
            ChainCrossSlotRelation::AuthorizationPreservesCompleteAttemptContext,
            ChainCrossSlotRelation::EntitlementRemainsSingleAssetBound,
        ],
        output_inheritances: &EVALUATE_AUTHORIZATION_BATCH_INHERITANCES,
    },
    ChainOperationSlotDeclaration {
        operation: ChainOperation::ReadDeploymentAndLocators,
        input_slots: &[
            ChainInputSlot::ReferenceCheckpoint,
            ChainInputSlot::DeploymentLookup,
        ],
        single_use_consumed_input_slots: &[],
        borrowed_single_use_inspection_slots: &[],
        output_slots: &[ChainOutputSlot::DeploymentAndLocatorsRecord],
        cross_slot_relations: &[
            ChainCrossSlotRelation::HolderScopeContainsOperationAndTargets,
            ChainCrossSlotRelation::ChainFormsMatchesPrincipalAndEntitlementWidth,
            ChainCrossSlotRelation::PricedDeploymentRequiresSoftOrHigherTier,
            ChainCrossSlotRelation::BaseRestrictsToPublicOrProjectDogfoodPolicy,
            ChainCrossSlotRelation::DeploymentCoversEveryLiveParameterSetSidecar,
        ],
        output_inheritances: &READ_DEPLOYMENT_AND_LOCATORS_INHERITANCES,
    },
    ChainOperationSlotDeclaration {
        operation: ChainOperation::ReadAssetSupplyAndParameterSets,
        input_slots: &[
            ChainInputSlot::ReferenceCheckpoint,
            ChainInputSlot::AssetRootQuery,
            ChainInputSlot::AliasLookupQuery,
        ],
        single_use_consumed_input_slots: &[],
        borrowed_single_use_inspection_slots: &[],
        output_slots: &[ChainOutputSlot::AssetSupplyAndParameterSetsRecord],
        cross_slot_relations: &[
            ChainCrossSlotRelation::HolderScopeContainsOperationAndTargets,
            ChainCrossSlotRelation::ChainFormsMatchesPrincipalAndEntitlementWidth,
            ChainCrossSlotRelation::BaseRestrictsToPublicOrProjectDogfoodPolicy,
            ChainCrossSlotRelation::ChainPqDisablesStandaloneClassicalAndRequiresProofs,
        ],
        output_inheritances: &READ_ASSET_SUPPLY_INHERITANCES,
    },
    ChainOperationSlotDeclaration {
        operation: ChainOperation::ReadEntitlementTransitionsAndLocks,
        input_slots: &[
            ChainInputSlot::ReferenceCheckpoint,
            ChainInputSlot::EntitlementLookup,
        ],
        single_use_consumed_input_slots: &[],
        borrowed_single_use_inspection_slots: &[],
        output_slots: &[ChainOutputSlot::EntitlementTransitionsAndLocksRecord],
        cross_slot_relations: &[
            ChainCrossSlotRelation::HolderScopeContainsOperationAndTargets,
            ChainCrossSlotRelation::ChainFormsMatchesPrincipalAndEntitlementWidth,
            ChainCrossSlotRelation::ChainPqDisablesStandaloneClassicalAndRequiresProofs,
            ChainCrossSlotRelation::EntitlementRemainsSingleAssetBound,
        ],
        output_inheritances: &READ_ENTITLEMENT_TRANSITIONS_INHERITANCES,
    },
    ChainOperationSlotDeclaration {
        operation: ChainOperation::ReadGrantRequestsBatch,
        input_slots: &[
            ChainInputSlot::ReferenceCheckpoint,
            ChainInputSlot::GrantRequestFilter,
        ],
        single_use_consumed_input_slots: &[],
        borrowed_single_use_inspection_slots: &[],
        output_slots: &[ChainOutputSlot::PaginatedGrantRequests],
        cross_slot_relations: &[
            ChainCrossSlotRelation::HolderScopeContainsOperationAndTargets,
            ChainCrossSlotRelation::ChainFormsMatchesPrincipalAndEntitlementWidth,
        ],
        output_inheritances: &READ_GRANT_REQUESTS_BATCH_INHERITANCES,
    },
    ChainOperationSlotDeclaration {
        operation: ChainOperation::ReadAccountAndEnvelopeKeys,
        input_slots: &[
            ChainInputSlot::ReferenceCheckpoint,
            ChainInputSlot::AccountPrincipalQuery,
        ],
        single_use_consumed_input_slots: &[],
        borrowed_single_use_inspection_slots: &[],
        output_slots: &[ChainOutputSlot::AccountAndEnvelopeKeysRecord],
        cross_slot_relations: &[
            ChainCrossSlotRelation::HolderScopeContainsOperationAndTargets,
            ChainCrossSlotRelation::ChainFormsMatchesPrincipalAndEntitlementWidth,
            ChainCrossSlotRelation::ChainPqDisablesStandaloneClassicalAndRequiresProofs,
        ],
        output_inheritances: &READ_ACCOUNT_AND_ENVELOPE_KEYS_INHERITANCES,
    },
    ChainOperationSlotDeclaration {
        operation: ChainOperation::VerifyStateAndEventProofs,
        input_slots: &[
            ChainInputSlot::ReferenceCheckpoint,
            ChainInputSlot::StateAndEventProofQuery,
        ],
        single_use_consumed_input_slots: &[],
        borrowed_single_use_inspection_slots: &[],
        output_slots: &[ChainOutputSlot::VerifiedStateAndEventProofs],
        cross_slot_relations: &[
            ChainCrossSlotRelation::HolderScopeContainsOperationAndTargets,
            ChainCrossSlotRelation::ChainFormsMatchesPrincipalAndEntitlementWidth,
            ChainCrossSlotRelation::ChainPqDisablesStandaloneClassicalAndRequiresProofs,
        ],
        output_inheritances: &VERIFY_STATE_AND_EVENT_PROOFS_INHERITANCES,
    },
    ChainOperationSlotDeclaration {
        operation: ChainOperation::RecoverArchiveEnvelope,
        input_slots: &[
            ChainInputSlot::ReferenceCheckpoint,
            ChainInputSlot::ArchiveEnvelopeQuery,
        ],
        single_use_consumed_input_slots: &[],
        borrowed_single_use_inspection_slots: &[],
        output_slots: &[ChainOutputSlot::RecoveredEnvelopeRecord],
        cross_slot_relations: &[
            ChainCrossSlotRelation::HolderScopeContainsOperationAndTargets,
            ChainCrossSlotRelation::ChainFormsMatchesPrincipalAndEntitlementWidth,
            ChainCrossSlotRelation::ChainPqDisablesStandaloneClassicalAndRequiresProofs,
            ChainCrossSlotRelation::RecoveredEnvelopeRestrictsToRecipientDeliveryRole,
        ],
        output_inheritances: &RECOVER_ARCHIVE_ENVELOPE_INHERITANCES,
    },
    ChainOperationSlotDeclaration {
        operation: ChainOperation::EstimateFeeAndResources,
        input_slots: &[
            ChainInputSlot::ReferenceCheckpoint,
            ChainInputSlot::ResourceEstimationTarget,
        ],
        single_use_consumed_input_slots: &[],
        borrowed_single_use_inspection_slots: &[ChainInputSlot::ResourceEstimationTarget],
        output_slots: &[ChainOutputSlot::ResourceAndSponsorshipEstimate],
        cross_slot_relations: &[
            ChainCrossSlotRelation::HolderScopeContainsOperationAndTargets,
            ChainCrossSlotRelation::ChainFormsMatchesPrincipalAndEntitlementWidth,
        ],
        output_inheritances: &ESTIMATE_FEE_AND_RESOURCES_INHERITANCES,
    },
];
