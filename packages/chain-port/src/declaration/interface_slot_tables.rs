//! Thirteen-operation [`ChainInputForms`] and [`ChainOutputForms`] sum bundles and static slot/inheritance declaration types for [`super`].

use super::interface::{ChainCrossSlotRelation, ChainInputSlot, ChainOperation, ChainOutputSlot};
use super::interface_forms_and_tables::{
    CurrentSettlementReferenceInputForms, CurrentSettlementReferenceOutputForms,
    EstimateFeeAndResourcesInputForms, EstimateFeeAndResourcesOutputForms,
    EvaluateAuthorizationBatchInputForms, EvaluateAuthorizationBatchOutputForms,
    EvaluateAuthorizationInputForms, EvaluateAuthorizationOutputForms,
    InspectReferenceTierInputForms, InspectReferenceTierOutputForms,
    ReadAccountAndEnvelopeKeysInputForms, ReadAccountAndEnvelopeKeysOutputForms,
    ReadAssetSupplyAndParameterSetsInputForms, ReadAssetSupplyAndParameterSetsOutputForms,
    ReadDeploymentAndLocatorsInputForms, ReadDeploymentAndLocatorsOutputForms,
    ReadEntitlementTransitionsAndLocksInputForms, ReadEntitlementTransitionsAndLocksOutputForms,
    ReadGrantRequestsBatchInputForms, ReadGrantRequestsBatchOutputForms,
    ReadServiceDeclarationInputForms, ReadServiceDeclarationOutputForms,
    RecoverArchiveEnvelopeInputForms, RecoverArchiveEnvelopeOutputForms,
    VerifyStateAndEventProofsInputForms, VerifyStateAndEventProofsOutputForms,
};

/// Closed thirteen-operation input form-bundle sum matching [`ChainOperation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainInputForms {
    /// Input forms for [`ChainOperation::ReadServiceDeclaration`].
    ReadServiceDeclaration(ReadServiceDeclarationInputForms),
    /// Input forms for [`ChainOperation::CurrentSettlementReference`].
    CurrentSettlementReference(CurrentSettlementReferenceInputForms),
    /// Input forms for [`ChainOperation::InspectReferenceTier`].
    InspectReferenceTier(InspectReferenceTierInputForms),
    /// Input forms for [`ChainOperation::EvaluateAuthorization`].
    EvaluateAuthorization(EvaluateAuthorizationInputForms),
    /// Input forms for [`ChainOperation::EvaluateAuthorizationBatch`].
    EvaluateAuthorizationBatch(EvaluateAuthorizationBatchInputForms),
    /// Input forms for [`ChainOperation::ReadDeploymentAndLocators`].
    ReadDeploymentAndLocators(ReadDeploymentAndLocatorsInputForms),
    /// Input forms for [`ChainOperation::ReadAssetSupplyAndParameterSets`].
    ReadAssetSupplyAndParameterSets(ReadAssetSupplyAndParameterSetsInputForms),
    /// Input forms for [`ChainOperation::ReadEntitlementTransitionsAndLocks`].
    ReadEntitlementTransitionsAndLocks(ReadEntitlementTransitionsAndLocksInputForms),
    /// Input forms for [`ChainOperation::ReadGrantRequestsBatch`].
    ReadGrantRequestsBatch(ReadGrantRequestsBatchInputForms),
    /// Input forms for [`ChainOperation::ReadAccountAndEnvelopeKeys`].
    ReadAccountAndEnvelopeKeys(ReadAccountAndEnvelopeKeysInputForms),
    /// Input forms for [`ChainOperation::VerifyStateAndEventProofs`].
    VerifyStateAndEventProofs(VerifyStateAndEventProofsInputForms),
    /// Input forms for [`ChainOperation::RecoverArchiveEnvelope`].
    RecoverArchiveEnvelope(RecoverArchiveEnvelopeInputForms),
    /// Input forms for [`ChainOperation::EstimateFeeAndResources`].
    EstimateFeeAndResources(EstimateFeeAndResourcesInputForms),
}

/// Closed thirteen-operation output form-bundle sum matching [`ChainOperation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainOutputForms {
    /// Output forms for [`ChainOperation::ReadServiceDeclaration`].
    ReadServiceDeclaration(ReadServiceDeclarationOutputForms),
    /// Output forms for [`ChainOperation::CurrentSettlementReference`].
    CurrentSettlementReference(CurrentSettlementReferenceOutputForms),
    /// Output forms for [`ChainOperation::InspectReferenceTier`].
    InspectReferenceTier(InspectReferenceTierOutputForms),
    /// Output forms for [`ChainOperation::EvaluateAuthorization`].
    EvaluateAuthorization(EvaluateAuthorizationOutputForms),
    /// Output forms for [`ChainOperation::EvaluateAuthorizationBatch`].
    EvaluateAuthorizationBatch(EvaluateAuthorizationBatchOutputForms),
    /// Output forms for [`ChainOperation::ReadDeploymentAndLocators`].
    ReadDeploymentAndLocators(ReadDeploymentAndLocatorsOutputForms),
    /// Output forms for [`ChainOperation::ReadAssetSupplyAndParameterSets`].
    ReadAssetSupplyAndParameterSets(ReadAssetSupplyAndParameterSetsOutputForms),
    /// Output forms for [`ChainOperation::ReadEntitlementTransitionsAndLocks`].
    ReadEntitlementTransitionsAndLocks(ReadEntitlementTransitionsAndLocksOutputForms),
    /// Output forms for [`ChainOperation::ReadGrantRequestsBatch`].
    ReadGrantRequestsBatch(ReadGrantRequestsBatchOutputForms),
    /// Output forms for [`ChainOperation::ReadAccountAndEnvelopeKeys`].
    ReadAccountAndEnvelopeKeys(ReadAccountAndEnvelopeKeysOutputForms),
    /// Output forms for [`ChainOperation::VerifyStateAndEventProofs`].
    VerifyStateAndEventProofs(VerifyStateAndEventProofsOutputForms),
    /// Output forms for [`ChainOperation::RecoverArchiveEnvelope`].
    RecoverArchiveEnvelope(RecoverArchiveEnvelopeOutputForms),
    /// Output forms for [`ChainOperation::EstimateFeeAndResources`].
    EstimateFeeAndResources(EstimateFeeAndResourcesOutputForms),
}

/// Declares which ascending [`ChainInputSlot`] entries an emitted [`ChainOutputSlot`] inherits form properties from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainOutputSlotInheritance {
    /// Emitted output slot whose form properties depend on `inherited_from_inputs`.
    pub output_slot: ChainOutputSlot,
    /// Strictly ascending `Ord`-ordered input slots from which `output_slot` inherits form properties.
    pub inherited_from_inputs: &'static [ChainInputSlot],
}

/// Static slot, single-use borrow/consumption, cross-slot relation, and output-inheritance declaration for one [`ChainOperation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainOperationSlotDeclaration {
    /// Operation described by this entry.
    pub operation: ChainOperation,
    /// Strictly ascending `Ord`-ordered input slots consumed by `operation`.
    pub input_slots: &'static [ChainInputSlot],
    /// Input slots consuming `SingleUseWrapper` custody (always `&[]` across read-only `chain-port`).
    pub single_use_consumed_input_slots: &'static [ChainInputSlot],
    /// Input slots inspecting a borrowed `&SingleUseWrapper` without consumption (`&[ResourceEstimationTarget]` solely on `EstimateFeeAndResources`).
    pub borrowed_single_use_inspection_slots: &'static [ChainInputSlot],
    /// Strictly ascending `Ord`-ordered output slots emitted by `operation`.
    pub output_slots: &'static [ChainOutputSlot],
    /// Strictly ascending `Ord`-ordered cross-slot relations enforced on `operation`.
    pub cross_slot_relations: &'static [ChainCrossSlotRelation],
    /// Strictly ascending `Ord`-ordered output-slot provenance entries for `operation`.
    pub output_inheritances: &'static [ChainOutputSlotInheritance],
}
