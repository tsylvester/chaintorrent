//! Four-slot family acceptance input objects, composition-refusal re-export, and direct two-arm return and function-pointer aliases for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use crate::declaration::{
    CasInputSlotForms, CasMemberDeclaration, CasOutputSlotForms, CasStagePlanParams,
};

pub use super::interface_refusal::CasCompositionRefusal;

/// Internal named two-arm validation return alias shared by private acceptance helper modules.
pub(super) type InternalAcceptanceCheckReturn = Result<(), CasCompositionRefusal>;

/// Internal named two-arm return alias for validated target-root admission.
pub(super) type InternalValidatedRootReturn =
    Result<crate::declaration::CasRootFormDescriptor, CasCompositionRefusal>;

/// Internal named two-arm return alias for validated stage effective tarball limit admission.
pub(super) type InternalTarballLimitReturn =
    Result<crate::declaration::CasTarballByteLimit, CasCompositionRefusal>;

/// Empty dependency struct supplying the mandatory `deps` slot for [`super::accept_cas_forms`] with zero unused collaborator handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasAcceptanceDeps {}

/// Trusted stage-configuration input for [`super::accept_cas_forms`] pairing the selected member declaration with stage plan parameters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasAcceptanceParams {
    /// Static cohesive member declaration published by the selected CAS adapter.
    pub declaration: CasMemberDeclaration,
    /// Stage plan parameters fixing operation kind, finality, saga wiring, quota, eviction, policy guarantees, and tarball ceiling.
    pub plan_params: CasStagePlanParams,
}

/// Trusted descriptor payload for [`super::accept_cas_forms`] pairing named input slot forms with an optional caller execution idempotency scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasAcceptancePayload {
    /// Named CAS input slot form bundle evaluated ahead of construction, effect execution, or receipt decoding.
    pub input_forms: CasInputSlotForms,
    /// Optional caller `StageIdempotencyKey` execution scope (`None` for descriptor-only fold checks, `Some` for stage-fold and runtime receipt checks).
    pub requested_execution_scope: Option<IdempotencyScopeKind>,
}

/// Direct two-arm family acceptance outcome returning [`CasOutputSlotForms`] or [`CasCompositionRefusal`] with zero per-function return wrapper.
pub type CasAcceptanceReturn = Result<CasOutputSlotForms, CasCompositionRefusal>;

/// Standalone four-slot family acceptance function type implemented by [`super::accept_cas_forms`].
pub type CasAcceptanceFn =
    fn(&CasAcceptanceDeps, CasAcceptanceParams, CasAcceptancePayload) -> CasAcceptanceReturn;
