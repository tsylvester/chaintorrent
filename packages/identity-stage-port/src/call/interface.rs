//! Production collaborator map, post-invoke output-mismatch error, and function-pointer signature alias for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    IdentityStageCallParams, IdentityStageIdentifier, IdentityStageOperationKind,
    IdentityStageOutputFormDescriptor, IdentityStagePayload,
};
use crate::port::{IIdentityStagePort, IdentityStageCallFuture};

/// Production collaborator map keying dynamically dispatchable [`IIdentityStagePort`] handles by closed [`IdentityStageIdentifier`], exposing zero declarations, concrete types, or production `Default`.
#[derive(Clone)]
pub struct IdentityStageCallDeps {
    /// Deterministically ordered map from closed [`IdentityStageIdentifier`] to constructed `Send + Sync` [`IIdentityStagePort`] handles.
    pub members: BTreeMap<IdentityStageIdentifier, Arc<dyn IIdentityStagePort>>,
}

/// Uniquely owned secret-free post-invoke boundary mismatch error wrapped as an opaque member source when a settled [`IIdentityStagePort::invoke`] output violates operation or principal-form parity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityStageCallOutputMismatchError {
    /// Output form descriptor disagreed with the planned [`IdentityStageOperationKind`].
    DescriptorOperation {
        /// Expected [`IdentityStageOperationKind`] from `plan_params`.
        expected_operation: IdentityStageOperationKind,
        /// Actual [`IdentityStageOutputFormDescriptor`] emitted by the member.
        actual_output_form: IdentityStageOutputFormDescriptor,
    },
    /// Output form bundle carried a different [`IdentityStageOperationKind`] than `plan_params`.
    BundleOperation {
        /// Expected [`IdentityStageOperationKind`] from `plan_params`.
        expected_operation: IdentityStageOperationKind,
        /// Actual [`IdentityStageOperationKind`] recorded on `output_form_bundle`.
        actual_bundle_operation: IdentityStageOperationKind,
    },
    /// Output form bundle carried a different [`PrincipalIdFormDescriptor`] than `plan_params.expected_principal_form()`.
    PrincipalForm {
        /// Expected [`PrincipalIdFormDescriptor`] projected from `chain_forms`.
        expected_principal_form: PrincipalIdFormDescriptor,
        /// Actual [`PrincipalIdFormDescriptor`] recorded on `output_form_bundle`.
        actual_principal_form: PrincipalIdFormDescriptor,
    },
}

/// Exact production function-pointer signature alias for `call_identity_stage`.
pub type IdentityStageCallFn = for<'a> fn(
    &'a IdentityStageCallDeps,
    IdentityStageCallParams,
    IdentityStagePayload,
) -> IdentityStageCallFuture<'a>;
