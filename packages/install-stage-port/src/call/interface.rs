//! Public production family-call dependencies, parameters, and entrypoint signature alias for [`super`], plus `test-support` contract type re-exports.

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};

use crate::acceptance::{AdmitInstallStageCompositionFn, InstallStageAcceptancePlanParams};
use crate::declaration::{InstallStageIdentifier, InstallStageMemberDeclaration};
use crate::port::{IInstallStagePort, InstallStageCallFuture, InstallStagePortPayload};

#[cfg(any(test, feature = "test-support"))]
pub use super::interface_contract::{
    InstallStageConsumerAcceptedCase, InstallStageConsumerContractParams,
    InstallStageConsumerContractPayload, InstallStageConsumerRefusalCase,
    InstallStageContractFuture, InstallStageContractReport, InstallStageContractReturn,
    InstallStageContractViolation, InstallStageProducerContractCase,
    InstallStageProducerContractParams, InstallStageProducerContractPayload,
    RunInstallStageConsumerContractFn, RunInstallStageProducerContractFn,
};

/// Borrowed registration pairing one static [`InstallStageMemberDeclaration`] with its dynamically dispatchable [`IInstallStagePort`] handle (`SI-01`..`SI-20`, `IC-01`..`IC-08`).
#[derive(Clone, Copy)]
pub struct InstallStageRegisteredMember<'a> {
    /// Static member declaration admitted during composition folding.
    pub declaration: &'a InstallStageMemberDeclaration,
    /// Dynamically dispatchable install-stage port handle with zero concrete or adapter types exposed.
    pub port: &'a dyn IInstallStagePort,
}

/// Collaborators invoked by [`super::call_install_stage`]: registered install-stage members in canonical [`BTreeMap`] order plus the receipt acceptance function (`SI-01`..`SI-20`, `IC-01`..`IC-08`).
#[derive(Clone)]
pub struct InstallStageCallDeps<'a> {
    /// Constructed install-stage port members keyed by closed [`InstallStageIdentifier`].
    pub members: BTreeMap<InstallStageIdentifier, InstallStageRegisteredMember<'a>>,
    /// Family receipt acceptance function executed on `Fresh` invocations ahead of port dispatch.
    pub admit_composition: AdmitInstallStageCompositionFn,
}

/// Admitted family-call parameters selecting the target [`InstallStageIdentifier`] alongside its [`InstallStageAcceptancePlanParams`] (`SI-01`..`SI-20`, `IC-01`..`IC-08`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstallStageCallParams {
    /// Selected closed `install-stage-port` member identifier.
    pub identifier: InstallStageIdentifier,
    /// Admitted stage plan parameters, wired inner family set, and DAG finality-ordering context.
    pub acceptance_plan_params: InstallStageAcceptancePlanParams,
}

/// Named function-pointer signature alias for [`super::call_install_stage`] and its `test-support` mock.
pub type CallInstallStageFn = for<'a> fn(
    &'a InstallStageCallDeps<'a>,
    InstallStageCallParams,
    InstallStagePortPayload,
) -> InstallStageCallFuture<'a>;

impl Debug for InstallStageRegisteredMember<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallStageRegisteredMember")
            .field("declaration", self.declaration)
            .field("port", &"<dyn IInstallStagePort>")
            .finish()
    }
}

impl Debug for InstallStageCallDeps<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallStageCallDeps")
            .field("members", &self.members)
            .field("admit_composition", &"<fn AdmitInstallStageCompositionFn>")
            .finish()
    }
}
