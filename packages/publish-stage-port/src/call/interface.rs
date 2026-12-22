//! Public family-call signature alias, member binding, dependency bundle, and call parameters for [`super`].

use std::collections::BTreeMap;
use std::fmt;

use crate::acceptance::AdmitPublishStageCompositionFn;
use crate::declaration::{
    PublishStageIdentifier, PublishStageInputForms, PublishStageMemberDeclaration,
    PublishStagePlanParams,
};
use crate::port::{BoxedPublishStagePort, PublishStageCallFuture, PublishStagePayload};

/// Function pointer type matching [`super::call_publish_stage`], returning [`PublishStageCallFuture`] directly with zero per-function return wrapper (`PC-01` to `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).
pub type CallPublishStageFn = for<'a> fn(
    &'a PublishStageCallDeps,
    PublishStageCallParams,
    PublishStagePayload,
) -> PublishStageCallFuture<'a>;

/// Constructed publish-stage member pairing a static [`PublishStageMemberDeclaration`] with its uniquely owned [`BoxedPublishStagePort`] (`Send + Sync`, zero `Clone`/`Copy`/`Default`, metadata-only `Debug`).
pub struct PublishStageMemberBinding {
    /// Static capability, finality, and inner-family declaration for this member.
    pub declaration: PublishStageMemberDeclaration,
    /// Uniquely owned dynamically dispatchable member port handle (zero `Arc` or `Rc`).
    pub port: BoxedPublishStagePort,
}

impl fmt::Debug for PublishStageMemberBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishStageMemberBinding")
            .field("member_id", &self.declaration.member_id())
            .field("port", &"<dyn IPublishStagePort>")
            .finish()
    }
}

/// Collaborator bundle for [`super::call_publish_stage`] holding constructed member bindings keyed by [`PublishStageIdentifier`] in deterministic `BTreeMap` order alongside the pure composition acceptance function (`Send + Sync`, zero `Clone`/`Copy`/`Default`, metadata-only `Debug`).
pub struct PublishStageCallDeps {
    /// Constructed publish-stage member bindings keyed by closed [`PublishStageIdentifier`].
    pub members: BTreeMap<PublishStageIdentifier, PublishStageMemberBinding>,
    /// Pure pre-dispatch receipt composition acceptance collaborator (`admit_publish_stage_composition` in production).
    pub admit_composition: AdmitPublishStageCompositionFn,
}

impl fmt::Debug for PublishStageCallDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let registered_members: Vec<PublishStageIdentifier> =
            self.members.keys().copied().collect();
        f.debug_struct("PublishStageCallDeps")
            .field("members", &registered_members)
            .field("admit_composition", &"<AdmitPublishStageCompositionFn>")
            .finish()
    }
}

/// Fold-admitted fixed-plan call parameters for [`super::call_publish_stage`] carrying the selected member identifier, stage plan parameters, and declared input-slot form descriptors (`PC-01` to `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublishStageCallParams {
    /// Fold-admitted publish-stage member identifier.
    pub identifier: PublishStageIdentifier,
    /// Fold-admitted stage plan parameters from [`crate::declaration`].
    pub plan_params: PublishStagePlanParams,
    /// Declared input-slot form descriptors verified via `admit_composition` and compared against `Fresh` slots ahead of member dispatch.
    pub input_forms: PublishStageInputForms,
}
