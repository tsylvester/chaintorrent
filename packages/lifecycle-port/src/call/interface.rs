//! Production registration, call-dependency, call-parameter, and family-call function-pointer types for [`super`].

use std::collections::BTreeMap;

use crate::declaration::{
    LifecycleIdentifier, LifecycleMemberDeclaration, LifecycleStagePlanParams,
};
use crate::port::{ILifecyclePort, LifecycleCallFuture, LifecyclePayload};

/// Move-only registered OS lifecycle member pairing static capability declarations with a uniquely owned [`ILifecyclePort`] handle.
pub struct LifecycleRegisteredMember {
    /// Static capability, scope, and finality declaration published by the registered member.
    pub declaration: LifecycleMemberDeclaration,
    /// Uniquely owned dynamically dispatchable OS lifecycle port handle.
    pub port: Box<dyn ILifecyclePort>,
}

/// Move-only deterministic member-table dependency struct indexing registered OS lifecycle members by [`LifecycleIdentifier`].
#[derive(Debug)]
pub struct LifecycleCallDeps {
    /// Deterministically ordered map of registered OS lifecycle member entries scoped to this holder.
    pub members: BTreeMap<LifecycleIdentifier, LifecycleRegisteredMember>,
}

/// Selected OS lifecycle member identifier and fold-admitted stage plan parameters passed to [`super::call_lifecycle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleCallParams {
    /// Closed identifier selecting which registered OS lifecycle adapter member handles this call.
    pub identifier: LifecycleIdentifier,
    /// Fold-admitted stage plan parameters fixing operation, scopes, protocol descriptors, authorization, and finality.
    pub plan_params: LifecycleStagePlanParams,
}

/// Function-pointer type matching [`super::call_lifecycle`].
pub type LifecycleCallFn = for<'a> fn(
    &'a LifecycleCallDeps,
    LifecycleCallParams,
    LifecyclePayload,
) -> LifecycleCallFuture<'a>;
