//! Production family call collaborator dependencies and direct two-arm return, future, and function-pointer aliases for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::declaration::{IdentityCallParams, IdentityCallPayload, IdentityIdentifier};
use crate::port::{IIdentityPort, IdentityPortCallFuture, IdentityPortCallReturn};

/// Collaborator-dependency container holding dynamically dispatchable [`IIdentityPort`] handles keyed by closed [`IdentityIdentifier`].
///
/// Carries strictly the registered member map that [`super::call_identity`] dispatches into — zero
/// declarations, zero logger or metrics adapters, zero concrete types, and zero unused collaborators.
#[derive(Clone)]
pub struct IdentityCallDeps {
    /// Deterministic sorted map from closed [`IdentityIdentifier`] to dynamically dispatchable [`IIdentityPort`] handles.
    pub members: BTreeMap<IdentityIdentifier, Arc<dyn IIdentityPort>>,
}

/// Direct two-arm return type for [`super::call_identity`] with zero per-function return wrapper.
pub type IdentityCallReturn = IdentityPortCallReturn;

/// Heap-allocated `Send` future returned by [`super::call_identity`] borrowing [`IdentityCallDeps`] for `'a`.
pub type IdentityCallFuture<'a> = IdentityPortCallFuture<'a>;

/// Standalone family-call function pointer implemented by [`super::call_identity`].
pub type IdentityCallFn = for<'a> fn(
    &'a IdentityCallDeps,
    IdentityCallParams,
    IdentityCallPayload,
) -> IdentityCallFuture<'a>;
