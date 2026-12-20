//! Method implementations, metadata-only `Debug`, canonical `Display`, and `Error` traits for [`super`] production call types.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::declaration::{
    PlatformPathsIdentifier, PlatformPathsInputForms, PlatformPathsMemberDeclaration,
};
use crate::port::{
    IPlatformPathsPort, PlatformPathsDiscoveryInput, PlatformPathsPortParams,
    PlatformPathsPortPayload,
};

use super::interface::{
    EmptyPlatformPathsCallDepsParams, PlatformPathsCallDeps,
    PlatformPathsCallDepsConstructorParams, PlatformPathsCallDepsError,
    PlatformPathsCallDepsReturn, PlatformPathsCallParams, PlatformPathsCallPayload,
    PlatformPathsRegisteredMember, PlatformPathsRegisteredMemberMap,
    SinglePlatformPathsMemberDepsParams, ValidatedPlatformPathsRegisteredMemberParams,
};

impl fmt::Debug for ValidatedPlatformPathsRegisteredMemberParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedPlatformPathsRegisteredMemberParams")
            .field("member", &self.declaration.member())
            .field("declaration", &self.declaration)
            .finish_non_exhaustive()
    }
}

impl PlatformPathsRegisteredMember {
    /// Infallibly constructs a registered member from pre-validated owned declaration and dynamically dispatchable port handle.
    #[must_use]
    pub fn from_validated(params: ValidatedPlatformPathsRegisteredMemberParams) -> Self {
        Self {
            declaration: params.declaration,
            port: params.port,
        }
    }

    /// Returns the closed [`PlatformPathsIdentifier`] declared by this registered member.
    #[must_use]
    pub const fn member(&self) -> PlatformPathsIdentifier {
        self.declaration.member()
    }

    /// Borrows the validated [`PlatformPathsMemberDeclaration`] of this registered member.
    #[must_use]
    pub const fn declaration(&self) -> &PlatformPathsMemberDeclaration {
        &self.declaration
    }

    /// Borrows the dynamically dispatchable [`IPlatformPathsPort`] trait object.
    #[must_use]
    pub fn port(&self) -> &dyn IPlatformPathsPort {
        self.port.as_ref()
    }

    /// Borrows the shared [`Arc`] wrapping the dynamically dispatchable [`IPlatformPathsPort`].
    #[must_use]
    pub const fn port_arc(&self) -> &Arc<dyn IPlatformPathsPort> {
        &self.port
    }
}

impl fmt::Debug for PlatformPathsRegisteredMember {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlatformPathsRegisteredMember")
            .field("member", &self.declaration.member())
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl fmt::Debug for SinglePlatformPathsMemberDepsParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SinglePlatformPathsMemberDepsParams")
            .field("registered", &self.registered)
            .finish()
    }
}

impl fmt::Debug for PlatformPathsCallDepsConstructorParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlatformPathsCallDepsConstructorParams")
            .field("members", &self.members)
            .finish()
    }
}

impl PlatformPathsCallDeps {
    /// Infallibly constructs an empty [`PlatformPathsCallDeps`] with zero registered members.
    #[must_use]
    pub const fn from_empty(params: EmptyPlatformPathsCallDepsParams) -> Self {
        let EmptyPlatformPathsCallDepsParams {} = params;
        Self {
            members: BTreeMap::new(),
        }
    }

    /// Infallibly constructs a [`PlatformPathsCallDeps`] holding one registered member keyed under `params.registered.member()`.
    #[must_use]
    pub fn from_single_member(params: SinglePlatformPathsMemberDepsParams) -> Self {
        Self::from_empty(EmptyPlatformPathsCallDepsParams {}).with_registered_member(params)
    }

    /// Infallibly inserts or replaces `params.registered` keyed directly under `params.registered.member()`.
    #[must_use]
    pub fn with_registered_member(mut self, params: SinglePlatformPathsMemberDepsParams) -> Self {
        let key = params.registered.member();
        self.members.insert(key, params.registered);
        self
    }

    /// Validates that every `(map_key, registered)` entry in `params.members` satisfies `registered.member() == *map_key` in ascending `BTreeMap` key order.
    pub fn try_new(params: PlatformPathsCallDepsConstructorParams) -> PlatformPathsCallDepsReturn {
        for (&map_key, registered) in &params.members {
            let declared_member = registered.member();
            if declared_member != map_key {
                return Err(
                    PlatformPathsCallDepsError::MemberDeclarationIdentifierMismatch {
                        map_key,
                        declared_member,
                    },
                );
            }
        }
        Ok(Self {
            members: params.members,
        })
    }

    /// Borrows the ordered [`PlatformPathsRegisteredMemberMap`].
    #[must_use]
    pub const fn members(&self) -> &PlatformPathsRegisteredMemberMap {
        &self.members
    }

    /// Looks up the registered member for `identifier` without matching over [`PlatformPathsIdentifier`] variants.
    #[must_use]
    pub fn get_member(
        &self,
        identifier: PlatformPathsIdentifier,
    ) -> Option<&PlatformPathsRegisteredMember> {
        self.members.get(&identifier)
    }

    /// Collects all registered [`PlatformPathsIdentifier`] keys in strictly ascending `Ord` order.
    #[must_use]
    pub fn registered_identifiers(&self) -> BTreeSet<PlatformPathsIdentifier> {
        self.members.keys().copied().collect()
    }

    /// Returns the number of registered platform-paths members.
    #[must_use]
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// Returns `true` when zero platform-paths members are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
}

impl fmt::Debug for PlatformPathsCallDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlatformPathsCallDeps")
            .field("members", &self.members)
            .finish()
    }
}

impl fmt::Display for PlatformPathsCallDepsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::MemberDeclarationIdentifierMismatch {
                map_key,
                declared_member,
            } => write!(
                f,
                "platform-paths member map key {} does not match member declaration identifier {}",
                map_key.name(),
                declared_member.name(),
            ),
        }
    }
}

impl Error for PlatformPathsCallDepsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl PlatformPathsCallParams {
    /// Projects [`PlatformPathsPortParams`] carrying `self.plan_parameters`.
    #[must_use]
    pub const fn to_port_params(self) -> PlatformPathsPortParams {
        PlatformPathsPortParams {
            plan_parameters: self.plan_parameters,
        }
    }
}

impl PlatformPathsCallPayload {
    /// Returns the narrowed non-`SagaRun` [`ExecutionIdempotencyScopeKind`] carried by `self.execution_key`.
    #[must_use]
    pub const fn execution_scope_kind(&self) -> ExecutionIdempotencyScopeKind {
        self.execution_key.execution_scope_kind()
    }

    /// Borrows the inner [`PlatformPathsDiscoveryInput`] from `self.envelope`.
    #[must_use]
    pub const fn input(&self) -> &PlatformPathsDiscoveryInput {
        self.envelope.input()
    }

    /// Projects [`PlatformPathsInputForms`] from the inner [`PlatformPathsDiscoveryInput`].
    #[must_use]
    pub fn input_forms(&self) -> PlatformPathsInputForms {
        self.envelope.input().input_forms()
    }

    /// Moves `execution_key` and `envelope` into [`PlatformPathsPortPayload`] without cloning.
    #[must_use]
    pub fn into_port_payload(self) -> PlatformPathsPortPayload {
        PlatformPathsPortPayload {
            execution_key: self.execution_key,
            envelope: self.envelope,
        }
    }
}
