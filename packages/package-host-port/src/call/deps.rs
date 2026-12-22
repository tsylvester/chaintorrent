//! Registered-member wiring, `PackageHostCallDeps` validation and inspection, secret-free `Debug`/`Display`/`Error` formatting, and call parameter/payload conversions for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use crate::declaration::{PackageHostIdentifier, PackageHostMemberDeclaration};
use crate::port::{IPackageHostPort, PackageHostPortParams, PackageHostPortPayload};

use super::interface::{
    EmptyPackageHostCallDepsParams, PackageHostCallDeps, PackageHostCallDepsConstructorParams,
    PackageHostCallDepsError, PackageHostCallDepsErrorConstructorParams, PackageHostCallDepsReturn,
    PackageHostCallParams, PackageHostCallPayload, PackageHostRegisteredMember,
    PackageHostRegisteredMemberMap, SharedPackageHostPort, SinglePackageHostMemberDepsParams,
    ValidatedPackageHostRegisteredMemberParams,
};

impl Debug for ValidatedPackageHostRegisteredMemberParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedPackageHostRegisteredMemberParams")
            .field("identifier", &self.declaration.identifier().name())
            .field("declaration", &self.declaration)
            .finish_non_exhaustive()
    }
}

impl Debug for PackageHostRegisteredMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackageHostRegisteredMember")
            .field("identifier", &self.declaration.identifier().name())
            .field("declaration", &self.declaration)
            .finish_non_exhaustive()
    }
}

impl PackageHostRegisteredMember {
    /// Infallibly seals a validated `(declaration, port)` pair into a registered family member (`XA-01`, `PR-01`).
    #[must_use]
    pub fn from_validated(params: ValidatedPackageHostRegisteredMemberParams) -> Self {
        Self {
            declaration: params.declaration,
            port: params.port,
        }
    }

    /// Returns the closed [`PackageHostIdentifier`] declared by this member.
    #[must_use]
    pub fn identifier(&self) -> PackageHostIdentifier {
        self.declaration.identifier()
    }

    /// Borrows this member's static [`PackageHostMemberDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &PackageHostMemberDeclaration {
        &self.declaration
    }

    /// Borrows the dynamically dispatchable [`IPackageHostPort`] trait object.
    #[must_use]
    pub fn port(&self) -> &dyn IPackageHostPort {
        self.port.as_ref()
    }

    /// Borrows the shared [`SharedPackageHostPort`] `Arc` handle so callers can clone it before `.await`.
    #[must_use]
    pub const fn port_arc(&self) -> &SharedPackageHostPort {
        &self.port
    }
}

impl PackageHostCallDepsError {
    /// Infallibly constructs a key-alignment [`PackageHostCallDepsError`].
    #[must_use]
    pub const fn new(params: PackageHostCallDepsErrorConstructorParams) -> Self {
        Self {
            map_key: params.map_key,
            declared_identifier: params.declared_identifier,
        }
    }

    /// Returns the mismatched map key identifier.
    #[must_use]
    pub const fn map_key(self) -> PackageHostIdentifier {
        self.map_key
    }

    /// Returns the member's declared identifier.
    #[must_use]
    pub const fn declared_identifier(self) -> PackageHostIdentifier {
        self.declared_identifier
    }
}

impl Display for PackageHostCallDepsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "package_host_call_deps key mismatch: map key '{}' does not match declared identifier '{}'",
            self.map_key.name(),
            self.declared_identifier.name()
        )
    }
}

impl Error for PackageHostCallDepsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Debug for PackageHostCallDepsConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let member_names: Vec<&'static str> = self
            .members
            .keys()
            .copied()
            .map(PackageHostIdentifier::name)
            .collect();
        f.debug_struct("PackageHostCallDepsConstructorParams")
            .field("members", &member_names)
            .finish()
    }
}

impl Debug for PackageHostCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let member_names: Vec<&'static str> = self
            .members
            .keys()
            .copied()
            .map(PackageHostIdentifier::name)
            .collect();
        f.debug_struct("PackageHostCallDeps")
            .field("members", &member_names)
            .finish()
    }
}

impl PackageHostCallDeps {
    /// Infallibly constructs an empty [`PackageHostCallDeps`] table.
    #[must_use]
    pub const fn from_empty(params: EmptyPackageHostCallDepsParams) -> Self {
        let EmptyPackageHostCallDepsParams {} = params;
        Self {
            members: BTreeMap::new(),
        }
    }

    /// Infallibly constructs a [`PackageHostCallDeps`] table holding one member keyed under `member.identifier()`.
    #[must_use]
    pub fn from_single_member(params: SinglePackageHostMemberDepsParams) -> Self {
        Self::from_empty(EmptyPackageHostCallDepsParams {}).with_registered_member(params)
    }

    /// Consumes `self`, registers `params.member` under `params.member.identifier()`, and returns the updated table.
    #[must_use]
    pub fn with_registered_member(mut self, params: SinglePackageHostMemberDepsParams) -> Self {
        self.members
            .insert(params.member.identifier(), params.member);
        self
    }

    /// Validates that every `(map_key, member)` entry in `params.members` satisfies `map_key == member.identifier()` in ascending key order.
    pub fn try_new(params: PackageHostCallDepsConstructorParams) -> PackageHostCallDepsReturn {
        for (&map_key, member) in &params.members {
            let declared_identifier = member.identifier();
            if map_key != declared_identifier {
                return Err(PackageHostCallDepsError::new(
                    PackageHostCallDepsErrorConstructorParams {
                        map_key,
                        declared_identifier,
                    },
                ));
            }
        }
        Ok(Self {
            members: params.members,
        })
    }

    /// Borrows the underlying deterministic registered-member map.
    #[must_use]
    pub const fn members(&self) -> &PackageHostRegisteredMemberMap {
        &self.members
    }

    /// Looks up a registered member by its closed [`PackageHostIdentifier`].
    #[must_use]
    pub fn get_member(
        &self,
        identifier: PackageHostIdentifier,
    ) -> Option<&PackageHostRegisteredMember> {
        self.members.get(&identifier)
    }

    /// Projects all registered member identifiers in canonical ascending [`BTreeSet`] order.
    #[must_use]
    pub fn registered_identifiers(&self) -> BTreeSet<PackageHostIdentifier> {
        self.members.keys().copied().collect()
    }

    /// Returns the number of registered members.
    #[must_use]
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// Returns `true` when zero members are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
}

impl PackageHostCallParams {
    /// Projects these family call parameters into [`PackageHostPortParams`].
    #[must_use]
    pub const fn port_params(self) -> PackageHostPortParams {
        PackageHostPortParams {
            plan_params: self.plan_params,
        }
    }
}

impl PackageHostCallPayload {
    /// Consumes `self` and moves `(idempotency_key, input, single_use_inputs)` into [`PackageHostPortPayload`] without cloning or exposing single-use custody.
    #[must_use]
    pub fn into_port_payload(self) -> PackageHostPortPayload {
        PackageHostPortPayload {
            idempotency_key: self.idempotency_key,
            input: self.input,
            single_use_inputs: self.single_use_inputs,
        }
    }
}
