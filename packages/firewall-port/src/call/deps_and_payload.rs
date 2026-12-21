//! Member registration, non-empty dependency-map construction and lookup, move-only payload projections and recovery, and construction-error formatting for [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use crate::declaration::{
    FirewallIdentifier, FirewallInputForms, FirewallMemberDeclaration, FirewallPresenceNonce,
};
use crate::port::{
    FirewallInput, FirewallInvocationEnvelopeKind, FirewallPortPayload, IFirewallPort,
};

use super::interface::{
    FirewallCallConstructionError, FirewallCallDeps, FirewallCallDepsConstructorParams,
    FirewallCallDepsReturn, FirewallCallPayload, FirewallPortHandle, FirewallRegisteredMember,
    FirewallRegisteredMemberMap, FirewallRegisteredMemberParams,
};

impl Debug for FirewallRegisteredMemberParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallRegisteredMemberParams")
            .field("identifier", &self.declaration.identifier().name())
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl FirewallRegisteredMember {
    /// Infallibly seals a validated [`FirewallMemberDeclaration`] alongside its constructed [`FirewallPortHandle`].
    #[must_use]
    pub fn new(params: FirewallRegisteredMemberParams) -> Self {
        Self {
            declaration: params.declaration,
            port: params.port,
        }
    }

    /// Borrows the sealed [`FirewallMemberDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &FirewallMemberDeclaration {
        &self.declaration
    }

    /// Projects the declared [`FirewallIdentifier`] from the sealed declaration.
    #[must_use]
    pub const fn identifier(&self) -> FirewallIdentifier {
        self.declaration.identifier()
    }

    /// Borrows the shared dynamically dispatchable [`FirewallPortHandle`].
    #[must_use]
    pub const fn port(&self) -> &FirewallPortHandle {
        &self.port
    }

    /// Borrows the underlying dynamically dispatchable [`IFirewallPort`] trait object.
    #[must_use]
    pub fn port_ref(&self) -> &dyn IFirewallPort {
        &*self.port
    }
}

impl Debug for FirewallRegisteredMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallRegisteredMember")
            .field("identifier", &self.identifier().name())
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl Debug for FirewallCallDepsConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallCallDepsConstructorParams")
            .field("member_count", &self.members.len())
            .field("members", &self.members)
            .finish()
    }
}

impl FirewallCallDeps {
    /// Validates non-emptiness and exact map-key to declared-identifier parity in ascending [`FirewallIdentifier`] order.
    pub fn try_new(params: FirewallCallDepsConstructorParams) -> FirewallCallDepsReturn {
        if params.members.is_empty() {
            return Err(FirewallCallConstructionError::EmptyRegisteredMembers);
        }
        for (&map_key, member) in &params.members {
            let declared_identifier = member.identifier();
            if map_key != declared_identifier {
                return Err(FirewallCallConstructionError::MemberKeyIdentifierMismatch {
                    map_key,
                    declared_identifier,
                });
            }
        }
        Ok(Self {
            members: params.members,
        })
    }

    /// Borrows the deterministic ordered map of registered host firewall adapter members.
    #[must_use]
    pub const fn members(&self) -> &FirewallRegisteredMemberMap {
        &self.members
    }

    /// Looks up the registered member for `identifier`, if present.
    #[must_use]
    pub fn member(&self, identifier: FirewallIdentifier) -> Option<&FirewallRegisteredMember> {
        self.members.get(&identifier)
    }

    /// Reports whether `identifier` is registered in `self`.
    #[must_use]
    pub fn contains_identifier(&self, identifier: FirewallIdentifier) -> bool {
        self.members.contains_key(&identifier)
    }

    /// Collects all registered [`FirewallIdentifier`] keys in deterministic ascending order.
    #[must_use]
    pub fn registered_identifiers(&self) -> BTreeSet<FirewallIdentifier> {
        self.members.keys().copied().collect()
    }

    /// Returns the strictly positive count of registered host firewall adapter members.
    #[must_use]
    pub fn member_count(&self) -> usize {
        self.members.len()
    }
}

impl Debug for FirewallCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallCallDeps")
            .field("member_count", &self.members.len())
            .field("members", &self.members)
            .finish()
    }
}

impl FirewallCallPayload {
    /// Projects the closed [`FirewallInvocationEnvelopeKind`] of `self.envelope`.
    #[must_use]
    pub const fn envelope_kind(&self) -> FirewallInvocationEnvelopeKind {
        self.envelope.kind()
    }

    /// Borrows the fresh [`FirewallInput`] when `self.envelope` is `Fresh`, or `None` on `ResumeByKey`.
    #[must_use]
    pub const fn fresh_input(&self) -> Option<&FirewallInput> {
        self.envelope.fresh_input()
    }

    /// Projects [`FirewallInputForms`] when `self.envelope` is `Fresh`, or `None` on `ResumeByKey`.
    #[must_use]
    pub const fn input_forms(&self) -> Option<FirewallInputForms> {
        self.envelope.input_forms()
    }

    /// Moves `(idempotency_key, envelope)` into [`FirewallPortPayload`] without cloning or consuming single-use custody.
    #[must_use]
    pub fn into_port_payload(self) -> FirewallPortPayload {
        FirewallPortPayload {
            idempotency_key: self.idempotency_key,
            envelope: self.envelope,
        }
    }

    /// Moves out any unconsumed [`FirewallPresenceNonce`] held inside `self.envelope`.
    #[must_use]
    pub fn into_unconsumed_presence_nonce(self) -> Option<FirewallPresenceNonce> {
        self.envelope.into_unconsumed_presence_nonce()
    }
}

impl Debug for FirewallCallPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallCallPayload")
            .field(
                "idempotency_scope",
                &self.idempotency_key.scope_kind().name(),
            )
            .field(
                "issued_at_unix_millis",
                &self.idempotency_key.issued_at_unix_millis(),
            )
            .field("envelope", &self.envelope)
            .finish()
    }
}

impl Display for FirewallCallPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FirewallCallPayload(scope={}, issued_at_unix_millis={}, envelope={})",
            self.idempotency_key.scope_kind().name(),
            self.idempotency_key.issued_at_unix_millis(),
            self.envelope
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FirewallCallPayload {
    fn eq(&self, other: &Self) -> bool {
        self.idempotency_key == other.idempotency_key && self.envelope == other.envelope
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FirewallCallPayload {}

impl Display for FirewallCallConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyRegisteredMembers => f.write_str(
                "firewall call dependency registry must contain at least one registered member",
            ),
            Self::MemberKeyIdentifierMismatch {
                map_key,
                declared_identifier,
            } => write!(
                f,
                "firewall call dependency map key '{}' disagreed with registered member identifier '{}'",
                map_key.name(),
                declared_identifier.name()
            ),
        }
    }
}

impl Error for FirewallCallConstructionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
