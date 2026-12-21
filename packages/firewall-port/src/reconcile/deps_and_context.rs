//! Member registry, collaborator dependency container, `KMAC256` fingerprint context, descriptor-only `Debug` implementations, and [`super::FirewallReconciliationResolution`] projections for [`super`].

use std::collections::BTreeSet;
use std::fmt::{Debug, Formatter};

use boundary_wrappers::idempotency_primitives::FencingToken;
use boundary_wrappers::secret_wrapper::{
    MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH, MAX_DIGEST_KEY_BYTE_LENGTH, SecretWrapper,
    SecretWrapperError,
};
use idempotency_store_port::call::IdempotencyStoreCallDeps;

use crate::declaration::{FirewallDeclarationError, FirewallIdentifier, FirewallMemberDeclaration};
use crate::port::{FirewallOutput, IFirewallPort};

use super::interface::{
    FirewallReconcileConstructionError, FirewallReconcileFingerprintContext,
    FirewallReconcileFingerprintContextConstructorParams,
    FirewallReconcileFingerprintContextReturn, FirewallReconcileMember, FirewallReconcileMemberMap,
    FirewallReconcileMemberParams, FirewallReconcilePortHandle, FirewallReconciliationResolution,
    FirewallReconciliationResolutionKind, ReconcileFirewallDeps,
    ReconcileFirewallDepsConstructorParams, ReconcileFirewallDepsReturn, ReconcileFirewallPayload,
};

impl FirewallReconcileMember {
    /// Infallibly seals a validated [`FirewallMemberDeclaration`] with its constructed [`FirewallReconcilePortHandle`].
    #[must_use]
    pub fn new(params: FirewallReconcileMemberParams) -> Self {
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

    /// Returns the declared operating-system [`FirewallIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> FirewallIdentifier {
        self.declaration.identifier()
    }

    /// Borrows the shared [`FirewallReconcilePortHandle`].
    #[must_use]
    pub const fn port(&self) -> &FirewallReconcilePortHandle {
        &self.port
    }

    /// Borrows the dynamically dispatchable [`IFirewallPort`] reference.
    #[must_use]
    pub fn port_ref(&self) -> &dyn IFirewallPort {
        self.port.as_ref()
    }
}

impl Debug for FirewallReconcileMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallReconcileMember")
            .field("identifier", &self.identifier().name())
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl ReconcileFirewallDeps {
    /// Validates non-empty firewall and idempotency-store collaborator registries with ascending key-to-identifier parity.
    pub fn try_new(params: ReconcileFirewallDepsConstructorParams) -> ReconcileFirewallDepsReturn {
        if params.firewall_members.is_empty() {
            return Err(FirewallReconcileConstructionError::EmptyFirewallMembers);
        }
        for (&map_key, member) in &params.firewall_members {
            let declared_identifier = member.identifier();
            if map_key != declared_identifier {
                return Err(
                    FirewallReconcileConstructionError::FirewallMemberKeyMismatch {
                        map_key,
                        declared_identifier,
                    },
                );
            }
        }
        if params.idempotency_store.members.is_empty() {
            return Err(FirewallReconcileConstructionError::EmptyIdempotencyStoreMembers);
        }
        for (&map_key, store_member) in &params.idempotency_store.members {
            let declared_identifier = store_member.declaration.identifier();
            if map_key != declared_identifier {
                return Err(
                    FirewallReconcileConstructionError::IdempotencyStoreMemberKeyMismatch {
                        map_key,
                        declared_identifier,
                    },
                );
            }
        }
        Ok(Self {
            idempotency_store: params.idempotency_store,
            firewall_members: params.firewall_members,
        })
    }

    /// Borrows the durable [`IdempotencyStoreCallDeps`] collaborator registry.
    #[must_use]
    pub const fn idempotency_store(&self) -> &IdempotencyStoreCallDeps {
        &self.idempotency_store
    }

    /// Borrows the ordered [`FirewallReconcileMemberMap`] registry.
    #[must_use]
    pub const fn firewall_members(&self) -> &FirewallReconcileMemberMap {
        &self.firewall_members
    }

    /// Resolves a registered [`FirewallReconcileMember`] by [`FirewallIdentifier`].
    #[must_use]
    pub fn firewall_member(
        &self,
        identifier: FirewallIdentifier,
    ) -> Option<&FirewallReconcileMember> {
        self.firewall_members.get(&identifier)
    }

    /// Reports whether `identifier` is registered in this reconciliation registry.
    #[must_use]
    pub fn contains_firewall_identifier(&self, identifier: FirewallIdentifier) -> bool {
        self.firewall_members.contains_key(&identifier)
    }

    /// Collects all registered [`FirewallIdentifier`] keys in deterministic ascending `Ord` order.
    #[must_use]
    pub fn registered_firewall_identifiers(&self) -> BTreeSet<FirewallIdentifier> {
        self.firewall_members.keys().copied().collect()
    }

    /// Returns the nonzero count of registered host firewall adapter members.
    #[must_use]
    pub fn firewall_member_count(&self) -> usize {
        self.firewall_members.len()
    }
}

impl Debug for ReconcileFirewallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReconcileFirewallDeps")
            .field("firewall_members", &self.firewall_members)
            .field("idempotency_store", &self.idempotency_store)
            .finish()
    }
}

impl FirewallReconcileFingerprintContext {
    /// Validates `1..=MAX_DIGEST_KEY_BYTE_LENGTH` on `digest_key` and `1..=MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH` on `customization`.
    pub fn try_new(
        params: FirewallReconcileFingerprintContextConstructorParams,
    ) -> FirewallReconcileFingerprintContextReturn {
        if params.digest_key.is_empty() {
            return Err(FirewallDeclarationError::SecretWrapper(
                SecretWrapperError::EmptyDigestKey,
            ));
        }
        if params.digest_key.len() > MAX_DIGEST_KEY_BYTE_LENGTH {
            return Err(FirewallDeclarationError::SecretWrapper(
                SecretWrapperError::DigestKeyExceedsMaximum {
                    actual_byte_length: params.digest_key.len(),
                    max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
                },
            ));
        }
        if params.customization.is_empty() {
            return Err(FirewallDeclarationError::SecretWrapper(
                SecretWrapperError::EmptyDigestCustomization,
            ));
        }
        if params.customization.len() > MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH {
            return Err(FirewallDeclarationError::SecretWrapper(
                SecretWrapperError::DigestCustomizationExceedsMaximum {
                    actual_byte_length: params.customization.len(),
                    max_byte_length: MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH,
                },
            ));
        }
        Ok(Self {
            secret: params.secret,
            digest_key: params.digest_key,
            customization: params.customization,
        })
    }

    /// Borrows the wrapped [`SecretWrapper`].
    #[must_use]
    pub const fn secret(&self) -> &SecretWrapper {
        &self.secret
    }

    /// Borrows the validated `KMAC256` digest key slice.
    #[must_use]
    pub fn digest_key(&self) -> &[u8] {
        self.digest_key.as_slice()
    }

    /// Borrows the validated `KMAC256` domain customization slice.
    #[must_use]
    pub fn customization(&self) -> &[u8] {
        self.customization.as_slice()
    }
}

impl Debug for FirewallReconcileFingerprintContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirewallReconcileFingerprintContext")
            .field("secret_form", &self.secret.form_descriptor())
            .field("digest_key_len", &self.digest_key.len())
            .field("customization_len", &self.customization.len())
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FirewallReconcileFingerprintContext {
    fn eq(&self, other: &Self) -> bool {
        let keys_eq = bool::from(subtle::ConstantTimeEq::ct_eq(
            self.digest_key.as_slice(),
            other.digest_key.as_slice(),
        ));
        let custom_eq = bool::from(subtle::ConstantTimeEq::ct_eq(
            self.customization.as_slice(),
            other.customization.as_slice(),
        ));
        self.secret == other.secret && keys_eq && custom_eq
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FirewallReconcileFingerprintContext {}

impl Debug for ReconcileFirewallPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReconcileFirewallPayload")
            .field("run_key_scope", &self.run_key.scope_kind().name())
            .field("stage_key_scope", &self.stage_key.scope_kind().name())
            .field(
                "call_started_at_unix_millis",
                &self.call_started_at_unix_millis,
            )
            .field("rule_spec", &self.rule_spec)
            .field(
                "custodied_presence_form",
                &self.custodied_presence_form.name(),
            )
            .field(
                "has_expected_fingerprint",
                &self.expected_fingerprint.is_some(),
            )
            .field("fingerprint_context", &self.fingerprint_context)
            .finish()
    }
}

impl FirewallReconciliationResolution {
    /// Classifies `self` onto its closed [`FirewallReconciliationResolutionKind`].
    #[must_use]
    pub const fn kind(&self) -> FirewallReconciliationResolutionKind {
        match self {
            Self::SettledReplay { .. } => FirewallReconciliationResolutionKind::SettledReplay,
            Self::ObservedOnHost { .. } => FirewallReconciliationResolutionKind::ObservedOnHost,
            Self::ReexecutedUnderLease { .. } => {
                FirewallReconciliationResolutionKind::ReexecutedUnderLease
            }
        }
    }

    /// Borrows the resolved [`FirewallOutput`].
    #[must_use]
    pub fn output(&self) -> &FirewallOutput {
        match self {
            Self::SettledReplay { output, .. }
            | Self::ObservedOnHost { output, .. }
            | Self::ReexecutedUnderLease { output, .. } => output.as_ref(),
        }
    }

    /// Returns the authoritative [`FencingToken`] governing settlement or replay.
    #[must_use]
    pub const fn authoritative_fencing_token(&self) -> FencingToken {
        match self {
            Self::SettledReplay {
                settled_fencing_token,
                ..
            } => *settled_fencing_token,
            Self::ObservedOnHost {
                reclaimed_fencing_token,
                ..
            }
            | Self::ReexecutedUnderLease {
                reclaimed_fencing_token,
                ..
            } => *reclaimed_fencing_token,
        }
    }

    /// Returns the durable retention expiry deadline in Unix milliseconds.
    #[must_use]
    pub const fn retention_expires_at_unix_millis(&self) -> u64 {
        match self {
            Self::SettledReplay {
                retention_expires_at_unix_millis,
                ..
            }
            | Self::ObservedOnHost {
                retention_expires_at_unix_millis,
                ..
            }
            | Self::ReexecutedUnderLease {
                retention_expires_at_unix_millis,
                ..
            } => *retention_expires_at_unix_millis,
        }
    }

    /// Consumes `self` by value, moving out the owned [`FirewallOutput`].
    #[must_use]
    pub fn into_output(self) -> FirewallOutput {
        match self {
            Self::SettledReplay { output, .. }
            | Self::ObservedOnHost { output, .. }
            | Self::ReexecutedUnderLease { output, .. } => *output,
        }
    }
}
