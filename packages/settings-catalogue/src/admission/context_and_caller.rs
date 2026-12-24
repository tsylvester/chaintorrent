//! Implementations for move-only `ValidatedPresenceConfirmationNonce`, `SettingsAdmissionCaller`, `AdmittedSettingUpdate`, `AdmittedSettingsSnapshot`, and `AdmittedSettingsMutation` in [`super`].

use std::collections::BTreeMap;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, ReceiptInspectionParams, SingleUseFormDescriptor,
    SingleUsePayloadKind, SingleUseWrapper,
};
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcPresenceConfirmationSurface, MAX_PRESENCE_NONCE_BYTES,
    MIN_PRESENCE_NONCE_BYTES,
};
use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::{SettingCatalogueEntry, SettingIdentifier, SettingsSurfaceIdentifier};
use crate::error::{
    LocalRefusalSettingsErrorParams, ScopedSettingsCatalogueFailureContextParams,
    SettingsCatalogueError, SettingsCatalogueFailureContext, SettingsCatalogueFailureScope,
    SettingsLocalRefusalCause, SettingsSingleUseRecoveryInput,
};

use super::interface_identifiers::ValidatedPresenceConfirmationNonceReturn;
use super::interface_mutation::{
    AdmittedSettingUpdate, AdmittedSettingsMutation, AdmittedSettingsMutationOutcome,
    AdmittedSettingsMutationParts, AdmittedSettingsSnapshot, RawSettingsAdmissionCallerParams,
    SettingsAdmissionCaller, SettingsAdmissionParams, ValidatedCallerAuthority,
    ValidatedPresenceConfirmationNonce, ValidatedPresenceConfirmationNonceConstructorParams,
    ValidatedSettingsAdmissionCallerParams,
};
use super::interface_values_paths::ValidatedStoreRootSet;
use super::interface_values_policies::SettingValue;

impl ValidatedPresenceConfirmationNonce {
    /// Non-consumingly validates a `32..=64`-byte non-zero public `PresenceConfirmationNonce` wrapper, moving `params.wrapper` back unconsumed inside [`SettingsCatalogueError`] on every refusal (`ST-03`, `ST-08`, `XA-02`).
    pub fn try_new(
        params: ValidatedPresenceConfirmationNonceConstructorParams,
    ) -> ValidatedPresenceConfirmationNonceReturn {
        let context = Some(SettingsCatalogueFailureContext::from_scope(
            ScopedSettingsCatalogueFailureContextParams {
                scope: match params.setting {
                    Some(setting) => SettingsCatalogueFailureScope::Setting(setting),
                    None => SettingsCatalogueFailureScope::Unscoped {
                        scope: params.scope,
                        consent_item: None,
                        store_root: None,
                    },
                },
                surface: Some(params.surface),
                consent_operation: None,
                table_id: None,
                stage_idempotency_key: None,
                fencing_token: None,
            },
        ));
        let descriptor = params.wrapper.form_descriptor();
        if descriptor.payload_kind() == SingleUsePayloadKind::Secret {
            let material_kind = descriptor.secret_form().map(|f| f.material_kind());
            let custody_class = descriptor.custody_class();
            return Err(SettingsCatalogueError::from_local_refusal(
                LocalRefusalSettingsErrorParams {
                    cause: SettingsLocalRefusalCause::SecretMaterialRefused {
                        material_kind,
                        custody_class,
                    },
                    context,
                    unconsumed_single_use_input: Some(
                        SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(params.wrapper),
                    ),
                },
            ));
        }

        let valid_form = match descriptor {
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length,
            } => (MIN_PRESENCE_NONCE_BYTES..=MAX_PRESENCE_NONCE_BYTES)
                .contains(&declared_byte_length),
            SingleUseFormDescriptor::PublicUnscoped { .. }
            | SingleUseFormDescriptor::Unscoped { .. }
            | SingleUseFormDescriptor::AssetScoped { .. }
            | SingleUseFormDescriptor::EntitlementScoped { .. } => false,
        };
        if !valid_form {
            return Err(Self::local_presence_error(
                params.surface,
                params.setting,
                params.scope,
                context,
                params.wrapper,
            ));
        }

        let non_zero = params
            .wrapper
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: descriptor,
            })
            .is_ok_and(|bytes| bytes.iter().any(|&b| b != 0));
        if !non_zero {
            return Err(Self::local_presence_error(
                params.surface,
                params.setting,
                params.scope,
                context,
                params.wrapper,
            ));
        }

        Ok(Self {
            wrapper: params.wrapper,
        })
    }

    fn local_presence_error(
        surface: SettingsSurfaceIdentifier,
        setting: Option<SettingIdentifier>,
        scope: Option<crate::declaration::SettingScopeIdentifier>,
        context: Option<SettingsCatalogueFailureContext>,
        wrapper: SingleUseWrapper,
    ) -> SettingsCatalogueError {
        SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
            cause: SettingsLocalRefusalCause::LocalPresenceRequired {
                surface,
                setting,
                scope,
                required_material: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            },
            context,
            unconsumed_single_use_input: Some(
                SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(wrapper),
            ),
        })
    }

    /// Projects the closed [`SingleUseFormDescriptor`] without reading payload bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> SingleUseFormDescriptor {
        self.wrapper.form_descriptor()
    }

    /// Consumes this validated carrier and returns the underlying unconsumed [`SingleUseWrapper`].
    #[must_use]
    pub fn into_single_use_wrapper(self) -> SingleUseWrapper {
        self.wrapper
    }
}

impl Debug for ValidatedPresenceConfirmationNonce {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ValidatedPresenceConfirmationNonce")
            .field("form_descriptor", &self.wrapper.form_descriptor())
            .finish()
    }
}

impl Display for ValidatedPresenceConfirmationNonce {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        Display::fmt(&self.wrapper.form_descriptor(), formatter)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ValidatedPresenceConfirmationNonce {
    fn eq(&self, other: &Self) -> bool {
        self.wrapper == other.wrapper
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ValidatedPresenceConfirmationNonce {}

impl Debug for ValidatedCallerAuthority {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AnyLocalCaller => formatter.write_str("AnyLocalCaller"),
            Self::ControlPrincipal { principal } => formatter
                .debug_struct("ControlPrincipal")
                .field("principal", principal)
                .finish(),
            Self::ControlPrincipalWithPresence {
                principal,
                confirmation_surface,
                presence_nonce,
            } => formatter
                .debug_struct("ControlPrincipalWithPresence")
                .field("principal", principal)
                .field("confirmation_surface", confirmation_surface)
                .field("presence_nonce", presence_nonce)
                .finish(),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ValidatedCallerAuthority {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::AnyLocalCaller, Self::AnyLocalCaller) => true,
            (
                Self::ControlPrincipal { principal: lhs },
                Self::ControlPrincipal { principal: rhs },
            ) => lhs == rhs,
            (
                Self::ControlPrincipalWithPresence {
                    principal: lp,
                    confirmation_surface: ls,
                    presence_nonce: ln,
                },
                Self::ControlPrincipalWithPresence {
                    principal: rp,
                    confirmation_surface: rs,
                    presence_nonce: rn,
                },
            ) => lp == rp && ls == rs && ln == rn,
            (Self::AnyLocalCaller, _)
            | (Self::ControlPrincipal { .. }, _)
            | (Self::ControlPrincipalWithPresence { .. }, _) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ValidatedCallerAuthority {}

impl Debug for RawSettingsAdmissionCallerParams {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RawSettingsAdmissionCallerParams")
            .field("surface", &self.surface)
            .field("authority_tier", &self.authority_tier)
            .field("principal", &self.principal)
            .field("confirmation_surface", &self.confirmation_surface)
            .field(
                "presence_nonce",
                &self
                    .presence_nonce
                    .as_ref()
                    .map(SingleUseWrapper::form_descriptor),
            )
            .finish()
    }
}

impl Debug for ValidatedSettingsAdmissionCallerParams {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ValidatedSettingsAdmissionCallerParams")
            .field("surface", &self.surface)
            .field("authority", &self.authority)
            .finish()
    }
}

impl SettingsAdmissionCaller {
    /// Infallibly wraps unvalidated boundary caller fields without consuming or cloning any handed nonce.
    #[must_use]
    pub fn from_raw(params: RawSettingsAdmissionCallerParams) -> Self {
        Self {
            surface: params.surface,
            authority_tier: params.authority_tier,
            principal: params.principal,
            confirmation_surface: params.confirmation_surface,
            presence_nonce: params.presence_nonce,
        }
    }

    /// Infallibly wraps typed validated caller authority without consuming or cloning any handed nonce.
    #[must_use]
    pub fn from_validated(params: ValidatedSettingsAdmissionCallerParams) -> Self {
        match params.authority {
            ValidatedCallerAuthority::AnyLocalCaller => Self {
                surface: params.surface,
                authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
                principal: None,
                confirmation_surface: None,
                presence_nonce: None,
            },
            ValidatedCallerAuthority::ControlPrincipal { principal } => Self {
                surface: params.surface,
                authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
                principal: Some(principal),
                confirmation_surface: None,
                presence_nonce: None,
            },
            ValidatedCallerAuthority::ControlPrincipalWithPresence {
                principal,
                confirmation_surface,
                presence_nonce,
            } => Self {
                surface: params.surface,
                authority_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                principal: Some(principal),
                confirmation_surface: Some(confirmation_surface),
                presence_nonce: Some(presence_nonce.into_single_use_wrapper()),
            },
        }
    }

    /// Returns the caller control surface.
    #[must_use]
    pub const fn surface(&self) -> SettingsSurfaceIdentifier {
        self.surface
    }

    /// Returns the caller's declared [`IpcCallerAuthorityTier`].
    #[must_use]
    pub const fn authority_tier(&self) -> IpcCallerAuthorityTier {
        self.authority_tier
    }

    /// Borrows the optional caller [`PrincipalId`].
    #[must_use]
    pub const fn principal(&self) -> Option<&PrincipalId> {
        self.principal.as_ref()
    }

    /// Returns the optional daemon-owned [`IpcPresenceConfirmationSurface`].
    #[must_use]
    pub const fn confirmation_surface(&self) -> Option<IpcPresenceConfirmationSurface> {
        self.confirmation_surface
    }

    /// Returns `true` when an unconsumed presence confirmation nonce is attached.
    #[must_use]
    pub const fn has_presence_nonce(&self) -> bool {
        self.presence_nonce.is_some()
    }

    /// Consumes this caller and extracts any held [`SingleUseWrapper`] intact without consuming or committing it so downstream pre-admission refusals preserve single-use recovery (`ST-03`, `XA-01`, `XA-02`).
    #[must_use]
    pub fn into_presence_nonce(self) -> Option<SingleUseWrapper> {
        self.presence_nonce
    }
}

impl Debug for SettingsAdmissionCaller {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SettingsAdmissionCaller")
            .field("surface", &self.surface)
            .field("authority_tier", &self.authority_tier)
            .field("principal", &self.principal)
            .field("confirmation_surface", &self.confirmation_surface)
            .field(
                "presence_nonce",
                &self
                    .presence_nonce
                    .as_ref()
                    .map(SingleUseWrapper::form_descriptor),
            )
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SettingsAdmissionCaller {
    fn eq(&self, other: &Self) -> bool {
        self.surface == other.surface
            && self.authority_tier == other.authority_tier
            && self.principal == other.principal
            && self.confirmation_surface == other.confirmation_surface
            && self.presence_nonce == other.presence_nonce
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SettingsAdmissionCaller {}

impl Debug for SettingsAdmissionParams {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SettingsAdmissionParams")
            .field("policy_context", &self.policy_context)
            .field("caller", &self.caller)
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SettingsAdmissionParams {
    fn eq(&self, other: &Self) -> bool {
        self.policy_context == other.policy_context && self.caller == other.caller
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SettingsAdmissionParams {}

impl AdmittedSettingUpdate {
    /// Returns the admitted [`SettingIdentifier`].
    #[must_use]
    pub const fn setting(&self) -> SettingIdentifier {
        self.setting
    }

    /// Returns the admitted [`SettingCatalogueEntry`].
    #[must_use]
    pub const fn entry(&self) -> SettingCatalogueEntry {
        self.entry
    }

    /// Borrows the admitted [`SettingValue`].
    #[must_use]
    pub const fn value(&self) -> &SettingValue {
        &self.value
    }
}

impl AdmittedSettingsSnapshot {
    /// Borrows the canonically ordered admitted setting entries map.
    #[must_use]
    pub const fn entries(&self) -> &BTreeMap<SettingIdentifier, SettingValue> {
        &self.entries
    }

    /// Looks up the admitted [`SettingValue`] for `setting`, if present in this snapshot.
    #[must_use]
    pub fn get(&self, setting: SettingIdentifier) -> Option<&SettingValue> {
        self.entries.get(&setting)
    }
}

impl Debug for AdmittedSettingsMutationParts {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AdmittedSettingsMutationParts")
            .field("outcome", &self.outcome)
            .field("effective_store_roots", &self.effective_store_roots)
            .field("effective_cache_only_mode", &self.effective_cache_only_mode)
            .field("required_authority_tier", &self.required_authority_tier)
            .field("requires_daemon_restart", &self.requires_daemon_restart)
            .field("requires_migration_job", &self.requires_migration_job)
            .field(
                "presence_nonce",
                &self
                    .presence_nonce
                    .as_ref()
                    .map(SingleUseWrapper::form_descriptor),
            )
            .finish()
    }
}

impl AdmittedSettingsMutation {
    /// Borrows the admitted single-update or full-snapshot outcome.
    #[must_use]
    pub const fn outcome(&self) -> &AdmittedSettingsMutationOutcome {
        &self.outcome
    }

    /// Borrows the effective pairwise-distinct six-store-root set.
    #[must_use]
    pub const fn effective_store_roots(&self) -> &ValidatedStoreRootSet {
        &self.effective_store_roots
    }

    /// Returns the effective `PCN-CACHE-ONLY-MODE` state after applying this mutation.
    #[must_use]
    pub const fn effective_cache_only_mode(&self) -> bool {
        self.effective_cache_only_mode
    }

    /// Returns the required [`IpcCallerAuthorityTier`] enforced for this mutation.
    #[must_use]
    pub const fn required_authority_tier(&self) -> IpcCallerAuthorityTier {
        self.required_authority_tier
    }

    /// Returns whether applying this mutation requires a daemon restart.
    #[must_use]
    pub const fn requires_daemon_restart(&self) -> bool {
        self.requires_daemon_restart
    }

    /// Returns whether applying this mutation requires an `ST-02` store-root migration job.
    #[must_use]
    pub const fn requires_migration_job(&self) -> bool {
        self.requires_migration_job
    }

    /// Returns `true` when an unconsumed `XA-02` presence confirmation nonce is attached.
    #[must_use]
    pub const fn has_presence_nonce(&self) -> bool {
        self.presence_nonce.is_some()
    }

    /// Consumes this admitted mutation and moves all owned fields into [`AdmittedSettingsMutationParts`].
    #[must_use]
    pub fn into_parts(self) -> AdmittedSettingsMutationParts {
        AdmittedSettingsMutationParts {
            outcome: self.outcome,
            effective_store_roots: self.effective_store_roots,
            effective_cache_only_mode: self.effective_cache_only_mode,
            required_authority_tier: self.required_authority_tier,
            requires_daemon_restart: self.requires_daemon_restart,
            requires_migration_job: self.requires_migration_job,
            presence_nonce: self.presence_nonce,
        }
    }
}

impl Debug for AdmittedSettingsMutation {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AdmittedSettingsMutation")
            .field("outcome", &self.outcome)
            .field("effective_store_roots", &self.effective_store_roots)
            .field("effective_cache_only_mode", &self.effective_cache_only_mode)
            .field("required_authority_tier", &self.required_authority_tier)
            .field("requires_daemon_restart", &self.requires_daemon_restart)
            .field("requires_migration_job", &self.requires_migration_job)
            .field(
                "presence_nonce",
                &self
                    .presence_nonce
                    .as_ref()
                    .map(SingleUseWrapper::form_descriptor),
            )
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for AdmittedSettingsMutation {
    fn eq(&self, other: &Self) -> bool {
        self.outcome == other.outcome
            && self.effective_store_roots == other.effective_store_roots
            && self.effective_cache_only_mode == other.effective_cache_only_mode
            && self.required_authority_tier == other.required_authority_tier
            && self.requires_daemon_restart == other.requires_daemon_restart
            && self.requires_migration_job == other.requires_migration_job
            && self.presence_nonce == other.presence_nonce
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for AdmittedSettingsMutation {}
