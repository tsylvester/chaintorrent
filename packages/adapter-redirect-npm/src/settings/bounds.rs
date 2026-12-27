//! Closed classifier methods, root-prefix syntax/traversal validation, and operational value-object constructors and accessors for [`super`].

use std::collections::BTreeSet;
use std::time::Duration;

use redirect_port::declaration::{
    RedirectBackupPolicy, RedirectLoopbackPort, RedirectPassthroughCount, RedirectScope,
    RedirectTargetBindingKind,
};

use super::interface::{
    MAX_CALL_DEADLINE_MILLIS, MAX_NPMRC_FILE_BYTES, MAX_NPMRC_PATH_BYTES, MIN_CALL_DEADLINE_MILLIS,
    MIN_NPMRC_FILE_BYTES, MIN_NPMRC_PATH_BYTES, NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1,
    NpmBackupAndPassthroughBounds, NpmBackupAndPassthroughBoundsParams,
    NpmBackupAndPassthroughBoundsReturn, NpmLoopbackPortBounds, NpmLoopbackPortBoundsParams,
    NpmLoopbackPortBoundsReturn, NpmRedirectCallDeadlines, NpmRedirectCallDeadlinesParams,
    NpmRedirectCallDeadlinesReturn, NpmRedirectJsonValueKind, NpmRedirectSettings,
    NpmRedirectSettingsError, NpmRedirectSettingsField, NpmRedirectSettingsParams,
    NpmRedirectSettingsReturn, NpmrcPathRefusalReason, NpmrcTargetBounds, NpmrcTargetBoundsParams,
    NpmrcTargetBoundsReturn,
};

impl NpmrcPathRefusalReason {
    /// All [`NpmrcPathRefusalReason`] variants in strictly ascending declaration order.
    pub const ALL: [Self; 5] = [
        Self::Empty,
        Self::ExceedsMaxBytes,
        Self::ContainsNulByte,
        Self::NotAbsolute,
        Self::ContainsParentTraversal,
    ];

    /// Returns the distinct canonical snake-case spelling for this refusal reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::ExceedsMaxBytes => "exceeds_max_bytes",
            Self::ContainsNulByte => "contains_nul_byte",
            Self::NotAbsolute => "not_absolute",
            Self::ContainsParentTraversal => "contains_parent_traversal",
        }
    }
}

impl NpmRedirectSettingsField {
    /// All [`NpmRedirectSettingsField`] variants in strictly ascending declaration order.
    pub const ALL: [Self; 15] = [
        Self::SchemaVersion,
        Self::AllowedScopes,
        Self::AllowedTargetBindings,
        Self::UserNpmrcRootPrefix,
        Self::WorkspaceRootPrefix,
        Self::MaxNpmrcFileBytes,
        Self::MinLoopbackPort,
        Self::MaxLoopbackPort,
        Self::DefaultBackupPolicy,
        Self::AllowedBackupPolicies,
        Self::MaxPassthroughScopes,
        Self::ApplyDeadlineMillis,
        Self::RestoreDeadlineMillis,
        Self::FinalizeDeadlineMillis,
        Self::ObserveDeadlineMillis,
    ];

    /// Returns the distinct canonical JSON key spelling for this configuration field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::AllowedScopes => "allowed_scopes",
            Self::AllowedTargetBindings => "allowed_target_bindings",
            Self::UserNpmrcRootPrefix => "user_npmrc_root_prefix",
            Self::WorkspaceRootPrefix => "workspace_root_prefix",
            Self::MaxNpmrcFileBytes => "max_npmrc_file_bytes",
            Self::MinLoopbackPort => "min_loopback_port",
            Self::MaxLoopbackPort => "max_loopback_port",
            Self::DefaultBackupPolicy => "default_backup_policy",
            Self::AllowedBackupPolicies => "allowed_backup_policies",
            Self::MaxPassthroughScopes => "max_passthrough_scopes",
            Self::ApplyDeadlineMillis => "apply_deadline_millis",
            Self::RestoreDeadlineMillis => "restore_deadline_millis",
            Self::FinalizeDeadlineMillis => "finalize_deadline_millis",
            Self::ObserveDeadlineMillis => "observe_deadline_millis",
        }
    }
}

impl NpmRedirectJsonValueKind {
    /// All [`NpmRedirectJsonValueKind`] variants in strictly ascending declaration order.
    pub const ALL: [Self; 3] = [Self::String, Self::StringArray, Self::UnsignedInteger];

    /// Returns the distinct canonical spelling for this expected JSON value kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::StringArray => "string_array",
            Self::UnsignedInteger => "unsigned_integer",
        }
    }
}

impl NpmrcTargetBounds {
    /// Validates and constructs an immutable [`NpmrcTargetBounds`] without touching the host filesystem.
    pub fn try_new(params: NpmrcTargetBoundsParams) -> NpmrcTargetBoundsReturn {
        if params.allowed_scopes.is_empty() {
            return Err(NpmRedirectSettingsError::EmptyAllowedSet {
                field: NpmRedirectSettingsField::AllowedScopes,
            });
        }
        if params.allowed_target_bindings.is_empty() {
            return Err(NpmRedirectSettingsError::EmptyAllowedSet {
                field: NpmRedirectSettingsField::AllowedTargetBindings,
            });
        }
        for scope in &params.allowed_scopes {
            let compatible = params
                .allowed_target_bindings
                .iter()
                .any(|kind| scope.admits_target_binding_kind(*kind));
            if !compatible {
                return Err(
                    NpmRedirectSettingsError::IncompatibleScopeAndTargetBindings { scope: *scope },
                );
            }
        }
        if params
            .allowed_target_bindings
            .contains(&RedirectTargetBindingKind::UserConfig)
            && params.user_npmrc_root_prefix.is_none()
        {
            return Err(NpmRedirectSettingsError::MissingRequiredRootPrefix {
                binding_kind: RedirectTargetBindingKind::UserConfig,
            });
        }
        if params
            .allowed_target_bindings
            .contains(&RedirectTargetBindingKind::DirectoryRootCommitted)
            && params.workspace_root_prefix.is_none()
        {
            return Err(NpmRedirectSettingsError::MissingRequiredRootPrefix {
                binding_kind: RedirectTargetBindingKind::DirectoryRootCommitted,
            });
        }
        if let Some(prefix) = &params.user_npmrc_root_prefix {
            validate_root_prefix(prefix, NpmRedirectSettingsField::UserNpmrcRootPrefix)?;
        }
        if let Some(prefix) = &params.workspace_root_prefix {
            validate_root_prefix(prefix, NpmRedirectSettingsField::WorkspaceRootPrefix)?;
        }
        if params.max_npmrc_file_bytes < MIN_NPMRC_FILE_BYTES
            || params.max_npmrc_file_bytes > MAX_NPMRC_FILE_BYTES
        {
            return Err(NpmRedirectSettingsError::NpmrcFileBytesOutOfBounds {
                actual_bytes: params.max_npmrc_file_bytes,
                min_bytes: MIN_NPMRC_FILE_BYTES,
                max_bytes: MAX_NPMRC_FILE_BYTES,
            });
        }
        Ok(Self {
            allowed_scopes: params.allowed_scopes,
            allowed_target_bindings: params.allowed_target_bindings,
            user_npmrc_root_prefix: params.user_npmrc_root_prefix,
            workspace_root_prefix: params.workspace_root_prefix,
            max_npmrc_file_bytes: params.max_npmrc_file_bytes,
        })
    }

    /// Returns the admitted [`RedirectScope`] set.
    #[must_use]
    pub const fn allowed_scopes(&self) -> &BTreeSet<RedirectScope> {
        &self.allowed_scopes
    }

    /// Returns the admitted [`RedirectTargetBindingKind`] set.
    #[must_use]
    pub const fn allowed_target_bindings(&self) -> &BTreeSet<RedirectTargetBindingKind> {
        &self.allowed_target_bindings
    }

    /// Returns the optional holder-scoped user `.npmrc` root prefix.
    #[must_use]
    pub fn user_npmrc_root_prefix(&self) -> Option<&str> {
        self.user_npmrc_root_prefix.as_deref()
    }

    /// Returns the optional holder-scoped project/workspace root prefix.
    #[must_use]
    pub fn workspace_root_prefix(&self) -> Option<&str> {
        self.workspace_root_prefix.as_deref()
    }

    /// Returns the bounded `.npmrc` file byte ceiling.
    #[must_use]
    pub const fn max_npmrc_file_bytes(&self) -> u64 {
        self.max_npmrc_file_bytes
    }

    /// Returns `true` only when `scope` and `binding_kind` are both admitted and compatible.
    #[must_use]
    pub fn admits_scope_and_binding(
        &self,
        scope: RedirectScope,
        binding_kind: RedirectTargetBindingKind,
    ) -> bool {
        self.allowed_scopes.contains(&scope)
            && self.allowed_target_bindings.contains(&binding_kind)
            && scope.admits_target_binding_kind(binding_kind)
    }
}

impl NpmLoopbackPortBounds {
    /// Validates and constructs an inclusive unprivileged [`NpmLoopbackPortBounds`].
    pub fn try_new(params: NpmLoopbackPortBoundsParams) -> NpmLoopbackPortBoundsReturn {
        if params.min_port.get() > params.max_port.get() {
            return Err(NpmRedirectSettingsError::InvertedLoopbackPortRange {
                min_port: params.min_port.get(),
                max_port: params.max_port.get(),
            });
        }
        Ok(Self {
            min_port: params.min_port,
            max_port: params.max_port,
        })
    }

    /// Returns the inclusive minimum loopback port.
    #[must_use]
    pub const fn min_port(self) -> RedirectLoopbackPort {
        self.min_port
    }

    /// Returns the inclusive maximum loopback port.
    #[must_use]
    pub const fn max_port(self) -> RedirectLoopbackPort {
        self.max_port
    }

    /// Returns `true` when `port` lies within `min_port..=max_port`.
    #[must_use]
    pub const fn contains(self, port: RedirectLoopbackPort) -> bool {
        self.min_port.get() <= port.get() && port.get() <= self.max_port.get()
    }
}

impl NpmBackupAndPassthroughBounds {
    /// Validates and constructs [`NpmBackupAndPassthroughBounds`].
    pub fn try_new(
        params: NpmBackupAndPassthroughBoundsParams,
    ) -> NpmBackupAndPassthroughBoundsReturn {
        if params.allowed_backup_policies.is_empty() {
            return Err(NpmRedirectSettingsError::EmptyAllowedSet {
                field: NpmRedirectSettingsField::AllowedBackupPolicies,
            });
        }
        if !params
            .allowed_backup_policies
            .contains(&params.default_backup_policy)
        {
            return Err(NpmRedirectSettingsError::DefaultBackupPolicyNotAllowed {
                policy: params.default_backup_policy,
            });
        }
        Ok(Self {
            default_backup_policy: params.default_backup_policy,
            allowed_backup_policies: params.allowed_backup_policies,
            max_passthrough_scopes: params.max_passthrough_scopes,
        })
    }

    /// Returns the default backup drift policy.
    #[must_use]
    pub const fn default_backup_policy(&self) -> RedirectBackupPolicy {
        self.default_backup_policy
    }

    /// Returns the non-empty admitted backup drift policy set.
    #[must_use]
    pub const fn allowed_backup_policies(&self) -> &BTreeSet<RedirectBackupPolicy> {
        &self.allowed_backup_policies
    }

    /// Returns the maximum preserved scoped/private passthrough rule count.
    #[must_use]
    pub const fn max_passthrough_scopes(&self) -> RedirectPassthroughCount {
        self.max_passthrough_scopes
    }

    /// Returns `true` when `policy` is admitted by `allowed_backup_policies`.
    #[must_use]
    pub fn admits_backup_policy(&self, policy: RedirectBackupPolicy) -> bool {
        self.allowed_backup_policies.contains(&policy)
    }

    /// Returns `true` when `count` does not exceed `max_passthrough_scopes`.
    #[must_use]
    pub const fn admits_passthrough_count(&self, count: RedirectPassthroughCount) -> bool {
        count.get() <= self.max_passthrough_scopes.get()
    }
}

impl NpmRedirectCallDeadlines {
    /// Validates and constructs bounded [`NpmRedirectCallDeadlines`].
    pub fn try_new(params: NpmRedirectCallDeadlinesParams) -> NpmRedirectCallDeadlinesReturn {
        check_deadline(
            NpmRedirectSettingsField::ApplyDeadlineMillis,
            params.apply_deadline_millis,
        )?;
        check_deadline(
            NpmRedirectSettingsField::RestoreDeadlineMillis,
            params.restore_deadline_millis,
        )?;
        check_deadline(
            NpmRedirectSettingsField::FinalizeDeadlineMillis,
            params.finalize_deadline_millis,
        )?;
        check_deadline(
            NpmRedirectSettingsField::ObserveDeadlineMillis,
            params.observe_deadline_millis,
        )?;
        Ok(Self {
            apply_deadline_millis: params.apply_deadline_millis,
            restore_deadline_millis: params.restore_deadline_millis,
            finalize_deadline_millis: params.finalize_deadline_millis,
            observe_deadline_millis: params.observe_deadline_millis,
        })
    }

    /// Returns the `BackupAndApply` deadline in milliseconds.
    #[must_use]
    pub const fn apply_deadline_millis(self) -> u64 {
        self.apply_deadline_millis
    }

    /// Returns the `CompensateRestore` deadline in milliseconds.
    #[must_use]
    pub const fn restore_deadline_millis(self) -> u64 {
        self.restore_deadline_millis
    }

    /// Returns the `FinalizeRedirect` deadline in milliseconds.
    #[must_use]
    pub const fn finalize_deadline_millis(self) -> u64 {
        self.finalize_deadline_millis
    }

    /// Returns the `observe_settlement` deadline in milliseconds.
    #[must_use]
    pub const fn observe_deadline_millis(self) -> u64 {
        self.observe_deadline_millis
    }

    /// Returns the `BackupAndApply` deadline as a [`Duration`].
    #[must_use]
    pub const fn apply_deadline(self) -> Duration {
        Duration::from_millis(self.apply_deadline_millis)
    }

    /// Returns the `CompensateRestore` deadline as a [`Duration`].
    #[must_use]
    pub const fn restore_deadline(self) -> Duration {
        Duration::from_millis(self.restore_deadline_millis)
    }

    /// Returns the `FinalizeRedirect` deadline as a [`Duration`].
    #[must_use]
    pub const fn finalize_deadline(self) -> Duration {
        Duration::from_millis(self.finalize_deadline_millis)
    }

    /// Returns the `observe_settlement` deadline as a [`Duration`].
    #[must_use]
    pub const fn observe_deadline(self) -> Duration {
        Duration::from_millis(self.observe_deadline_millis)
    }
}

impl NpmRedirectSettings {
    /// Validates `schema_version` and delegates sub-structure construction to build [`NpmRedirectSettings`].
    pub fn try_new(params: NpmRedirectSettingsParams) -> NpmRedirectSettingsReturn {
        if params.schema_version != NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1 {
            return Err(NpmRedirectSettingsError::UnsupportedSchemaVersion {
                actual_version: u64::from(params.schema_version),
                supported_version: NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1,
            });
        }
        let target_bounds = NpmrcTargetBounds::try_new(params.target_bounds)?;
        let loopback_port_bounds = NpmLoopbackPortBounds::try_new(params.loopback_port_bounds)?;
        let backup_and_passthrough =
            NpmBackupAndPassthroughBounds::try_new(params.backup_and_passthrough)?;
        let call_deadlines = NpmRedirectCallDeadlines::try_new(params.call_deadlines)?;
        Ok(Self {
            schema_version: params.schema_version,
            target_bounds,
            loopback_port_bounds,
            backup_and_passthrough,
            call_deadlines,
        })
    }

    /// Returns the validated configuration schema version.
    #[must_use]
    pub const fn schema_version(&self) -> u16 {
        self.schema_version
    }

    /// Returns the validated holder-scoped `.npmrc` target bounds.
    #[must_use]
    pub const fn target_bounds(&self) -> &NpmrcTargetBounds {
        &self.target_bounds
    }

    /// Returns the validated unprivileged loopback port bounds.
    #[must_use]
    pub const fn loopback_port_bounds(&self) -> &NpmLoopbackPortBounds {
        &self.loopback_port_bounds
    }

    /// Returns the validated backup drift policy and passthrough bounds.
    #[must_use]
    pub const fn backup_and_passthrough(&self) -> &NpmBackupAndPassthroughBounds {
        &self.backup_and_passthrough
    }

    /// Returns the validated process-boundary call deadlines.
    #[must_use]
    pub const fn call_deadlines(&self) -> &NpmRedirectCallDeadlines {
        &self.call_deadlines
    }
}

fn validate_root_prefix(
    prefix: &str,
    field: NpmRedirectSettingsField,
) -> Result<(), NpmRedirectSettingsError> {
    if prefix.len() < MIN_NPMRC_PATH_BYTES {
        return Err(NpmRedirectSettingsError::InvalidRootPrefix {
            field,
            reason: NpmrcPathRefusalReason::Empty,
        });
    }
    if prefix.len() > MAX_NPMRC_PATH_BYTES {
        return Err(NpmRedirectSettingsError::InvalidRootPrefix {
            field,
            reason: NpmrcPathRefusalReason::ExceedsMaxBytes,
        });
    }
    if prefix.as_bytes().contains(&0_u8) {
        return Err(NpmRedirectSettingsError::InvalidRootPrefix {
            field,
            reason: NpmrcPathRefusalReason::ContainsNulByte,
        });
    }
    if !is_absolute_posix_or_windows_path(prefix) {
        return Err(NpmRedirectSettingsError::InvalidRootPrefix {
            field,
            reason: NpmrcPathRefusalReason::NotAbsolute,
        });
    }
    if prefix.split(['/', '\\']).any(|segment| segment == "..") {
        return Err(NpmRedirectSettingsError::InvalidRootPrefix {
            field,
            reason: NpmrcPathRefusalReason::ContainsParentTraversal,
        });
    }
    Ok(())
}

fn is_absolute_posix_or_windows_path(path: &str) -> bool {
    if path.starts_with('/') {
        return true;
    }
    let bytes = path.as_bytes();
    if let (Some(&drive), Some(&colon), Some(&sep)) = (bytes.first(), bytes.get(1), bytes.get(2))
        && drive.is_ascii_alphabetic()
        && colon == b':'
        && (sep == b'\\' || sep == b'/')
    {
        return true;
    }
    if let Some(rest) = path.strip_prefix(r"\\") {
        let mut parts = rest.split('\\');
        if let (Some(server), Some(share)) = (parts.next(), parts.next())
            && !server.is_empty()
            && !share.is_empty()
        {
            return true;
        }
    }
    false
}

fn check_deadline(
    field: NpmRedirectSettingsField,
    actual_millis: u64,
) -> Result<(), NpmRedirectSettingsError> {
    if !(MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS).contains(&actual_millis) {
        return Err(NpmRedirectSettingsError::CallDeadlineOutOfBounds {
            field,
            actual_millis,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        });
    }
    Ok(())
}
