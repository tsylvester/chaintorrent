//! Implementations of closed-set identifiers, [`Settings`] constructors, untrusted JSON admission, read-only accessors, and policy predicates.

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use install_stage_port::declaration::{
    IdentityOnboardingMode, InstallOperatingMode, InstallStoreRootKind,
    MAX_ACTIVE_PROBE_TIMEOUT_MILLIS, MAX_CHECKPOINT_LEASE_TTL_MILLIS,
    MIN_ACTIVE_PROBE_TIMEOUT_MILLIS, MIN_CHECKPOINT_LEASE_TTL_MILLIS, ServiceFacilityKind,
    StorePermissionScope, StoreRootLayoutFormDescriptor,
    StoreRootLayoutFormDescriptorConstructorParams, SwarmClientProvisioningMode,
};
use install_stage_port::port::MAX_INSTALL_ARTIFACT_BYTES;
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use serde_json::{Map, Value};

use super::interface::{
    DEFAULT_ACTIVE_PROBE_TIMEOUT_MILLIS, DEFAULT_CHECKPOINT_LEASE_TTL_MILLIS,
    DEFAULT_MAX_INSTALL_ARTIFACT_BYTES, InstallSettingsError, InstallSettingsField,
    MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH, MIN_INSTALL_ARTIFACT_BYTES,
    SETTINGS_SCHEMA_VERSION, ServiceElevationPolicy, ServiceElevationPolicyAdmissionReturn,
    Settings, SettingsConstructorParams, SettingsReturn,
};

impl ServiceElevationPolicy {
    /// All [`ServiceElevationPolicy`] variants in strictly ascending derived [`Ord`] order.
    pub const ALL: [Self; 3] = [
        Self::PreferUserServiceFallback,
        Self::RequireUserServiceOnly,
        Self::PreferElevatedSystemService,
    ];

    /// Returns the canonical lowercase snake-case spelling of this policy variant.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PreferUserServiceFallback => "prefer_user_service_fallback",
            Self::RequireUserServiceOnly => "require_user_service_only",
            Self::PreferElevatedSystemService => "prefer_elevated_system_service",
        }
    }

    /// Admits a canonical lowercase snake-case policy spelling or fails closed with [`InstallSettingsError::UnknownIdentifierValue`].
    pub fn try_from_name(name: &str) -> ServiceElevationPolicyAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(InstallSettingsError::UnknownIdentifierValue {
            field: InstallSettingsField::ServiceElevationPolicy,
            unrecognized_value: name.to_owned(),
        })
    }

    /// Returns `true` when elevated system service facilities are permitted (`false` solely for [`Self::RequireUserServiceOnly`]).
    #[must_use]
    pub const fn permits_elevated_facility(self) -> bool {
        match self {
            Self::PreferUserServiceFallback | Self::PreferElevatedSystemService => true,
            Self::RequireUserServiceOnly => false,
        }
    }

    /// Returns `true` when elevated system service facilities are preferred (`true` solely for [`Self::PreferElevatedSystemService`]).
    #[must_use]
    pub const fn prefers_elevated_facility(self) -> bool {
        match self {
            Self::PreferElevatedSystemService => true,
            Self::PreferUserServiceFallback | Self::RequireUserServiceOnly => false,
        }
    }
}

impl TryFrom<&str> for ServiceElevationPolicy {
    type Error = InstallSettingsError;

    fn try_from(value: &str) -> ServiceElevationPolicyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl InstallSettingsField {
    /// All [`InstallSettingsField`] variants in strictly ascending derived [`Ord`] order.
    pub const ALL: [Self; 11] = [
        Self::SchemaVersion,
        Self::ActiveProbeTimeoutMillis,
        Self::CheckpointLeaseTtlMillis,
        Self::MaxInstallArtifactBytes,
        Self::ServiceElevationPolicy,
        Self::DefaultOperatingMode,
        Self::DefaultSwarmProvisioning,
        Self::DefaultIdentityOnboarding,
        Self::DefaultReleaseCompatibilitySetForm,
        Self::StoreRootScopes,
        Self::IpcEndpointScope,
    ];

    /// Returns the canonical lowercase snake-case JSON key name for this field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::ActiveProbeTimeoutMillis => "active_probe_timeout_millis",
            Self::CheckpointLeaseTtlMillis => "checkpoint_lease_ttl_millis",
            Self::MaxInstallArtifactBytes => "max_install_artifact_bytes",
            Self::ServiceElevationPolicy => "service_elevation_policy",
            Self::DefaultOperatingMode => "default_operating_mode",
            Self::DefaultSwarmProvisioning => "default_swarm_provisioning",
            Self::DefaultIdentityOnboarding => "default_identity_onboarding",
            Self::DefaultReleaseCompatibilitySetForm => "default_release_compatibility_set_form",
            Self::StoreRootScopes => "store_root_scopes",
            Self::IpcEndpointScope => "ipc_endpoint_scope",
        }
    }
}

fn default_root_scopes() -> BTreeMap<InstallStoreRootKind, StorePermissionScope> {
    InstallStoreRootKind::ALL
        .into_iter()
        .map(|root| (root, StorePermissionScope::CurrentPrincipalOnly))
        .collect()
}

fn verify_json_depth(value: &Value) -> Result<(), InstallSettingsError> {
    let mut stack = vec![(value, 1_usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_SETTINGS_JSON_DEPTH {
            return Err(InstallSettingsError::JsonDepthExceedsMaximum {
                max_depth: MAX_SETTINGS_JSON_DEPTH,
            });
        }
        match node {
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
            Value::Array(items) => {
                let next_depth = depth.saturating_add(1);
                for item in items {
                    if next_depth > MAX_SETTINGS_JSON_DEPTH {
                        return Err(InstallSettingsError::JsonDepthExceedsMaximum {
                            max_depth: MAX_SETTINGS_JSON_DEPTH,
                        });
                    }
                    stack.push((item, next_depth));
                }
            }
            Value::Object(map) => {
                let next_depth = depth.saturating_add(1);
                for child in map.values() {
                    if next_depth > MAX_SETTINGS_JSON_DEPTH {
                        return Err(InstallSettingsError::JsonDepthExceedsMaximum {
                            max_depth: MAX_SETTINGS_JSON_DEPTH,
                        });
                    }
                    stack.push((child, next_depth));
                }
            }
        }
    }
    Ok(())
}

fn optional_u64_field(
    map: &Map<String, Value>,
    field: InstallSettingsField,
    default_value: u64,
) -> Result<u64, InstallSettingsError> {
    match map.get(field.name()) {
        None => Ok(default_value),
        Some(raw) => raw.as_u64().ok_or(InstallSettingsError::InvalidFieldType {
            field,
            expected_type: "u64",
        }),
    }
}

fn optional_str_field(
    map: &Map<String, Value>,
    field: InstallSettingsField,
) -> Result<Option<&str>, InstallSettingsError> {
    match map.get(field.name()) {
        None => Ok(None),
        Some(raw) => raw
            .as_str()
            .map(Some)
            .ok_or(InstallSettingsError::InvalidFieldType {
                field,
                expected_type: "string",
            }),
    }
}

fn parse_store_root_scopes(
    map: &Map<String, Value>,
) -> Result<BTreeMap<InstallStoreRootKind, StorePermissionScope>, InstallSettingsError> {
    let mut root_scopes = default_root_scopes();
    let Some(raw_scopes) = map.get(InstallSettingsField::StoreRootScopes.name()) else {
        return Ok(root_scopes);
    };
    let Some(scopes_obj) = raw_scopes.as_object() else {
        return Err(InstallSettingsError::InvalidFieldType {
            field: InstallSettingsField::StoreRootScopes,
            expected_type: "object",
        });
    };
    for (raw_key, raw_scope_value) in scopes_obj {
        let root = InstallStoreRootKind::try_from_name(raw_key).map_err(|_err| {
            InstallSettingsError::UnknownStoreRootKey {
                unrecognized_key: raw_key.clone(),
            }
        })?;
        let Some(raw_scope_str) = raw_scope_value.as_str() else {
            return Err(InstallSettingsError::InvalidStoreRootScopeType { root });
        };
        let scope = StorePermissionScope::try_from_name(raw_scope_str).map_err(|_err| {
            InstallSettingsError::UnknownIdentifierValue {
                field: InstallSettingsField::StoreRootScopes,
                unrecognized_value: raw_scope_str.to_owned(),
            }
        })?;
        root_scopes.insert(root, scope);
    }
    Ok(root_scopes)
}

impl Settings {
    /// Returns the baseline validated operational settings for `InstallStageIdentifier::Coordinator`.
    #[must_use]
    pub fn defaults() -> Self {
        let default_store_root_layout = match StoreRootLayoutFormDescriptor::try_new(
            StoreRootLayoutFormDescriptorConstructorParams {
                root_scopes: default_root_scopes(),
                ipc_endpoint_scope: StorePermissionScope::CurrentPrincipalOnly,
            },
        ) {
            Ok(layout) => layout,
            Err(_err) => {
                unreachable!("InstallStoreRootKind::ALL populates every required store root")
            }
        };
        Self {
            schema_version: SETTINGS_SCHEMA_VERSION,
            active_probe_timeout_millis: DEFAULT_ACTIVE_PROBE_TIMEOUT_MILLIS,
            checkpoint_lease_ttl_millis: DEFAULT_CHECKPOINT_LEASE_TTL_MILLIS,
            max_install_artifact_bytes: DEFAULT_MAX_INSTALL_ARTIFACT_BYTES,
            service_elevation_policy: ServiceElevationPolicy::PreferUserServiceFallback,
            default_operating_mode: InstallOperatingMode::FullNetworked,
            default_swarm_provisioning: SwarmClientProvisioningMode::OwnedDefault,
            default_identity_onboarding: IdentityOnboardingMode::CreateNewIdentity,
            default_release_compatibility_set_form:
                ReleaseCompatibilitySetFormDescriptor::DualStage,
            default_store_root_layout,
        }
    }

    /// Validates all schema, bound, mode/identity, six-store-root, and elevation/permission invariants to construct [`Settings`].
    pub fn try_new(params: SettingsConstructorParams) -> SettingsReturn {
        if params.schema_version != SETTINGS_SCHEMA_VERSION {
            return Err(InstallSettingsError::UnsupportedSchemaVersion {
                expected_version: SETTINGS_SCHEMA_VERSION,
                actual_version: params.schema_version,
            });
        }
        if !(MIN_ACTIVE_PROBE_TIMEOUT_MILLIS..=MAX_ACTIVE_PROBE_TIMEOUT_MILLIS)
            .contains(&params.active_probe_timeout_millis)
        {
            return Err(InstallSettingsError::ActiveProbeTimeoutOutOfBounds {
                actual_millis: params.active_probe_timeout_millis,
                min_millis: MIN_ACTIVE_PROBE_TIMEOUT_MILLIS,
                max_millis: MAX_ACTIVE_PROBE_TIMEOUT_MILLIS,
            });
        }
        if !(MIN_CHECKPOINT_LEASE_TTL_MILLIS..=MAX_CHECKPOINT_LEASE_TTL_MILLIS)
            .contains(&params.checkpoint_lease_ttl_millis)
        {
            return Err(InstallSettingsError::CheckpointLeaseTtlOutOfBounds {
                actual_millis: params.checkpoint_lease_ttl_millis,
                min_millis: MIN_CHECKPOINT_LEASE_TTL_MILLIS,
                max_millis: MAX_CHECKPOINT_LEASE_TTL_MILLIS,
            });
        }
        if !(MIN_INSTALL_ARTIFACT_BYTES..=MAX_INSTALL_ARTIFACT_BYTES)
            .contains(&params.max_install_artifact_bytes)
        {
            return Err(InstallSettingsError::MaxInstallArtifactBytesOutOfBounds {
                actual_bytes: params.max_install_artifact_bytes,
                min_bytes: MIN_INSTALL_ARTIFACT_BYTES,
                max_bytes: MAX_INSTALL_ARTIFACT_BYTES,
            });
        }
        match params.default_operating_mode {
            InstallOperatingMode::CacheOnly => {
                if params.default_identity_onboarding != IdentityOnboardingMode::DisabledCacheOnly {
                    return Err(InstallSettingsError::CacheOnlyForbidsIdentityOnboarding {
                        identity_onboarding: params.default_identity_onboarding,
                    });
                }
            }
            InstallOperatingMode::FullNetworked => {
                if params.default_identity_onboarding == IdentityOnboardingMode::DisabledCacheOnly {
                    return Err(InstallSettingsError::FullNetworkedRequiresIdentityOnboarding);
                }
            }
        }
        let default_store_root_layout = StoreRootLayoutFormDescriptor::try_new(
            StoreRootLayoutFormDescriptorConstructorParams {
                root_scopes: params.root_scopes,
                ipc_endpoint_scope: params.ipc_endpoint_scope,
            },
        )
        .map_err(InstallSettingsError::Declaration)?;

        if params.service_elevation_policy == ServiceElevationPolicy::RequireUserServiceOnly {
            for root in InstallStoreRootKind::ALL {
                if default_store_root_layout.root_scopes().get(&root)
                    == Some(&StorePermissionScope::ServicePrincipalScoped)
                {
                    return Err(
                        InstallSettingsError::UserOnlyElevationForbidsServicePrincipalScope {
                            target: root.name(),
                        },
                    );
                }
            }
            if default_store_root_layout.ipc_endpoint_scope()
                == StorePermissionScope::ServicePrincipalScoped
            {
                return Err(
                    InstallSettingsError::UserOnlyElevationForbidsServicePrincipalScope {
                        target: InstallSettingsField::IpcEndpointScope.name(),
                    },
                );
            }
        }
        Ok(Self {
            schema_version: params.schema_version,
            active_probe_timeout_millis: params.active_probe_timeout_millis,
            checkpoint_lease_ttl_millis: params.checkpoint_lease_ttl_millis,
            max_install_artifact_bytes: params.max_install_artifact_bytes,
            service_elevation_policy: params.service_elevation_policy,
            default_operating_mode: params.default_operating_mode,
            default_swarm_provisioning: params.default_swarm_provisioning,
            default_identity_onboarding: params.default_identity_onboarding,
            default_release_compatibility_set_form: params.default_release_compatibility_set_form,
            default_store_root_layout,
        })
    }

    /// Narrows untrusted JSON bytes under pre-parse byte and UTF-8 ceilings (`XA-01`) and delegates to [`Self::admit_json_value`].
    pub fn admit_json_bytes(json_bytes: &[u8]) -> SettingsReturn {
        if json_bytes.is_empty() {
            return Err(InstallSettingsError::EmptyJsonDocument);
        }
        if json_bytes.len() > MAX_SETTINGS_JSON_BYTES {
            return Err(InstallSettingsError::JsonByteLengthExceedsMaximum {
                actual_bytes: json_bytes.len(),
                max_bytes: MAX_SETTINGS_JSON_BYTES,
            });
        }
        let text =
            std::str::from_utf8(json_bytes).map_err(|error| InstallSettingsError::InvalidUtf8 {
                valid_up_to: error.valid_up_to(),
            })?;
        let value: Value =
            serde_json::from_str(text).map_err(|error| InstallSettingsError::MalformedJson {
                message: error.to_string(),
            })?;
        Self::admit_json_value(&value)
    }

    /// Narrows a parsed [`serde_json::Value`] under [`MAX_SETTINGS_JSON_DEPTH`], unknown-field refusal, strict type narrowing, and [`Self::try_new`].
    pub fn admit_json_value(value: &Value) -> SettingsReturn {
        verify_json_depth(value)?;
        let Some(map) = value.as_object() else {
            return Err(InstallSettingsError::ExpectedJsonObject);
        };
        for key in map.keys() {
            if !InstallSettingsField::ALL
                .iter()
                .any(|field| field.name() == key.as_str())
            {
                return Err(InstallSettingsError::UnknownField {
                    field_name: key.clone(),
                });
            }
        }
        let schema_version = match map.get(InstallSettingsField::SchemaVersion.name()) {
            None => SETTINGS_SCHEMA_VERSION,
            Some(raw) => raw.as_u64().and_then(|v| u32::try_from(v).ok()).ok_or(
                InstallSettingsError::InvalidFieldType {
                    field: InstallSettingsField::SchemaVersion,
                    expected_type: "u32",
                },
            )?,
        };
        let active_probe_timeout_millis = optional_u64_field(
            map,
            InstallSettingsField::ActiveProbeTimeoutMillis,
            DEFAULT_ACTIVE_PROBE_TIMEOUT_MILLIS,
        )?;
        let checkpoint_lease_ttl_millis = optional_u64_field(
            map,
            InstallSettingsField::CheckpointLeaseTtlMillis,
            DEFAULT_CHECKPOINT_LEASE_TTL_MILLIS,
        )?;
        let max_install_artifact_bytes = optional_u64_field(
            map,
            InstallSettingsField::MaxInstallArtifactBytes,
            DEFAULT_MAX_INSTALL_ARTIFACT_BYTES,
        )?;
        let service_elevation_policy =
            match optional_str_field(map, InstallSettingsField::ServiceElevationPolicy)? {
                None => ServiceElevationPolicy::PreferUserServiceFallback,
                Some(raw) => ServiceElevationPolicy::try_from_name(raw)?,
            };
        let default_operating_mode =
            match optional_str_field(map, InstallSettingsField::DefaultOperatingMode)? {
                None => InstallOperatingMode::FullNetworked,
                Some(raw) => InstallOperatingMode::try_from_name(raw).map_err(|_err| {
                    InstallSettingsError::UnknownIdentifierValue {
                        field: InstallSettingsField::DefaultOperatingMode,
                        unrecognized_value: raw.to_owned(),
                    }
                })?,
            };
        let default_swarm_provisioning =
            match optional_str_field(map, InstallSettingsField::DefaultSwarmProvisioning)? {
                None => SwarmClientProvisioningMode::OwnedDefault,
                Some(raw) => SwarmClientProvisioningMode::try_from_name(raw).map_err(|_err| {
                    InstallSettingsError::UnknownIdentifierValue {
                        field: InstallSettingsField::DefaultSwarmProvisioning,
                        unrecognized_value: raw.to_owned(),
                    }
                })?,
            };
        let default_identity_onboarding =
            match optional_str_field(map, InstallSettingsField::DefaultIdentityOnboarding)? {
                None => match default_operating_mode {
                    InstallOperatingMode::CacheOnly => IdentityOnboardingMode::DisabledCacheOnly,
                    InstallOperatingMode::FullNetworked => {
                        IdentityOnboardingMode::CreateNewIdentity
                    }
                },
                Some(raw) => IdentityOnboardingMode::try_from_name(raw).map_err(|_err| {
                    InstallSettingsError::UnknownIdentifierValue {
                        field: InstallSettingsField::DefaultIdentityOnboarding,
                        unrecognized_value: raw.to_owned(),
                    }
                })?,
            };
        let default_release_compatibility_set_form = match optional_str_field(
            map,
            InstallSettingsField::DefaultReleaseCompatibilitySetForm,
        )? {
            None => ReleaseCompatibilitySetFormDescriptor::DualStage,
            Some(raw) => {
                ReleaseCompatibilitySetFormDescriptor::try_from_name(raw).map_err(|_err| {
                    InstallSettingsError::UnknownIdentifierValue {
                        field: InstallSettingsField::DefaultReleaseCompatibilitySetForm,
                        unrecognized_value: raw.to_owned(),
                    }
                })?
            }
        };
        let root_scopes = parse_store_root_scopes(map)?;
        let ipc_endpoint_scope =
            match optional_str_field(map, InstallSettingsField::IpcEndpointScope)? {
                None => StorePermissionScope::CurrentPrincipalOnly,
                Some(raw) => StorePermissionScope::try_from_name(raw).map_err(|_err| {
                    InstallSettingsError::UnknownIdentifierValue {
                        field: InstallSettingsField::IpcEndpointScope,
                        unrecognized_value: raw.to_owned(),
                    }
                })?,
            };

        Self::try_new(SettingsConstructorParams {
            schema_version,
            active_probe_timeout_millis,
            checkpoint_lease_ttl_millis,
            max_install_artifact_bytes,
            service_elevation_policy,
            default_operating_mode,
            default_swarm_provisioning,
            default_identity_onboarding,
            default_release_compatibility_set_form,
            root_scopes,
            ipc_endpoint_scope,
        })
    }

    /// Returns the validated configuration document schema version.
    #[must_use]
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Returns the validated active end-to-end readiness probe timeout in milliseconds.
    #[must_use]
    pub const fn active_probe_timeout_millis(&self) -> u64 {
        self.active_probe_timeout_millis
    }

    /// Returns the validated durable checkpoint lease TTL in milliseconds.
    #[must_use]
    pub const fn checkpoint_lease_ttl_millis(&self) -> u64 {
        self.checkpoint_lease_ttl_millis
    }

    /// Returns the validated signed native artifact byte ceiling.
    #[must_use]
    pub const fn max_install_artifact_bytes(&self) -> u64 {
        self.max_install_artifact_bytes
    }

    /// Returns the validated host daemon service elevation policy.
    #[must_use]
    pub const fn service_elevation_policy(&self) -> ServiceElevationPolicy {
        self.service_elevation_policy
    }

    /// Returns the validated default operating mode.
    #[must_use]
    pub const fn default_operating_mode(&self) -> InstallOperatingMode {
        self.default_operating_mode
    }

    /// Returns the validated default swarm client provisioning mode.
    #[must_use]
    pub const fn default_swarm_provisioning(&self) -> SwarmClientProvisioningMode {
        self.default_swarm_provisioning
    }

    /// Returns the validated default identity onboarding mode.
    #[must_use]
    pub const fn default_identity_onboarding(&self) -> IdentityOnboardingMode {
        self.default_identity_onboarding
    }

    /// Returns the validated default release compatibility set form descriptor.
    #[must_use]
    pub const fn default_release_compatibility_set_form(
        &self,
    ) -> ReleaseCompatibilitySetFormDescriptor {
        self.default_release_compatibility_set_form
    }

    /// Borrows the validated six-store-root and IPC permission layout form descriptor.
    #[must_use]
    pub const fn default_store_root_layout(&self) -> &StoreRootLayoutFormDescriptor {
        &self.default_store_root_layout
    }

    /// Returns the fixed settlement outcome record version ([`SettlementOutcomeRecordVersion::V1`]).
    #[must_use]
    pub const fn outcome_record_version(&self) -> SettlementOutcomeRecordVersion {
        SettlementOutcomeRecordVersion::V1
    }

    /// Returns the fixed default idempotency scope ([`ExecutionIdempotencyScopeKind::StageExecution`]).
    #[must_use]
    pub const fn default_idempotency_scope(&self) -> ExecutionIdempotencyScopeKind {
        ExecutionIdempotencyScopeKind::StageExecution
    }

    /// Returns `true` when `facility` is admitted under [`Self::service_elevation_policy`].
    #[must_use]
    pub const fn admits_service_facility(&self, facility: ServiceFacilityKind) -> bool {
        if facility.requires_elevation() {
            self.service_elevation_policy.permits_elevated_facility()
        } else {
            true
        }
    }

    /// Returns `true` when `byte_length` lies within `[MIN_INSTALL_ARTIFACT_BYTES, self.max_install_artifact_bytes]`.
    #[must_use]
    pub const fn admits_artifact_byte_length(&self, byte_length: u64) -> bool {
        byte_length >= MIN_INSTALL_ARTIFACT_BYTES && byte_length <= self.max_install_artifact_bytes
    }
}
