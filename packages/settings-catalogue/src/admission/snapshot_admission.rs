//! Boundary read-only snapshot admission [`AdmittedSettingsSnapshot::try_new`] in [`super`].

use crate::error::{SettingsDocumentParseFailureKind, SettingsLocalRefusalCause};

use super::admit_invariants::{check_effective_invariants, check_readonly_snapshot_entry_rules};
use super::admit_mutation::{enrich_error_context, refuse};
use super::interface_identifiers::AdmittedSettingsSnapshotReturn;
use super::interface_mutation::{
    AdmittedSettingsSnapshot, AdmittedSettingsSnapshotConstructorParams,
};

impl AdmittedSettingsSnapshot {
    /// Validates a non-empty persisted settings snapshot across mutability, value-domain, required-member-set, stricter-only settlement-tier, non-coinciding `ST-02` store-root, composition-policy, and `PCN-CACHE-ONLY-MODE` invariants without requiring `XA-02` mutation local-presence or `RootDeviceOnly` mutator authority (`ST-01`, `ST-02`, `ST-03`, `ST-04`, `ST-08`, `SI-19`, `SI-20`, `PCN-CACHE-ONLY-MODE`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: ST-01, ST-02, ST-03@v2, ST-08, SI-19, SI-20, PCN-CACHE-ONLY-MODE, BRANCH-ADMITTED-SNAPSHOT-TRY-NEW-VALID, BRANCH-ADMITTED-SNAPSHOT-TRY-NEW-REFUSED
    /// // Contract: AdmittedSettingsSnapshot::try_new validates non-empty persisted snapshots without requiring XA-02 presence or RootDeviceOnly mutator authority, admitting valid mutable entries and refusing empty snapshots fail-closed attributed to params.surface.
    /// // Arrange: a valid SettingsAdmissionPolicyContext on DeviceRole::Reader with six distinct POSIX store roots, a non-empty mutable entry map, and an empty entry map.
    /// // Act: invoke AdmittedSettingsSnapshot::try_new on both valid and empty parameter bundles.
    /// // Assert: valid entries return Ok(AdmittedSettingsSnapshot) matching entries(); empty entries return Err with EmptyDocument attributed to SettingsSurfaceIdentifier::Cli.
    /// use std::collections::BTreeMap;
    /// use custody_port::declaration::DeviceRole;
    /// use firewall_port::declaration::FirewallPortMappingPolicy;
    /// use platform_paths_port::declaration::{PathSyntaxKind, StoreRootKind};
    /// use protocol_products::deployment_identity::SettlementTierIdentifier;
    /// use seed_host_port::declaration::SeedHostIdentifier;
    /// use settings_catalogue::admission::{
    ///     AdmittedSettingsSnapshot, AdmittedSettingsSnapshotConstructorParams, SettingValue,
    ///     SettingsAdmissionPolicyContext, ValidatedDeploymentTierFloor,
    ///     ValidatedPublisherIssuancePolicy, ValidatedPublisherIssuanceSpec,
    ///     ValidatedPublisherIssuanceSpecParams, ValidatedSettingsAdmissionPolicyContextParams,
    ///     ValidatedStoreRootPath, ValidatedStoreRootPathConstructorParams, ValidatedStoreRootSet,
    ///     ValidatedStoreRootSetConstructorParams,
    /// };
    /// use settings_catalogue::declaration::{
    ///     ChainNetworkProfileIdentifier, InstrumentationLevelIdentifier, SettingIdentifier,
    ///     SettingsSurfaceIdentifier, TraceExportTargetIdentifier,
    /// };
    /// use settings_catalogue::error::{
    ///     SettingsCatalogueErrorCause, SettingsCatalogueRefusalKind,
    ///     SettingsDocumentParseFailureKind,
    /// };
    ///
    /// // Arrange
    /// let mut roots = BTreeMap::new();
    /// for (root, suffix) in [
    ///     (StoreRootKind::Config, "config"),
    ///     (StoreRootKind::PlaintextCas, "cas"),
    ///     (StoreRootKind::CiphertextStore, "ciphertext"),
    ///     (StoreRootKind::JobStore, "jobs"),
    ///     (StoreRootKind::LogsAndMetrics, "logs"),
    ///     (StoreRootKind::Temporary, "tmp"),
    /// ] {
    ///     let path = ValidatedStoreRootPath::try_new(ValidatedStoreRootPathConstructorParams {
    ///         store_root: root,
    ///         path_syntax: PathSyntaxKind::PosixAbsolute,
    ///         raw_path: format!("/var/lib/chaintorrent/{suffix}"),
    ///     })?;
    ///     roots.insert(root, path);
    /// }
    /// let store_roots = ValidatedStoreRootSet::try_new(ValidatedStoreRootSetConstructorParams {
    ///     path_syntax: PathSyntaxKind::PosixAbsolute,
    ///     roots,
    /// })?;
    /// let policy_context = SettingsAdmissionPolicyContext::from_validated(
    ///     ValidatedSettingsAdmissionPolicyContextParams {
    ///         tier_floor: ValidatedDeploymentTierFloor::Unpriced {
    ///             minimum_tier: SettlementTierIdentifier::Included,
    ///         },
    ///         device_role: DeviceRole::Reader,
    ///         current_network_profile: ChainNetworkProfileIdentifier::BaseMainnet,
    ///         current_external_wallet: None,
    ///         current_publisher_issuance_policy: ValidatedPublisherIssuancePolicy::from_validated(
    ///             ValidatedPublisherIssuanceSpecParams {
    ///                 spec: ValidatedPublisherIssuanceSpec::NotAvailableForSale,
    ///             },
    ///         ),
    ///         current_cache_only_mode: false,
    ///         current_automatic_grant_requests: false,
    ///         current_prefetch_ciphertext: false,
    ///         current_first_finder_bootstrap: false,
    ///         current_port_mapping_policy: FirewallPortMappingPolicy::Off,
    ///         current_instrumentation_level: InstrumentationLevelIdentifier::LocalOnly,
    ///         current_trace_export_target: TraceExportTargetIdentifier::None,
    ///         current_seed_host_member: SeedHostIdentifier::Owned,
    ///         current_rqbit_endpoint_present: false,
    ///         current_store_roots: store_roots,
    ///         stage_idempotency_key: None,
    ///         fencing_token: None,
    ///     },
    /// );
    /// let mut entries = BTreeMap::new();
    /// entries.insert(
    ///     SettingIdentifier::PinLiveProjectArtifacts,
    ///     SettingValue::BooleanToggle(true),
    /// );
    ///
    /// // Act
    /// let snapshot = AdmittedSettingsSnapshot::try_new(AdmittedSettingsSnapshotConstructorParams {
    ///     entries: entries.clone(),
    ///     policy_context: policy_context.clone(),
    ///     surface: SettingsSurfaceIdentifier::Cli,
    /// })?;
    /// let empty_err = AdmittedSettingsSnapshot::try_new(AdmittedSettingsSnapshotConstructorParams {
    ///     entries: BTreeMap::new(),
    ///     policy_context,
    ///     surface: SettingsSurfaceIdentifier::Cli,
    /// })
    /// .expect_err("empty snapshot must be refused");
    ///
    /// // Assert
    /// assert_eq!(snapshot.entries(), &entries);
    /// assert_eq!(
    ///     empty_err.kind(),
    ///     SettingsCatalogueRefusalKind::DocumentParseFailure
    /// );
    /// assert_eq!(
    ///     empty_err.context().and_then(|c| c.surface()),
    ///     Some(SettingsSurfaceIdentifier::Cli)
    /// );
    /// assert_eq!(
    ///     empty_err.cause(),
    ///     &SettingsCatalogueErrorCause::DocumentParseFailure {
    ///         kind: SettingsDocumentParseFailureKind::EmptyDocument,
    ///         setting: None,
    ///     }
    /// );
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn try_new(
        params: AdmittedSettingsSnapshotConstructorParams,
    ) -> AdmittedSettingsSnapshotReturn {
        let AdmittedSettingsSnapshotConstructorParams {
            entries,
            policy_context,
            surface,
        } = params;
        if entries.is_empty() {
            return Err(refuse(
                &policy_context,
                surface,
                None,
                None,
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::EmptyDocument,
                    setting: None,
                },
                None,
            ));
        }
        for (setting, value) in &entries {
            if let Err(err) =
                check_readonly_snapshot_entry_rules(*setting, value, &policy_context, surface)
            {
                return Err(enrich_error_context(err, &policy_context, surface, None));
            }
        }
        if let Err(err) = check_effective_invariants(&entries, &policy_context, surface) {
            return Err(enrich_error_context(err, &policy_context, surface, None));
        }
        Ok(Self { entries })
    }
}
