//! Secret-free deterministic V1 JSON encoding and accessors for [`EncodedSettingsDocument`] in [`super`].

use serde_json::{Map, Value};

use crate::declaration::{SettingsDocumentVersion, SettingsSurfaceIdentifier};
use crate::error::{
    LocalRefusalSettingsErrorParams, ScopedSettingsCatalogueFailureContextParams,
    SettingsCatalogueError, SettingsCatalogueFailureContext, SettingsCatalogueFailureScope,
    SettingsDocumentParseFailureKind, SettingsLocalRefusalCause,
};

use super::interface::{
    EncodedSettingsDocument, EncodedSettingsDocumentConstructorParams,
    EncodedSettingsDocumentReturn, SettingsDocumentByteCeiling, SettingsDocumentKind,
    SettingsDocumentMetadata, SettingsDocumentTimestamp, SettingsDocumentV1Field,
};
use super::scan::{SecretScanError, scan_json_value_for_secrets};

fn build_encode_refusal_error(
    surface: SettingsSurfaceIdentifier,
    cause: SettingsLocalRefusalCause,
) -> SettingsCatalogueError {
    SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
        cause,
        context: Some(SettingsCatalogueFailureContext::from_scope(
            ScopedSettingsCatalogueFailureContextParams {
                scope: SettingsCatalogueFailureScope::Unscoped {
                    scope: None,
                    consent_item: None,
                    store_root: None,
                },
                surface: Some(surface),
                consent_operation: None,
                table_id: None,
                stage_idempotency_key: None,
                fencing_token: None,
            },
        )),
        unconsumed_single_use_input: None,
    })
}

fn encode_refusal(
    surface: SettingsSurfaceIdentifier,
    cause: SettingsLocalRefusalCause,
) -> SettingsCatalogueError {
    let err = build_encode_refusal_error(surface, cause);
    tracing::warn!(
        target: "settings_catalogue::document_codec",
        stage = "document_codec",
        surface = surface.name(),
        refusal_kind = err.kind().name(),
        capability = err.capability().name(),
        recovery_action = err.recovery_action().name(),
        "settings_document_encode_refused"
    );
    err
}

pub(super) fn encode_entries_json(
    schema_version: SettingsDocumentVersion,
    document_kind: SettingsDocumentKind,
    exported_at_unix_millis: SettingsDocumentTimestamp,
    max_document_bytes: SettingsDocumentByteCeiling,
    surface: SettingsSurfaceIdentifier,
    entries_json: Vec<Value>,
) -> EncodedSettingsDocumentReturn {
    let span = tracing::info_span!(
        target: "settings_catalogue::document_codec",
        "encode_settings_document",
        stage = "document_codec",
        schema_version = schema_version.name(),
        document_kind = document_kind.name(),
        surface = surface.name(),
    );
    let _entered = span.enter();

    if entries_json.is_empty() {
        return Err(encode_refusal(
            surface,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::EmptyDocument,
                setting: None,
            },
        ));
    }

    let entry_count = entries_json.len();
    let doc_value = match schema_version {
        SettingsDocumentVersion::V1 => {
            let mut root = Map::new();
            root.insert(
                SettingsDocumentV1Field::SchemaVersion.name().to_owned(),
                Value::String(schema_version.name().to_owned()),
            );
            root.insert(
                SettingsDocumentV1Field::DocumentKind.name().to_owned(),
                Value::String(document_kind.name().to_owned()),
            );
            root.insert(
                SettingsDocumentV1Field::ExportedAtUnixMillis
                    .name()
                    .to_owned(),
                Value::from(exported_at_unix_millis.unix_millis()),
            );
            root.insert(
                SettingsDocumentV1Field::Entries.name().to_owned(),
                Value::Array(entries_json),
            );
            Value::Object(root)
        }
    };

    if let Err(scan_err) = scan_json_value_for_secrets(&doc_value) {
        let cause = match scan_err {
            SecretScanError::SecretDetected {
                material_kind,
                custody_class,
            } => SettingsLocalRefusalCause::SecretMaterialRefused {
                material_kind,
                custody_class,
            },
            SecretScanError::BudgetExceeded => SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::SerializationFailed,
                setting: None,
            },
        };
        return Err(encode_refusal(surface, cause));
    }

    let Ok(canonical_json) = serde_json::to_string(&doc_value) else {
        return Err(encode_refusal(
            surface,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::SerializationFailed,
                setting: None,
            },
        ));
    };

    let actual_bytes = canonical_json.len();
    let ceiling_exceeded = match u32::try_from(actual_bytes) {
        Ok(len_u32) => len_u32 > max_document_bytes.max_bytes(),
        Err(_) => true,
    };
    if ceiling_exceeded {
        let max_bytes = max_document_bytes.max_bytes();
        let err = build_encode_refusal_error(
            surface,
            SettingsLocalRefusalCause::DocumentCeilingExceeded {
                actual_bytes,
                max_bytes,
            },
        );
        tracing::warn!(
            target: "settings_catalogue::document_codec",
            stage = "document_codec",
            surface = surface.name(),
            refusal_kind = err.kind().name(),
            capability = err.capability().name(),
            recovery_action = err.recovery_action().name(),
            byte_length = actual_bytes,
            max_bytes,
            "settings_document_encode_refused"
        );
        return Err(err);
    }

    tracing::info!(
        target: "settings_catalogue::document_codec",
        stage = "document_codec",
        schema_version = schema_version.name(),
        document_kind = document_kind.name(),
        surface = surface.name(),
        entry_count,
        byte_length = actual_bytes,
        "settings_document_encoded"
    );

    Ok(EncodedSettingsDocument {
        metadata: SettingsDocumentMetadata {
            schema_version,
            document_kind,
            exported_at_unix_millis,
        },
        max_document_bytes,
        entry_count,
        canonical_json,
    })
}

impl EncodedSettingsDocument {
    /// Encodes an already-admitted settings snapshot into a deterministic, secret-free additive-versioned JSON document (`ST-04`, `ST-08`, `IC-04`, `XA-01`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: ST-03, ST-04, ST-08, IC-04, XA-01, BRANCH-ENCODE-SUCCESS, BRANCH-IMPORT-SUCCESS, BRANCH-ADMITTED-DOCUMENT-INSPECTION-AND-PARTS
    /// // Contract: EncodedSettingsDocument::try_new encodes an admitted snapshot into deterministic secret-free V1 JSON that round-trips losslessly through import_settings_document into AdmittedSettingsDocument.
    /// // Arrange: a valid AdmittedSettingsSnapshot, SettingsDocumentTimestamp, Standard64KiB ceiling, and authenticated presence-bearing caller.
    /// // Act: encode with EncodedSettingsDocument::try_new, import via import_settings_document, inspect accessors, and consume via into_parts().
    /// // Assert: encoded JSON fits within ceiling, imported document matches original metadata and entries, and presence nonce is preserved intact.
    /// use std::collections::BTreeMap;
    /// use std::num::NonZeroU64;
    /// use boundary_wrappers::single_use_wrapper::{
    ///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    ///     SingleUseWrapperConstructorParams,
    /// };
    /// use custody_port::declaration::DeviceRole;
    /// use firewall_port::declaration::FirewallPortMappingPolicy;
    /// use ipc_port::declaration::IpcPresenceConfirmationSurface;
    /// use platform_paths_port::declaration::{PathSyntaxKind, StoreRootKind};
    /// use protocol_products::deployment_identity::{
    ///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    ///     PrincipalIdFormDescriptor, PrincipalIdView, SettlementTierIdentifier,
    /// };
    /// use seed_host_port::declaration::SeedHostIdentifier;
    /// use settings_catalogue::admission::{
    ///     AdmittedSettingsSnapshot, AdmittedSettingsSnapshotConstructorParams, SettingValue,
    ///     SettingsAdmissionCaller, SettingsAdmissionDeps, SettingsAdmissionParams,
    ///     SettingsAdmissionPolicyContext, ValidatedCallerAuthority, ValidatedDeploymentTierFloor,
    ///     ValidatedPresenceConfirmationNonce, ValidatedPresenceConfirmationNonceConstructorParams,
    ///     ValidatedPublisherIssuancePolicy, ValidatedPublisherIssuanceSpec,
    ///     ValidatedPublisherIssuanceSpecParams, ValidatedSettingsAdmissionCallerParams,
    ///     ValidatedSettingsAdmissionPolicyContextParams, ValidatedStoreRootPath,
    ///     ValidatedStoreRootPathConstructorParams, ValidatedStoreRootSet,
    ///     ValidatedStoreRootSetConstructorParams, admit_settings_mutation,
    /// };
    /// use settings_catalogue::declaration::{
    ///     ChainNetworkProfileIdentifier, InstrumentationLevelIdentifier, SettingIdentifier,
    ///     SettingsDocumentVersion, SettingsSurfaceIdentifier, TraceExportTargetIdentifier,
    /// };
    /// use settings_catalogue::document_codec::{
    ///     DocumentCeilingPresetParams, EncodedSettingsDocument,
    ///     EncodedSettingsDocumentConstructorParams, ImportSettingsDocumentDeps,
    ///     ImportSettingsDocumentParams, ImportSettingsDocumentPayload, SettingsDocumentByteCeiling,
    ///     SettingsDocumentCeilingPreset, SettingsDocumentKind, SettingsDocumentMetadata,
    ///     SettingsDocumentTimestamp, ValidatedSettingsDocumentTimestampParams,
    ///     import_settings_document,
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
    ///         device_role: DeviceRole::Root,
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
    /// let snapshot = AdmittedSettingsSnapshot::try_new(AdmittedSettingsSnapshotConstructorParams {
    ///     entries: entries.clone(),
    ///     policy_context: policy_context.clone(),
    ///     surface: SettingsSurfaceIdentifier::Cli,
    /// })?;
    /// let timestamp = SettingsDocumentTimestamp::from_nonzero(ValidatedSettingsDocumentTimestampParams {
    ///     unix_millis: NonZeroU64::new(1_700_000_000_000).expect("non-zero"),
    /// });
    /// let ceiling = SettingsDocumentByteCeiling::from_preset(DocumentCeilingPresetParams {
    ///     preset: SettingsDocumentCeilingPreset::Standard64KiB,
    /// });
    /// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
    ///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
    ///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
    ///         bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
    ///     }),
    /// })?;
    /// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
    ///     form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
    ///         material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
    ///         declared_byte_length: 32,
    ///     },
    ///     material: SingleUseMaterial::Public(vec![0x42_u8; 32]),
    /// })?;
    /// let nonce = ValidatedPresenceConfirmationNonce::try_new(
    ///     ValidatedPresenceConfirmationNonceConstructorParams {
    ///         surface: SettingsSurfaceIdentifier::Cli,
    ///         setting: None,
    ///         scope: None,
    ///         wrapper,
    ///     },
    /// )?;
    /// let caller = SettingsAdmissionCaller::from_validated(ValidatedSettingsAdmissionCallerParams {
    ///     surface: SettingsSurfaceIdentifier::Cli,
    ///     authority: ValidatedCallerAuthority::ControlPrincipalWithPresence {
    ///         principal,
    ///         confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    ///         presence_nonce: nonce,
    ///     },
    /// });
    ///
    /// // Act
    /// let encoded = EncodedSettingsDocument::try_new(EncodedSettingsDocumentConstructorParams {
    ///     schema_version: SettingsDocumentVersion::V1,
    ///     document_kind: SettingsDocumentKind::Export,
    ///     exported_at_unix_millis: timestamp,
    ///     max_document_bytes: ceiling,
    ///     surface: SettingsSurfaceIdentifier::Cli,
    ///     snapshot,
    /// })?;
    /// let admitted = import_settings_document(
    ///     &ImportSettingsDocumentDeps {
    ///         admission_deps: SettingsAdmissionDeps {},
    ///         admit_settings_mutation,
    ///     },
    ///     ImportSettingsDocumentParams {
    ///         max_document_bytes: ceiling,
    ///         expected_kind: Some(SettingsDocumentKind::Export),
    ///         admission_params: SettingsAdmissionParams {
    ///             policy_context,
    ///             caller,
    ///         },
    ///     },
    ///     ImportSettingsDocumentPayload::UntrustedBytes(encoded.as_bytes().to_vec()),
    /// )?;
    /// let expected_meta = SettingsDocumentMetadata {
    ///     schema_version: SettingsDocumentVersion::V1,
    ///     document_kind: SettingsDocumentKind::Export,
    ///     exported_at_unix_millis: timestamp,
    /// };
    ///
    /// // Assert
    /// assert!(encoded.as_bytes().len() <= usize::try_from(ceiling.max_bytes())?);
    /// assert_eq!(encoded.metadata(), expected_meta);
    /// assert_eq!(encoded.entry_count(), 1);
    /// assert_eq!(admitted.metadata(), expected_meta);
    /// assert_eq!(admitted.admitted_snapshot().entries(), &entries);
    /// assert!(admitted.has_presence_nonce());
    /// let parts = admitted.into_parts();
    /// assert_eq!(parts.metadata, expected_meta);
    /// assert!(parts.presence_nonce.is_some());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn try_new(
        params: EncodedSettingsDocumentConstructorParams,
    ) -> EncodedSettingsDocumentReturn {
        let entries_json = if params.snapshot.entries().is_empty() {
            Vec::new()
        } else {
            params.snapshot.to_json_entries()
        };
        encode_entries_json(
            params.schema_version,
            params.document_kind,
            params.exported_at_unix_millis,
            params.max_document_bytes,
            params.surface,
            entries_json,
        )
    }

    /// Returns the validated envelope metadata header.
    #[must_use]
    pub const fn metadata(&self) -> SettingsDocumentMetadata {
        self.metadata
    }

    /// Returns the validated byte ceiling enforced when encoding this document.
    #[must_use]
    pub const fn max_document_bytes(&self) -> SettingsDocumentByteCeiling {
        self.max_document_bytes
    }

    /// Returns the count of serialized setting entries.
    #[must_use]
    pub const fn entry_count(&self) -> usize {
        self.entry_count
    }

    /// Borrows the deterministic canonical UTF-8 JSON document text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.canonical_json.as_str()
    }

    /// Borrows the deterministic canonical UTF-8 JSON document bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.canonical_json.as_bytes()
    }

    /// Consumes this encoded document and returns its owned canonical UTF-8 JSON string.
    #[must_use]
    pub fn into_json_string(self) -> String {
        self.canonical_json
    }

    /// Consumes this encoded document and returns its owned canonical UTF-8 JSON byte vector.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.canonical_json.into_bytes()
    }
}
