//! `test-support` `Option`-override builders, standalone function mocks, and configurable [`StubBackupExportPresenceVerifier`] for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use at_rest_cipher_port::call::AtRestCipherCallDeps;
use at_rest_cipher_port::declaration::AtRestCipherIdentifier;
use chain_port::call::ChainCallDeps;
use chain_port::ledger_views::ChainIdentifier;
use credential_store_port::call::CredentialStoreCallDeps;
use credential_store_port::declaration::CredentialStoreIdentifier;
use custody_port::declaration::{
    CustodyBlobHeader, CustodyBlobHeaderOverrides, CustodyBlobVersion, CustodyRecordKind,
    CustodyUserPresenceMode, DeviceRole, build_custody_blob_header,
};
use entropy_port::call::EntropyCallDeps;
use entropy_port::declaration::EntropyIdentifier;
use filesystem_port::declaration::{FilesystemDeclaration, FilesystemIdentifier};
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStorePlanParams, IdempotencyStorePlanParamsOverrides,
    build_idempotency_store_plan_params,
};
use kdf_port::call::KdfCallDeps;
use kdf_port::declaration::KdfIdentifier;
use signature_port::call::SignatureCallDeps;
use signature_port::declaration::SignatureIdentifier;

use crate::error::{KeyringBackupExportPresenceReason, KeyringCustodyError};
use crate::settings::{
    DEFAULT_MAX_CUSTODY_BLOB_BYTES, DEFAULT_USER_PRESENCE_PROMPT_DEADLINE_MILLIS,
    KeyringCustodySettings, KeyringCustodySettingsOverrides, build_keyring_custody_settings,
};

use super::interface::{
    BackupExportPresenceFuture, BackupExportPresenceParams, BackupExportPresencePayload,
    CustodyBlobFrame, CustodyBlobFrameRegressionCase, DecodeCustodyBlobFrameDeps,
    DecodeCustodyBlobFrameParams, DecodeCustodyBlobFrameReturn, EncodeCustodyBlobFrameDeps,
    EncodeCustodyBlobFrameParams, EncodeCustodyBlobFramePayload, EncodeCustodyBlobFrameReturn,
    IBackupExportPresenceVerifier, KeyringCustodyAdapterDeps, KeyringCustodyAdapterParams,
    KeyringCustodyInnerPortSelectors, MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES,
    SharedBackupExportPresenceVerifier, SharedFilesystemPort,
};

pub use super::mock_proptest::{
    arb_malformed_custody_blob_frame_bytes, persisted_custody_blob_frame_regression_cases,
};

/// Configurable deterministic behavior for [`StubBackupExportPresenceVerifier`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StubBackupExportPresenceMode {
    /// Approves backup-export local presence immediately.
    Approve,
    /// Refuses backup-export local presence with the configured [`KeyringBackupExportPresenceReason`].
    Refuse(KeyringBackupExportPresenceReason),
    /// Leaves the presence future pending indefinitely so `tokio::time::pause()` deadline expiry tests trigger deterministically.
    PendingForever,
}

/// Configurable in-memory [`IBackupExportPresenceVerifier`] test substitute admitting deterministic approval, typed refusal, or deadline timeout without OS dialogs (`E-UX-05`, `XA-02`).
#[derive(Clone, Debug)]
pub struct StubBackupExportPresenceVerifier {
    mode: Arc<Mutex<StubBackupExportPresenceMode>>,
}

impl StubBackupExportPresenceVerifier {
    /// Constructs a [`StubBackupExportPresenceVerifier`] initialized to `mode`.
    #[must_use]
    pub fn new(mode: StubBackupExportPresenceMode) -> Self {
        Self {
            mode: Arc::new(Mutex::new(mode)),
        }
    }

    /// Replaces the active deterministic presence mode and returns the previous mode.
    #[must_use]
    pub fn set_mode(&self, next: StubBackupExportPresenceMode) -> StubBackupExportPresenceMode {
        let mut guard = match self.mode.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        std::mem::replace(&mut *guard, next)
    }

    /// Reads the active deterministic presence mode.
    #[must_use]
    pub fn mode(&self) -> StubBackupExportPresenceMode {
        let guard = match self.mode.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard
    }
}

impl IBackupExportPresenceVerifier for StubBackupExportPresenceVerifier {
    fn verify_backup_export_presence<'a>(
        &'a self,
        _params: BackupExportPresenceParams,
        _payload: BackupExportPresencePayload,
    ) -> BackupExportPresenceFuture<'a> {
        let mode = self.mode();
        Box::pin(async move {
            match mode {
                StubBackupExportPresenceMode::Approve => Ok(()),
                StubBackupExportPresenceMode::Refuse(reason) => Err(reason),
                StubBackupExportPresenceMode::PendingForever => std::future::pending().await,
            }
        })
    }
}

/// Optional field overrides for [`build_decode_custody_blob_frame_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeCustodyBlobFrameDepsOverrides {}

/// Builds a [`DecodeCustodyBlobFrameDeps`].
#[must_use]
pub const fn build_decode_custody_blob_frame_deps(
    _overrides: DecodeCustodyBlobFrameDepsOverrides,
) -> DecodeCustodyBlobFrameDeps {
    DecodeCustodyBlobFrameDeps {}
}

/// Optional field overrides for [`build_decode_custody_blob_frame_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodeCustodyBlobFrameParamsOverrides {
    /// Optional replacement `max_custody_blob_bytes`.
    pub max_custody_blob_bytes: Option<usize>,
    /// Optional replacement `expected_device_role`.
    pub expected_device_role: Option<DeviceRole>,
    /// Optional replacement `readable_blob_versions`.
    pub readable_blob_versions: Option<BTreeSet<CustodyBlobVersion>>,
    /// Optional replacement `expected_record_kind`.
    pub expected_record_kind: Option<Option<CustodyRecordKind>>,
}

/// Builds a valid [`DecodeCustodyBlobFrameParams`].
#[must_use]
pub fn build_decode_custody_blob_frame_params(
    overrides: DecodeCustodyBlobFrameParamsOverrides,
) -> DecodeCustodyBlobFrameParams {
    DecodeCustodyBlobFrameParams {
        max_custody_blob_bytes: overrides
            .max_custody_blob_bytes
            .unwrap_or(DEFAULT_MAX_CUSTODY_BLOB_BYTES),
        expected_device_role: overrides.expected_device_role.unwrap_or(DeviceRole::Root),
        readable_blob_versions: overrides
            .readable_blob_versions
            .unwrap_or_else(|| BTreeSet::from([CustodyBlobVersion::V1])),
        expected_record_kind: overrides.expected_record_kind.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_encode_custody_blob_frame_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EncodeCustodyBlobFrameDepsOverrides {}

/// Builds an [`EncodeCustodyBlobFrameDeps`].
#[must_use]
pub const fn build_encode_custody_blob_frame_deps(
    _overrides: EncodeCustodyBlobFrameDepsOverrides,
) -> EncodeCustodyBlobFrameDeps {
    EncodeCustodyBlobFrameDeps {}
}

/// Optional field overrides for [`build_encode_custody_blob_frame_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EncodeCustodyBlobFrameParamsOverrides {
    /// Optional replacement `max_custody_blob_bytes`.
    pub max_custody_blob_bytes: Option<usize>,
}

/// Builds a valid [`EncodeCustodyBlobFrameParams`].
#[must_use]
pub fn build_encode_custody_blob_frame_params(
    overrides: EncodeCustodyBlobFrameParamsOverrides,
) -> EncodeCustodyBlobFrameParams {
    EncodeCustodyBlobFrameParams {
        max_custody_blob_bytes: overrides
            .max_custody_blob_bytes
            .unwrap_or(DEFAULT_MAX_CUSTODY_BLOB_BYTES),
    }
}

/// Optional field overrides for [`build_encode_custody_blob_frame_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncodeCustodyBlobFramePayloadOverrides {
    /// Optional replacement `header`.
    pub header: Option<CustodyBlobHeader>,
    /// Optional replacement `ciphertext_bytes`.
    pub ciphertext_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`EncodeCustodyBlobFramePayload`].
#[must_use]
pub fn build_encode_custody_blob_frame_payload(
    overrides: EncodeCustodyBlobFramePayloadOverrides,
) -> EncodeCustodyBlobFramePayload {
    EncodeCustodyBlobFramePayload {
        header: overrides
            .header
            .unwrap_or_else(|| build_custody_blob_header(CustodyBlobHeaderOverrides::default())),
        ciphertext_bytes: overrides
            .ciphertext_bytes
            .unwrap_or_else(|| vec![0xA5_u8; MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES]),
    }
}

/// Optional field overrides for [`build_backup_export_presence_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BackupExportPresenceParamsOverrides {
    /// Optional replacement `device_role`.
    pub device_role: Option<DeviceRole>,
    /// Optional replacement `record_kind`.
    pub record_kind: Option<CustodyRecordKind>,
    /// Optional replacement `user_presence_mode`.
    pub user_presence_mode: Option<CustodyUserPresenceMode>,
    /// Optional replacement `prompt_deadline_millis`.
    pub prompt_deadline_millis: Option<u64>,
}

/// Builds a valid [`BackupExportPresenceParams`].
#[must_use]
pub fn build_backup_export_presence_params(
    overrides: BackupExportPresenceParamsOverrides,
) -> BackupExportPresenceParams {
    BackupExportPresenceParams {
        device_role: overrides.device_role.unwrap_or(DeviceRole::Root),
        record_kind: overrides
            .record_kind
            .unwrap_or(CustodyRecordKind::HolderSeed),
        user_presence_mode: overrides
            .user_presence_mode
            .unwrap_or(CustodyUserPresenceMode::InteractiveDaemonConfirmation),
        prompt_deadline_millis: overrides
            .prompt_deadline_millis
            .unwrap_or(DEFAULT_USER_PRESENCE_PROMPT_DEADLINE_MILLIS),
    }
}

/// Optional field overrides for [`build_backup_export_presence_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BackupExportPresencePayloadOverrides {}

/// Builds a [`BackupExportPresencePayload`].
#[must_use]
pub const fn build_backup_export_presence_payload(
    _overrides: BackupExportPresencePayloadOverrides,
) -> BackupExportPresencePayload {
    BackupExportPresencePayload {}
}

/// Optional field overrides for [`build_keyring_custody_inner_port_selectors`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyringCustodyInnerPortSelectorsOverrides {
    /// Optional replacement `credential_store`.
    pub credential_store: Option<CredentialStoreIdentifier>,
    /// Optional replacement `filesystem`.
    pub filesystem: Option<FilesystemIdentifier>,
    /// Optional replacement `idempotency_store`.
    pub idempotency_store: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement `idempotency_store_plan_params`.
    pub idempotency_store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Optional replacement `at_rest_cipher`.
    pub at_rest_cipher: Option<AtRestCipherIdentifier>,
    /// Optional replacement `entropy`.
    pub entropy: Option<EntropyIdentifier>,
    /// Optional replacement `kdf`.
    pub kdf: Option<KdfIdentifier>,
    /// Optional replacement `signature`.
    pub signature: Option<SignatureIdentifier>,
    /// Optional replacement `chain`.
    pub chain: Option<Option<ChainIdentifier>>,
}

/// Builds a valid [`KeyringCustodyInnerPortSelectors`].
#[must_use]
pub fn build_keyring_custody_inner_port_selectors(
    overrides: KeyringCustodyInnerPortSelectorsOverrides,
) -> KeyringCustodyInnerPortSelectors {
    KeyringCustodyInnerPortSelectors {
        credential_store: overrides
            .credential_store
            .unwrap_or(CredentialStoreIdentifier::LinuxSecretService),
        filesystem: overrides.filesystem.unwrap_or(FilesystemIdentifier::Os),
        idempotency_store: overrides
            .idempotency_store
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        idempotency_store_plan_params: overrides.idempotency_store_plan_params.unwrap_or_else(
            || build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides::default()),
        ),
        at_rest_cipher: overrides
            .at_rest_cipher
            .unwrap_or(AtRestCipherIdentifier::Aes256Gcm),
        entropy: overrides.entropy.unwrap_or(EntropyIdentifier::Os),
        kdf: overrides.kdf.unwrap_or(KdfIdentifier::Kmac256),
        signature: overrides.signature.unwrap_or(SignatureIdentifier::MlDsa87),
        chain: overrides.chain.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_keyring_custody_adapter_deps`].
#[derive(Clone, Default)]
pub struct KeyringCustodyAdapterDepsOverrides {
    /// Optional replacement `credential_store`.
    pub credential_store: Option<CredentialStoreCallDeps>,
    /// Optional replacement `idempotency_store`.
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement `at_rest_cipher`.
    pub at_rest_cipher: Option<AtRestCipherCallDeps>,
    /// Optional replacement `entropy`.
    pub entropy: Option<EntropyCallDeps>,
    /// Optional replacement `kdf`.
    pub kdf: Option<KdfCallDeps>,
    /// Optional replacement `signature`.
    pub signature: Option<SignatureCallDeps>,
    /// Optional replacement `chain`.
    pub chain: Option<Option<ChainCallDeps>>,
    /// Optional replacement `backup_export_presence`.
    pub backup_export_presence: Option<SharedBackupExportPresenceVerifier>,
}

/// Builds a [`KeyringCustodyAdapterDeps`] from handed filesystem collaborator handle and declaration ahead of optional inner-port overrides.
#[must_use]
pub fn build_keyring_custody_adapter_deps(
    filesystem_port: SharedFilesystemPort,
    filesystem_declaration: FilesystemDeclaration,
    overrides: KeyringCustodyAdapterDepsOverrides,
) -> KeyringCustodyAdapterDeps {
    KeyringCustodyAdapterDeps {
        credential_store: overrides
            .credential_store
            .unwrap_or(CredentialStoreCallDeps {
                members: BTreeMap::new(),
            }),
        filesystem_port,
        filesystem_declaration,
        idempotency_store: overrides
            .idempotency_store
            .unwrap_or(IdempotencyStoreCallDeps {
                members: BTreeMap::new(),
            }),
        at_rest_cipher: overrides.at_rest_cipher.unwrap_or(AtRestCipherCallDeps {
            members: BTreeMap::new(),
        }),
        entropy: overrides.entropy.unwrap_or(EntropyCallDeps {
            members: BTreeMap::new(),
        }),
        kdf: overrides.kdf.unwrap_or(KdfCallDeps {
            members: BTreeMap::new(),
        }),
        signature: overrides.signature.unwrap_or(SignatureCallDeps {
            members: BTreeMap::new(),
        }),
        chain: overrides.chain.unwrap_or(None),
        backup_export_presence: overrides.backup_export_presence.unwrap_or_else(|| {
            Arc::new(StubBackupExportPresenceVerifier::new(
                StubBackupExportPresenceMode::Approve,
            ))
        }),
    }
}

/// Optional field overrides for [`build_keyring_custody_adapter_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyringCustodyAdapterParamsOverrides {
    /// Optional replacement `settings`.
    pub settings: Option<KeyringCustodySettings>,
    /// Optional replacement `selectors`.
    pub selectors: Option<KeyringCustodyInnerPortSelectors>,
}

/// Builds a valid [`KeyringCustodyAdapterParams`].
#[must_use]
pub fn build_keyring_custody_adapter_params(
    overrides: KeyringCustodyAdapterParamsOverrides,
) -> KeyringCustodyAdapterParams {
    KeyringCustodyAdapterParams {
        settings: overrides.settings.unwrap_or_else(|| {
            build_keyring_custody_settings(KeyringCustodySettingsOverrides::default())
        }),
        selectors: overrides.selectors.unwrap_or_else(|| {
            build_keyring_custody_inner_port_selectors(
                KeyringCustodyInnerPortSelectorsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_custody_blob_frame_regression_case`].
#[derive(Default)]
pub struct CustodyBlobFrameRegressionCaseOverrides {
    /// Optional replacement `label`.
    pub label: Option<String>,
    /// Optional replacement `raw_bytes`.
    pub raw_bytes: Option<Vec<u8>>,
    /// Optional replacement `params`.
    pub params: Option<DecodeCustodyBlobFrameParams>,
    /// Optional replacement `expected_error`.
    pub expected_error: Option<KeyringCustodyError>,
}

/// Builds a [`CustodyBlobFrameRegressionCase`] defaulting to an empty-slice `TruncatedFrame` case.
#[must_use]
pub fn build_custody_blob_frame_regression_case(
    overrides: CustodyBlobFrameRegressionCaseOverrides,
) -> CustodyBlobFrameRegressionCase {
    let default_case = persisted_custody_blob_frame_regression_cases()
        .into_iter()
        .next();
    let (default_label, default_raw, default_params, default_err) = match default_case {
        Some(case) => (case.label, case.raw_bytes, case.params, case.expected_error),
        None => (
            "empty_frame".to_owned(),
            Vec::new(),
            build_decode_custody_blob_frame_params(DecodeCustodyBlobFrameParamsOverrides::default()),
            super::mock_proptest::build_truncated_frame_error(),
        ),
    };
    CustodyBlobFrameRegressionCase {
        label: overrides.label.unwrap_or(default_label),
        raw_bytes: overrides.raw_bytes.unwrap_or(default_raw),
        params: overrides.params.unwrap_or(default_params),
        expected_error: overrides.expected_error.unwrap_or(default_err),
    }
}

/// Standalone function mock matching [`super::DecodeCustodyBlobFrameFn`] with zero extra parameters.
pub fn mock_decode_custody_blob_frame(
    _deps: &DecodeCustodyBlobFrameDeps,
    _params: DecodeCustodyBlobFrameParams,
    _payload: &[u8],
) -> DecodeCustodyBlobFrameReturn {
    Ok(CustodyBlobFrame {
        header: build_custody_blob_header(CustodyBlobHeaderOverrides::default()),
        ciphertext_bytes: vec![0xC3_u8; MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES],
    })
}

/// Standalone function mock matching [`super::EncodeCustodyBlobFrameFn`] with zero extra parameters.
pub fn mock_encode_custody_blob_frame(
    _deps: &EncodeCustodyBlobFrameDeps,
    _params: EncodeCustodyBlobFrameParams,
    payload: EncodeCustodyBlobFramePayload,
) -> EncodeCustodyBlobFrameReturn {
    let mut out = payload.header.encode_wire().to_vec();
    let len_u32 = u32::try_from(payload.ciphertext_bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(&payload.ciphertext_bytes);
    Ok(out)
}
