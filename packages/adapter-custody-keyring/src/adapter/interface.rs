//! Public framing constants, untrusted blob-frame codec types, `E-UX-05` `XA-02` backup-export presence verifier trait, adapter dependency/parameter bundles, [`KeyringCustodyAdapter`], and internal state records for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use at_rest_cipher_port::call::AtRestCipherCallDeps;
use at_rest_cipher_port::declaration::AtRestCipherIdentifier;
use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use chain_port::call::ChainCallDeps;
use chain_port::ledger_views::ChainIdentifier;
use credential_store_port::call::CredentialStoreCallDeps;
use credential_store_port::declaration::CredentialStoreIdentifier;
use custody_port::declaration::{
    CUSTODY_BLOB_HEADER_WIRE_BYTES, CustodyBlobHeader, CustodyBlobVersion,
    CustodyMemberDeclaration, CustodyOperationKind, CustodyRecordKind, CustodyUserPresenceMode,
    DeviceRole, IssuanceCustodyOrigin, RecipientEnvelopeAlgebra,
};
use custody_port::port::{
    CustodyFamilyOutput, FinalizeVerifiedUpgradeResponse, PersistEntitlementEnvelopeResponse,
    ProvisionDeviceAndEnvelopeSecretsResponse, ProvisionRootAuthorityResponse,
    PurgeRevokedDeviceCustodyResponse, RecoverRootFromHolderSeedResponse,
    StoreErasedRzIssuanceSecretResponse, VerifyAndStageInPlaceUpgradeResponse,
};
use entropy_port::call::EntropyCallDeps;
use entropy_port::declaration::EntropyIdentifier;
use filesystem_port::declaration::{FilesystemDeclaration, FilesystemIdentifier};
use filesystem_port::port::IFilesystemPort;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{IdempotencyStoreIdentifier, IdempotencyStorePlanParams};
use kdf_port::call::KdfCallDeps;
use kdf_port::declaration::KdfIdentifier;
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentId, EntitlementId, IntervalIndex, ParameterSetDigest, PrincipalId,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopePublicKeyProduct, EnvelopeSecretKeyFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, PqKeyCommitment, SignatureSchemeId,
};
use signature_port::call::SignatureCallDeps;
use signature_port::declaration::SignatureIdentifier;

use crate::error::{KeyringBackupExportPresenceReason, KeyringCustodyError};
use crate::settings::KeyringCustodySettings;

/// Big-endian `u32` ciphertext-length prefix width in bytes following the fixed `152`-byte [`CustodyBlobHeader`] (`4`).
pub const CUSTODY_BLOB_FRAME_LENGTH_PREFIX_BYTES: usize = 4_usize;

const fn checked_frame_prefix_bytes() -> usize {
    match CUSTODY_BLOB_HEADER_WIRE_BYTES.checked_add(CUSTODY_BLOB_FRAME_LENGTH_PREFIX_BYTES) {
        Some(total) => total,
        None => 0_usize,
    }
}

/// Exact prefix width in bytes of a framed custody blob (`152`-byte header plus `4`-byte big-endian ciphertext length = `156`).
pub const CUSTODY_BLOB_FRAME_PREFIX_BYTES: usize = checked_frame_prefix_bytes();

/// Minimum authenticated ciphertext byte length rejecting truncated or tagless frames (`16`).
pub const MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES: usize = 16_usize;

/// Validated on-disk custody blob frame pairing a decoded [`CustodyBlobHeader`] with its authenticated ciphertext bytes (`IW-02`, `CR-07`).
///
/// Omits production `Default`; constructed in production exclusively via [`super::encode_custody_blob_frame`] and [`super::decode_custody_blob_frame`].
#[derive(Clone, PartialEq, Eq)]
pub struct CustodyBlobFrame {
    pub(super) header: CustodyBlobHeader,
    pub(super) ciphertext_bytes: Vec<u8>,
}

/// Stateless collaborator slot for [`super::decode_custody_blob_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DecodeCustodyBlobFrameDeps {}

/// Control parameters bounding and validating untrusted custody blob frames in [`super::decode_custody_blob_frame`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeCustodyBlobFrameParams {
    /// Inclusive maximum custody blob frame byte ceiling.
    pub max_custody_blob_bytes: usize,
    /// Expected [`DeviceRole`] enforced against the decoded header.
    pub expected_device_role: DeviceRole,
    /// Admitted readable [`CustodyBlobVersion`] set enforced against the decoded header.
    pub readable_blob_versions: BTreeSet<CustodyBlobVersion>,
    /// Optional expected [`CustodyRecordKind`] preventing record-kind spoofing.
    pub expected_record_kind: Option<CustodyRecordKind>,
}

/// Two-arm return alias for [`super::decode_custody_blob_frame`].
pub type DecodeCustodyBlobFrameReturn = Result<CustodyBlobFrame, KeyringCustodyError>;

/// Standalone four-slot function-pointer signature implemented by [`super::decode_custody_blob_frame`].
pub type DecodeCustodyBlobFrameFn = fn(
    &DecodeCustodyBlobFrameDeps,
    DecodeCustodyBlobFrameParams,
    &[u8],
) -> DecodeCustodyBlobFrameReturn;

/// Stateless collaborator slot for [`super::encode_custody_blob_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EncodeCustodyBlobFrameDeps {}

/// Control parameters bounding emitted custody blob frames in [`super::encode_custody_blob_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EncodeCustodyBlobFrameParams {
    /// Inclusive maximum custody blob frame byte ceiling.
    pub max_custody_blob_bytes: usize,
}

/// Payload pairing a validated [`CustodyBlobHeader`] with its authenticated ciphertext bytes for [`super::encode_custody_blob_frame`].
#[derive(Clone, PartialEq, Eq)]
pub struct EncodeCustodyBlobFramePayload {
    /// Validated `152`-byte custody blob header bound as AEAD associated data.
    pub header: CustodyBlobHeader,
    /// Authenticated ciphertext bytes (`>= MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES`).
    pub ciphertext_bytes: Vec<u8>,
}

/// Two-arm return alias for [`super::encode_custody_blob_frame`].
pub type EncodeCustodyBlobFrameReturn = Result<Vec<u8>, KeyringCustodyError>;

/// Standalone four-slot function-pointer signature implemented by [`super::encode_custody_blob_frame`].
pub type EncodeCustodyBlobFrameFn = fn(
    &EncodeCustodyBlobFrameDeps,
    EncodeCustodyBlobFrameParams,
    EncodeCustodyBlobFramePayload,
) -> EncodeCustodyBlobFrameReturn;

/// Control parameters for [`IBackupExportPresenceVerifier::verify_backup_export_presence`] enforcing `E-UX-05` `XA-02` local presence on `ReadCustodiedMaterial` (`9_u8`) (`IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BackupExportPresenceParams {
    /// Active custody [`DeviceRole`] requesting backup export.
    pub device_role: DeviceRole,
    /// Target backup-export [`CustodyRecordKind`] (`HolderSeed` or `PublisherDerivationSeed`).
    pub record_kind: CustodyRecordKind,
    /// Configured [`CustodyUserPresenceMode`] governing OS-mediated approval.
    pub user_presence_mode: CustodyUserPresenceMode,
    /// Configured operational prompt deadline ceiling in milliseconds.
    pub prompt_deadline_millis: u64,
}

/// Fieldless invocation payload for [`IBackupExportPresenceVerifier::verify_backup_export_presence`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BackupExportPresencePayload {}

/// Direct two-arm return alias for [`IBackupExportPresenceVerifier::verify_backup_export_presence`].
pub type BackupExportPresenceReturn = Result<(), KeyringBackupExportPresenceReason>;

/// Heap-allocated sendable future returned by [`IBackupExportPresenceVerifier::verify_backup_export_presence`].
pub type BackupExportPresenceFuture<'a> =
    Pin<Box<dyn Future<Output = BackupExportPresenceReturn> + Send + 'a>>;

/// Cohesive, dynamically dispatchable (`Send + Sync`) OS-mediated `XA-02` local-presence verifier injected at composition time to enforce `E-UX-05` without `custody-port` API churn (`R-PORT-COMPAT`).
pub trait IBackupExportPresenceVerifier: Send + Sync {
    /// Verifies `XA-02` local user presence for `DeviceRole::Root` backup export of `HolderSeed` or `PublisherDerivationSeed`.
    fn verify_backup_export_presence<'a>(
        &'a self,
        params: BackupExportPresenceParams,
        payload: BackupExportPresencePayload,
    ) -> BackupExportPresenceFuture<'a>;
}

/// Shared dynamically dispatchable [`IBackupExportPresenceVerifier`] handle.
pub type SharedBackupExportPresenceVerifier = Arc<dyn IBackupExportPresenceVerifier>;

/// Shared dynamically dispatchable holder-scoped [`IFilesystemPort`] handle paired with [`FilesystemDeclaration`] to construct [`filesystem_port::call::CallFilesystemDeps`] per call.
pub type SharedFilesystemPort = Arc<dyn IFilesystemPort>;

/// Selected inner family-port member identifiers and holder-scoped plan parameters wired by the composition root (`IW-02`, `IW-04`, `IW-05`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyringCustodyInnerPortSelectors {
    /// Selected operating-system native keystore member identifier.
    pub credential_store: CredentialStoreIdentifier,
    /// Selected holder-scoped filesystem member identifier.
    pub filesystem: FilesystemIdentifier,
    /// Selected durable idempotency-store member identifier.
    pub idempotency_store: IdempotencyStoreIdentifier,
    /// Holder-scoped least-authority idempotency-store plan parameters.
    pub idempotency_store_plan_params: IdempotencyStorePlanParams,
    /// Selected at-rest authenticated-encryption member identifier.
    pub at_rest_cipher: AtRestCipherIdentifier,
    /// Selected operating-system entropy member identifier.
    pub entropy: EntropyIdentifier,
    /// Selected key-derivation function member identifier.
    pub kdf: KdfIdentifier,
    /// Selected digital-signature member identifier.
    pub signature: SignatureIdentifier,
    /// Optional chain-read member identifier for archive-envelope verification.
    pub chain: Option<ChainIdentifier>,
}

/// Composition-root-constructed collaborators for [`KeyringCustodyAdapter::try_new`] holding strictly the eight declared inner family-port dependencies plus `backup_export_presence` (`IW-02`, `IW-04`, `IW-05`).
#[derive(Clone)]
pub struct KeyringCustodyAdapterDeps {
    /// Registered `credential-store-port` collaborators.
    pub credential_store: CredentialStoreCallDeps,
    /// Owned holder-scoped `IFilesystemPort` handle paired with `filesystem_declaration` to construct `CallFilesystemDeps<'port>` per call.
    pub filesystem_port: SharedFilesystemPort,
    /// Pre-fold validated `FilesystemDeclaration` matching `selectors.filesystem`.
    pub filesystem_declaration: FilesystemDeclaration,
    /// Registered `idempotency-store-port` collaborators.
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Registered `at-rest-cipher-port` collaborators.
    pub at_rest_cipher: AtRestCipherCallDeps,
    /// Registered `entropy-port` collaborators.
    pub entropy: EntropyCallDeps,
    /// Registered `kdf-port` collaborators.
    pub kdf: KdfCallDeps,
    /// Registered `signature-port` collaborators.
    pub signature: SignatureCallDeps,
    /// Optional registered `chain-port` collaborators.
    pub chain: Option<ChainCallDeps>,
    /// OS-mediated `XA-02` backup-export local-presence verifier enforcing `E-UX-05`.
    pub backup_export_presence: SharedBackupExportPresenceVerifier,
}

/// Validated settings and inner-port selectors passed to [`KeyringCustodyAdapter::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyringCustodyAdapterParams {
    /// Already-admitted keyring custody settings from [`crate::settings`].
    pub settings: KeyringCustodySettings,
    /// Selected inner family-port identifiers and holder-scoped plan parameters.
    pub selectors: KeyringCustodyInnerPortSelectors,
}

/// Two-arm return alias for [`KeyringCustodyAdapter::try_new`].
pub type KeyringCustodyAdapterTryNewReturn = Result<KeyringCustodyAdapter, KeyringCustodyError>;

/// Persistent keyring custody process-boundary adapter implementing [`custody_port::port::ICustodyPort`] (`CustodyIdentifier::Keyring`, `CustodyBlobVersion::V1`, `IW-02`, `IW-04`, `IW-05`, `CR-07`).
#[derive(Clone)]
pub struct KeyringCustodyAdapter {
    pub(super) deps: KeyringCustodyAdapterDeps,
    pub(super) settings: KeyringCustodySettings,
    pub(super) selectors: KeyringCustodyInnerPortSelectors,
    pub(super) declaration: CustodyMemberDeclaration,
    pub(super) state: Arc<Mutex<AdapterStateInner>>,
}

/// Persisted reduced failing custody-blob frame input replayed by unit tests and `fuzz/fuzz_targets/adapter.rs` (`XA-01`, `IW-02`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, PartialEq, Eq)]
pub struct CustodyBlobFrameRegressionCase {
    /// Human-readable regression fixture label.
    pub label: String,
    /// Raw untrusted frame bytes replayed against [`super::decode_custody_blob_frame`].
    pub raw_bytes: Vec<u8>,
    /// Decode parameters supplied to [`super::decode_custody_blob_frame`].
    pub params: DecodeCustodyBlobFrameParams,
    /// Exact expected whole-error refusal.
    pub expected_error: KeyringCustodyError,
}

/// Named `proptest` strategy alias generating malformed raw custody blob frame byte slices for shrinking and fuzz seeding.
#[cfg(any(test, feature = "test-support"))]
pub type CustodyBlobFrameBytesStrategy = BoxedStrategy<Vec<u8>>;

#[derive(Clone)]
pub(super) struct StoredSecretRecord {
    pub(super) header: CustodyBlobHeader,
    pub(super) form_descriptor: SecretFormDescriptor,
    pub(super) framed_bytes: Vec<u8>,
    pub(super) sealed_key_material: Vec<u8>,
}

#[derive(Clone)]
pub(super) struct StoredEnvelopeKeyRecord {
    pub(super) header: CustodyBlobHeader,
    pub(super) secret_key_form: EnvelopeSecretKeyFormDescriptor,
    pub(super) public_key: EnvelopePublicKeyProduct,
    pub(super) framed_bytes: Vec<u8>,
    pub(super) sealed_key_material: Vec<u8>,
}

#[derive(Clone)]
pub(super) struct StoredIssuanceRecord {
    pub(super) header: CustodyBlobHeader,
    pub(super) deployment_id: DeploymentId,
    pub(super) credential_form: CredentialForm,
    pub(super) parameter_set_digest: ParameterSetDigest,
    pub(super) issuance_origin: IssuanceCustodyOrigin,
    pub(super) issuance_form: IssuanceSecretFormDescriptor,
    pub(super) framed_bytes: Vec<u8>,
    pub(super) sealed_key_material: Vec<u8>,
}

#[derive(Clone)]
pub(super) struct StoredEntitlementRecord {
    pub(super) header: CustodyBlobHeader,
    pub(super) entitlement_id: EntitlementId,
    pub(super) interval_index: IntervalIndex,
    pub(super) parameter_set_digest: ParameterSetDigest,
    pub(super) credential_form: CredentialForm,
    pub(super) envelope: EnvelopeProduct,
    pub(super) framed_bytes: Vec<u8>,
}

#[derive(Clone)]
pub(super) struct StagedUpgradeState {
    pub(super) source_blob_version: CustodyBlobVersion,
    pub(super) target_blob_version: CustodyBlobVersion,
    pub(super) principal_id: PrincipalId,
    pub(super) target_generation: u64,
    pub(super) staged_headers: BTreeSet<CustodyBlobHeader>,
    pub(super) superseded_headers: BTreeSet<CustodyBlobHeader>,
    pub(super) replacement_map: BTreeMap<CustodyBlobHeader, CustodyBlobHeader>,
}

#[derive(Clone)]
pub(super) enum CloneableCustodyOutput {
    ProvisionRootAuthority(Box<ProvisionRootAuthorityResponse>),
    ProvisionDeviceAndEnvelopeSecrets(Box<ProvisionDeviceAndEnvelopeSecretsResponse>),
    StoreErasedRzIssuanceSecret(Box<StoreErasedRzIssuanceSecretResponse>),
    PersistEntitlementEnvelope(Box<PersistEntitlementEnvelopeResponse>),
    VerifyAndStageInPlaceUpgrade(Box<VerifyAndStageInPlaceUpgradeResponse>),
    FinalizeVerifiedUpgrade(FinalizeVerifiedUpgradeResponse),
    RecoverRootFromHolderSeed(Box<RecoverRootFromHolderSeedResponse>),
    PurgeRevokedDeviceCustody(PurgeRevokedDeviceCustodyResponse),
}

impl CloneableCustodyOutput {
    pub(super) fn into_family_output(self) -> CustodyFamilyOutput {
        match self {
            Self::ProvisionRootAuthority(r) => CustodyFamilyOutput::ProvisionRootAuthority(r),
            Self::ProvisionDeviceAndEnvelopeSecrets(r) => {
                CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(r)
            }
            Self::StoreErasedRzIssuanceSecret(r) => {
                CustodyFamilyOutput::StoreErasedRzIssuanceSecret(r)
            }
            Self::PersistEntitlementEnvelope(r) => {
                CustodyFamilyOutput::PersistEntitlementEnvelope(r)
            }
            Self::VerifyAndStageInPlaceUpgrade(r) => {
                CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(r)
            }
            Self::FinalizeVerifiedUpgrade(r) => CustodyFamilyOutput::FinalizeVerifiedUpgrade(r),
            Self::RecoverRootFromHolderSeed(r) => CustodyFamilyOutput::RecoverRootFromHolderSeed(r),
            Self::PurgeRevokedDeviceCustody(r) => CustodyFamilyOutput::PurgeRevokedDeviceCustody(r),
        }
    }
}

#[derive(Clone)]
pub(super) enum SettledCallOutcome {
    Committed(CloneableCustodyOutput),
}

#[derive(Clone)]
pub(super) struct SettledCallRecord {
    pub(super) operation_kind: CustodyOperationKind,
    pub(super) fingerprint: InputFingerprint,
    pub(super) outcome: SettledCallOutcome,
}

#[derive(Clone)]
pub(super) struct RoleState {
    pub(super) principal_id: Option<PrincipalId>,
    pub(super) holder_seed_fingerprint: Option<InputFingerprint>,
    pub(super) root_signing_scheme: Option<SignatureSchemeId>,
    pub(super) root_handshake_commitment: Option<HandshakeKeyCommitment>,
    pub(super) root_pq_anchor_commitment: Option<PqKeyCommitment>,
    pub(super) device_signer_commitment: Option<HandshakeKeyCommitment>,
    pub(super) holder_seed: Option<StoredSecretRecord>,
    pub(super) root_identity_signing_key: Option<StoredSecretRecord>,
    pub(super) root_pq_anchor_key: Option<StoredSecretRecord>,
    pub(super) publisher_derivation_seed: Option<StoredSecretRecord>,
    pub(super) device_signer_key: Option<StoredSecretRecord>,
    pub(super) recipient_envelope_keys: BTreeMap<RecipientEnvelopeAlgebra, StoredEnvelopeKeyRecord>,
    pub(super) issuance_secrets: BTreeMap<(Vec<u8>, CredentialForm), StoredIssuanceRecord>,
    pub(super) entitlement_envelopes: BTreeMap<(Vec<u8>, u64), StoredEntitlementRecord>,
    pub(super) active_headers: BTreeSet<CustodyBlobHeader>,
    pub(super) staged_upgrade: Option<StagedUpgradeState>,
}

impl RoleState {
    pub(super) const fn empty() -> Self {
        Self {
            principal_id: None,
            holder_seed_fingerprint: None,
            root_signing_scheme: None,
            root_handshake_commitment: None,
            root_pq_anchor_commitment: None,
            device_signer_commitment: None,
            holder_seed: None,
            root_identity_signing_key: None,
            root_pq_anchor_key: None,
            publisher_derivation_seed: None,
            device_signer_key: None,
            recipient_envelope_keys: BTreeMap::new(),
            issuance_secrets: BTreeMap::new(),
            entitlement_envelopes: BTreeMap::new(),
            active_headers: BTreeSet::new(),
            staged_upgrade: None,
        }
    }
}

pub(super) struct AdapterStateInner {
    pub(super) active_wrapping_key_generation: u64,
    pub(super) next_nonce_counter: u64,
    pub(super) roles: BTreeMap<DeviceRole, RoleState>,
    pub(super) settled_calls: BTreeMap<StageIdempotencyKey, SettledCallRecord>,
}

impl AdapterStateInner {
    pub(super) fn new_initial() -> Self {
        Self {
            active_wrapping_key_generation: custody_port::declaration::MIN_CUSTODY_KEY_GENERATION,
            next_nonce_counter: 1_u64,
            roles: BTreeMap::new(),
            settled_calls: BTreeMap::new(),
        }
    }
}
