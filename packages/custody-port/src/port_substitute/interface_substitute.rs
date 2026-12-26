//! Stateful in-memory [`CustodyPortSubstitute`], constructor parameters, control/snapshot structs, and internal mutex-guarded custody storage types for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedSettlementOutcome, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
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

use crate::declaration::{
    CustodyBlobHeader, CustodyBlobVersion, CustodyMemberDeclaration, CustodyOperationKind,
    CustodyStagePlanParams, DeviceRole, IssuanceCustodyOrigin, RecipientEnvelopeAlgebra,
};
use crate::port::{
    CustodyFamilyOutput, FinalizeVerifiedUpgradeResponse, PersistEntitlementEnvelopeResponse,
    ProvisionDeviceAndEnvelopeSecretsResponse, ProvisionRootAuthorityResponse,
    PurgeRevokedDeviceCustodyResponse, RecoverRootFromHolderSeedResponse,
    StoreErasedRzIssuanceSecretResponse, VerifyAndStageInPlaceUpgradeResponse,
};

use super::interface_contract::CustodySubstituteSubjectFactory;
use super::interface_identifiers_and_errors::CustodySubstituteState;

pub(super) struct EncryptedSecretBlob {
    pub(super) header: CustodyBlobHeader,
    pub(super) form_descriptor: SecretFormDescriptor,
    pub(super) nonce_counter: u64,
    pub(super) ciphertext_and_tag: Vec<u8>,
}

pub(super) struct EncryptedIssuanceBlob {
    pub(super) header: CustodyBlobHeader,
    pub(super) deployment_id: DeploymentId,
    pub(super) credential_form: CredentialForm,
    pub(super) issuance_form: IssuanceSecretFormDescriptor,
    pub(super) parameter_set_digest: ParameterSetDigest,
    pub(super) issuance_origin: IssuanceCustodyOrigin,
    pub(super) nonce_counter: u64,
    pub(super) ciphertext_and_tag: Vec<u8>,
}

pub(super) struct EncryptedEnvelopeSecretBlob {
    pub(super) header: CustodyBlobHeader,
    pub(super) recipient_algebra: RecipientEnvelopeAlgebra,
    pub(super) secret_key_form: EnvelopeSecretKeyFormDescriptor,
    pub(super) public_key: EnvelopePublicKeyProduct,
    pub(super) nonce_counter: u64,
    pub(super) ciphertext_and_tag: Vec<u8>,
}

#[derive(Clone)]
pub(super) struct StoredEntitlementEnvelope {
    pub(super) header: CustodyBlobHeader,
    pub(super) entitlement_id: EntitlementId,
    pub(super) interval_index: IntervalIndex,
    pub(super) parameter_set_digest: ParameterSetDigest,
    pub(super) credential_form: CredentialForm,
    pub(super) envelope: EnvelopeProduct,
}

pub(super) struct StagedUpgradeRecord {
    pub(super) source_blob_version: CustodyBlobVersion,
    pub(super) target_blob_version: CustodyBlobVersion,
    pub(super) principal_id: PrincipalId,
    pub(super) target_generation: u64,
    pub(super) staged_headers: BTreeSet<CustodyBlobHeader>,
    pub(super) superseded_headers: BTreeSet<CustodyBlobHeader>,
    pub(super) replacement_map: BTreeMap<CustodyBlobHeader, CustodyBlobHeader>,
}

#[derive(Default)]
pub(super) struct RoleCustodyBucket {
    pub(super) principal_id: Option<PrincipalId>,
    pub(super) holder_seed_fingerprint: Option<InputFingerprint>,
    pub(super) holder_seed: Option<EncryptedSecretBlob>,
    pub(super) root_signing_scheme: Option<SignatureSchemeId>,
    pub(super) root_handshake_commitment: Option<HandshakeKeyCommitment>,
    pub(super) root_identity_signing_key: Option<EncryptedSecretBlob>,
    pub(super) root_pq_anchor_commitment: Option<PqKeyCommitment>,
    pub(super) root_pq_anchor_key: Option<EncryptedSecretBlob>,
    pub(super) publisher_derivation_seed: Option<EncryptedSecretBlob>,
    pub(super) device_signer_commitment: Option<HandshakeKeyCommitment>,
    pub(super) device_signer_key: Option<EncryptedSecretBlob>,
    pub(super) recipient_envelope_keys:
        BTreeMap<RecipientEnvelopeAlgebra, EncryptedEnvelopeSecretBlob>,
    pub(super) issuance_secrets: BTreeMap<(Vec<u8>, CredentialForm), EncryptedIssuanceBlob>,
    pub(super) entitlement_envelopes: BTreeMap<(Vec<u8>, Vec<u8>), StoredEntitlementEnvelope>,
    pub(super) active_headers: BTreeSet<CustodyBlobHeader>,
    pub(super) staged_upgrade: Option<StagedUpgradeRecord>,
}

#[derive(Clone)]
pub(super) enum SettledCustodyOutput {
    ProvisionRootAuthority(Box<ProvisionRootAuthorityResponse>),
    ProvisionDeviceAndEnvelopeSecrets(Box<ProvisionDeviceAndEnvelopeSecretsResponse>),
    StoreErasedRzIssuanceSecret(Box<StoreErasedRzIssuanceSecretResponse>),
    PersistEntitlementEnvelope(Box<PersistEntitlementEnvelopeResponse>),
    VerifyAndStageInPlaceUpgrade(Box<VerifyAndStageInPlaceUpgradeResponse>),
    FinalizeVerifiedUpgrade(FinalizeVerifiedUpgradeResponse),
    RecoverRootFromHolderSeed(Box<RecoverRootFromHolderSeedResponse>),
    PurgeRevokedDeviceCustody(PurgeRevokedDeviceCustodyResponse),
}

impl SettledCustodyOutput {
    pub(super) fn into_family_output(self) -> CustodyFamilyOutput {
        match self {
            Self::ProvisionRootAuthority(resp) => CustodyFamilyOutput::ProvisionRootAuthority(resp),
            Self::ProvisionDeviceAndEnvelopeSecrets(resp) => {
                CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(resp)
            }
            Self::StoreErasedRzIssuanceSecret(resp) => {
                CustodyFamilyOutput::StoreErasedRzIssuanceSecret(resp)
            }
            Self::PersistEntitlementEnvelope(resp) => {
                CustodyFamilyOutput::PersistEntitlementEnvelope(resp)
            }
            Self::VerifyAndStageInPlaceUpgrade(resp) => {
                CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(resp)
            }
            Self::FinalizeVerifiedUpgrade(resp) => {
                CustodyFamilyOutput::FinalizeVerifiedUpgrade(resp)
            }
            Self::RecoverRootFromHolderSeed(resp) => {
                CustodyFamilyOutput::RecoverRootFromHolderSeed(resp)
            }
            Self::PurgeRevokedDeviceCustody(resp) => {
                CustodyFamilyOutput::PurgeRevokedDeviceCustody(resp)
            }
        }
    }
}

pub(super) struct PreparedProvisionRootDelta {
    pub(super) principal_id: PrincipalId,
    pub(super) holder_seed_fingerprint: InputFingerprint,
    pub(super) holder_seed: EncryptedSecretBlob,
    pub(super) signing_scheme: SignatureSchemeId,
    pub(super) handshake_commitment: HandshakeKeyCommitment,
    pub(super) identity_signing_key: EncryptedSecretBlob,
    pub(super) pq_anchor_commitment: PqKeyCommitment,
    pub(super) pq_anchor_key: EncryptedSecretBlob,
    pub(super) publisher_derivation_seed: Option<EncryptedSecretBlob>,
    pub(super) response: Box<ProvisionRootAuthorityResponse>,
}

pub(super) struct PreparedProvisionDeviceDelta {
    pub(super) device_role: DeviceRole,
    pub(super) principal_id: PrincipalId,
    pub(super) device_signer_commitment: HandshakeKeyCommitment,
    pub(super) device_signer_key: EncryptedSecretBlob,
    pub(super) recipient_envelope_keys:
        BTreeMap<RecipientEnvelopeAlgebra, EncryptedEnvelopeSecretBlob>,
    pub(super) response: Box<ProvisionDeviceAndEnvelopeSecretsResponse>,
}

pub(super) struct PreparedStoreIssuanceDelta {
    pub(super) map_key: (Vec<u8>, CredentialForm),
    pub(super) blob: EncryptedIssuanceBlob,
    pub(super) response: Box<StoreErasedRzIssuanceSecretResponse>,
}

pub(super) struct PreparedPersistEntitlementDelta {
    pub(super) device_role: DeviceRole,
    pub(super) map_key: (Vec<u8>, Vec<u8>),
    pub(super) record: StoredEntitlementEnvelope,
    pub(super) response: Box<PersistEntitlementEnvelopeResponse>,
}

pub(super) struct PreparedVerifyUpgradeDelta {
    pub(super) device_role: DeviceRole,
    pub(super) staged_upgrade: StagedUpgradeRecord,
    pub(super) response: Box<VerifyAndStageInPlaceUpgradeResponse>,
}

pub(super) struct PreparedFinalizeUpgradeDelta {
    pub(super) device_role: DeviceRole,
    pub(super) response: FinalizeVerifiedUpgradeResponse,
}

pub(super) struct PreparedRecoverRootDelta {
    pub(super) principal_id: PrincipalId,
    pub(super) holder_seed_fingerprint: InputFingerprint,
    pub(super) holder_seed: EncryptedSecretBlob,
    pub(super) signing_scheme: SignatureSchemeId,
    pub(super) handshake_commitment: HandshakeKeyCommitment,
    pub(super) identity_signing_key: EncryptedSecretBlob,
    pub(super) pq_anchor_commitment: PqKeyCommitment,
    pub(super) pq_anchor_key: EncryptedSecretBlob,
    pub(super) publisher_derivation_seed: Option<EncryptedSecretBlob>,
    pub(super) recipient_envelope_keys:
        BTreeMap<RecipientEnvelopeAlgebra, EncryptedEnvelopeSecretBlob>,
    pub(super) restored_envelopes: BTreeMap<(Vec<u8>, Vec<u8>), StoredEntitlementEnvelope>,
    pub(super) response: Box<RecoverRootFromHolderSeedResponse>,
}

pub(super) struct PreparedPurgeDelta {
    pub(super) device_role: DeviceRole,
    pub(super) target_headers: BTreeSet<CustodyBlobHeader>,
    pub(super) retire_wrapping_key: bool,
    pub(super) response: PurgeRevokedDeviceCustodyResponse,
}

pub(super) enum PreparedCustodyMutation {
    ProvisionRootAuthority(Box<PreparedProvisionRootDelta>),
    ProvisionDeviceAndEnvelopeSecrets(Box<PreparedProvisionDeviceDelta>),
    StoreErasedRzIssuanceSecret(Box<PreparedStoreIssuanceDelta>),
    PersistEntitlementEnvelope(Box<PreparedPersistEntitlementDelta>),
    VerifyAndStageInPlaceUpgrade(Box<PreparedVerifyUpgradeDelta>),
    FinalizeVerifiedUpgrade(Box<PreparedFinalizeUpgradeDelta>),
    RecoverRootFromHolderSeed(Box<PreparedRecoverRootDelta>),
    PurgeRevokedDeviceCustody(Box<PreparedPurgeDelta>),
}

pub(super) struct InFlightKeyEntry {
    pub(super) fencing_token: FencingToken,
    pub(super) fingerprint: InputFingerprint,
    pub(super) operation_kind: CustodyOperationKind,
    pub(super) plan_params: CustodyStagePlanParams,
    pub(super) mutation: PreparedCustodyMutation,
}

pub(super) enum SettledKeyOutcome {
    Committed(SettledCustodyOutput),
    ObservedFailure(ObservedSettlementOutcome),
}

pub(super) struct SettledKeyEntry {
    pub(super) operation_kind: CustodyOperationKind,
    pub(super) fingerprint: InputFingerprint,
    pub(super) outcome: SettledKeyOutcome,
}

pub(super) struct SubstituteStateInner {
    pub(super) active_state: CustodySubstituteState,
    pub(super) initial_unix_millis: u64,
    pub(super) active_wrapping_key_generation: u64,
    pub(super) retired_wrapping_key_count: u32,
    pub(super) erased_secret_buffer_count: u32,
    pub(super) next_cipher_nonce: u64,
    pub(super) last_fencing_token: FencingToken,
    pub(super) roles: BTreeMap<DeviceRole, RoleCustodyBucket>,
    pub(super) in_flight_keys: BTreeMap<StageIdempotencyKey, InFlightKeyEntry>,
    pub(super) settled_keys: BTreeMap<StageIdempotencyKey, SettledKeyEntry>,
}

/// Constructor parameters for [`CustodyPortSubstitute::try_new`] validating initial timestamp and `32`-byte `WrappingKey` material.
#[derive(Clone, PartialEq, Eq)]
pub struct CustodyPortSubstituteConstructorParams {
    /// Static custody capability declaration enforced ahead of state mutation.
    pub declaration: CustodyMemberDeclaration,
    /// Initial explicit outer-edge refusal or healthy operational state.
    pub initial_state: CustodySubstituteState,
    /// Initial deterministic Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
    /// Non-zero `32`-byte `SecretFormDescriptor::WrappingKey` authenticating and encrypting at-rest secrets.
    pub wrapping_key: SecretWrapper,
}

/// Infallible constructor parameters for [`CustodyPortSubstitute::from_subject_factory`] reusing an already-validated [`CustodySubstituteSubjectFactory`].
#[derive(Clone, PartialEq, Eq)]
pub struct CustodySubstituteFromFactoryParams {
    /// Already-validated [`CustodySubstituteSubjectFactory`] supplying `declaration` and `wrapping_key`.
    pub factory: CustodySubstituteSubjectFactory,
    /// Initial explicit outer-edge refusal or healthy operational state.
    pub initial_state: CustodySubstituteState,
    /// Validated nonzero initial Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: NonZeroU64,
}

/// Stateful in-memory [`crate::port::ICustodyPort`] substitute simulating locked keyrings, failed upgrade decryption checks, fresh-profile recovery, and `KMAC256` at-rest secret custody (`IW-02`, `IW-04`, `IW-05`, `CR-07`, `XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: IW-02@v3, CR-07@v3, BRANCH-SETUP-VALID-CONSTRUCTED, BRANCH-CONTROL-TRANSITION-STATE-AND-SNAPSHOT, BRANCH-SUBSTITUTE-DIAGNOSTICS-SECRET-FREE
/// // Contract: CustodyPortSubstitute::try_new constructs a healthy substitute at generation 1, transitions service states synchronously, and exposes secret-free snapshot and Debug diagnostics.
/// // Arrange: valid CustodyPortSubstituteConstructorParams with marker wrapping key bytes.
/// // Act: construct CustodyPortSubstitute via try_new, transition to LockedKeyring, inspect snapshot, and format Debug.
/// // Assert: previous_state is Healthy, active_state is LockedKeyring, active_wrapping_key_generation is 1, and Debug omits raw key bytes.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use custody_port::port_substitute::{
///     CUSTODY_SUBSTITUTE_WRAPPING_KEY_BYTES, CustodyPortSubstitute,
///     CustodyPortSubstituteConstructorParamsOverrides, CustodySubstituteState,
///     InspectCustodySubstituteSnapshotParamsOverrides,
///     InspectCustodySubstituteSnapshotPayloadOverrides,
///     TransitionCustodySubstituteStateParamsOverrides,
///     TransitionCustodySubstituteStatePayloadOverrides,
///     build_custody_port_substitute_constructor_params,
///     build_inspect_custody_substitute_snapshot_params,
///     build_inspect_custody_substitute_snapshot_payload,
///     build_transition_custody_substitute_state_params,
///     build_transition_custody_substitute_state_payload,
/// };
///
/// // Arrange
/// let wrapping_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::WrappingKey {
///         declared_byte_length: CUSTODY_SUBSTITUTE_WRAPPING_KEY_BYTES,
///     },
///     secret_bytes: b"WRAP_KEY_SENTINEL_DO_NOT_LEAK_01".to_vec(),
/// })?;
/// let params = build_custody_port_substitute_constructor_params(
///     CustodyPortSubstituteConstructorParamsOverrides {
///         wrapping_key: Some(wrapping_key),
///         ..Default::default()
///     },
/// );
///
/// // Act
/// let substitute = CustodyPortSubstitute::try_new(params)?;
/// let transitioned = substitute.transition_service_state(
///     build_transition_custody_substitute_state_params(
///         TransitionCustodySubstituteStateParamsOverrides {
///             target_state: Some(CustodySubstituteState::LockedKeyring),
///         },
///     ),
///     build_transition_custody_substitute_state_payload(
///         TransitionCustodySubstituteStatePayloadOverrides,
///     ),
/// );
/// let snapshot = substitute.inspect_snapshot(
///     build_inspect_custody_substitute_snapshot_params(
///         InspectCustodySubstituteSnapshotParamsOverrides,
///     ),
///     build_inspect_custody_substitute_snapshot_payload(
///         InspectCustodySubstituteSnapshotPayloadOverrides,
///     ),
/// );
/// let debug_text = format!("{substitute:?}");
///
/// // Assert
/// assert_eq!(transitioned.previous_state, CustodySubstituteState::Healthy);
/// assert_eq!(transitioned.active_state, CustodySubstituteState::LockedKeyring);
/// assert_eq!(snapshot.active_state, CustodySubstituteState::LockedKeyring);
/// assert_eq!(snapshot.active_wrapping_key_generation, 1);
/// assert!(!debug_text.contains("WRAP_KEY_SENTINEL"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct CustodyPortSubstitute {
    pub(super) declaration: CustodyMemberDeclaration,
    pub(super) wrapping_key: SecretWrapper,
    pub(super) shared_state: Arc<Mutex<SubstituteStateInner>>,
}

/// Control parameters for [`CustodyPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionCustodySubstituteStateParams {
    /// Target [`CustodySubstituteState`] active for subsequent calls.
    pub target_state: CustodySubstituteState,
}

/// Fieldless invocation payload for [`CustodyPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionCustodySubstituteStatePayload;

/// State transition outcome returned by [`CustodyPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodySubstituteStateTransitioned {
    /// Previous active [`CustodySubstituteState`] before transition.
    pub previous_state: CustodySubstituteState,
    /// Newly active [`CustodySubstituteState`] after transition.
    pub active_state: CustodySubstituteState,
}

/// Fieldless control parameters for [`CustodyPortSubstitute::inspect_snapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectCustodySubstituteSnapshotParams;

/// Fieldless invocation payload for [`CustodyPortSubstitute::inspect_snapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectCustodySubstituteSnapshotPayload;

/// Secret-free diagnostic snapshot returned by [`CustodyPortSubstitute::inspect_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodySubstituteSnapshot {
    /// Custody member capability declaration bound to the substitute.
    pub declaration: CustodyMemberDeclaration,
    /// Current active [`CustodySubstituteState`].
    pub active_state: CustodySubstituteState,
    /// Active monotonic wrapping-key generation counter (`>= MIN_CUSTODY_KEY_GENERATION`).
    pub active_wrapping_key_generation: u64,
    /// Cumulative retired wrapping-key count across verified upgrade finalizations and purges.
    pub retired_wrapping_key_count: u32,
    /// Active custody blob header count across all device roles.
    pub active_blob_count: usize,
    /// Staged pending upgrade blob header count across all device roles.
    pub staged_upgrade_blob_count: usize,
    /// Persisted entitlement-envelope record count across all device roles.
    pub entitlement_envelope_count: usize,
    /// Active encrypted `R_Z`-erased issuance-secret record count.
    pub encrypted_issuance_secret_count: u32,
    /// Cumulative secret buffer and ciphertext erasure count overwritten in place with `0_u8`.
    pub erased_secret_buffer_count: u32,
    /// Unsettled in-flight idempotency key count awaiting `ResumeByKey` reconciliation.
    pub in_flight_key_count: usize,
    /// Settled idempotency key count (committed outputs and data-only observed failures).
    pub settled_key_count: usize,
}
