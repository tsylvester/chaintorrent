//! Per-operation boundary response structs and closed move-only [`CustodyFamilyOutput`] sum for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentId, EntitlementId, IntervalIndex, ParameterSetDigest, PrincipalId,
};
use protocol_products::envelope_and_pop_forms::EnvelopePublicKeyProduct;
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, PqKeyCommitment, SignatureSchemeId,
};

use crate::declaration::{
    CustodyBlobHeader, CustodyBlobVersion, CustodyRecoveryMode, DeviceRole, IssuanceCustodyOrigin,
    RecipientEnvelopeAlgebra,
};

use super::interface_records::{CustodiedMaterialView, ProvisionedRecipientEnvelopeKey};

/// `Root`-only response emitted after provisioning `holder_seed` and root authority keys (`IW-02`, `IW-04`, `IW-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvisionRootAuthorityResponse {
    /// Derived account [`PrincipalId`].
    pub principal_id: PrincipalId,
    /// Provisioned root identity signing scheme.
    pub signing_scheme: SignatureSchemeId,
    /// Derived [`HandshakeKeyCommitment`].
    pub handshake_commitment: HandshakeKeyCommitment,
    /// Derived Day-1 `ML-DSA-87` [`PqKeyCommitment`].
    pub pq_anchor_commitment: PqKeyCommitment,
    /// Emitted custody blob header for `holder_seed`.
    pub holder_seed_header: CustodyBlobHeader,
    /// Emitted custody blob header for the root identity signing key.
    pub identity_signing_header: CustodyBlobHeader,
    /// Emitted custody blob header for the root PQ anchor key.
    pub pq_anchor_header: CustodyBlobHeader,
    /// Optional emitted custody blob header for the publisher derivation seed.
    pub publisher_seed_header: Option<CustodyBlobHeader>,
}

/// Response emitted after provisioning per-device `ML-DSA-87` signer and recipient envelope secrets (`IW-02`, `IW-04`, `IW-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvisionDeviceAndEnvelopeSecretsResponse {
    /// Owning device custody role (`Root` or `Reader`).
    pub device_role: DeviceRole,
    /// Bound account [`PrincipalId`].
    pub principal_id: PrincipalId,
    /// Emitted custody blob header for the per-device `ML-DSA-87` signer key.
    pub device_signer_header: CustodyBlobHeader,
    /// Derived per-device [`HandshakeKeyCommitment`].
    pub device_signer_commitment: HandshakeKeyCommitment,
    /// Non-empty map of provisioned recipient envelope public keys and blob headers keyed by [`RecipientEnvelopeAlgebra`].
    pub recipient_envelope_keys:
        BTreeMap<RecipientEnvelopeAlgebra, ProvisionedRecipientEnvelopeKey>,
}

/// `Root`-only response emitted after committing a single-use `R_Z`-erased issuance secret into custody (`IW-04`, `CR-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreErasedRzIssuanceSecretResponse {
    /// Emitted custody blob header for the stored `R_Z`-erased issuance secret.
    pub blob_header: CustodyBlobHeader,
    /// Deployment identifier governed by this issuance secret.
    pub deployment_id: DeploymentId,
    /// Credential-KEM suite governed by this issuance secret.
    pub credential_form: CredentialForm,
    /// Bound [`ParameterSetDigest`].
    pub parameter_set_digest: ParameterSetDigest,
    /// Provenance classification (`PublisherSeedDerived` vs `RandomEscrowCustodian`).
    pub issuance_origin: IssuanceCustodyOrigin,
    /// Durable custody consumption [`SingleUseCommitReceipt`].
    pub commit_receipt: SingleUseCommitReceipt,
}

/// Response emitted after persisting an entitlement-envelope record (`IW-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistEntitlementEnvelopeResponse {
    /// Emitted custody blob header for the persisted entitlement envelope.
    pub blob_header: CustodyBlobHeader,
    /// Bound [`EntitlementId`].
    pub entitlement_id: EntitlementId,
    /// Bound [`IntervalIndex`].
    pub interval_index: IntervalIndex,
    /// Bound [`ParameterSetDigest`].
    pub parameter_set_digest: ParameterSetDigest,
    /// Bound credential-KEM [`CredentialForm`] suite.
    pub credential_form: CredentialForm,
}

/// Response emitted after verifying held envelopes transiently in memory and staging an in-place upgrade (`IW-02`, `IW-04`, `IW-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyAndStageInPlaceUpgradeResponse {
    /// Source custody blob version prior to upgrade.
    pub source_blob_version: CustodyBlobVersion,
    /// Verified staged target custody blob version.
    pub target_blob_version: CustodyBlobVersion,
    /// Owning device custody role (`Root` or `Reader`).
    pub device_role: DeviceRole,
    /// Verified re-derived [`PrincipalId`].
    pub verified_principal: PrincipalId,
    /// Verified re-derived [`HandshakeKeyCommitment`].
    pub verified_handshake_commitment: HandshakeKeyCommitment,
    /// Verified re-derived Day-1 `ML-DSA-87` [`PqKeyCommitment`] (`Some` on `Root`, `None` on `Reader`).
    pub verified_pq_anchor_commitment: Option<PqKeyCommitment>,
    /// Non-empty map of verified recipient [`EnvelopePublicKeyProduct`] entries keyed by [`RecipientEnvelopeAlgebra`].
    pub verified_envelope_public_keys: BTreeMap<RecipientEnvelopeAlgebra, EnvelopePublicKeyProduct>,
    /// Held entitlement credential suites verified transiently in memory before retiring old blobs.
    pub verified_held_suites: BTreeSet<CredentialForm>,
    /// Bounded non-empty set of staged target custody blob headers (`<= MAX_CUSTODY_OPERATION_BLOB_HEADERS`).
    pub staged_blob_headers: BTreeSet<CustodyBlobHeader>,
    /// Count of held entitlement envelopes verified transiently in memory.
    pub verified_held_envelope_count: u32,
}

/// Response emitted after finalizing a verified staged upgrade and retiring superseded blobs (`IW-02`, `IW-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizeVerifiedUpgradeResponse {
    /// Owning device custody role (`Root` or `Reader`).
    pub device_role: DeviceRole,
    /// Superseded source custody blob version.
    pub source_blob_version: CustodyBlobVersion,
    /// Active finalized custody blob version.
    pub active_blob_version: CustodyBlobVersion,
    /// Bound account [`PrincipalId`].
    pub principal_id: PrincipalId,
    /// Bounded non-empty set of active custody blob headers (`<= MAX_CUSTODY_OPERATION_BLOB_HEADERS`).
    pub active_blob_headers: BTreeSet<CustodyBlobHeader>,
    /// Count of superseded blobs retired after verification.
    pub retired_blob_count: u32,
    /// Retired wrapping-key generation counter.
    pub retired_wrapping_key_generation: u64,
}

/// `Root`-only response emitted after recovering a fresh `Root` profile from `holder_seed` (`IW-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoverRootFromHolderSeedResponse {
    /// Recovery mode executed (`PreserveBindings` vs `ExplicitRotation`).
    pub recovery_mode: CustodyRecoveryMode,
    /// Verified recovered account [`PrincipalId`].
    pub recovered_principal: PrincipalId,
    /// Verified or rotated identity signing scheme.
    pub signing_scheme: SignatureSchemeId,
    /// Verified or rotated [`HandshakeKeyCommitment`].
    pub handshake_commitment: HandshakeKeyCommitment,
    /// Verified or rotated Day-1 `ML-DSA-87` [`PqKeyCommitment`].
    pub pq_anchor_commitment: PqKeyCommitment,
    /// Non-empty map of recovered recipient envelope public keys and headers keyed by [`RecipientEnvelopeAlgebra`].
    pub recovered_envelope_keys:
        BTreeMap<RecipientEnvelopeAlgebra, ProvisionedRecipientEnvelopeKey>,
    /// Emitted custody blob header for `holder_seed`.
    pub holder_seed_header: CustodyBlobHeader,
    /// Emitted custody blob header for the root identity signing key.
    pub identity_signing_header: CustodyBlobHeader,
    /// Emitted custody blob header for the root PQ anchor key.
    pub pq_anchor_header: CustodyBlobHeader,
    /// Optional emitted custody blob header for the publisher derivation seed.
    pub publisher_seed_header: Option<CustodyBlobHeader>,
    /// Bounded set of restored entitlement-envelope custody blob headers (`<= MAX_CUSTODY_RECOVERY_ENVELOPES`).
    pub restored_entitlement_headers: BTreeSet<CustodyBlobHeader>,
}

/// Response emitted after purging custody blobs belonging to a revoked device (`IW-02`, `IW-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PurgeRevokedDeviceCustodyResponse {
    /// Purged device custody role (`Root` or `Reader`).
    pub device_role: DeviceRole,
    /// Custody blob version purged.
    pub blob_version: CustodyBlobVersion,
    /// Bound account [`PrincipalId`].
    pub principal_id: PrincipalId,
    /// Bounded non-empty set of purged custody blob headers (`<= MAX_CUSTODY_OPERATION_BLOB_HEADERS`).
    pub purged_blob_headers: BTreeSet<CustodyBlobHeader>,
    /// Count of purged custody records.
    pub purged_record_count: u32,
    /// Whether the revoked device's wrapping key was retired.
    pub wrapping_key_retired: bool,
}

/// Move-only (`!Clone`, `!Copy`) response emitted on a read-only custody lookup (`IW-04`, `IW-05`, `CR-07`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ReadCustodiedMaterialResponse {
    /// Device custody role serving the read.
    pub device_role: DeviceRole,
    /// Move-only 1-to-1 [`CustodiedMaterialView`] read payload.
    pub material: CustodiedMaterialView,
}

/// Closed move-only (`!Clone`, `!Copy`) boundary output sum covering all nine [`crate::declaration::CustodyOperationKind`] operations (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: IW-02, IW-05, BRANCH-INPUT-AND-OUTPUT-OPERATION-KIND, BRANCH-PROJECT-OUTPUT-FORM-VALID
/// // Contract: CustodyFamilyOutput projects its CustodyOperationKind and canonical CustodyOutputFormDescriptor on valid emitted responses.
/// // Arrange: a valid Reader PurgeRevokedDeviceCustody CustodyFamilyOutput and matching CustodyOutputFormProjectionParams.
/// // Act: inspect operation_kind() and project_output_form().
/// // Assert: operation_kind is PurgeRevokedDeviceCustody and project_output_form returns Ok(CustodyOutputFormDescriptor::PurgeRevokedDeviceCustody).
/// use std::collections::BTreeSet;
/// use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
/// use custody_port::declaration::{
///     CustodyBlobHeader, CustodyBlobHeaderConstructorParams, CustodyBlobVersion,
///     CustodyDerivationBranch, CustodyIdentifier, CustodyKdfProfile, CustodyOperationKind,
///     CustodyOutputFormDescriptor, CustodyRecordKind, CustodyStagePlanParams,
///     CustodyStagePlanParamsInfallibleParams, CustodyUserPresenceMode, DeviceRole,
///     MIN_CUSTODY_KEY_GENERATION, RoleAndFinalityScopedOperationPlan, SharedResumableOperation,
///     WrappingKeyProtectionKind,
/// };
/// use custody_port::port::{
///     CustodyFamilyOutput, CustodyOutputFormProjectionParams, PurgeRevokedDeviceCustodyResponse,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
///     PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let plan_params = CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
///     operation_plan: RoleAndFinalityScopedOperationPlan::SharedResumable {
///         device_role: DeviceRole::Reader,
///         operation: SharedResumableOperation::PurgeRevokedDeviceCustody,
///         execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///     },
///     expected_blob_version: CustodyBlobVersion::V1,
///     wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
///     kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
///     user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
///     admits_crash_repetition: false,
/// });
/// let principal_id = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0xAB_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let purged_header = CustodyBlobHeader::try_new(CustodyBlobHeaderConstructorParams {
///     blob_version: CustodyBlobVersion::V1,
///     adapter_identifier: CustodyIdentifier::Keyring,
///     device_role: DeviceRole::Reader,
///     record_kind: CustodyRecordKind::DeviceMlDsa87SignerKey,
///     wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
///     kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
///     derivation_branch: CustodyDerivationBranch::EnvelopeSecrets,
///     principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
///     wrapping_key_generation: MIN_CUSTODY_KEY_GENERATION,
///     derivation_generation: MIN_CUSTODY_KEY_GENERATION,
///     wrapping_key_reference_digest: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
///     derivation_salt_digest: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
/// })?;
/// let output = CustodyFamilyOutput::PurgeRevokedDeviceCustody(PurgeRevokedDeviceCustodyResponse {
///     device_role: DeviceRole::Reader,
///     blob_version: CustodyBlobVersion::V1,
///     principal_id,
///     purged_blob_headers: BTreeSet::from([purged_header]),
///     purged_record_count: 1,
///     wrapping_key_retired: true,
/// });
///
/// // Act
/// let op = output.operation_kind();
/// let projected = output.project_output_form(CustodyOutputFormProjectionParams { plan_params });
///
/// // Assert
/// assert_eq!(op, CustodyOperationKind::PurgeRevokedDeviceCustody);
/// assert_eq!(
///     projected,
///     Ok(CustodyOutputFormDescriptor::PurgeRevokedDeviceCustody {
///         device_role: DeviceRole::Reader,
///         principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum CustodyFamilyOutput {
    /// Emitted response for `ProvisionRootAuthority`.
    ProvisionRootAuthority(Box<ProvisionRootAuthorityResponse>),
    /// Emitted response for `ProvisionDeviceAndEnvelopeSecrets`.
    ProvisionDeviceAndEnvelopeSecrets(Box<ProvisionDeviceAndEnvelopeSecretsResponse>),
    /// Emitted response for `StoreErasedRzIssuanceSecret`.
    StoreErasedRzIssuanceSecret(Box<StoreErasedRzIssuanceSecretResponse>),
    /// Emitted response for `PersistEntitlementEnvelope`.
    PersistEntitlementEnvelope(Box<PersistEntitlementEnvelopeResponse>),
    /// Emitted response for `VerifyAndStageInPlaceUpgrade`.
    VerifyAndStageInPlaceUpgrade(Box<VerifyAndStageInPlaceUpgradeResponse>),
    /// Emitted response for `FinalizeVerifiedUpgrade`.
    FinalizeVerifiedUpgrade(FinalizeVerifiedUpgradeResponse),
    /// Emitted response for `RecoverRootFromHolderSeed`.
    RecoverRootFromHolderSeed(Box<RecoverRootFromHolderSeedResponse>),
    /// Emitted response for `PurgeRevokedDeviceCustody`.
    PurgeRevokedDeviceCustody(PurgeRevokedDeviceCustodyResponse),
    /// Emitted response for `ReadCustodiedMaterial`.
    ReadCustodiedMaterial(Box<ReadCustodiedMaterialResponse>),
}
