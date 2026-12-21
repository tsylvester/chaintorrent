//! Per-operation boundary request structs and closed move-only [`CustodyFamilyInput`] sum for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretProduct};
use protocol_products::deployment_identity::{
    DeploymentId, EntitlementId, IntervalIndex, ParameterSetDigest, PrincipalId,
    PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopePublicKeyProduct, EnvelopeSecretKeyProduct,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentFormDescriptor, PqKeyCommitment,
    PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    CustodyBlobHeader, CustodyBlobVersion, CustodyRecoveryMode, IssuanceCustodyOrigin,
    RecipientEnvelopeAlgebra, UpgradeVerificationFormDescriptor,
};

use super::interface::MAX_CUSTODY_ADDITIONAL_ENVELOPE_SECRETS;
use super::interface_records::{
    CustodyReadQuery, HeldEnvelopeUpgradeTarget, RecoveredEntitlementEnvelope,
};

/// `Root`-only request provisioning `holder_seed`, root identity/PQ-anchor keys, and optional publisher derivation seed (`IW-02`, `IW-04`, `IW-05`).
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ProvisionRootAuthorityRequest {
    /// Mandatory `Root`-confined `holder_seed` [`SecretWrapper`].
    pub holder_seed: SecretWrapper,
    /// Optional explicit root identity signing [`SecretWrapper`].
    pub identity_signing_secret: Option<SecretWrapper>,
    /// Optional explicit Day-1 `ML-DSA-87` PQ anchor [`SecretWrapper`].
    pub pq_anchor_secret: Option<SecretWrapper>,
    /// Optional explicit deterministic publisher derivation seed [`SecretWrapper`].
    pub publisher_derivation_seed: Option<SecretWrapper>,
    /// Bound principal identifier form descriptor.
    pub principal_id_form: PrincipalIdFormDescriptor,
    /// Root identity signing scheme admitted by `handshake_commitment_form`.
    pub signing_scheme: SignatureSchemeId,
    /// Declared handshake key-commitment form descriptor.
    pub handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    /// Declared Day-1 `ML-DSA-87` PQ anchor commitment form descriptor.
    pub pq_anchor_commitment_form: PqKeyCommitmentFormDescriptor,
}

/// Request provisioning per-device `ML-DSA-87` signer and `1..=5` recipient credential-delivery envelope secrets (`IW-02`, `IW-04`, `IW-05`).
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ProvisionDeviceAndEnvelopeSecretsRequest {
    /// Bound account [`PrincipalId`].
    pub principal_id: PrincipalId,
    /// Declared handshake key-commitment form descriptor admitting per-device `ML-DSA-87`.
    pub handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    /// Optional explicit per-device `ML-DSA-87` signing [`SecretWrapper`].
    pub device_signing_secret: Option<SecretWrapper>,
    /// Mandatory primary recipient delivery [`EnvelopeSecretKeyProduct`], making empty bundles unrepresentable.
    pub primary_envelope_secret: EnvelopeSecretKeyProduct,
    /// Up to [`MAX_CUSTODY_ADDITIONAL_ENVELOPE_SECRETS`] additional distinct recipient delivery [`EnvelopeSecretKeyProduct`] entries.
    pub additional_envelope_secrets:
        [Option<EnvelopeSecretKeyProduct>; MAX_CUSTODY_ADDITIONAL_ENVELOPE_SECRETS],
}

/// Move-only (`!Clone`, `!Copy`) `Root`-only request storing a single-use `R_Z`-erased issuance secret under custody (`IW-04`, `CR-07`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct StoreErasedRzIssuanceSecretRequest {
    /// Deployment identifier governed by this issuance secret.
    pub deployment_id: DeploymentId,
    /// Credential-KEM suite matching `erased_rz_issuance_secret`.
    pub credential_form: CredentialForm,
    /// Expected [`ParameterSetDigest`] bound to the issuance secret.
    pub expected_parameter_set_digest: ParameterSetDigest,
    /// Provenance classification (`PublisherSeedDerived` vs `RandomEscrowCustodian`).
    pub issuance_origin: IssuanceCustodyOrigin,
    /// Bound principal identifier form descriptor.
    pub principal_id_form: PrincipalIdFormDescriptor,
    /// Move-only single-use `R_Z`-erased [`IssuanceSecretProduct`].
    pub erased_rz_issuance_secret: IssuanceSecretProduct,
    /// Optional accompanying single-use wrapper subject to `R_Z`-erased single-use admission.
    pub accompanying_single_use: Option<SingleUseWrapper>,
}

/// Move-only (`!Clone`, `!Copy`) request persisting a non-secret entitlement-envelope record (`IW-04`, `CR-07`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PersistEntitlementEnvelopeRequest {
    /// Bound principal identifier form descriptor.
    pub principal_id_form: PrincipalIdFormDescriptor,
    /// Bound [`EntitlementId`].
    pub entitlement_id: EntitlementId,
    /// Bound [`IntervalIndex`].
    pub interval_index: IntervalIndex,
    /// Bound [`ParameterSetDigest`].
    pub parameter_set_digest: ParameterSetDigest,
    /// Credential-delivery [`EnvelopeProduct`] (refusing `Q17g` pairwise sync envelopes).
    pub envelope: EnvelopeProduct,
    /// Optional single-use public presence-confirmation nonce.
    pub presence_confirmation_nonce: Option<SingleUseWrapper>,
}

/// Move-only (`!Clone`, `!Copy`) request verifying held-envelope decryption transiently in memory and staging an in-place upgrade before retiring old blobs (`IW-02`, `IW-04`, `IW-05`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct VerifyAndStageInPlaceUpgradeRequest {
    /// Validated upgrade-verification form descriptor governing versions, role, bindings, and held suites.
    pub upgrade_form: UpgradeVerificationFormDescriptor,
    /// Expected account [`PrincipalId`] verified against re-derived keys.
    pub expected_principal: PrincipalId,
    /// Expected [`HandshakeKeyCommitment`] verified against re-derived keys.
    pub expected_handshake_commitment: HandshakeKeyCommitment,
    /// Expected Day-1 `ML-DSA-87` [`PqKeyCommitment`] (`Some` on `Root`, `None` on `Reader`).
    pub expected_pq_anchor_commitment: Option<PqKeyCommitment>,
    /// Expected recipient [`EnvelopePublicKeyProduct`] map keyed by narrowed [`RecipientEnvelopeAlgebra`].
    pub expected_envelope_public_keys: BTreeMap<RecipientEnvelopeAlgebra, EnvelopePublicKeyProduct>,
    /// Bounded non-empty set of retained source custody blob headers (`<= MAX_CUSTODY_OPERATION_BLOB_HEADERS`).
    pub retained_blob_headers: BTreeSet<CustodyBlobHeader>,
    /// Bounded deterministic sequence of held entitlement envelopes verified transiently in memory (`<= MAX_CUSTODY_UPGRADE_HELD_ENVELOPES`).
    pub held_envelopes_to_verify: Vec<HeldEnvelopeUpgradeTarget>,
    /// Optional single-use public presence-confirmation nonce.
    pub presence_confirmation_nonce: Option<SingleUseWrapper>,
}

/// Move-only (`!Clone`, `!Copy`) resumable request finalizing a verified staged upgrade and retiring superseded blobs (`IW-02`, `IW-04`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FinalizeVerifiedUpgradeRequest {
    /// Superseded source custody blob version (`supports_upgrade_to(target_blob_version)`).
    pub source_blob_version: CustodyBlobVersion,
    /// Verified target custody blob version matching stage plan expectations.
    pub target_blob_version: CustodyBlobVersion,
    /// Bound account [`PrincipalId`].
    pub principal_id: PrincipalId,
    /// Bounded non-empty set of staged target custody blob headers (`<= MAX_CUSTODY_OPERATION_BLOB_HEADERS`).
    pub staged_blob_headers: BTreeSet<CustodyBlobHeader>,
    /// Bounded non-empty set of superseded source custody blob headers (`<= MAX_CUSTODY_OPERATION_BLOB_HEADERS`).
    pub superseded_blob_headers: BTreeSet<CustodyBlobHeader>,
    /// Optional single-use public presence-confirmation nonce.
    pub presence_confirmation_nonce: Option<SingleUseWrapper>,
}

/// `Root`-only request recovering a fresh `Root` profile from `holder_seed` against on-chain binding expectations and archived entitlement envelopes (`IW-05`).
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct RecoverRootFromHolderSeedRequest {
    /// Preserve-bindings vs explicit-rotation `Root` recovery mode.
    pub recovery_mode: CustodyRecoveryMode,
    /// Mandatory `Root`-confined `holder_seed` [`SecretWrapper`].
    pub holder_seed: SecretWrapper,
    /// Optional deterministic publisher derivation seed [`SecretWrapper`].
    pub publisher_derivation_seed: Option<SecretWrapper>,
    /// Expected on-chain [`PrincipalId`].
    pub expected_principal: PrincipalId,
    /// Identity signing scheme verified or rotated during recovery.
    pub signing_scheme: SignatureSchemeId,
    /// Expected on-chain [`HandshakeKeyCommitment`].
    pub expected_handshake_commitment: HandshakeKeyCommitment,
    /// Expected on-chain Day-1 `ML-DSA-87` [`PqKeyCommitment`].
    pub expected_pq_anchor_commitment: PqKeyCommitment,
    /// Non-empty set of recipient envelope algebras restored onto the recovered `Root` profile.
    pub target_envelope_algebras: BTreeSet<RecipientEnvelopeAlgebra>,
    /// Bounded deterministic sequence of archived entitlement envelopes recovered from chain history (`<= MAX_CUSTODY_RECOVERY_ENVELOPES`).
    pub chain_recovered_envelopes: Vec<RecoveredEntitlementEnvelope>,
}

/// Move-only (`!Clone`, `!Copy`) resumable request purging custody blobs belonging to a revoked device (`IW-02`, `IW-05`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PurgeRevokedDeviceCustodyRequest {
    /// Bound account [`PrincipalId`].
    pub principal_id: PrincipalId,
    /// Bounded non-empty set of custody blob headers targeted for purge (`<= MAX_CUSTODY_OPERATION_BLOB_HEADERS`).
    pub target_blob_headers: BTreeSet<CustodyBlobHeader>,
    /// Optional entitlement filter narrowing purge scope.
    pub entitlement_scope_filter: Option<EntitlementId>,
    /// Optional single-use public presence-confirmation nonce.
    pub presence_confirmation_nonce: Option<SingleUseWrapper>,
}

/// Read-only request retrieving a single custodied material record without irreversible side effects (`IW-04`, `IW-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadCustodiedMaterialRequest {
    /// Bound principal identifier form descriptor.
    pub principal_id_form: PrincipalIdFormDescriptor,
    /// Optional expected [`CustodyBlobHeader`] verified for role, record kind, version, and principal form.
    pub expected_blob_header: Option<CustodyBlobHeader>,
    /// Target 1-to-1 [`CustodyReadQuery`] variant.
    pub query: CustodyReadQuery,
}

/// Closed move-only (`!Clone`, `!Copy`) boundary input sum covering all nine [`crate::declaration::CustodyOperationKind`] operations (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-INPUT-AND-OUTPUT-OPERATION-KIND, BRANCH-PROJECT-INPUT-FORM-VALID, BRANCH-RECOVER-UNCONSUMED-HOLDER-AND-AUTHORITY-SECRETS, BRANCH-DIAGNOSTIC-DEBUG-DESCRIPTOR-ONLY
/// // Contract: CustodyFamilyInput projects its CustodyOperationKind and CustodyInputFormDescriptor, formats secret-free Debug diagnostics, and recovers all unconsumed wrappers by move via into_unconsumed_inputs.
/// // Arrange: a valid Root ProvisionRootAuthority CustodyFamilyInput carrying a 32-byte HolderSeed SecretWrapper and matching CustodyInputFormProjectionParams.
/// // Act: inspect operation_kind(), format Debug, project_input_form(), and consume via into_unconsumed_inputs().
/// // Assert: operation_kind is ProvisionRootAuthority, Debug omits raw secret bytes, project_input_form returns Ok(CustodyInputFormDescriptor::ProvisionRootAuthority), and into_unconsumed_inputs returns the HolderSeed SecretWrapper intact.
/// use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use custody_port::declaration::{
///     CustodyBlobVersion, CustodyInputFormDescriptor, CustodyKdfProfile, CustodyOperationKind,
///     CustodyStagePlanParams, CustodyStagePlanParamsInfallibleParams, CustodyUserPresenceMode,
///     RoleAndFinalityScopedOperationPlan, RootOnlyCompensableOperation, WrappingKeyProtectionKind,
/// };
/// use custody_port::port::{
///     CustodyFamilyInput, CustodyInputFormProjectionParams, ProvisionRootAuthorityRequest,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
/// };
///
/// // Arrange
/// let plan_params = CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
///     operation_plan: RoleAndFinalityScopedOperationPlan::RootCompensable {
///         operation: RootOnlyCompensableOperation::ProvisionRootAuthority,
///         execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///     },
///     expected_blob_version: CustodyBlobVersion::V1,
///     wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
///     kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
///     user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
///     admits_crash_repetition: false,
/// });
/// let holder_seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::HolderSeed {
///         declared_byte_length: 32,
///     },
///     secret_bytes: b"SECRET_ROOT_SEED_DO_NOT_LEAK_123".to_vec(),
/// })?;
/// let input = CustodyFamilyInput::ProvisionRootAuthority(Box::new(ProvisionRootAuthorityRequest {
///     holder_seed,
///     identity_signing_secret: None,
///     pq_anchor_secret: None,
///     publisher_derivation_seed: None,
///     principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
///     signing_scheme: SignatureSchemeId::MlDsa87,
///     handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///     pq_anchor_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
/// }));
///
/// // Act
/// let op = input.operation_kind();
/// let debug_text = format!("{input:?}");
/// let projected = input.project_input_form(CustodyInputFormProjectionParams { plan_params });
/// let recovered = input.into_unconsumed_inputs();
///
/// // Assert
/// assert_eq!(op, CustodyOperationKind::ProvisionRootAuthority);
/// assert!(!debug_text.contains("SECRET_ROOT_SEED_DO_NOT_LEAK"));
/// assert_eq!(
///     projected,
///     Ok(CustodyInputFormDescriptor::ProvisionRootAuthority {
///         blob_version: CustodyBlobVersion::V1,
///         principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
///         handshake_commitment_form:
///             HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         signing_scheme: SignatureSchemeId::MlDsa87,
///         pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     })
/// );
/// assert_eq!(recovered.secrets().len(), 1);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum CustodyFamilyInput {
    /// Provision initial `Root` authority keys from `holder_seed`.
    ProvisionRootAuthority(Box<ProvisionRootAuthorityRequest>),
    /// Provision per-device `ML-DSA-87` signer and recipient delivery envelope secrets.
    ProvisionDeviceAndEnvelopeSecrets(Box<ProvisionDeviceAndEnvelopeSecretsRequest>),
    /// Store single-use `R_Z`-erased credential issuance secret under `Root` custody.
    StoreErasedRzIssuanceSecret(Box<StoreErasedRzIssuanceSecretRequest>),
    /// Persist a non-secret entitlement-envelope record.
    PersistEntitlementEnvelope(Box<PersistEntitlementEnvelopeRequest>),
    /// Verify held-envelope decryption transiently and stage an in-place custody upgrade.
    VerifyAndStageInPlaceUpgrade(Box<VerifyAndStageInPlaceUpgradeRequest>),
    /// Finalize a verified staged upgrade and retire superseded blobs.
    FinalizeVerifiedUpgrade(FinalizeVerifiedUpgradeRequest),
    /// Recover a fresh `Root` profile from `holder_seed` and on-chain expectations.
    RecoverRootFromHolderSeed(Box<RecoverRootFromHolderSeedRequest>),
    /// Purge custody blobs belonging to a revoked device.
    PurgeRevokedDeviceCustody(PurgeRevokedDeviceCustodyRequest),
    /// Read a custodied material view without irreversible side effects.
    ReadCustodiedMaterial(Box<ReadCustodiedMaterialRequest>),
}
