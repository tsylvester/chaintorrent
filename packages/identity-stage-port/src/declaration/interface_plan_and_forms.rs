//! Plan parameters, closed input/output form-descriptor bundles, and family call/port parameter records for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, DeploymentIdFormDescriptor,
    ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor, EnvelopeSecretKeyFormDescriptor,
    PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{Caip2ChainId, SignedIntentFormDescriptor};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use super::interface::{
    IdentityCustodyCapability, IdentityDevicePermission, IdentityDeviceRole,
    IdentityLocalPurgeTarget, IdentityRecoveryMode, IdentitySigningOrigin,
    IdentityStageDeclarationError, IdentityStageFieldInheritance, IdentityStageIdentifier,
    IdentityStageOperationKind, IdentityStageOutputFormDescriptor, IdentitySubmissionMode,
    Q17gPairingChannelMode,
};

/// Plan parameters for [`IdentityStageOperationKind::BindIdentity`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BindIdentityPlanParams {
    /// Required handshake key-commitment form descriptor.
    pub handshake_form: HandshakeKeyCommitmentFormDescriptor,
    /// Required DID document anchor form descriptor.
    pub did_anchor_form: DidDocumentAnchorFormDescriptor,
    /// On-chain transaction submission funding mode.
    pub submission_mode: IdentitySubmissionMode,
}

/// Plan parameters for [`IdentityStageOperationKind::RegisterEnvelopeKeys`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegisterEnvelopeKeysPlanParams {
    /// Recipient-delivery envelope algebra identifier.
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Credential form paired with `envelope_algebra`.
    pub credential_form: CredentialForm,
    /// On-chain transaction submission funding mode.
    pub submission_mode: IdentitySubmissionMode,
}

/// Plan parameters for [`IdentityStageOperationKind::RotatePqKeyCommitment`], fixing `ML-DSA-87` rotation-guarded and `RotationCounter` invariants by construction (`X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RotatePqKeyCommitmentPlanParams {
    /// On-chain transaction submission funding mode.
    pub submission_mode: IdentitySubmissionMode,
}

/// Plan parameters for [`IdentityStageOperationKind::CoordinateQ17gPairing`] (`IW-05`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CoordinateQ17gPairingPlanParams {
    /// `Q17g` channel transport mode (`QrCommitment512` or `CommitThenRevealMlKem1024`).
    pub channel_mode: Q17gPairingChannelMode,
    /// Pairwise `Q17g` KEM algebra (`MlKem1024Pairwise` or `MlKem1024P384Pairwise`).
    pub pairwise_algebra: EnvelopeAlgebraIdentifier,
    /// Recipient-delivery envelope algebra of the synced recipient secret.
    pub recipient_envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Target paired device role (must equal [`IdentityDeviceRole::Reader`]).
    pub target_device_role: IdentityDeviceRole,
}

/// Plan parameters for [`IdentityStageOperationKind::AdmitDevice`] (`IW-05`, `LC-13`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitDevicePlanParams {
    /// Target role assigned to the admitted device.
    pub target_device_role: IdentityDeviceRole,
    /// Cryptographic signature scheme of the admitted device key.
    pub target_device_scheme: SignatureSchemeId,
    /// Non-empty permission set granted to the admitted device.
    pub granted_permissions: BTreeSet<IdentityDevicePermission>,
    /// On-chain transaction submission funding mode.
    pub submission_mode: IdentitySubmissionMode,
}

/// Plan parameters for [`IdentityStageOperationKind::RescopeDevice`] (`IW-05`, `LC-13`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RescopeDevicePlanParams {
    /// Target role of the rescoped device.
    pub target_device_role: IdentityDeviceRole,
    /// Cryptographic signature scheme of the rescoped device key.
    pub target_device_scheme: SignatureSchemeId,
    /// Non-empty updated permission set assigned to the device.
    pub updated_permissions: BTreeSet<IdentityDevicePermission>,
    /// On-chain transaction submission funding mode.
    pub submission_mode: IdentitySubmissionMode,
}

/// Plan parameters for [`IdentityStageOperationKind::RevokeDevice`] (`IW-05`, `LC-13`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RevokeDevicePlanParams {
    /// Target role of the revoked device.
    pub target_device_role: IdentityDeviceRole,
    /// Cryptographic signature scheme of the revoked device key.
    pub target_device_scheme: SignatureSchemeId,
    /// On-chain transaction submission funding mode.
    pub submission_mode: IdentitySubmissionMode,
}

/// Plan parameters for [`IdentityStageOperationKind::PurgeRevokedDeviceLocalState`] (`EC-04`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PurgeRevokedDevicePlanParams {
    /// Minimum on-chain settlement finality tier required on the revocation state view.
    pub minimum_revocation_tier: SettlementTierIdentifier,
    /// Inclusive maximum revocation state-view age in seconds (`1..=MAX_REVOCATION_VIEW_AGE_SECONDS`).
    pub max_view_age_seconds: u32,
    /// Local-state targets scrubbed on purge (must include both `PersistedEnvelopes` and `RecipientEnvelopeSecrets`).
    pub purge_targets: BTreeSet<IdentityLocalPurgeTarget>,
}

/// Plan parameters for [`IdentityStageOperationKind::UpgradeCustodyInPlace`] (`IW-02`, `IW-04`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UpgradeCustodyInPlacePlanParams {
    /// Target custody adapter version (`>= MIN_CUSTODY_ADAPTER_VERSION`).
    pub target_adapter_version: u32,
    /// Recipient-delivery envelope algebra preserved across the custody upgrade.
    pub recipient_envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Non-empty set of `CustodyProtected` secret material kinds migrated by the upgrade.
    pub protected_secret_kinds: BTreeSet<SecretMaterialKind>,
}

/// Plan parameters for [`IdentityStageOperationKind::RecoverIdentity`] (`IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecoverIdentityPlanParams {
    /// Recovery mode governing root-role requirement and envelope recovery path.
    pub recovery_mode: IdentityRecoveryMode,
    /// Recipient-delivery envelope algebra of the recovered recipient envelope key.
    pub recipient_envelope_algebra: EnvelopeAlgebraIdentifier,
}

/// Plan parameters for [`IdentityStageOperationKind::RotateAuthority`] (`IW-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RotateAuthorityPlanParams {
    /// Deployment authority posture (must equal [`DeploymentAuthorityPosture::ExplicitPublisher`]).
    pub authority_posture: DeploymentAuthorityPosture,
    /// Required `ML-DSA-87` post-quantum anchor form descriptor on the successor authority.
    pub successor_pq_form: PqKeyCommitmentFormDescriptor,
    /// On-chain transaction submission funding mode.
    pub submission_mode: IdentitySubmissionMode,
}

/// Closed 11-arm operation-specific plan-parameter sum carried inside [`IdentityStagePlanParameters`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageOperationPlanParams {
    /// Plan parameters for [`IdentityStageOperationKind::BindIdentity`].
    BindIdentity(BindIdentityPlanParams),
    /// Plan parameters for [`IdentityStageOperationKind::RegisterEnvelopeKeys`].
    RegisterEnvelopeKeys(RegisterEnvelopeKeysPlanParams),
    /// Plan parameters for [`IdentityStageOperationKind::RotatePqKeyCommitment`].
    RotatePqKeyCommitment(RotatePqKeyCommitmentPlanParams),
    /// Plan parameters for [`IdentityStageOperationKind::CoordinateQ17gPairing`].
    CoordinateQ17gPairing(CoordinateQ17gPairingPlanParams),
    /// Plan parameters for [`IdentityStageOperationKind::AdmitDevice`].
    AdmitDevice(AdmitDevicePlanParams),
    /// Plan parameters for [`IdentityStageOperationKind::RescopeDevice`].
    RescopeDevice(RescopeDevicePlanParams),
    /// Plan parameters for [`IdentityStageOperationKind::RevokeDevice`].
    RevokeDevice(RevokeDevicePlanParams),
    /// Plan parameters for [`IdentityStageOperationKind::PurgeRevokedDeviceLocalState`].
    PurgeRevokedDeviceLocalState(PurgeRevokedDevicePlanParams),
    /// Plan parameters for [`IdentityStageOperationKind::UpgradeCustodyInPlace`].
    UpgradeCustodyInPlace(UpgradeCustodyInPlacePlanParams),
    /// Plan parameters for [`IdentityStageOperationKind::RecoverIdentity`].
    RecoverIdentity(RecoverIdentityPlanParams),
    /// Plan parameters for [`IdentityStageOperationKind::RotateAuthority`].
    RotateAuthority(RotateAuthorityPlanParams),
}

/// Constructor parameters for [`IdentityStagePlanParameters::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityStagePlanParametersConstructorParams {
    /// Chain-forms profile governing principal, intent, and scheme forms.
    pub chain_forms: SuiteChainFormsIdentifier,
    /// Validated `CAIP-2` chain identifier aligned with `chain_forms`.
    pub caip2_chain_id: Caip2ChainId,
    /// Signing origin governing local custody vs external signing-only wallet policy.
    pub signing_origin: IdentitySigningOrigin,
    /// Role of the device initiating the operation.
    pub acting_device_role: IdentityDeviceRole,
    /// Non-empty set of required `IW-02` custody capabilities.
    pub required_custody_capabilities: BTreeSet<IdentityCustodyCapability>,
    /// Whether crash-repetition (`MayRepeatAfterCrash`) is explicitly admitted by the plan.
    pub admit_crash_repetition: bool,
    /// Closed operation-specific plan parameters.
    pub operation_params: IdentityStageOperationPlanParams,
}

/// Two-arm constructor return alias for [`IdentityStagePlanParameters::try_new`].
pub type IdentityStagePlanParametersTryNewReturn =
    Result<IdentityStagePlanParameters, IdentityStageDeclarationError>;

/// Validated identity-stage plan parameters enforcing chain-forms, `CAIP-2`, signing-origin, device-role, custody, and operation invariants.
///
/// # Examples
///
/// ```
/// // Covers: IW-02, IW-04, IW-05, IW-06, IW-07, X33, BRANCH-PLAN-PARAMS-VALID-AND-PROJECTIONS
/// // Contract: Valid ChainPq RotatePqKeyCommitment plan parameters project ProtocolBytes64 principal, PqNativeMlDsa87 intent, and RotationCounter replay mode.
/// // Arrange: ChainPq plan parameters with WalletConnect origin, Root role, and RotatePqKeyCommitment operation.
/// // Act: construct via IdentityStagePlanParameters::try_new and inspect projections.
/// // Assert: projections return ProtocolBytes64, Some(PqNativeMlDsa87), and Some(RotationCounter).
/// use std::collections::BTreeSet;
/// use identity_stage_port::declaration::{
///     IdentityCustodyCapability, IdentityDeviceRole, IdentitySigningOrigin,
///     IdentityStageOperationPlanParams, IdentityStagePlanParameters,
///     IdentityStagePlanParametersConstructorParams, IdentitySubmissionMode,
///     RotatePqKeyCommitmentPlanParams,
/// };
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, SignedIntentFormDescriptor,
/// };
/// use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
///
/// // Arrange
/// let caip2 = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///     namespace: Caip2ChainNamespace::ChainPq,
///     chain_id: 512_001,
/// })?;
/// let params = IdentityStagePlanParametersConstructorParams {
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
///     caip2_chain_id: caip2,
///     signing_origin: IdentitySigningOrigin::ExternalWalletWalletConnect,
///     acting_device_role: IdentityDeviceRole::Root,
///     required_custody_capabilities: BTreeSet::from([IdentityCustodyCapability::Signing]),
///     admit_crash_repetition: false,
///     operation_params: IdentityStageOperationPlanParams::RotatePqKeyCommitment(
///         RotatePqKeyCommitmentPlanParams {
///             submission_mode: IdentitySubmissionMode::RelayerSubmitted,
///         },
///     ),
/// };
///
/// // Act
/// let plan = IdentityStagePlanParameters::try_new(params)?;
///
/// // Assert
/// assert_eq!(plan.expected_principal_form(), PrincipalIdFormDescriptor::ProtocolBytes64);
/// assert_eq!(plan.expected_signed_intent_form(), Some(SignedIntentFormDescriptor::PqNativeMlDsa87));
/// assert_eq!(plan.expected_replay_keying_mode(), Some(ReplayKeyingModeIdentifier::RotationCounter));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityStagePlanParameters {
    pub(super) chain_forms: SuiteChainFormsIdentifier,
    pub(super) caip2_chain_id: Caip2ChainId,
    pub(super) signing_origin: IdentitySigningOrigin,
    pub(super) acting_device_role: IdentityDeviceRole,
    pub(super) required_custody_capabilities: BTreeSet<IdentityCustodyCapability>,
    pub(super) admit_crash_repetition: bool,
    pub(super) operation_params: IdentityStageOperationPlanParams,
}

/// Closed slot form descriptors for [`IdentityStageInputFormBundle::BindIdentity`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BindIdentityInputForms {
    /// Principal identifier form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Signed intent form descriptor.
    pub signed_intent_form: SignedIntentFormDescriptor,
    /// Handshake key-commitment form descriptor.
    pub handshake_form: HandshakeKeyCommitmentFormDescriptor,
    /// `ML-DSA-87` post-quantum anchor form descriptor.
    pub pq_key_commitment_form: PqKeyCommitmentFormDescriptor,
    /// DID document anchor form descriptor.
    pub did_anchor_form: DidDocumentAnchorFormDescriptor,
}

/// Closed slot form descriptors for [`IdentityStageInputFormBundle::RegisterEnvelopeKeys`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegisterEnvelopeKeysInputForms {
    /// Principal identifier form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Signed intent form descriptor.
    pub signed_intent_form: SignedIntentFormDescriptor,
    /// Recipient envelope public-key form descriptor.
    pub envelope_public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Recipient registration proof-of-possession form descriptor.
    pub pop_statement_form: PopStatementFormDescriptor,
    /// Compatibility statement form descriptor.
    pub compatibility_statement_form: CompatibilityStatementFormDescriptor,
}

/// Closed slot form descriptors for [`IdentityStageInputFormBundle::RotatePqKeyCommitment`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RotatePqKeyCommitmentInputForms {
    /// Principal identifier form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Signed intent form descriptor.
    pub signed_intent_form: SignedIntentFormDescriptor,
    /// Existing `ML-DSA-87` anchor form descriptor.
    pub current_pq_key_commitment_form: PqKeyCommitmentFormDescriptor,
    /// Replacement rotation-guarded `ML-DSA-87` anchor form descriptor.
    pub next_pq_key_commitment_form: PqKeyCommitmentFormDescriptor,
}

/// Closed slot form descriptors for [`IdentityStageInputFormBundle::CoordinateQ17gPairing`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CoordinateQ17gPairingInputForms {
    /// Principal identifier form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Pairwise ephemeral KEM public-key form descriptor.
    pub pairwise_public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Pairwise device-binding PoP form descriptor.
    pub pairwise_pop_form: PopStatementFormDescriptor,
    /// Recipient-delivery envelope secret-key form descriptor.
    pub recipient_envelope_secret_form: EnvelopeSecretKeyFormDescriptor,
    /// Single-use pairwise wrap-coins form descriptor.
    pub pairwise_wrap_coins_form: WrapCoinsFormDescriptor,
    /// Single-use presence-confirmation nonce form descriptor.
    pub presence_confirmation_form: SingleUseFormDescriptor,
}

/// Closed slot form descriptors shared across `AdmitDevice`, `RescopeDevice`, and `RevokeDevice`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceMutationInputForms {
    /// Principal identifier form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Signed intent form descriptor.
    pub signed_intent_form: SignedIntentFormDescriptor,
    /// Target device signer key-commitment form descriptor.
    pub device_key_commitment_form: HandshakeKeyCommitmentFormDescriptor,
}

/// Closed slot form descriptors for [`IdentityStageInputFormBundle::PurgeRevokedDeviceLocalState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PurgeRevokedDeviceInputForms {
    /// Principal identifier form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Revoked device signer key-commitment form descriptor.
    pub device_key_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    /// Verified on-chain revocation settlement tier.
    pub revocation_tier: SettlementTierIdentifier,
}

/// Closed slot form descriptors for [`IdentityStageInputFormBundle::UpgradeCustodyInPlace`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UpgradeCustodyInPlaceInputForms {
    /// Principal identifier form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// `CustodyProtected` secret form descriptor migrated in place.
    pub custody_secret_form: SecretFormDescriptor,
}

/// Closed slot form descriptors for [`IdentityStageInputFormBundle::RecoverIdentity`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecoverIdentityInputForms {
    /// Principal identifier form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// `ML-DSA-87` post-quantum anchor form descriptor.
    pub pq_key_commitment_form: PqKeyCommitmentFormDescriptor,
    /// Recipient envelope public-key form descriptor.
    pub recipient_envelope_public_key_form: EnvelopePublicKeyFormDescriptor,
}

/// Closed slot form descriptors for [`IdentityStageInputFormBundle::RotateAuthority`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RotateAuthorityInputForms {
    /// Current explicit-publisher authority principal form descriptor.
    pub current_authority_form: PrincipalIdFormDescriptor,
    /// Successor explicit-publisher authority principal form descriptor.
    pub successor_authority_form: PrincipalIdFormDescriptor,
    /// Signed intent form descriptor.
    pub signed_intent_form: SignedIntentFormDescriptor,
    /// Successor `ML-DSA-87` anchor form descriptor.
    pub successor_pq_key_commitment_form: PqKeyCommitmentFormDescriptor,
    /// Preserved parameter-set digest form descriptor.
    pub preserved_parameter_set_form: ParameterSetDigestFormDescriptor,
    /// Preserved compatibility-suite identifier form descriptor.
    pub preserved_suite_form: CompatibilitySuiteIdFormDescriptor,
    /// Preserved deployment identifier form descriptor.
    pub preserved_deployment_form: DeploymentIdFormDescriptor,
}

/// Closed 11-arm input form-descriptor bundle carrying zero runtime payload values for DAG admission and receipt acceptance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageInputFormBundle {
    /// Input slot form bundle for [`IdentityStageOperationKind::BindIdentity`].
    BindIdentity(BindIdentityInputForms),
    /// Input slot form bundle for [`IdentityStageOperationKind::RegisterEnvelopeKeys`].
    RegisterEnvelopeKeys(RegisterEnvelopeKeysInputForms),
    /// Input slot form bundle for [`IdentityStageOperationKind::RotatePqKeyCommitment`].
    RotatePqKeyCommitment(RotatePqKeyCommitmentInputForms),
    /// Input slot form bundle for [`IdentityStageOperationKind::CoordinateQ17gPairing`].
    CoordinateQ17gPairing(CoordinateQ17gPairingInputForms),
    /// Input slot form bundle for [`IdentityStageOperationKind::AdmitDevice`].
    AdmitDevice(DeviceMutationInputForms),
    /// Input slot form bundle for [`IdentityStageOperationKind::RescopeDevice`].
    RescopeDevice(DeviceMutationInputForms),
    /// Input slot form bundle for [`IdentityStageOperationKind::RevokeDevice`].
    RevokeDevice(DeviceMutationInputForms),
    /// Input slot form bundle for [`IdentityStageOperationKind::PurgeRevokedDeviceLocalState`].
    PurgeRevokedDeviceLocalState(PurgeRevokedDeviceInputForms),
    /// Input slot form bundle for [`IdentityStageOperationKind::UpgradeCustodyInPlace`].
    UpgradeCustodyInPlace(UpgradeCustodyInPlaceInputForms),
    /// Input slot form bundle for [`IdentityStageOperationKind::RecoverIdentity`].
    RecoverIdentity(RecoverIdentityInputForms),
    /// Input slot form bundle for [`IdentityStageOperationKind::RotateAuthority`].
    RotateAuthority(RotateAuthorityInputForms),
}

/// Constructor parameters for [`IdentityStageOutputFormBundle::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityStageOutputFormBundleConstructorParams {
    /// Identity-stage operation kind matching `output_form`.
    pub operation_kind: IdentityStageOperationKind,
    /// Output form descriptor bijectively paired with `operation_kind`.
    pub output_form: IdentityStageOutputFormDescriptor,
    /// Output principal form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Non-empty set of explicit input-slot provenance links inherited across the DAG fold.
    pub inherited_fields: BTreeSet<IdentityStageFieldInheritance>,
}

/// Two-arm constructor return alias for [`IdentityStageOutputFormBundle::try_new`].
pub type IdentityStageOutputFormBundleTryNewReturn =
    Result<IdentityStageOutputFormBundle, IdentityStageDeclarationError>;

/// Validated closed output form-descriptor bundle carrying zero runtime payload values and explicit input-slot provenance.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityStageOutputFormBundle {
    pub(super) operation_kind: IdentityStageOperationKind,
    pub(super) output_form: IdentityStageOutputFormDescriptor,
    pub(super) principal_form: PrincipalIdFormDescriptor,
    pub(super) inherited_fields: BTreeSet<IdentityStageFieldInheritance>,
}

/// Family call-slot parameters pairing the closed member identifier with validated stage plan parameters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityStageCallParams {
    /// Closed family member identifier selecting the registered port implementation.
    pub identifier: IdentityStageIdentifier,
    /// Validated stage plan parameters governing execution.
    pub plan_params: IdentityStagePlanParameters,
}

/// Port-slot parameters handing validated stage plan parameters directly to an `IIdentityStagePort` implementation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityStagePortParams {
    /// Validated stage plan parameters governing execution.
    pub plan_params: IdentityStagePlanParameters,
}
