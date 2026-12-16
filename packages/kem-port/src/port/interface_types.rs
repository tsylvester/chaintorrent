//! Identity-binding, seed-lineage, per-operation parameter/input/payload/output structs, and five-operation family input/output sum types for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use protocol_products::capsule_and_key_forms::{CapsuleProduct, SingleUseEncapsulatedKeyProduct};
use protocol_products::credential_forms::{
    CredentialProduct, IssuanceSecretProduct, ParameterSetProduct, ReissueWitnessProduct,
    SingleUseCredentialProduct,
};
use protocol_products::deployment_identity::{DeploymentId, EntitlementId, ParameterSetDigest};
use protocol_products::piece_geometry::GroupIndex;

use crate::declaration::KemStagePlanParams;

/// Asset-scoped identity binding carrying [`DeploymentId`] without an unused entitlement slot (`CD-08`, `CR-08`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KemAssetIdentityBinding {
    /// Canonical deployment identifier bound into the asset-scoped credential.
    pub deployment_id: DeploymentId,
}

/// Entitlement-scoped identity binding requiring both [`DeploymentId`] and [`EntitlementId`] (`CD-08`, `CR-08`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KemEntitlementIdentityBinding {
    /// Canonical deployment identifier bound into the entitlement-scoped credential.
    pub deployment_id: DeploymentId,
    /// Canonical entitlement-token identifier bound into the entitlement-scoped credential.
    pub entitlement_id: EntitlementId,
}

/// Closed scope-typed identity binding paired at runtime with [`crate::declaration::KemIdentityBindingForm`] across `issue`, `reissue`, and `decapsulate` (`CD-08`, `CR-08`).
///
/// # Examples
///
/// ```
/// // Covers: CD-08, CR-08
/// // Contract: KemIdentityBinding pairs scope-typed canonical deployment and entitlement products without leaking algebraic elements, while KemReissueParams admits holder-assisted Grant strictly under IdentityScope::Asset and flags IdentityScope::Entitlement for refusal.
/// // Arrange: construct canonical DeploymentId and EntitlementId products alongside Asset-scoped and Entitlement-scoped Grant KemReissueParams.
/// // Act: wrap identity products into KemIdentityBinding variants and inspect plan_params grant-scope predicates.
/// // Assert: AssetDeployment carries only DeploymentId, EntitlementToken carries both DeploymentId and EntitlementId, Asset Grant is unflagged with HolderAssistedGrantEmission, and Entitlement Grant is flagged.
/// use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
/// use kem_port::declaration::{KemOperation, KemStagePlanParams};
/// use kem_port::port::{
///     KemAssetIdentityBinding, KemEntitlementIdentityBinding, KemIdentityBinding,
///     KemReissueParams,
/// };
/// use protocol_products::credential_forms::IdentityScope;
/// use protocol_products::delivery_statements::DeliveryPurpose;
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView, EVM_UINT256_ENTITLEMENT_ID_BYTES,
///     EntitlementId, EntitlementIdConstructorParams, EntitlementIdFormDescriptor,
///     EntitlementIdView, EvmUint256EntitlementView,
/// };
///
/// // Arrange
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView { bytes: [0x11_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let entitlement_id = EntitlementId::try_new(EntitlementIdConstructorParams {
///     form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
///     view: EntitlementIdView::EvmUint256(EvmUint256EntitlementView {
///         bytes: [0x66_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
///     }),
/// })?;
/// let asset_grant_params = KemReissueParams {
///     plan_params: KemStagePlanParams {
///         operation: KemOperation::Reissue,
///         identity_scope: IdentityScope::Asset,
///         delivery_purpose: Some(DeliveryPurpose::Grant),
///     },
/// };
/// let entitlement_grant_params = KemReissueParams {
///     plan_params: KemStagePlanParams {
///         operation: KemOperation::Reissue,
///         identity_scope: IdentityScope::Entitlement,
///         delivery_purpose: Some(DeliveryPurpose::Grant),
///     },
/// };
///
/// // Act
/// let asset_binding = KemIdentityBinding::AssetDeployment(KemAssetIdentityBinding {
///     deployment_id: deployment_id.clone(),
/// });
/// let entitlement_binding = KemIdentityBinding::EntitlementToken(KemEntitlementIdentityBinding {
///     deployment_id: deployment_id.clone(),
///     entitlement_id: entitlement_id.clone(),
/// });
///
/// // Assert
/// assert_eq!(
///     asset_binding,
///     KemIdentityBinding::AssetDeployment(KemAssetIdentityBinding {
///         deployment_id: deployment_id.clone(),
///     })
/// );
/// assert_eq!(
///     entitlement_binding,
///     KemIdentityBinding::EntitlementToken(KemEntitlementIdentityBinding {
///         deployment_id,
///         entitlement_id,
///     })
/// );
/// assert!(!asset_grant_params.plan_params.is_holder_assisted_grant_under_entitlement_scope());
/// assert_eq!(
///     asset_grant_params.plan_params.expected_single_use_commit_mode(),
///     Some(SingleUseCommitMode::HolderAssistedGrantEmission)
/// );
/// assert!(
///     entitlement_grant_params
///         .plan_params
///         .is_holder_assisted_grant_under_entitlement_scope()
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum KemIdentityBinding {
    /// Asset-scoped deployment identity binding (`IdentityScope::Asset`).
    AssetDeployment(KemAssetIdentityBinding),
    /// Entitlement-scoped deployment and entitlement-token identity binding (`IdentityScope::Entitlement`).
    EntitlementToken(KemEntitlementIdentityBinding),
}

/// Explicit-publisher recoverable setup seed carrying an asset-isolated [`SecretWrapper`] (`SecretMaterialKind::PublisherDerivationSeed`).
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct KemPublisherSetupSeed {
    /// Asset-isolated publisher derivation seed (`SecretMaterialKind::PublisherDerivationSeed`).
    pub asset_derivation_seed: SecretWrapper,
}

/// Closed setup randomness source distinguishing First Finder fresh-entropy escrow setup from deterministic publisher-derived setup.
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum KemSetupSeedSource {
    /// Draw fresh trapdoor or master-scalar entropy from the concrete's injected entropy collaborator.
    FreshEntropy,
    /// Deterministically derive public coins and the issuance secret from an asset-isolated publisher derivation seed.
    PublisherDerived(KemPublisherSetupSeed),
}

/// Explicit-publisher per-piece-group capsule coin derivation seed pairing an asset-isolated [`SecretWrapper`] with a zero-based [`GroupIndex`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct KemPublisherCapsuleSeed {
    /// Asset-isolated publisher derivation seed (`SecretMaterialKind::PublisherDerivationSeed`).
    pub asset_derivation_seed: SecretWrapper,
    /// Zero-based piece-group index mixed with the input `DeploymentId` so capsule coins never repeat across groups.
    pub piece_group_index: GroupIndex,
}

/// Closed capsule-randomness source distinguishing First Finder fresh-entropy coin draws from deterministic per-group publisher derivation.
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum KemEncapsulateCoinSource {
    /// Draw fresh encapsulation randomness from the concrete's injected entropy collaborator.
    FreshEntropy,
    /// Deterministically derive encapsulation coins from `asset_derivation_seed`, `DeploymentId`, and `piece_group_index`.
    PublisherDerived(KemPublisherCapsuleSeed),
}

/// Stage plan parameters handed to [`super::IKemPort::setup`] (`KemOperation::Setup`, `delivery_purpose: None`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KemSetupParams {
    /// Candidate stage plan parameters validated during pre-decode receipt acceptance.
    pub plan_params: KemStagePlanParams,
}

/// Stage plan parameters handed to [`super::IKemPort::issue`] (`KemOperation::Issue`, `Some(Mint | Replacement)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KemIssueParams {
    /// Candidate stage plan parameters validated during pre-decode receipt acceptance.
    pub plan_params: KemStagePlanParams,
}

/// Stage plan parameters handed to [`super::IKemPort::reissue`] (`KemOperation::Reissue`, `Some(Resale | Grant)` with `Grant` admitted strictly under `IdentityScope::Asset` per `CD-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KemReissueParams {
    /// Candidate stage plan parameters validated during pre-decode receipt acceptance.
    pub plan_params: KemStagePlanParams,
}

/// Stage plan parameters handed to [`super::IKemPort::encapsulate`] (`KemOperation::Encapsulate`, `delivery_purpose: None`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KemEncapsulateParams {
    /// Candidate stage plan parameters validated during pre-decode receipt acceptance.
    pub plan_params: KemStagePlanParams,
}

/// Stage plan parameters handed to [`super::IKemPort::decapsulate`] (`KemOperation::Decapsulate`, `delivery_purpose: None`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KemDecapsulateParams {
    /// Candidate stage plan parameters validated during pre-decode receipt acceptance.
    pub plan_params: KemStagePlanParams,
}

/// Input object for [`super::IKemPort::setup`] matching zero-slot [`crate::declaration::KemInputSlotForms::Setup`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct KemSetupInput {
    /// Fresh-entropy or publisher-derived setup seed source.
    pub seed_source: KemSetupSeedSource,
}

/// Execution payload for [`super::IKemPort::setup`] pairing [`StageIdempotencyKey`] with [`KemSetupInput`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct KemSetupPayload {
    /// Stage idempotency key correlating instrumentation and deterministic child-key derivation.
    pub idempotency_key: StageIdempotencyKey,
    /// Fresh setup input object.
    pub input: KemSetupInput,
}

/// Move-only input object for [`super::IKemPort::issue`] matching [`crate::declaration::KemInputSlotForms::Issue`] (`!Clone`, `!Copy`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct KemIssueInput {
    /// Public parameter-set product.
    pub parameter_set: ParameterSetProduct,
    /// Move-only single-use custody-protected issuance-secret product returned unconsumed on pre-output refusal.
    pub issuance_secret: IssuanceSecretProduct,
    /// Asset-deployment or entitlement-token identity binding (`CD-08`, `CR-08`).
    pub identity_binding: KemIdentityBinding,
}

/// Move-only execution payload for [`super::IKemPort::issue`] pairing [`StageIdempotencyKey`] with [`KemIssueInput`] (`!Clone`, `!Copy`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct KemIssuePayload {
    /// Stage idempotency key correlating instrumentation and deterministic child-key derivation.
    pub idempotency_key: StageIdempotencyKey,
    /// Fresh move-only issue input object.
    pub input: KemIssueInput,
}

/// Move-only input object for [`super::IKemPort::reissue`] matching [`crate::declaration::KemInputSlotForms::Reissue`] (`!Clone`, `!Copy`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct KemReissueInput {
    /// Public parameter-set product.
    pub parameter_set: ParameterSetProduct,
    /// Move-only single-use source credential product returned unconsumed on pre-output refusal (`CD-08`).
    pub source_credential: SingleUseCredentialProduct,
    /// Asset-deployment or entitlement-token identity binding (`CD-08`, `CR-08`).
    pub identity_binding: KemIdentityBinding,
}

/// Move-only execution payload for [`super::IKemPort::reissue`] pairing [`StageIdempotencyKey`] with [`KemReissueInput`] (`!Clone`, `!Copy`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct KemReissuePayload {
    /// Stage idempotency key correlating instrumentation and deterministic child-key derivation.
    pub idempotency_key: StageIdempotencyKey,
    /// Fresh move-only reissue input object.
    pub input: KemReissueInput,
}

/// Input object for [`super::IKemPort::encapsulate`] matching [`crate::declaration::KemInputSlotForms::Encapsulate`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct KemEncapsulateInput {
    /// Public parameter-set product.
    pub parameter_set: ParameterSetProduct,
    /// Non-reusable deployment identifier bound into the capsule and encapsulated key.
    pub deployment_id: DeploymentId,
    /// Fresh-entropy or publisher-derived per-group capsule coin source.
    pub coin_source: KemEncapsulateCoinSource,
}

/// Execution payload for [`super::IKemPort::encapsulate`] pairing [`StageIdempotencyKey`] with [`KemEncapsulateInput`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct KemEncapsulatePayload {
    /// Stage idempotency key correlating instrumentation and deterministic child-key derivation.
    pub idempotency_key: StageIdempotencyKey,
    /// Fresh encapsulate input object.
    pub input: KemEncapsulateInput,
}

/// Input object for [`super::IKemPort::decapsulate`] matching [`crate::declaration::KemInputSlotForms::Decapsulate`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct KemDecapsulateInput {
    /// Public parameter-set product.
    pub parameter_set: ParameterSetProduct,
    /// Multi-use memory-only credential product permitting multi-group reads across an active interval.
    pub credential: CredentialProduct,
    /// Supply-independent `O(1)` per-piece-group capsule product.
    pub capsule: CapsuleProduct,
    /// Asset-deployment or entitlement-token identity binding (`CD-08`, `CR-08`).
    pub identity_binding: KemIdentityBinding,
}

/// Execution payload for [`super::IKemPort::decapsulate`] pairing [`StageIdempotencyKey`] with [`KemDecapsulateInput`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct KemDecapsulatePayload {
    /// Stage idempotency key correlating instrumentation and deterministic child-key derivation.
    pub idempotency_key: StageIdempotencyKey,
    /// Fresh decapsulate input object.
    pub input: KemDecapsulateInput,
}

/// Move-only output object returned by [`super::IKemPort::setup`] matching [`crate::declaration::KemOutputSlotForms::Setup`] (`!Clone`, `!Copy`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct KemSetupOutput {
    /// Emitted public parameter-set product.
    pub parameter_set: ParameterSetProduct,
    /// Emitted move-only single-use custody-protected issuance-secret product.
    pub issuance_secret: IssuanceSecretProduct,
    /// Emitted canonical `64`-byte parameter-set digest product.
    pub parameter_set_digest: ParameterSetDigest,
}

/// Move-only output object returned by [`super::IKemPort::issue`] matching [`crate::declaration::KemOutputSlotForms::Issue`] (`!Clone`, `!Copy`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct KemIssueOutput {
    /// Receipt recording `SingleUseCommitMode::OutputEmission` consumption of the incoming `IssuanceSecretProduct`.
    pub issuance_secret_commit_receipt: SingleUseCommitReceipt,
    /// Fresh move-only single-use successor `IssuanceSecretProduct` continuing publisher mint authority across unbounded mints.
    pub retained_issuance_secret: IssuanceSecretProduct,
    /// Emitted memory-only issued credential product.
    pub issued_credential: CredentialProduct,
    /// Emitted move-only single-use memory-only mint-issuance witness (`WitnessOrigin::MintIssuance`).
    pub reissue_witness: ReissueWitnessProduct,
}

/// Move-only output object returned by [`super::IKemPort::reissue`] matching [`crate::declaration::KemOutputSlotForms::Reissue`] (`!Clone`, `!Copy`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct KemReissueOutput {
    /// Receipt recording `OutputEmission` (`Resale`) or `HolderAssistedGrantEmission` (`Grant`, `AssetScope` only per `CD-08`) consumption of `source_credential`.
    pub source_credential_commit_receipt: SingleUseCommitReceipt,
    /// Emitted constant-size memory-only reissued credential product.
    pub reissued_credential: CredentialProduct,
    /// Emitted move-only single-use memory-only transfer-reissue witness (`WitnessOrigin::TransferReissue`).
    pub reissue_witness: ReissueWitnessProduct,
}

/// Move-only output object returned by [`super::IKemPort::encapsulate`] matching [`crate::declaration::KemOutputSlotForms::Encapsulate`] (`!Clone`, `!Copy`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct KemEncapsulateOutput {
    /// Emitted supply-independent `O(1)` per-piece-group capsule product (`CR-08`).
    pub capsule: CapsuleProduct,
    /// Emitted move-only single-use memory-only derived encapsulated-key product (`CR-08`).
    pub encapsulated_key: SingleUseEncapsulatedKeyProduct,
}

/// Move-only output object returned by [`super::IKemPort::decapsulate`] matching [`crate::declaration::KemOutputSlotForms::Decapsulate`] (`!Clone`, `!Copy`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct KemDecapsulateOutput {
    /// Emitted move-only single-use memory-only derived encapsulated-key product (`CR-08`).
    pub encapsulated_key: SingleUseEncapsulatedKeyProduct,
}

/// Closed move-only five-operation family input sum type across [`super::IKemPort`] (`!Clone`, `!Copy`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum KemPortInput {
    /// Trapdoor or master-secret setup input.
    Setup(KemSetupInput),
    /// Primary mint or replacement credential issuance input.
    Issue(KemIssueInput),
    /// Holder credential re-issuance input for resale or asset-scoped grant.
    Reissue(KemReissueInput),
    /// Public supply-independent `O(1)` piece-group encapsulation input.
    Encapsulate(KemEncapsulateInput),
    /// Credential-authenticated capsule decapsulation input.
    Decapsulate(KemDecapsulateInput),
}

/// Closed move-only five-operation family output sum type across [`super::IKemPort`] (`!Clone`, `!Copy`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum KemPortOutput {
    /// Trapdoor or master-secret setup output.
    Setup(KemSetupOutput),
    /// Primary mint or replacement credential issuance output.
    Issue(KemIssueOutput),
    /// Holder credential re-issuance output.
    Reissue(KemReissueOutput),
    /// Public supply-independent `O(1)` piece-group encapsulation output.
    Encapsulate(KemEncapsulateOutput),
    /// Credential-authenticated capsule decapsulation output.
    Decapsulate(KemDecapsulateOutput),
}
