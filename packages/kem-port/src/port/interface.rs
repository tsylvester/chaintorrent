//! Dynamically dispatchable `IKemPort` trait and direct two-arm outcome and `Send` call-future aliases for [`super`].

use std::future::Future;
use std::pin::Pin;

use crate::error::KemError;

pub use super::interface_types::{
    KemAssetIdentityBinding, KemDecapsulateInput, KemDecapsulateOutput, KemDecapsulateParams,
    KemDecapsulatePayload, KemEncapsulateCoinSource, KemEncapsulateInput, KemEncapsulateOutput,
    KemEncapsulateParams, KemEncapsulatePayload, KemEntitlementIdentityBinding, KemIdentityBinding,
    KemIssueInput, KemIssueOutput, KemIssueParams, KemIssuePayload, KemPortInput, KemPortOutput,
    KemPublisherCapsuleSeed, KemPublisherSetupSeed, KemReissueInput, KemReissueOutput,
    KemReissueParams, KemReissuePayload, KemSetupInput, KemSetupOutput, KemSetupParams,
    KemSetupPayload, KemSetupSeedSource,
};

/// Direct two-arm outcome alias for [`IKemPort::setup`].
pub type KemSetupReturn = Result<KemSetupOutput, KemError>;

/// Direct two-arm outcome alias for [`IKemPort::issue`].
pub type KemIssueReturn = Result<KemIssueOutput, KemError>;

/// Direct two-arm outcome alias for [`IKemPort::reissue`].
pub type KemReissueReturn = Result<KemReissueOutput, KemError>;

/// Direct two-arm outcome alias for [`IKemPort::encapsulate`].
pub type KemEncapsulateReturn = Result<KemEncapsulateOutput, KemError>;

/// Direct two-arm outcome alias for [`IKemPort::decapsulate`].
pub type KemDecapsulateReturn = Result<KemDecapsulateOutput, KemError>;

/// Direct two-arm outcome alias for the unified `kem-port` family call entrypoint.
pub type KemPortReturn = Result<KemPortOutput, KemError>;

/// Heap-allocated `Send` future returned by [`IKemPort::setup`].
pub type KemSetupCallFuture<'a> = Pin<Box<dyn Future<Output = KemSetupReturn> + Send + 'a>>;

/// Heap-allocated `Send` future returned by [`IKemPort::issue`].
pub type KemIssueCallFuture<'a> = Pin<Box<dyn Future<Output = KemIssueReturn> + Send + 'a>>;

/// Heap-allocated `Send` future returned by [`IKemPort::reissue`].
pub type KemReissueCallFuture<'a> = Pin<Box<dyn Future<Output = KemReissueReturn> + Send + 'a>>;

/// Heap-allocated `Send` future returned by [`IKemPort::encapsulate`].
pub type KemEncapsulateCallFuture<'a> =
    Pin<Box<dyn Future<Output = KemEncapsulateReturn> + Send + 'a>>;

/// Heap-allocated `Send` future returned by [`IKemPort::decapsulate`].
pub type KemDecapsulateCallFuture<'a> =
    Pin<Box<dyn Future<Output = KemDecapsulateReturn> + Send + 'a>>;

/// Heap-allocated `Send` future returned by the unified `kem-port` family call entrypoint.
pub type KemPortCallFuture<'a> = Pin<Box<dyn Future<Output = KemPortReturn> + Send + 'a>>;

/// Cohesive dynamically dispatchable credential key-encapsulation port isolating callers from concrete, vendor, pairing, and lattice algebraic-capability types (`CD-08`, `CR-08`).
///
/// # Examples
///
/// ```
/// // Covers: CD-08, CR-08
/// // Contract: &dyn IKemPort and Arc<dyn IKemPort> dispatch all credential lifecycle operations without algebraic types on the port, refusing holder-assisted Grant under IdentityScope::Entitlement while returning SingleUseCredentialProduct unconsumed by move for Asset-scope grant emission.
/// // Arrange: construct an Arc<dyn IKemPort>, a StageIdempotencyKey, a BN254 ParameterSetProduct, an Asset-scoped SingleUseCredentialProduct, and Entitlement- vs Asset-scoped Grant KemReissueParams.
/// // Act: invoke port.reissue under Entitlement Grant, recover the unconsumed SingleUseCredentialProduct from KemError, and invoke port.reissue under Asset Grant.
/// // Assert: Entitlement Grant fails with ValueRefusal ReceiptFormRefusal preserving custody, and Asset Grant commits source_credential under HolderAssistedGrantEmission and emits a TransferReissue witness.
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
/// use kem_port::declaration::{KemOperation, KemStagePlanParams};
/// use kem_port::error::{KemDisposition, KemError, KemRefusalDetail, KemUnconsumedInput};
/// use kem_port::port::{
///     IKemPort, KemAssetIdentityBinding, KemDecapsulateCallFuture, KemDecapsulateParams,
///     KemDecapsulatePayload, KemEncapsulateCallFuture, KemEncapsulateParams,
///     KemEncapsulatePayload, KemIdentityBinding, KemIssueCallFuture, KemIssueParams,
///     KemIssuePayload, KemReissueCallFuture, KemReissueInput, KemReissueOutput,
///     KemReissueParams, KemReissuePayload, KemSetupCallFuture, KemSetupParams, KemSetupPayload,
/// };
/// use protocol_products::credential_forms::{
///     BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES, BonehBoyenBn254CredentialMaterialView,
///     BonehBoyenBn254ParameterSetMaterialView, BonehBoyenTransferWitnessMaterialView,
///     CredentialProduct, CredentialProductConstructorParams, CredentialProductFormDescriptor,
///     CredentialView, IdentityScope, PAIRING_SCALAR_BYTES, ParameterSetFormDescriptor,
///     ParameterSetProduct, ParameterSetProductConstructorParams, ParameterSetView,
///     ReissueWitnessFormDescriptor, ReissueWitnessProduct,
///     ReissueWitnessProductConstructorParams, ReissueWitnessView, SingleUseCredentialProduct,
///     SingleUseCredentialProductConstructorParams, WitnessOrigin,
/// };
/// use protocol_products::delivery_statements::DeliveryPurpose;
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView, ParameterSetDigest,
///     ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
///     ParameterSetDigestView,
/// };
///
/// struct DemoKemPort {
///     reissued: CredentialProduct,
///     digest: ParameterSetDigest,
/// }
///
/// impl IKemPort for DemoKemPort {
///     fn setup<'a>(&'a self, _p: KemSetupParams, _pl: KemSetupPayload) -> KemSetupCallFuture<'a> {
///         Box::pin(std::future::ready(Err(KemError::from_receipt_form_refusal(
///             KemOperation::Setup,
///             None,
///             None,
///         ))))
///     }
///
///     fn issue<'a>(&'a self, _p: KemIssueParams, pl: KemIssuePayload) -> KemIssueCallFuture<'a> {
///         Box::pin(std::future::ready(Err(KemError::from_receipt_form_refusal(
///             KemOperation::Issue,
///             None,
///             Some(KemUnconsumedInput::IssuanceSecret(pl.input.issuance_secret)),
///         ))))
///     }
///
///     fn reissue<'a>(
///         &'a self,
///         params: KemReissueParams,
///         payload: KemReissuePayload,
///     ) -> KemReissueCallFuture<'a> {
///         let result = if params.plan_params.is_holder_assisted_grant_under_entitlement_scope() {
///             Err(KemError::from_receipt_form_refusal(
///                 KemOperation::Reissue,
///                 None,
///                 Some(KemUnconsumedInput::Credential(payload.input.source_credential)),
///             ))
///         } else {
///             let mode = params
///                 .plan_params
///                 .expected_single_use_commit_mode()
///                 .unwrap_or(SingleUseCommitMode::OutputEmission);
///             match payload
///                 .input
///                 .source_credential
///                 .commit(SingleUseCommitParams { mode })
///             {
///                 Ok(receipt) => {
///                     let scalar = SecretWrapper::try_new(SecretWrapperConstructorParams {
///                         form_descriptor: SecretFormDescriptor::ProtocolWitness {
///                             declared_byte_length: PAIRING_SCALAR_BYTES,
///                         },
///                         secret_bytes: vec![0xEB_u8; PAIRING_SCALAR_BYTES],
///                     })
///                     .expect("32-byte witness scalar");
///                     let witness = ReissueWitnessProduct::try_new(
///                         ReissueWitnessProductConstructorParams {
///                             form_descriptor:
///                                 ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer,
///                             view: ReissueWitnessView::BonehBoyenBn254AssetTransfer(
///                                 BonehBoyenTransferWitnessMaterialView {
///                                     parameter_set_digest: self.digest.clone(),
///                                     rerandomization_scalar_s: scalar,
///                                 },
///                             ),
///                         },
///                     )
///                     .expect("valid transfer witness");
///                     Ok(KemReissueOutput {
///                         source_credential_commit_receipt: receipt,
///                         reissued_credential: self.reissued.clone(),
///                         reissue_witness: witness,
///                     })
///                 }
///                 Err(commit_err) => Err(KemError::from_receipt_form_refusal(
///                     KemOperation::Reissue,
///                     None,
///                     Some(KemUnconsumedInput::Credential(commit_err.into_unconsumed())),
///                 )),
///             }
///         };
///         Box::pin(std::future::ready(result))
///     }
///
///     fn encapsulate<'a>(
///         &'a self,
///         _p: KemEncapsulateParams,
///         _pl: KemEncapsulatePayload,
///     ) -> KemEncapsulateCallFuture<'a> {
///         Box::pin(std::future::ready(Err(KemError::from_receipt_form_refusal(
///             KemOperation::Encapsulate,
///             None,
///             None,
///         ))))
///     }
///
///     fn decapsulate<'a>(
///         &'a self,
///         _p: KemDecapsulateParams,
///         _pl: KemDecapsulatePayload,
///     ) -> KemDecapsulateCallFuture<'a> {
///         Box::pin(std::future::ready(Err(KemError::from_receipt_form_refusal(
///             KemOperation::Decapsulate,
///             None,
///             None,
///         ))))
///     }
/// }
///
/// // Arrange
/// let digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     view: ParameterSetDigestView { bytes: [0x33_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView { bytes: [0x11_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let parameter_set = ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
///     form_descriptor: ParameterSetFormDescriptor::BonehBoyenBn254Asset,
///     view: ParameterSetView::BonehBoyenBn254Asset(BonehBoyenBn254ParameterSetMaterialView {
///         parameter_set_digest: digest.clone(),
///         g1: [0x71_u8; BN254_EIP196_G1_BYTES],
///         u0: [0x72_u8; BN254_EIP196_G1_BYTES],
///         u1: [0x73_u8; BN254_EIP196_G1_BYTES],
///         g2: [0x84_u8; BN254_EIP197_G2_BYTES],
///         hpub: [0x85_u8; BN254_EIP197_G2_BYTES],
///     }),
/// })?;
/// let make_cred_view = || -> Result<CredentialView, Box<dyn std::error::Error>> {
///     let a = SecretWrapper::try_new(SecretWrapperConstructorParams {
///         form_descriptor: SecretFormDescriptor::DecryptedCredential {
///             declared_byte_length: BN254_EIP196_G1_BYTES,
///         },
///         secret_bytes: vec![0x71_u8; BN254_EIP196_G1_BYTES],
///     })?;
///     let b = SecretWrapper::try_new(SecretWrapperConstructorParams {
///         form_descriptor: SecretFormDescriptor::DecryptedCredential {
///             declared_byte_length: BN254_EIP197_G2_BYTES,
///         },
///         secret_bytes: vec![0x84_u8; BN254_EIP197_G2_BYTES],
///     })?;
///     Ok(CredentialView::BonehBoyenBn254Asset(
///         BonehBoyenBn254CredentialMaterialView {
///             parameter_set_digest: digest.clone(),
///             point_a_g1: a,
///             point_b_g2: b,
///         },
///     ))
/// };
/// let reissued = CredentialProduct::try_new(CredentialProductConstructorParams {
///     form_descriptor: CredentialProductFormDescriptor::BonehBoyenBn254Asset,
///     view: make_cred_view()?,
/// })?;
/// let source_credential = SingleUseCredentialProduct::try_new(
///     SingleUseCredentialProductConstructorParams {
///         form_descriptor: CredentialProductFormDescriptor::BonehBoyenBn254Asset,
///         view: make_cred_view()?,
///     },
/// )?;
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let port: Arc<dyn IKemPort> = Arc::new(DemoKemPort { reissued, digest });
/// let dyn_port: &dyn IKemPort = port.as_ref();
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut refused_future = dyn_port.reissue(
///     KemReissueParams {
///         plan_params: KemStagePlanParams {
///             operation: KemOperation::Reissue,
///             identity_scope: IdentityScope::Entitlement,
///             delivery_purpose: Some(DeliveryPurpose::Grant),
///         },
///     },
///     KemReissuePayload {
///         idempotency_key,
///         input: KemReissueInput {
///             parameter_set: parameter_set.clone(),
///             source_credential,
///             identity_binding: KemIdentityBinding::AssetDeployment(KemAssetIdentityBinding {
///                 deployment_id: deployment_id.clone(),
///             }),
///         },
///     },
/// );
/// let Poll::Ready(Err(refusal)) = refused_future.as_mut().poll(&mut cx) else {
///     return Err("entitlement grant must return Ready(Err)".into());
/// };
/// let refusal_disposition = refusal.disposition();
/// let refusal_detail = refusal.refusal_detail().cloned();
/// let recovered_credential = refusal
///     .into_unconsumed_single_use()
///     .ok_or("refusal must return single-use credential")?
///     .try_into_credential()
///     .map_err(|_| "unconsumed input must be Credential")?;
/// let mut admitted_future = dyn_port.reissue(
///     KemReissueParams {
///         plan_params: KemStagePlanParams {
///             operation: KemOperation::Reissue,
///             identity_scope: IdentityScope::Asset,
///             delivery_purpose: Some(DeliveryPurpose::Grant),
///         },
///     },
///     KemReissuePayload {
///         idempotency_key,
///         input: KemReissueInput {
///             parameter_set,
///             source_credential: recovered_credential,
///             identity_binding: KemIdentityBinding::AssetDeployment(KemAssetIdentityBinding {
///                 deployment_id,
///             }),
///         },
///     },
/// );
/// let Poll::Ready(Ok(output)) = admitted_future.as_mut().poll(&mut cx) else {
///     return Err("asset grant must return Ready(Ok)".into());
/// };
///
/// // Assert
/// assert_eq!(refusal_disposition, KemDisposition::ValueRefusal);
/// assert_eq!(
///     refusal_detail,
///     Some(KemRefusalDetail::ReceiptFormRefusal {
///         operation: KemOperation::Reissue,
///         expected_slot: None,
///     })
/// );
/// assert_eq!(
///     output.source_credential_commit_receipt.commit_mode,
///     SingleUseCommitMode::HolderAssistedGrantEmission
/// );
/// assert_eq!(
///     output.reissue_witness.form_descriptor().witness_origin(),
///     WitnessOrigin::TransferReissue
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IKemPort: Send + Sync {
    /// Generates a fresh or publisher-derived public parameter set, single-use issuance secret, and canonical `64`-byte parameter-set digest.
    fn setup<'a>(
        &'a self,
        params: KemSetupParams,
        payload: KemSetupPayload,
    ) -> KemSetupCallFuture<'a>;

    /// Issues a primary mint or replacement credential, committing the incoming single-use issuance secret only after validation succeeds and emitting a retained successor secret, issued credential, and mint witness.
    fn issue<'a>(
        &'a self,
        params: KemIssueParams,
        payload: KemIssuePayload,
    ) -> KemIssueCallFuture<'a>;

    /// Re-issues a holder credential without the issuance secret across unbounded hops (`Resale` or `IdentityScope::Asset` `Grant` per `CD-08`), committing the source credential only after validity checks succeed.
    fn reissue<'a>(
        &'a self,
        params: KemReissueParams,
        payload: KemReissuePayload,
    ) -> KemReissueCallFuture<'a>;

    /// Encapsulates a fresh or publisher-derived per-piece-group key into a supply-independent `O(1)` capsule and move-only single-use encapsulated key (`CR-08`).
    fn encapsulate<'a>(
        &'a self,
        params: KemEncapsulateParams,
        payload: KemEncapsulatePayload,
    ) -> KemEncapsulateCallFuture<'a>;

    /// Verifies credential validity and capsule well-formedness inside the transform before decapsulating into a move-only single-use encapsulated key (`CR-08`).
    fn decapsulate<'a>(
        &'a self,
        params: KemDecapsulateParams,
        payload: KemDecapsulatePayload,
    ) -> KemDecapsulateCallFuture<'a>;
}
