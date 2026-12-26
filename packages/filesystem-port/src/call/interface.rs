//! Public family-call dependencies, parameters, direct return and sendable future aliases, validation error surface, and `test-support` contract-runner types for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use protocol_products::merkle_commitment::MerkleCommitmentError;

use crate::declaration::{
    FilesystemDeclaration, FilesystemHolderScope, FilesystemIdentifier, FilesystemOperationKind,
    FilesystemOutputFormDescriptor, FilesystemStagePlanParams,
};
use crate::error::FilesystemError;
use crate::port::{
    FilesystemOutput, FilesystemPortCallPayload, FilesystemTargetPath, SharedFilesystemPortRef,
};

#[cfg(any(test, feature = "test-support"))]
pub use super::interface_contract::{
    DEFAULT_FILESYSTEM_CONTRACT_SAMPLE_CASES, FilesystemConsumerContractError,
    FilesystemConsumerContractFuture, FilesystemConsumerContractParams,
    FilesystemConsumerContractPayload, FilesystemConsumerContractReturn,
    FilesystemConsumerContractSuccessReturn, FilesystemContractCheckKind,
    FilesystemProducerContractError, FilesystemProducerContractFuture,
    FilesystemProducerContractParams, FilesystemProducerContractPayload,
    FilesystemProducerContractReturn, FilesystemProducerContractSuccessReturn,
    MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES, MAX_FILESYSTEM_CONTRACT_STAGE_PLANS,
    MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES, MockFilesystemPortMode, RunFilesystemConsumerContractFn,
    RunFilesystemProducerContractFn,
};

/// Borrowed least-authority member binding pairing a pre-fold [`FilesystemDeclaration`] with its dynamically dispatchable [`SharedFilesystemPortRef`] (`SI-05`).
#[derive(Clone, Copy)]
pub struct FilesystemMemberBinding<'port> {
    /// Borrowed pre-fold member declaration governing single-scope confinement, admitted forms, and ceilings.
    pub declaration: &'port FilesystemDeclaration,
    /// Borrowed dynamically dispatchable `IFilesystemPort` handle (`&'port dyn IFilesystemPort`) with zero `Arc` or `Rc`.
    pub port: SharedFilesystemPortRef<'port>,
}

impl std::fmt::Debug for FilesystemMemberBinding<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemMemberBinding")
            .field("declaration", &self.declaration)
            .field("port", &"SharedFilesystemPortRef(&dyn IFilesystemPort)")
            .finish()
    }
}

/// Deterministic narrow dependency map holding only the [`FilesystemMemberBinding`] handle(s) a caller invokes, keyed by closed [`FilesystemIdentifier`].
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v3, PR-04@v3, BRANCH-CALL-DISPATCH-AND-COMMIT-SUCCESS@v2, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// // Contract: call_filesystem dispatches an admitted EnsureScopedDirectory stage to its bound IFilesystemPort and refuses dispatch with UnselectedIdentifier and recovered single-use wrappers when deps.members omits the requested identifier.
/// // Arrange: an in-memory IFilesystemPort stub, PlaintextCasStore EnsureScopedDirectory FilesystemDeclaration and stage plan admitting a SingleUseWrapper, populated and empty CallFilesystemDeps maps, and Fresh payloads carrying a SingleUseWrapper.
/// // Act: invoke call_filesystem against populated deps and against empty deps.
/// // Assert: populated deps resolve to Ok(FilesystemOutput) matching EnsureScopedDirectory, while empty deps return Err(FilesystemError) matching the whole expected PreEffectFailure UnselectedIdentifier(Os) error and yield the unconsumed SingleUseWrapper matching su_form by move.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     FencingToken, IdempotencyScopeKind, SettlementOutcomeRecordVersion, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use filesystem_port::call::{
///     CallFilesystemDeps, FilesystemCallParams, FilesystemMemberBinding, call_filesystem,
/// };
/// use filesystem_port::declaration::{
///     FilesystemCrashRepetitionPolicy, FilesystemDeclaration, FilesystemDeclarationParams,
///     FilesystemEffectDeclaration, FilesystemFinalityDeclaration,
///     FilesystemFinalityDeclarationParams, FilesystemFinalityMode, FilesystemHolderScope,
///     FilesystemIdentifier, FilesystemInputSlotForms, FilesystemInputSlotFormsParams,
///     FilesystemOperationKind, FilesystemOutputFormDescriptor, FilesystemPathFormDescriptor,
///     FilesystemStagePlanParams, FilesystemStagePlanParamsConstructorParams,
///     PrincipalPermissionFormDescriptor,
/// };
/// use filesystem_port::error::{
///     FilesystemDisposition, FilesystemError, FilesystemErrorCause,
///     FilesystemErrorConstructorParams, FilesystemRecoveredInputs,
///     FilesystemRecoveredInputsConstructorParams, FilesystemRefusalDetail,
///     FilesystemStageErrorContext, FilesystemStageErrorContextConstructorParams,
/// };
/// use filesystem_port::port::{
///     FilesystemFreshInput, FilesystemFreshInputParams, FilesystemFreshOperationDirective,
///     FilesystemInvocationEnvelope, FilesystemOperationOutput, FilesystemOutput,
///     FilesystemOutputParams, FilesystemPortCallFuture, FilesystemPortCallParams,
///     FilesystemPortCallPayload, FilesystemSingleUseToken, FilesystemTargetPath,
///     FilesystemTargetPathParams, FilesystemTargetPathSpec, IFilesystemPort,
/// };
///
/// struct StubDirPort;
///
/// impl IFilesystemPort for StubDirPort {
///     fn invoke<'a>(
///         &'a self,
///         params: FilesystemPortCallParams,
///         payload: FilesystemPortCallPayload,
///     ) -> FilesystemPortCallFuture<'a> {
///         let output_form = FilesystemOutputFormDescriptor::from_admitted_stage(&params.plan_params);
///         let target_path = payload.envelope.target_path().clone();
///         let out = FilesystemOutput::try_new(FilesystemOutputParams {
///             output_form,
///             target_path,
///             applied_permission: PrincipalPermissionFormDescriptor::DirectoryExclusive,
///             detail: FilesystemOperationOutput::DirectoryEnsured {
///                 created_directory: true,
///                 staging_directory_ensured: true,
///             },
///         });
///         Box::pin(async move {
///             Ok(out.unwrap_or_else(|_| unreachable!()))
///         })
///     }
/// }
///
/// // Arrange
/// let su_form = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::SignedIntent,
///     declared_byte_length: 8,
/// };
/// let path_form = FilesystemPathFormDescriptor::RootDirectory {
///     holder_scope: FilesystemHolderScope::PlaintextCasStore,
///     includes_same_volume_staging_dir: true,
/// };
/// let finality = FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
///     finality_mode: FilesystemFinalityMode::Resumable,
///     compensable_wiring: None,
///     crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
///     outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     can_refuse_after_admission: true,
///     refusal_can_follow_effect: false,
/// })?;
/// let slots = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
///     target_path_form: path_form,
///     principal_permission_form: PrincipalPermissionFormDescriptor::DirectoryExclusive,
///     atomic_write_form: None,
///     single_use_input_form: Some(su_form),
///     merkle_root_form: None,
/// })?;
/// let plan_params = FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
///     holder_scope: FilesystemHolderScope::PlaintextCasStore,
///     operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
///     expected_input_forms: slots,
///     effect_declaration: FilesystemEffectDeclaration::Irreversible(finality),
///     admits_crash_repetition: true,
///     max_io_bytes: 1_024,
///     call_deadline_millis: 1_000,
/// })?;
/// let declaration = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
///     identifier: FilesystemIdentifier::Os,
///     holder_scope: FilesystemHolderScope::PlaintextCasStore,
///     admitted_operations: BTreeSet::from([FilesystemOperationKind::EnsureScopedDirectory]),
///     admitted_path_forms: BTreeSet::from([path_form]),
///     admitted_permission_forms: BTreeSet::from([PrincipalPermissionFormDescriptor::DirectoryExclusive]),
///     admitted_atomic_write_forms: BTreeSet::new(),
///     admitted_single_use_forms: BTreeSet::from([su_form]),
///     admitted_finality_declarations: BTreeSet::from([finality]),
///     max_supported_io_bytes: 4_096,
///     max_supported_deadline_millis: 5_000,
/// })?;
/// let stub_port = StubDirPort;
/// let deps = CallFilesystemDeps {
///     members: BTreeMap::from([(
///         FilesystemIdentifier::Os,
///         FilesystemMemberBinding {
///             declaration: &declaration,
///             port: &stub_port,
///         },
///     )]),
/// };
/// let empty_deps = CallFilesystemDeps {
///     members: BTreeMap::new(),
/// };
/// let call_params = FilesystemCallParams {
///     identifier: FilesystemIdentifier::Os,
///     plan_params,
/// };
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; 32],
///     stage_identity_digest: [0x22_u8; 64],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let make_payload = |fill: u8| -> Result<FilesystemPortCallPayload, Box<dyn std::error::Error>> {
///     let target_path = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
///         spec: FilesystemTargetPathSpec::RootDirectory {
///             holder_scope: FilesystemHolderScope::PlaintextCasStore,
///             includes_same_volume_staging_dir: true,
///         },
///     })?;
///     let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///         form_descriptor: su_form,
///         material: SingleUseMaterial::Public(vec![fill; 8]),
///     })?;
///     let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
///         directive: FilesystemFreshOperationDirective::EnsureDirectory,
///         target_path,
///         principal_permission: PrincipalPermissionFormDescriptor::DirectoryExclusive,
///         optional_write_payload: None,
///         optional_single_use_token: Some(FilesystemSingleUseToken::Wrapper(wrapper)),
///         optional_merkle_root: None,
///     }).map_err(|e| e.reason().clone())?;
///     Ok(FilesystemPortCallPayload {
///         idempotency_key: key,
///         optional_fencing_token: Some(FencingToken::initial()),
///         optional_input_fingerprint: None,
///         envelope: FilesystemInvocationEnvelope::Fresh(fresh),
///     })
/// };
///
/// // Act
/// let mut cx = Context::from_waker(Waker::noop());
/// let mut ok_fut = call_filesystem(&deps, call_params, make_payload(0x33)?);
/// let mut err_fut = call_filesystem(&empty_deps, call_params, make_payload(0x44)?);
///
/// // Assert
/// let ok_polled = ok_fut.as_mut().poll(&mut cx);
/// assert!(matches!(ok_polled, Poll::Ready(Ok(_))));
/// if let Poll::Ready(Ok(out)) = ok_polled {
///     assert_eq!(out.output_form().operation_kind(), FilesystemOperationKind::EnsureScopedDirectory);
/// }
/// let expected_stage_context = FilesystemStageErrorContext::try_new(
///     FilesystemStageErrorContextConstructorParams {
///         holder_scope: FilesystemHolderScope::PlaintextCasStore,
///         operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
///         optional_member_identifier: None,
///         optional_idempotency_key: Some(key),
///         optional_fencing_token: Some(FencingToken::initial()),
///         optional_principal_id: None,
///         optional_merkle_root: None,
///     },
/// )?;
/// let expected_recovered = FilesystemRecoveredInputs::try_new(
///     FilesystemRecoveredInputsConstructorParams {
///         single_use_wrappers: vec![SingleUseWrapper::try_new(
///             SingleUseWrapperConstructorParams {
///                 form_descriptor: su_form,
///                 material: SingleUseMaterial::Public(vec![0x44; 8]),
///             },
///         )?],
///         single_use_deployment_ids: Vec::new(),
///         optional_custody_secret_payload: None,
///     },
/// )
/// .map_err(|e| e.reason)?;
/// let expected_err = FilesystemError::try_new(FilesystemErrorConstructorParams {
///     disposition: FilesystemDisposition::PreEffectFailure,
///     stage_context: expected_stage_context,
///     cause: FilesystemErrorCause::RefusalDetail(
///         FilesystemRefusalDetail::UnselectedIdentifier {
///             identifier: FilesystemIdentifier::Os,
///         },
///     ),
///     optional_recovered_inputs: Some(expected_recovered),
/// })
/// .map_err(|e| e.reason)?;
/// let err_polled = err_fut.as_mut().poll(&mut cx);
/// assert!(matches!(err_polled, Poll::Ready(Err(_))));
/// if let Poll::Ready(Err(err)) = err_polled {
///     assert_eq!(err, expected_err);
///     let recovered = err.into_recovered_inputs();
///     assert_eq!(
///         recovered
///             .as_ref()
///             .map(|r| r.single_use_wrappers()[0].form_descriptor()),
///         Some(su_form)
///     );
/// }
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct CallFilesystemDeps<'port> {
    /// Constructed member bindings keyed deterministically by closed [`FilesystemIdentifier`].
    pub members: BTreeMap<FilesystemIdentifier, FilesystemMemberBinding<'port>>,
}

/// Admitted member selection and stage plan parameters passed as `params` to [`super::call_filesystem`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemCallParams {
    /// Closed family member identifier selecting the target [`FilesystemMemberBinding`].
    pub identifier: FilesystemIdentifier,
    /// Validated pre-fold and runtime stage plan parameters.
    pub plan_params: FilesystemStagePlanParams,
}

/// Direct two-arm family-call return alias yielding [`FilesystemOutput`] or [`FilesystemError`] with zero per-function wrapper structs.
pub type FilesystemCallReturn = Result<FilesystemOutput, FilesystemError>;

/// Heap-allocated sendable future returned by [`super::call_filesystem`].
pub type FilesystemCallFuture<'a> = Pin<Box<dyn Future<Output = FilesystemCallReturn> + Send + 'a>>;

/// Function-pointer alias for [`super::call_filesystem`], decoupling the per-invocation `'a` borrow of [`CallFilesystemDeps`] from the `'port` lifetime of injected declarations and port handles.
pub type CallFilesystemFn = for<'a, 'port> fn(
    &'a CallFilesystemDeps<'port>,
    FilesystemCallParams,
    FilesystemPortCallPayload,
) -> FilesystemCallFuture<'a>;

/// Uniquely owned, thread-safe, secret-free call-layer value and post-effect output validation error carried inside [`crate::error::FilesystemErrorCause::MemberSource`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilesystemCallValidationError {
    /// `ResumeByKey` envelope was presented on a read-only stage (`FilesystemEffectDeclaration::ReadOnly`).
    ReadOnlyStageDisallowsKeyResume {
        /// Read-only operation kind rejecting `ResumeByKey`.
        operation_kind: FilesystemOperationKind,
    },
    /// `Fresh` write payload byte length exceeded `AtomicWriteFormDescriptor::max_payload_bytes` or `FilesystemStagePlanParams::max_io_bytes`.
    WritePayloadBytesExceedStageCeiling {
        /// Actual write payload byte length presented.
        actual_bytes: u64,
        /// Declared `max_payload_bytes` on the stage's `AtomicWriteFormDescriptor`.
        declared_write_max_bytes: u64,
        /// Stage `max_io_bytes` ceiling on `FilesystemStagePlanParams`.
        stage_max_io_bytes: u64,
    },
    /// `ResumeByKey` expected atomic-write byte length exceeded `AtomicWriteFormDescriptor::max_payload_bytes` or `FilesystemStagePlanParams::max_io_bytes`.
    ResumeExpectedBytesExceedStageCeiling {
        /// Expected byte length declared on the `ResumeByKey` directive.
        expected_bytes: u64,
        /// Declared `max_payload_bytes` on the stage's `AtomicWriteFormDescriptor`.
        declared_write_max_bytes: u64,
        /// Stage `max_io_bytes` ceiling on `FilesystemStagePlanParams`.
        stage_max_io_bytes: u64,
    },
    /// Decoded `64`-byte `SingleUseDeploymentId` value disagreed with the decoded `IdentityPartitioned` `DeploymentId` value.
    SingleUseDeploymentValueDisagreement,
    /// Decoded `MerkleRootProduct` view was `PlaintextAbsent` or disagreed in `64`-byte `MerkleRoot` with a `ContentAddressedMerkle` target path (`PR-04`).
    ContentAddressedMerkleRootDisagreement,
    /// Emitted `FilesystemOutput::output_form()` disagreed with the stage's accepted `FilesystemOutputFormDescriptor`.
    EmittedOutputFormDisagreement {
        /// Expected stage output form descriptor from `accept_filesystem_stage`.
        expected: FilesystemOutputFormDescriptor,
        /// Actual output form descriptor carried by `FilesystemOutput`.
        actual: FilesystemOutputFormDescriptor,
    },
    /// Underlying [`MerkleCommitmentError`] from post-invoke output receipt decoding carried unchanged.
    MerkleCommitment(MerkleCommitmentError),
    /// Underlying [`SecretWrapperError`] from custody-persistence verification carried unchanged.
    SecretWrapper(SecretWrapperError),
}

/// Internal borrowed inputs for infallible [`crate::error::FilesystemStageErrorContext::new`] assembly across `call_filesystem` and `test-support`.
#[derive(Clone, Copy, Debug)]
pub(super) struct StageContextInputs<'a> {
    /// Governing stage holder scope.
    pub(super) holder_scope: FilesystemHolderScope,
    /// Governing stage operation kind.
    pub(super) operation_kind: FilesystemOperationKind,
    /// Borrowed target path carrying any principal or Merkle-root index.
    pub(super) target_path: &'a FilesystemTargetPath,
    /// Invocation stage idempotency key narrowed via `StageIdempotencyKey::into_narrowing`.
    pub(super) idempotency_key: StageIdempotencyKey,
    /// Optional lease fencing token.
    pub(super) optional_fencing_token: Option<FencingToken>,
    /// Optional resolved member identifier (`None` on `UnselectedIdentifier`).
    pub(super) optional_member_identifier: Option<FilesystemIdentifier>,
}
