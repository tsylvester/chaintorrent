//! Public stage-invocation mode identifier, port parameter and payload boundary structs, return and trait-object
//! aliases, and dynamically dispatchable [`IHashingPort`] trait for [`super`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::declaration::{HashingInput, HashingOutput, HashingStagePlanParams};
use crate::error::HashingError;

/// Closed stage-invocation mode identifier classifying [`HashingInvocationEnvelope`] variants across orchestrated DAG
/// stages.
///
/// # Examples
///
/// ```
/// // Covers: CR-02, BRANCH-CLOSED-SET-ORDER, BRANCH-INVOCATION-KIND-SPELLING-AND-WIRE-CODE, BRANCH-INVOCATION-KIND-ADMITS-IN-PROCESS-FRESH, BRANCH-INVOCATION-KIND-REFUSES-RESUME-BY-KEY
/// // Contract: HashingInvocationKind::ALL ascends in Ord and nonzero wire_code order, maps Fresh and ResumeByKey to canonical spellings, and admits in-process hashing on Fresh alone.
/// // Arrange: HashingInvocationKind::ALL.
/// // Act: project (name, wire_code, admits_in_process_hashing) across ALL and compare Fresh against ResumeByKey.
/// // Assert: Fresh yields ("fresh", 1, true), ResumeByKey yields ("resume_by_key", 2, false), and Fresh < ResumeByKey.
/// use hashing_port::port::HashingInvocationKind;
///
/// // Arrange
/// let all = HashingInvocationKind::ALL;
///
/// // Act
/// let projected = all.map(|kind| {
///     (
///         kind.name(),
///         kind.wire_code(),
///         kind.admits_in_process_hashing(),
///     )
/// });
///
/// // Assert
/// assert_eq!(
///     projected,
///     [("fresh", 1_u8, true), ("resume_by_key", 2_u8, false)]
/// );
/// assert!(all[0] < all[1]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingInvocationKind {
    /// Fresh stage invocation carrying an in-memory [`HashingInput`] product envelope (`"fresh"`, wire code `1`).
    Fresh,
    /// Key-only resume envelope refused as a pre-effect `ValueRefusal` by pure in-process `hashing-port` concretes
    /// (`"resume_by_key"`, wire code `2`).
    ResumeByKey,
}

/// Port call parameter bundle carrying pre-admitted [`HashingStagePlanParams`] across [`IHashingPort::invoke`].
///
/// # Examples
///
/// ```
/// // Covers: CR-02, EC-02, SW-04, BRANCH-PORT-PARAMS-OPERATION-KIND, BRANCH-PORT-PARAMS-COMMIT-MERKLE-PROJECTIONS, BRANCH-PORT-PARAMS-ANSWER-CHALLENGE-CODEC-PROJECTION, BRANCH-PORT-PARAMS-SLICE-AND-AUDIT-PROJECTIONS, BRANCH-PORT-PARAMS-SECRET-OUTPUT-DESCRIPTOR-PRESENT, BRANCH-PORT-PARAMS-PUBLIC-DIGEST-OR-XOF-PROJECTIONS
/// // Contract: HashingPortParams projects operation_kind, Merkle commitment metadata, and optional secret output descriptors deterministically across stage plan variants.
/// // Arrange: CommitMerkle, AnswerCustodyChallenge, VerifySliceProof, secret DigestBytes64, and public ExpandXof HashingPortParams instances.
/// // Act: inspect operation_kind, target_root_form, target_commitment_scheme_id, target_disclosure_mode, merkle_codec_kind, and secret_output_descriptor.
/// // Assert: CommitMerkle projects Option C1 root metadata, AnswerCustodyChallenge projects output_codec_kind, VerifySliceProof and public ExpandXof project None metadata, and secret DigestBytes64 projects secret_output_form.
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use hashing_port::declaration::{
///     HashingCustomizationMode, HashingDeclarationError, HashingDomainTag,
///     HashingDomainTagConstructorParams, HashingOperationKind, HashingSecurityTier,
///     HashingStagePlanParams, HashingXofOutputTarget,
/// };
/// use hashing_port::port::HashingPortParams;
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, PlaintextRootDisclosureMode,
/// };
///
/// // Arrange
/// let root_form = MerkleRootForm::PlaintextPublic {
///     codec_kind: MerkleCodecKind::FieldFrame,
/// };
/// let domain_tag = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
///     customization_mode: HashingCustomizationMode::DomainSeparated,
///     tag_bytes: b"ct.digest.v1".to_vec(),
/// })?;
/// let secret_form = SecretFormDescriptor::DerivedKeyMaterial {
///     declared_byte_length: 64,
/// };
/// let commit_params = HashingPortParams {
///     plan_params: HashingStagePlanParams::CommitMerkle {
///         target_root_form: root_form,
///         emit_outboard: true,
///     },
/// };
/// let answer_params = HashingPortParams {
///     plan_params: HashingStagePlanParams::AnswerCustodyChallenge {
///         output_codec_kind: MerkleCodecKind::EvmAbi,
///     },
/// };
/// let slice_params = HashingPortParams {
///     plan_params: HashingStagePlanParams::VerifySliceProof {
///         max_slice_bytes: 4_096,
///     },
/// };
/// let secret_digest_params = HashingPortParams {
///     plan_params: HashingStagePlanParams::DigestBytes64 {
///         expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
///         domain_tag: domain_tag.clone(),
///         secret_output_form: Some(secret_form),
///     },
/// };
/// let public_xof_params = HashingPortParams {
///     plan_params: HashingStagePlanParams::ExpandXof {
///         expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
///         domain_tag,
///         output_target: HashingXofOutputTarget::PublicBytes {
///             output_byte_length: 64,
///         },
///     },
/// };
///
/// // Act
/// let commit_projected = (
///     commit_params.operation_kind(),
///     commit_params.target_root_form(),
///     commit_params.target_commitment_scheme_id(),
///     commit_params.target_disclosure_mode(),
///     commit_params.merkle_codec_kind(),
///     commit_params.secret_output_descriptor(),
/// );
///
/// // Assert
/// assert_eq!(
///     commit_projected,
///     (
///         HashingOperationKind::CommitMerkle,
///         Some(root_form),
///         Some(CommitmentSchemeId::CtMerkle512_4kV1),
///         Some(PlaintextRootDisclosureMode::Public),
///         Some(MerkleCodecKind::FieldFrame),
///         None,
///     )
/// );
/// assert_eq!(
///     (
///         answer_params.operation_kind(),
///         answer_params.target_root_form(),
///         answer_params.merkle_codec_kind(),
///     ),
///     (
///         HashingOperationKind::AnswerCustodyChallenge,
///         None,
///         Some(MerkleCodecKind::EvmAbi),
///     )
/// );
/// assert_eq!(
///     (
///         slice_params.operation_kind(),
///         slice_params.merkle_codec_kind(),
///         slice_params.secret_output_descriptor(),
///     ),
///     (HashingOperationKind::VerifySliceProof, None, None)
/// );
/// assert_eq!(
///     (
///         secret_digest_params.operation_kind(),
///         secret_digest_params.secret_output_descriptor(),
///     ),
///     (HashingOperationKind::DigestBytes64, Some(secret_form))
/// );
/// assert_eq!(
///     (
///         public_xof_params.operation_kind(),
///         public_xof_params.secret_output_descriptor(),
///     ),
///     (HashingOperationKind::ExpandXof, None)
/// );
/// # Ok::<(), HashingDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HashingPortParams {
    /// Pre-admitted stage plan parameters fixing the selected operation and output form metadata.
    pub plan_params: HashingStagePlanParams,
}

/// Move-only stage invocation envelope pairing fresh [`HashingInput`] custody with the uniform key-only resume arm.
#[derive(Debug)]
pub enum HashingInvocationEnvelope {
    /// Fresh in-memory input boundary envelope carrying public, secret, or move-only single-use products.
    Fresh(HashingInput),
    /// Key-only resume arm refused as a pre-effect `ValueRefusal` by pure in-process `hashing-port` concretes.
    ResumeByKey,
}

/// Move-only port invocation payload pairing a stage's [`StageIdempotencyKey`] with [`HashingInvocationEnvelope`].
///
/// # Examples
///
/// ```
/// // Covers: CR-02, BRANCH-ENVELOPE-INSPECT-FRESH, BRANCH-ENVELOPE-INSPECT-RESUME-BY-KEY, BRANCH-ENVELOPE-SINGLE-USE-DESCRIPTOR-PRESENT, BRANCH-ENVELOPE-SINGLE-USE-DESCRIPTOR-NONE, BRANCH-RECOVER-SINGLE-USE-FRESH, BRANCH-RECOVER-SINGLE-USE-RESUME-EMPTY, BRANCH-DIAGNOSTICS-AND-TEST-EQ-SECRET-FREE
/// // Contract: HashingPortPayload and HashingInvocationEnvelope inspect Fresh and ResumeByKey metadata without consuming single-use custody, format secret-free Display text, and recover unconsumed SingleUseWrapper inputs by move.
/// // Arrange: StageExecution StageIdempotencyKey, a Fresh DigestBytes64 single-use payload, a Fresh CommitMerkle public payload, and a ResumeByKey payload.
/// // Act: inspect metadata and Display text on all three payloads, then consume each via into_unconsumed_single_use_wrappers.
/// // Assert: Fresh single-use payload projects its SingleUseFormDescriptor and recovers one unconsumed wrapper without leaking secret bytes, Fresh public payload and ResumeByKey recover zero wrappers, and Display formats canonical scope and envelope text.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use hashing_port::declaration::{
///     HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
///     HashingByteInputRole, HashingByteInputView, HashingDigestSourceInput, HashingInput,
///     HashingOperationKind, HashingSingleUseInputForm, HashingSingleUseInputProduct,
///     HashingSingleUseInputProductConstructorParams, HashingSingleUseInputView,
/// };
/// use hashing_port::port::{
///     HashingInvocationEnvelope, HashingInvocationKind, HashingPortPayload,
/// };
///
/// // Arrange
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let secret_form = SecretFormDescriptor::EntropyDraw {
///     declared_byte_length: 16,
/// };
/// let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: single_use_form,
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///         SecretWrapperConstructorParams {
///             form_descriptor: secret_form,
///             secret_bytes: b"SECRET_16_MARKER".to_vec(),
///         },
///     )?),
/// })?;
/// let su_product = HashingSingleUseInputProduct::try_new(
///     HashingSingleUseInputProductConstructorParams {
///         form: HashingSingleUseInputForm { single_use_form },
///         view: HashingSingleUseInputView {
///             single_use_input: wrapper,
///         },
///     },
/// )?;
/// let fresh_su_payload = HashingPortPayload {
///     idempotency_key: key,
///     envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
///         public_prefix: None,
///         source: HashingDigestSourceInput::SingleUseMaterial(su_product),
///     }),
/// };
/// let byte_form = HashingByteInputForm {
///     input_role: HashingByteInputRole::AsServedPlaintext,
///     max_payload_bytes: 64,
/// };
/// let byte_product = HashingByteInputProduct::try_new(
///     HashingByteInputProductConstructorParams {
///         form: byte_form,
///         view: HashingByteInputView {
///             input_role: HashingByteInputRole::AsServedPlaintext,
///             payload_bytes: b"chunk".to_vec(),
///         },
///     },
/// )?;
/// let fresh_commit_envelope = HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
///     payload_bytes: byte_product,
///     verification_secret: None,
/// });
/// let resume_payload = HashingPortPayload {
///     idempotency_key: key,
///     envelope: HashingInvocationEnvelope::ResumeByKey,
/// };
///
/// // Act
/// let su_display = format!("{fresh_su_payload}");
/// let su_debug = format!("{fresh_su_payload:?}");
/// let su_meta = (
///     fresh_su_payload.idempotency_key(),
///     fresh_su_payload.kind(),
///     fresh_su_payload.operation_kind(),
///     fresh_su_payload.single_use_input_descriptor(),
/// );
/// let commit_has_input = fresh_commit_envelope.input().is_some();
/// let commit_su_desc = fresh_commit_envelope.single_use_input_descriptor();
/// let resume_display = format!("{resume_payload}");
/// let resume_meta = (
///     resume_payload.kind(),
///     resume_payload.input_form(),
///     resume_payload.operation_kind(),
///     resume_payload.single_use_input_descriptor(),
/// );
/// let recovered_su = fresh_su_payload.into_unconsumed_single_use_wrappers();
/// let recovered_commit = fresh_commit_envelope.into_unconsumed_single_use_wrappers();
/// let recovered_resume = resume_payload.into_unconsumed_single_use_wrappers();
///
/// // Assert
/// assert_eq!(
///     su_meta,
///     (
///         key,
///         HashingInvocationKind::Fresh,
///         Some(HashingOperationKind::DigestBytes64),
///         Some(single_use_form),
///     )
/// );
/// assert_eq!(
///     su_display,
///     "HashingPortPayload(scope=stage_execution, envelope=fresh:digest_bytes64)"
/// );
/// assert!(!su_display.contains("SECRET_16_MARKER"));
/// assert!(!su_debug.contains("SECRET_16_MARKER"));
/// assert!(commit_has_input);
/// assert_eq!(commit_su_desc, None);
/// assert_eq!(
///     resume_display,
///     "HashingPortPayload(scope=stage_execution, envelope=resume_by_key)"
/// );
/// assert_eq!(
///     resume_meta,
///     (HashingInvocationKind::ResumeByKey, None, None, None)
/// );
/// assert_eq!(recovered_su.len(), 1);
/// assert_eq!(recovered_su[0].form_descriptor(), single_use_form);
/// assert!(recovered_commit.is_empty());
/// assert!(recovered_resume.is_empty());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct HashingPortPayload {
    /// Deterministic run- and stage-scoped idempotency key for span correlation and diagnostic context.
    pub idempotency_key: StageIdempotencyKey,
    /// Move-only fresh input or key-only resume invocation envelope.
    pub envelope: HashingInvocationEnvelope,
}

/// Direct two-arm synchronous port outcome returning [`HashingOutput`] or [`HashingError`] with zero per-function
/// return wrapper.
pub type HashingPortReturn = Result<HashingOutput, HashingError>;

/// Reference-counted thread-safe dynamically dispatched [`IHashingPort`] handle.
pub type SharedHashingPort = Arc<dyn IHashingPort>;

/// Uniquely owned heap-allocated dynamically dispatched [`IHashingPort`] handle.
pub type BoxedHashingPort = Box<dyn IHashingPort>;

/// Shared-reference dynamically dispatched [`IHashingPort`] handle.
pub type BorrowedHashingPort<'a> = &'a dyn IHashingPort;

/// Cohesive concrete-independent synchronous `dyn`-compatible port trait implemented by `CT-MERKLE-512-4K-V1` and
/// classical `BLAKE3`/`Bao` hashing concretes.
///
/// # Examples
///
/// ```
/// // Covers: CR-02, EC-02, SW-04, BRANCH-INVOCATION-KIND-REFUSES-RESUME-BY-KEY
/// // Contract: IHashingPort dispatches dynamically behind BorrowedHashingPort, BoxedHashingPort, and SharedHashingPort and refuses ResumeByKey as a pre-effect ValueRefusal.
/// // Arrange: a minimal Send + Sync IHashingPort implementer checking payload.kind().admits_in_process_hashing(), a StageIdempotencyKey, a ResumeByKey payload, and the expected HashingError.
/// // Act: invoke the port through a BorrowedHashingPort trait object borrowed from SharedHashingPort with a ResumeByKey payload.
/// // Assert: invoke returns Err(HashingError) equal to the expected ValueRefusal outer error, downcasts its opaque member source to ResumeRefusingError, and extracts zero unconsumed single-use inputs by value.
/// use std::sync::Arc;
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use hashing_port::declaration::{HashingIdentifier, HashingStagePlanParams};
/// use hashing_port::error::{
///     HashingError, HashingErrorConstructorParams, HashingErrorOrigin,
///     HashingRecoverableDisposition,
/// };
/// use hashing_port::port::{
///     BorrowedHashingPort, BoxedHashingPort, HashingInvocationEnvelope, HashingPortParams,
///     HashingPortPayload, HashingPortReturn, IHashingPort, SharedHashingPort,
/// };
///
/// #[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// struct ResumeRefusingError;
/// impl std::fmt::Display for ResumeRefusingError {
///     fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
///         f.write_str("resume_by_key unsupported on pure in-process hashing concrete")
///     }
/// }
/// impl std::error::Error for ResumeRefusingError {}
///
/// struct StubPort;
/// impl IHashingPort for StubPort {
///     fn invoke(&self, _params: HashingPortParams, payload: HashingPortPayload) -> HashingPortReturn {
///         if !payload.kind().admits_in_process_hashing() {
///             return Err(HashingError::new(HashingErrorConstructorParams {
///                 origin: HashingErrorOrigin::PreEffectMember {
///                     disposition: HashingRecoverableDisposition::ValueRefusal,
///                     member_identifier: HashingIdentifier::CtMerkle,
///                     source: Box::new(ResumeRefusingError),
///                     unconsumed_single_use_inputs: payload.into_unconsumed_single_use_wrappers(),
///                 },
///             }));
///         }
///         unreachable!("example invokes ResumeByKey only")
///     }
/// }
///
/// // Arrange
/// let shared: SharedHashingPort = Arc::new(StubPort);
/// let _boxed: BoxedHashingPort = Box::new(StubPort);
/// let borrowed: BorrowedHashingPort<'_> = &*shared;
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x33_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x44_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let params = HashingPortParams {
///     plan_params: HashingStagePlanParams::AuditCustodyResponse,
/// };
/// let payload = HashingPortPayload {
///     idempotency_key: key,
///     envelope: HashingInvocationEnvelope::ResumeByKey,
/// };
/// let expected_err = HashingError::new(HashingErrorConstructorParams {
///     origin: HashingErrorOrigin::PreEffectMember {
///         disposition: HashingRecoverableDisposition::ValueRefusal,
///         member_identifier: HashingIdentifier::CtMerkle,
///         source: Box::new(ResumeRefusingError),
///         unconsumed_single_use_inputs: Vec::new(),
///     },
/// });
///
/// // Act
/// let err = borrowed.invoke(params, payload).expect_err("ResumeByKey is refused");
///
/// // Assert
/// assert_eq!(err, expected_err);
/// assert_eq!(
///     err.downcast_member_source::<ResumeRefusingError>(),
///     Some(&ResumeRefusingError)
/// );
/// assert!(err.into_unconsumed_single_use_inputs().is_empty());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IHashingPort: Send + Sync {
    /// Executes one synchronous `hashing-port` operation over byte-only boundary products without concrete sponge
    /// pinning or heap future allocation.
    fn invoke(&self, params: HashingPortParams, payload: HashingPortPayload) -> HashingPortReturn;
}
