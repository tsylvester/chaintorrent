//! Public post-fold constructor parameters and concrete `IHashingPort` struct for [`super`].

use hashing_port::declaration::HashingOutput;

use crate::declaration::CtMerkleDeclaration;
use crate::error::CtMerkleError;
use crate::settings::CtMerkleSettings;

/// Private two-arm return alias for internal concrete operation dispatch helpers.
pub(super) type ConcreteOperationReturn = Result<HashingOutput, CtMerkleError>;

/// Private two-arm return alias for optional verification-secret receipt decoding.
pub(super) type OptionalVerificationSecretReturn =
    Result<Option<boundary_wrappers::secret_wrapper::SecretWrapper>, CtMerkleError>;

/// Private two-arm return alias for optional public prefix receipt decoding.
pub(super) type OptionalPublicPrefixReturn = Result<Option<Vec<u8>>, CtMerkleError>;

/// Post-fold constructor parameters pairing the admitted zero-setting [`CtMerkleSettings`] token with the validated
/// static [`CtMerkleDeclaration`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtMerkleHashingConcreteConstructorParams {
    /// Validated zero-setting operational configuration token for `CT-MERKLE-512-4K-V1`.
    pub settings: CtMerkleSettings,
    /// Validated static `CT-MERKLE-512-4K-V1` member declaration.
    pub declaration: CtMerkleDeclaration,
}

/// Synchronous dynamically dispatchable `IHashingPort` concrete implementation for `CT-MERKLE-512-4K-V1`.
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v2, EC-02, BRANCH-CONCRETE-CONSTRUCT-ACCESSORS-AND-DIAGNOSTICS, BRANCH-INVOKE-RESUME-BY-KEY-REFUSED@v2, BRANCH-INVOKE-RECEIPT-ACCEPTANCE-REFUSED@v2
/// // Contract: CtMerkleHashingConcrete constructs post-fold, exposes metadata accessors and secret-free Debug, refuses ResumeByKey, and refuses unaccepted slot forms ahead of receipt decoding.
/// // Arrange: admitted CtMerkleSettings, canonical CtMerkleDeclaration, StageIdempotencyKey, a ResumeByKey payload, and an unaccepted DomainMessage-role CommitMerkle input (ByteInputRoleMismatch).
/// // Act: construct CtMerkleHashingConcrete, clone and format Debug, and invoke both refused payloads through &dyn IHashingPort.
/// // Assert: accessors match inputs, Debug renders struct, settings, and declaration metadata, ResumeByKey matches whole outer HashingError equality and downcasts to ResumeByKeyUnsupported with empty single-use recovery, and unaccepted forms match whole outer ReceiptForm HashingError equality with empty single-use recovery.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use concrete_hashing_ct_merkle::concrete::{
///     CtMerkleHashingConcrete, CtMerkleHashingConcreteConstructorParams,
/// };
/// use concrete_hashing_ct_merkle::declaration::{
///     CtMerkleDeclaration, CtMerkleDeclarationConstructorParams,
/// };
/// use concrete_hashing_ct_merkle::error::CtMerkleError;
/// use concrete_hashing_ct_merkle::settings::{
///     CtMerkleSettings, CtMerkleSettingsConstructorParams,
/// };
/// use hashing_port::declaration::{
///     HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
///     HashingByteInputRole, HashingByteInputView, HashingIdentifier, HashingInput, HashingInputSlot,
///     HashingOperationKind, HashingStagePlanParams,
/// };
/// use hashing_port::error::{
///     HashingDisposition, HashingError, HashingErrorConstructorParams, HashingErrorOrigin,
///     HashingReceiptSlot, HashingRecoverableDisposition, HashingRecoverableRefusalDetail,
///     HashingSlotForm,
/// };
/// use hashing_port::port::{
///     BorrowedHashingPort, HashingInvocationEnvelope, HashingPortParams, HashingPortPayload,
/// };
/// use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};
///
/// // Arrange
/// let settings = CtMerkleSettings::try_new(CtMerkleSettingsConstructorParams {
///     raw_settings: serde_json::json!({}),
/// })?;
/// let declaration = CtMerkleDeclaration::try_new(CtMerkleDeclarationConstructorParams {
///     member_declaration_params: CtMerkleDeclaration::canonical_member_declaration_params(),
///     admitted_settings: Some(settings),
/// })?;
/// let concrete = CtMerkleHashingConcrete::new(CtMerkleHashingConcreteConstructorParams {
///     settings,
///     declaration: declaration.clone(),
/// });
/// let cloned = concrete.clone();
/// let port: BorrowedHashingPort<'_> = &concrete;
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let byte_form = HashingByteInputForm {
///     input_role: HashingByteInputRole::DomainMessage,
///     max_payload_bytes: 64,
/// };
/// let wrong_role_bytes = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
///     form: byte_form,
///     view: HashingByteInputView {
///         input_role: HashingByteInputRole::DomainMessage,
///         payload_bytes: b"wrong-role".to_vec(),
///     },
/// })?;
/// let expected_resume_member = CtMerkleError::ResumeByKeyUnsupported {
///     operation: HashingOperationKind::AuditCustodyResponse,
/// };
/// let expected_resume_err = HashingError::new(HashingErrorConstructorParams {
///     origin: HashingErrorOrigin::PreEffectMember {
///         disposition: HashingRecoverableDisposition::ValueRefusal,
///         member_identifier: HashingIdentifier::CtMerkle,
///         source: Box::new(expected_resume_member.clone()),
///         unconsumed_single_use_inputs: Vec::new(),
///     },
/// });
/// let expected_acceptance_err = HashingError::new(HashingErrorConstructorParams {
///     origin: HashingErrorOrigin::PreEffectRefusal {
///         disposition: HashingRecoverableDisposition::ValueRefusal,
///         detail: HashingRecoverableRefusalDetail::ReceiptForm {
///             slot: HashingReceiptSlot::InputSlot(HashingInputSlot::PayloadBytes),
///             expected_form: None,
///             received_form: HashingSlotForm::ByteInput(byte_form),
///         },
///         unconsumed_single_use_inputs: Vec::new(),
///     },
/// });
///
/// // Act
/// let debug_text = format!("{cloned:?}");
/// let resume_err = port
///     .invoke(
///         HashingPortParams {
///             plan_params: HashingStagePlanParams::AuditCustodyResponse,
///         },
///         HashingPortPayload {
///             idempotency_key: key,
///             envelope: HashingInvocationEnvelope::ResumeByKey,
///         },
///     )
///     .expect_err("ResumeByKey must be refused");
/// let acceptance_err = port
///     .invoke(
///         HashingPortParams {
///             plan_params: HashingStagePlanParams::CommitMerkle {
///                 target_root_form: MerkleRootForm::PlaintextPublic {
///                     codec_kind: MerkleCodecKind::FieldFrame,
///                 },
///                 emit_outboard: false,
///             },
///         },
///         HashingPortPayload {
///             idempotency_key: key,
///             envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
///                 payload_bytes: wrong_role_bytes,
///                 verification_secret: None,
///             }),
///         },
///     )
///     .expect_err("ByteInputRoleMismatch must be refused before decode");
///
/// // Assert
/// assert_eq!(concrete.settings(), settings);
/// assert_eq!(concrete.declaration(), &declaration);
/// assert_eq!(concrete.member_declaration(), declaration.member_declaration());
/// assert!(debug_text.contains("CtMerkleHashingConcrete"));
/// assert!(debug_text.contains("settings"));
/// assert!(debug_text.contains("declaration"));
/// assert_eq!(resume_err, expected_resume_err);
/// assert_eq!(resume_err.disposition(), HashingDisposition::ValueRefusal);
/// assert_eq!(
///     resume_err.downcast_member_source::<CtMerkleError>(),
///     Some(&expected_resume_member)
/// );
/// assert!(resume_err.into_unconsumed_single_use_inputs().is_empty());
/// assert_eq!(acceptance_err, expected_acceptance_err);
/// assert_eq!(acceptance_err.disposition(), HashingDisposition::ValueRefusal);
/// assert!(acceptance_err.into_unconsumed_single_use_inputs().is_empty());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// ```
/// // Covers: CR-11, BRANCH-DIGEST-BYTES64-PUBLIC-OR-SECRET-SUCCESS@v2, BRANCH-DIGEST-BYTES64-SINGLE-USE-COMMIT-SUCCESS@v2, BRANCH-EXPAND-XOF-PUBLIC-OR-SECRET-SUCCESS@v2, BRANCH-EXPAND-XOF-SINGLE-USE-COMMIT-SUCCESS@v2
/// // Contract: CtMerkleHashingConcrete computes FIPS 202 SHAKE256 and NIST SP 800-185 cSHAKE256 digests and XOF streams over public and single-use sources, committing single-use custody once upon emission.
/// // Arrange: CtMerkleHashingConcrete, FIPS 202 empty SHAKE256 input, and an Unscoped EntropyDraw SingleUseWrapper source.
/// // Act: invoke public DigestBytes64 (SHAKE256), single-use secret DigestBytes64 (cSHAKE256), public ExpandXof (SHAKE256 96B), and single-use secret ExpandXof (cSHAKE256 48B).
/// // Assert: SHAKE256 digest matches FIPS 202 known-answer prefix, ExpandXof 96B stream starts with the 64B digest, and secret single-use outputs decode to exact declared byte widths.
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
/// use concrete_hashing_ct_merkle::concrete::{
///     CtMerkleHashingConcrete, CtMerkleHashingConcreteConstructorParams,
/// };
/// use concrete_hashing_ct_merkle::declaration::{
///     CtMerkleDeclaration, CtMerkleDeclarationConstructorParams,
/// };
/// use concrete_hashing_ct_merkle::settings::{
///     CtMerkleSettings, CtMerkleSettingsConstructorParams,
/// };
/// use hashing_port::declaration::{
///     DecodeHashingBytes64DigestParams, DecodeHashingSecretXofOutputParams,
///     DecodeHashingXofOutputParams, HashingByteInputForm, HashingByteInputProduct,
///     HashingByteInputProductConstructorParams, HashingByteInputRole, HashingByteInputView,
///     HashingCustomizationMode, HashingDigestOutput, HashingDigestSourceInput, HashingDomainTag,
///     HashingDomainTagConstructorParams, HashingInput, HashingOutput, HashingSecurityTier,
///     HashingSingleUseInputForm, HashingSingleUseInputProduct,
///     HashingSingleUseInputProductConstructorParams, HashingSingleUseInputView,
///     HashingStagePlanParams, HashingXofOutputEnvelope, HashingXofOutputTarget,
/// };
/// use hashing_port::port::{
///     HashingInvocationEnvelope, HashingPortParams, HashingPortPayload, IHashingPort,
/// };
///
/// // Arrange
/// let settings = CtMerkleSettings::try_new(CtMerkleSettingsConstructorParams {
///     raw_settings: serde_json::json!({}),
/// })?;
/// let declaration = CtMerkleDeclaration::try_new(CtMerkleDeclarationConstructorParams {
///     member_declaration_params: CtMerkleDeclaration::canonical_member_declaration_params(),
///     admitted_settings: Some(settings),
/// })?;
/// let concrete = CtMerkleHashingConcrete::new(CtMerkleHashingConcreteConstructorParams {
///     settings,
///     declaration,
/// });
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x41_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x52_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let empty_form = HashingByteInputForm {
///     input_role: HashingByteInputRole::DomainMessage,
///     max_payload_bytes: 64,
/// };
/// let empty_input = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
///     form: empty_form,
///     view: HashingByteInputView {
///         input_role: HashingByteInputRole::DomainMessage,
///         payload_bytes: Vec::new(),
///     },
/// })?;
/// let uncustomized = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
///     customization_mode: HashingCustomizationMode::Uncustomized,
///     tag_bytes: Vec::new(),
/// })?;
/// let separated = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
///     customization_mode: HashingCustomizationMode::DomainSeparated,
///     tag_bytes: b"ct.doctest.v1".to_vec(),
/// })?;
/// let in_secret_form = SecretFormDescriptor::EntropyDraw {
///     declared_byte_length: 16,
/// };
/// let su_form = SingleUseFormDescriptor::Unscoped {
///     secret_form: in_secret_form,
/// };
/// let su_digest_prod = HashingSingleUseInputProduct::try_new(
///     HashingSingleUseInputProductConstructorParams {
///         form: HashingSingleUseInputForm {
///             single_use_form: su_form,
///         },
///         view: HashingSingleUseInputView {
///             single_use_input: SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///                 form_descriptor: su_form,
///                 material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///                     SecretWrapperConstructorParams {
///                         form_descriptor: in_secret_form,
///                         secret_bytes: vec![0x77_u8; 16],
///                     },
///                 )?),
///             })?,
///         },
///     },
/// )?;
/// let su_xof_prod = HashingSingleUseInputProduct::try_new(
///     HashingSingleUseInputProductConstructorParams {
///         form: HashingSingleUseInputForm {
///             single_use_form: su_form,
///         },
///         view: HashingSingleUseInputView {
///             single_use_input: SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///                 form_descriptor: su_form,
///                 material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///                     SecretWrapperConstructorParams {
///                         form_descriptor: in_secret_form,
///                         secret_bytes: vec![0x77_u8; 16],
///                     },
///                 )?),
///             })?,
///         },
///     },
/// )?;
///
/// // Act
/// let HashingOutput::DigestBytes64 {
///     digest: HashingDigestOutput::PublicDigest(pub_digest),
/// } = concrete.invoke(
///     HashingPortParams {
///         plan_params: HashingStagePlanParams::DigestBytes64 {
///             expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
///             domain_tag: uncustomized.clone(),
///             secret_output_form: None,
///         },
///     },
///     HashingPortPayload {
///         idempotency_key: key,
///         envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
///             public_prefix: None,
///             source: HashingDigestSourceInput::PublicBytes(empty_input.clone()),
///         }),
///     },
/// )?
/// else {
///     return Err("expected public DigestBytes64 output".into());
/// };
/// let HashingOutput::ExpandXof {
///     xof_output: HashingXofOutputEnvelope::PublicStream(pub_xof),
/// } = concrete.invoke(
///     HashingPortParams {
///         plan_params: HashingStagePlanParams::ExpandXof {
///             expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
///             domain_tag: uncustomized,
///             output_target: HashingXofOutputTarget::PublicBytes {
///                 output_byte_length: 96,
///             },
///         },
///     },
///     HashingPortPayload {
///         idempotency_key: key,
///         envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
///             public_prefix: None,
///             source: HashingDigestSourceInput::PublicBytes(empty_input),
///         }),
///     },
/// )?
/// else {
///     return Err("expected public ExpandXof output".into());
/// };
/// let HashingOutput::DigestBytes64 {
///     digest: HashingDigestOutput::SecretDigest(sec_digest),
/// } = concrete.invoke(
///     HashingPortParams {
///         plan_params: HashingStagePlanParams::DigestBytes64 {
///             expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
///             domain_tag: separated.clone(),
///             secret_output_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
///                 declared_byte_length: 64,
///             }),
///         },
///     },
///     HashingPortPayload {
///         idempotency_key: key,
///         envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
///             public_prefix: None,
///             source: HashingDigestSourceInput::SingleUseMaterial(su_digest_prod),
///         }),
///     },
/// )?
/// else {
///     return Err("expected secret DigestBytes64 output".into());
/// };
/// let HashingOutput::ExpandXof {
///     xof_output: HashingXofOutputEnvelope::SecretStream(sec_xof),
/// } = concrete.invoke(
///     HashingPortParams {
///         plan_params: HashingStagePlanParams::ExpandXof {
///             expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
///             domain_tag: separated,
///             output_target: HashingXofOutputTarget::SecretMaterial {
///                 output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
///                     declared_byte_length: 48,
///                 },
///             },
///         },
///     },
///     HashingPortPayload {
///         idempotency_key: key,
///         envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
///             public_prefix: None,
///             source: HashingDigestSourceInput::SingleUseMaterial(su_xof_prod),
///         }),
///     },
/// )?
/// else {
///     return Err("expected secret ExpandXof output".into());
/// };
/// let digest_bytes = pub_digest
///     .decode_receipt(DecodeHashingBytes64DigestParams {
///         accepted_form: pub_digest.form(),
///     })?
///     .view
///     .digest_bytes;
/// let xof_bytes = pub_xof
///     .decode_receipt(DecodeHashingXofOutputParams {
///         accepted_form: pub_xof.form(),
///     })?
///     .view
///     .output_bytes;
/// let sec_digest_view = sec_digest
///     .decode_receipt(DecodeHashingSecretXofOutputParams {
///         accepted_form: sec_digest.form(),
///     })?
///     .view;
/// let sec_xof_view = sec_xof
///     .decode_receipt(DecodeHashingSecretXofOutputParams {
///         accepted_form: sec_xof.form(),
///     })?
///     .view;
///
/// // Assert
/// assert_eq!(&digest_bytes[..4], &[0x46, 0xB9, 0xDD, 0x2B]);
/// assert_eq!(&xof_bytes[..64], &digest_bytes);
/// assert_eq!(sec_digest_view.output_secret.expose_secret_bytes().len(), 64);
/// assert_eq!(
///     sec_xof_view.output_secret.expose_secret_bytes(),
///     &sec_digest_view.output_secret.expose_secret_bytes()[..48]
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct CtMerkleHashingConcrete {
    pub(super) settings: CtMerkleSettings,
    pub(super) declaration: CtMerkleDeclaration,
}
