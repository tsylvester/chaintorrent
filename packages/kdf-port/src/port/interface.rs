//! Dynamically dispatchable `IKdfPort` trait and boundary parameter, derivation-context, move-only key-input, invocation-envelope, call-payload, and secret-wrapped derived-key output types for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::capsule_and_key_forms::{
    CapsuleProduct, EncapsulatedKeyProduct, PieceGroupKeyProduct, SidecarWrapSuiteIdentifier,
    SingleUseEncapsulatedKeyProduct, SingleUsePieceGroupKeyProduct,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexProduct};

use crate::declaration::KdfPlanParams;
use crate::error::KdfError;

/// Closed invocation-envelope classifier distinguishing fresh derivation inputs from key-only resume envelopes (`CR-05`, `CR-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfInvocationKind {
    /// Fresh invocation carrying a live [`KdfInput`] key and derivation-context bundle (`"fresh"`, wire code `1_u8`).
    Fresh,
    /// Key-only resume invocation carrying zero live key inputs (`"resume_by_key"`, wire code `2_u8`).
    ResumeByKey,
}

/// Validated port-call control parameters wrapping [`KdfPlanParams`] (`CR-05`, `CR-11`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05, CR-11, BRANCH-PORT-PARAMS-PROJECTIONS-AND-KMAC256-ADMISSION, BRANCH-PORT-PARAMS-CLASSICAL-BLAKE3-CONFINEMENT
/// // Contract: KdfPortParams projects plan parameters, admits Kmac256 across all valid plans, and confines Blake3Keyed strictly to classical single-key derivation plans.
/// // Arrange: one classical-eligible single-key PublisherRoot KdfPlanParams and one post-quantum dual-PRF AlternativeDDualKem KdfPlanParams.
/// // Act: wrap each in KdfPortParams and evaluate projections, admits_member, and admits_suite_kdf for Kmac256 and Blake3Keyed.
/// // Assert: projections match KdfPlanParams, Kmac256 is admitted on both plans, and Blake3Keyed is admitted on PublisherRoot and refused on AlternativeDDualKem.
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use kdf_port::declaration::{
///     KDF_OUTPUT_512_BYTES, KdfCustomizationPolicy, KdfDomainProfile, KdfIdentifier,
///     KdfOperationMode, KdfOutputFormDescriptor, KdfOutputWidthDescriptor, KdfPlanParams,
///     KdfPlanParamsConstructorParams, PUBLISHER_ROOT_CUSTOMIZATION,
/// };
/// use kdf_port::port::KdfPortParams;
/// use protocol_products::capsule_and_key_forms::EncapsulatedKeyFormDescriptor;
/// use protocol_products::compatibility_suite::SuiteKdfIdentifier;
///
/// // Arrange
/// let classical_plan = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
///     operation_mode: KdfOperationMode::DomainSeparatedDerivation,
///     domain_profile: KdfDomainProfile::PublisherRoot,
///     customization_policy: KdfCustomizationPolicy::ProtocolDefault,
///     output_width: KdfOutputWidthDescriptor::Bits512,
///     target_output_form: KdfOutputFormDescriptor::MultiUseSecret {
///         secret_form: SecretFormDescriptor::PublisherDerivationSeed {
///             declared_byte_length: KDF_OUTPUT_512_BYTES,
///         },
///     },
/// })?;
/// let pq_dual_plan = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
///     operation_mode: KdfOperationMode::DualPrfCombine,
///     domain_profile: KdfDomainProfile::AlternativeDDualKem,
///     customization_policy: KdfCustomizationPolicy::ProtocolDefault,
///     output_width: KdfOutputWidthDescriptor::Bits512,
///     target_output_form: KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
///         encapsulated_key_form: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
///     },
/// })?;
///
/// // Act
/// let classical_params = KdfPortParams { plan_params: classical_plan };
/// let pq_dual_params = KdfPortParams { plan_params: pq_dual_plan };
///
/// // Assert
/// assert_eq!(classical_params.operation_mode(), KdfOperationMode::DomainSeparatedDerivation);
/// assert_eq!(classical_params.domain_profile(), KdfDomainProfile::PublisherRoot);
/// assert_eq!(classical_params.effective_customization_label(), PUBLISHER_ROOT_CUSTOMIZATION);
/// assert_eq!(classical_params.output_width(), KdfOutputWidthDescriptor::Bits512);
/// assert!(classical_params.admits_member(KdfIdentifier::Kmac256));
/// assert!(classical_params.admits_suite_kdf(SuiteKdfIdentifier::Kmac256));
/// assert!(classical_params.admits_member(KdfIdentifier::Blake3Keyed));
/// assert!(classical_params.admits_suite_kdf(SuiteKdfIdentifier::Blake3Keyed));
/// assert!(pq_dual_params.admits_member(KdfIdentifier::Kmac256));
/// assert!(!pq_dual_params.admits_member(KdfIdentifier::Blake3Keyed));
/// assert!(!pq_dual_params.admits_suite_kdf(SuiteKdfIdentifier::Blake3Keyed));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfPortParams {
    /// Admitted pre-fold plan parameters fixing operation mode, domain profile, customization policy, output width, and target output form.
    pub plan_params: KdfPlanParams,
}

/// Bounded unstructured public derivation-context carrier (`0..=MAX_KDF_CONTEXT_BYTES`).
#[derive(Clone, PartialEq, Eq)]
pub struct BoundedPublicTranscriptContext {
    /// Public derivation-context transcript bytes.
    pub transcript_bytes: Vec<u8>,
}

/// Non-empty pairwise session derivation-context carrier (`1..=MAX_KDF_CONTEXT_BYTES`).
#[derive(Clone, PartialEq, Eq)]
pub struct PairwiseSessionTranscriptContext {
    /// Non-empty pairwise session transcript bytes.
    pub transcript_bytes: Vec<u8>,
}

/// Structured deployment and piece-group geometric derivation-context carrier.
#[derive(Clone, PartialEq, Eq)]
pub struct DeploymentPieceGroupContext {
    /// Non-zero `bytes64` deployment identifier boundary product.
    pub deployment_id: DeploymentId,
    /// Validated piece-group index boundary product.
    pub group_index: GroupIndexProduct,
    /// Cipher IV and block-counter layout bound to the derived piece-group key or coins.
    pub counter_layout: CounterLayout,
}

/// Structured header-sidecar parameter-set, piece-group, credential-form, and wrap-suite derivation-context carrier.
#[derive(Clone, PartialEq, Eq)]
pub struct SidecarParameterSetGroupContext {
    /// Non-zero `bytes64` deployment identifier boundary product.
    pub deployment_id: DeploymentId,
    /// Non-zero `bytes64` parameter-set digest boundary product.
    pub parameter_set_digest: ParameterSetDigest,
    /// Validated piece-group index boundary product.
    pub group_index: GroupIndexProduct,
    /// Cipher IV and block-counter layout governing the wrapped piece-group key.
    pub counter_layout: CounterLayout,
    /// Closed credential-KEM suite form governing sidecar wrapping eligibility.
    pub credential_form: CredentialForm,
    /// Closed sidecar key-wrapping suite identifier (`Kmac256OptionH1` or `Blake3KeyedClassical`).
    pub wrap_suite: SidecarWrapSuiteIdentifier,
}

/// Structured `Alternative D` dual-KEM capsule transcript derivation-context carrier.
#[derive(Clone, PartialEq, Eq)]
pub struct DualKemCapsuleTranscriptContext {
    /// Non-zero `bytes64` deployment identifier boundary product.
    pub deployment_id: DeploymentId,
    /// Non-zero `bytes64` parameter-set digest boundary product.
    pub parameter_set_digest: ParameterSetDigest,
    /// Validated piece-group index boundary product.
    pub group_index: GroupIndexProduct,
    /// Public dual-KEM capsule boundary product.
    pub capsule: CapsuleProduct,
}

/// Closed public derivation-context slot carrier rendering metadata-only diagnostics without dumping raw transcript bytes.
#[derive(Clone, PartialEq, Eq)]
pub enum KdfContextInput {
    /// Bounded unstructured public transcript (`0..=MAX_KDF_CONTEXT_BYTES`).
    BoundedPublicTranscript(BoundedPublicTranscriptContext),
    /// Structured deployment and piece-group geometric transcript.
    DeploymentPieceGroup(DeploymentPieceGroupContext),
    /// Structured header-sidecar parameter-set and piece-group transcript.
    SidecarParameterSetGroup(SidecarParameterSetGroupContext),
    /// Structured `Alternative D` dual-KEM capsule transcript.
    DualKemCapsuleTranscript(DualKemCapsuleTranscriptContext),
    /// Non-empty pairwise session transcript (`1..=MAX_KDF_CONTEXT_BYTES`).
    PairwiseSessionTranscript(PairwiseSessionTranscriptContext),
}

/// Move-only key-slot carrier holding multi-use or single-use secret or encapsulated-key material (`CR-05`, `CR-11`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05, CR-11, BRANCH-KEY-INPUT-MULTI-USE-PROJECTIONS-AND-DROP-RECOVERY, BRANCH-KEY-INPUT-SINGLE-USE-PROJECTIONS-AND-MOVE-RECOVERY, BRANCH-KEY-INPUT-DEBUG-DISPLAY-AND-TEST-CT-EQ
/// // Contract: KdfKeyInput projects key-slot metadata and form-descriptor-only diagnostics without exposing secret bytes, drops multi-use material in into_unconsumed_key_input, and recovers single-use material by move.
/// // Arrange: a 32-byte MultiUseSecret and an AssetScoped 32-byte SingleUseSecret carrying sentinel bytes.
/// // Act: inspect projections and Debug/Display text, then invoke into_unconsumed_key_input on each.
/// // Assert: metadata matches both forms, Debug/Display render form-descriptor metadata and omit sentinel bytes, multi-use returns None, and single-use returns Some(KdfUnconsumedKeyInput).
/// use boundary_wrappers::secret_wrapper::{
///     SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
///     SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUsePayloadKind, SingleUseScope,
///     SingleUseWrapper, SingleUseWrapperConstructorParams,
/// };
/// use kdf_port::declaration::KdfKeyInputKind;
/// use kdf_port::port::KdfKeyInput;
/// use protocol_products::credential_forms::IdentityScope;
///
/// // Arrange
/// let multi_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::PublisherDerivationSeed {
///         declared_byte_length: 32,
///     },
///     secret_bytes: b"SENTINEL_MULTI_USE_SECRET_32_BY!".to_vec(),
/// })?;
/// let single_inner = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::WrappingKey {
///         declared_byte_length: 32,
///     },
///     secret_bytes: b"SENTINEL_SINGLE_USE_SECRET_32BY!".to_vec(),
/// })?;
/// let single_use = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::AssetScoped {
///         secret_form: single_inner.form_descriptor(),
///     },
///     material: SingleUseMaterial::Secret(single_inner),
/// })?;
/// let multi_input = KdfKeyInput::MultiUseSecret(multi_secret);
/// let single_input = KdfKeyInput::SingleUseSecret(single_use);
///
/// // Act
/// let multi_debug = format!("{multi_input:?}");
/// let single_display = format!("{single_input}");
///
/// // Assert
/// assert_eq!(multi_input.kind(), KdfKeyInputKind::MultiUseSecret);
/// assert!(!multi_input.is_single_use());
/// assert_eq!(multi_input.declared_key_byte_length(), 32);
/// assert_eq!(multi_input.single_use_scope(), None);
/// assert_eq!(single_input.kind(), KdfKeyInputKind::SingleUseSecret);
/// assert!(single_input.is_single_use());
/// assert_eq!(single_input.secret_material_kind(), Some(SecretMaterialKind::WrappingKey));
/// assert_eq!(single_input.secret_custody_class(), Some(SecretCustodyClass::CustodyProtected));
/// assert_eq!(single_input.single_use_payload_kind(), Some(SingleUsePayloadKind::Secret));
/// assert_eq!(single_input.single_use_scope(), Some(SingleUseScope::AssetScope));
/// assert_eq!(single_input.identity_scope(), Some(IdentityScope::Asset));
/// assert!(multi_debug.contains("MultiUseSecret"));
/// assert!(single_display.contains("asset_scope"));
/// assert!(single_display.contains("wrapping_key"));
/// assert!(!multi_debug.contains("SENTINEL_MULTI_USE"));
/// assert!(!single_display.contains("SENTINEL_SINGLE_USE"));
/// assert!(multi_input.into_unconsumed_key_input().is_none());
/// assert!(single_input.into_unconsumed_key_input().is_some());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub enum KdfKeyInput {
    /// Multi-use zeroize-on-drop [`SecretWrapper`] key input.
    MultiUseSecret(SecretWrapper),
    /// Move-only single-use [`SingleUseWrapper`] key input.
    SingleUseSecret(SingleUseWrapper),
    /// Multi-use memory-only [`EncapsulatedKeyProduct`] key input.
    MultiUseEncapsulatedKey(EncapsulatedKeyProduct),
    /// Move-only single-use memory-only [`SingleUseEncapsulatedKeyProduct`] key input.
    SingleUseEncapsulatedKey(SingleUseEncapsulatedKeyProduct),
}

/// Move-only stage derivation input bundling primary key, optional secondary key, and derivation context (`CR-05`, `CR-11`).
pub struct KdfInput {
    /// Mandatory primary secret or encapsulated-key slot input.
    pub primary_key: KdfKeyInput,
    /// Optional secondary secret or encapsulated-key slot input required on dual-PRF combining.
    pub secondary_key: Option<KdfKeyInput>,
    /// Public or structured derivation-context slot input.
    pub derivation_context: KdfContextInput,
}

/// Move-only stage invocation envelope distinguishing fresh key-bearing derivation from key-only resume (`CR-05`).
pub enum KdfInvocationEnvelope {
    /// Fresh invocation supplying a boxed live move-only [`KdfInput`].
    Fresh(Box<KdfInput>),
    /// Key-only resume invocation carrying zero live key inputs.
    ResumeByKey,
}

/// Move-only family-port call payload pairing a [`StageIdempotencyKey`] with a [`KdfInvocationEnvelope`] (`CR-05`).
pub struct KdfPayload {
    /// Per-call stage or inner-call idempotency correlation key.
    pub stage_key: StageIdempotencyKey,
    /// Move-only fresh or resume invocation envelope.
    pub envelope: KdfInvocationEnvelope,
}

/// Move-only secret-wrapped derived-key output carrier aligned 1:1 with [`crate::declaration::KdfOutputFormDescriptor`] (`CR-05`, `CR-11`).
pub enum KdfOutput {
    /// Multi-use zeroize-on-drop [`SecretWrapper`] output.
    MultiUseSecret(SecretWrapper),
    /// Move-only single-use [`SingleUseWrapper`] output.
    SingleUseSecret(SingleUseWrapper),
    /// Multi-use memory-only symmetric [`PieceGroupKeyProduct`] output.
    MultiUsePieceGroupKey(PieceGroupKeyProduct),
    /// Move-only single-use memory-only symmetric [`SingleUsePieceGroupKeyProduct`] output.
    SingleUsePieceGroupKey(SingleUsePieceGroupKeyProduct),
    /// Multi-use memory-only [`EncapsulatedKeyProduct`] output.
    MultiUseEncapsulatedKey(EncapsulatedKeyProduct),
    /// Move-only single-use memory-only [`SingleUseEncapsulatedKeyProduct`] output.
    SingleUseEncapsulatedKey(SingleUseEncapsulatedKeyProduct),
}

/// Direct synchronous two-arm family-port return alias returning [`KdfOutput`] or [`KdfError`] with zero per-function return wrapper (`CR-05`).
pub type KdfPortReturn = Result<KdfOutput, KdfError>;

/// Cohesive synchronous dynamically dispatchable `kdf-port` family port trait (`CR-05`, `CR-11`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05, CR-11, BRANCH-INPUT-AND-PAYLOAD-FRESH-INSPECTION-AND-RECOVERY, BRANCH-DERIVE-PRE-DECODE-REFUSAL-RECOVERING-SINGLE-USE-INPUTS, BRANCH-DERIVE-COMMIT-SINGLE-USE-AND-EMIT-TARGET-OUTPUT
/// // Contract: dyn IKdfPort::derive dispatches synchronously with zero concrete types on the trait surface, recovering single-use inputs on pre-decode refusal and committing single-use inputs under OutputEmission on success.
/// // Arrange: a synchronous IKdfPort implementer behind &dyn IKdfPort, valid 32-byte single-key KdfPortParams, a ResumeByKey payload, an unaccepted Fresh payload carrying a single-use primary key plus unexpected secondary key, and an accepted Fresh payload carrying a single-use primary key.
/// // Act: invoke derive(&self, params, payload) through &dyn IKdfPort across ResumeByKey refusal, unaccepted Fresh refusal, and accepted Fresh derivation.
/// // Assert: ResumeByKey and unaccepted Fresh match whole expected KdfError values with ValueRefusal, unaccepted Fresh recovers its single-use primary key by move via into_unconsumed_inputs, and accepted Fresh commits its single-use key once and emits KdfOutput matching the target output form.
/// use boundary_wrappers::idempotency_primitives::{
///     IdempotencyScopeKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
///     SingleUseWrapper, SingleUseWrapperConstructorParams,
/// };
/// use kdf_port::declaration::{
///     KdfCustomizationPolicy, KdfDomainProfile, KdfIdentifier, KdfInputSlot,
///     KdfKeyInputFormDescriptor, KdfOperationMode, KdfOutputFormDescriptor,
///     KdfOutputWidthDescriptor, KdfPlanParams, KdfPlanParamsConstructorParams,
/// };
/// use kdf_port::error::{
///     KdfDisposition, KdfError, KdfErrorCause, KdfErrorConstructorParams,
///     KdfReceiptFormMismatch, KdfRefusalDetail, KdfUnconsumedInputs, KdfUnconsumedKeyInput,
/// };
/// use kdf_port::port::{
///     BoundedPublicTranscriptContext, IKdfPort, KdfContextInput, KdfInput,
///     KdfInvocationEnvelope, KdfKeyInput, KdfOutput, KdfPayload, KdfPortParams, KdfPortReturn,
/// };
///
/// struct ExampleKmacPort;
///
/// impl IKdfPort for ExampleKmacPort {
///     fn derive(&self, params: KdfPortParams, payload: KdfPayload) -> KdfPortReturn {
///         let stage_key = *payload.stage_key();
///         let KdfPayload { envelope: KdfInvocationEnvelope::Fresh(input), .. } = payload else {
///             return Err(
///                 KdfError::try_new(KdfErrorConstructorParams {
///                     disposition: KdfDisposition::ValueRefusal,
///                     member: Some(KdfIdentifier::Kmac256),
///                     domain_profile: Some(params.domain_profile()),
///                     stage_key: Some(stage_key),
///                     cause: KdfErrorCause::FamilyRefusal(KdfRefusalDetail::KeyPayloadMismatch),
///                     unconsumed_inputs: payload.into_unconsumed_inputs(),
///                 })
///                 .expect("pre-decode ResumeByKey KdfError satisfies error invariants"),
///             );
///         };
///         let input = *input;
///         if let Some(secondary_form) = input.slot_forms().secondary_key {
///             return Err(
///                 KdfError::try_new(KdfErrorConstructorParams {
///                     disposition: KdfDisposition::ValueRefusal,
///                     member: Some(KdfIdentifier::Kmac256),
///                     domain_profile: Some(params.domain_profile()),
///                     stage_key: Some(stage_key),
///                     cause: KdfErrorCause::FamilyRefusal(KdfRefusalDetail::ReceiptFormRefusal {
///                         expected_slot: KdfInputSlot::SecondaryKey,
///                         mismatch: KdfReceiptFormMismatch::UnexpectedSecondaryKey {
///                             operation_mode: params.operation_mode(),
///                             received_form: secondary_form,
///                         },
///                     }),
///                     unconsumed_inputs: input.into_unconsumed_inputs(),
///                 })
///                 .expect("pre-decode UnexpectedSecondaryKey KdfError satisfies error invariants"),
///             );
///         }
///         if let KdfKeyInput::SingleUseSecret(wrapper) = input.primary_key {
///             let _receipt = wrapper
///                 .commit(SingleUseCommitParams { mode: SingleUseCommitMode::OutputEmission })
///                 .expect("accepted single-use primary key commits under OutputEmission");
///         }
///         let derived = SecretWrapper::try_new(SecretWrapperConstructorParams {
///             form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
///                 declared_byte_length: params.output_width().byte_length(),
///             },
///             secret_bytes: vec![0xAB_u8; params.output_width().byte_length()],
///         })
///         .expect("32-byte derived output satisfies SecretWrapper bounds");
///         Ok(KdfOutput::MultiUseSecret(derived))
///     }
/// }
///
/// // Arrange
/// let port: &dyn IKdfPort = &ExampleKmacPort;
/// let target_secret_form = SecretFormDescriptor::DerivedKeyMaterial {
///     declared_byte_length: 32,
/// };
/// let expected_output_form = KdfOutputFormDescriptor::MultiUseSecret {
///     secret_form: target_secret_form,
/// };
/// let plan_params = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
///     operation_mode: KdfOperationMode::DomainSeparatedDerivation,
///     domain_profile: KdfDomainProfile::PlaintextRootVerificationKey,
///     customization_policy: KdfCustomizationPolicy::ProtocolDefault,
///     output_width: KdfOutputWidthDescriptor::Bits256,
///     target_output_form: expected_output_form,
/// })?;
/// let params = KdfPortParams { plan_params };
/// let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; 32],
///     stage_identity_digest: [0x22_u8; 64],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let primary_secret_form = SecretFormDescriptor::HolderSeed {
///     declared_byte_length: 32,
/// };
/// let primary_single_use_form = SingleUseFormDescriptor::Unscoped {
///     secret_form: primary_secret_form,
/// };
/// let refused_primary_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: primary_secret_form,
///     secret_bytes: vec![0x55_u8; 32],
/// })?;
/// let refused_single_use = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: primary_single_use_form,
///     material: SingleUseMaterial::Secret(refused_primary_secret),
/// })?;
/// let expected_recovered_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: primary_secret_form,
///     secret_bytes: vec![0x55_u8; 32],
/// })?;
/// let expected_recovered_single_use = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: primary_single_use_form,
///     material: SingleUseMaterial::Secret(expected_recovered_secret),
/// })?;
/// let unexpected_secondary_form = SecretFormDescriptor::WrappingKey {
///     declared_byte_length: 32,
/// };
/// let unexpected_secondary = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: unexpected_secondary_form,
///     secret_bytes: vec![0x66_u8; 32],
/// })?;
/// let accepted_primary_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: primary_secret_form,
///     secret_bytes: vec![0x55_u8; 32],
/// })?;
/// let accepted_single_use = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: primary_single_use_form,
///     material: SingleUseMaterial::Secret(accepted_primary_secret),
/// })?;
/// let expected_resume_err = KdfError::try_new(KdfErrorConstructorParams {
///     disposition: KdfDisposition::ValueRefusal,
///     member: Some(KdfIdentifier::Kmac256),
///     domain_profile: Some(KdfDomainProfile::PlaintextRootVerificationKey),
///     stage_key: Some(stage_key),
///     cause: KdfErrorCause::FamilyRefusal(KdfRefusalDetail::KeyPayloadMismatch),
///     unconsumed_inputs: KdfUnconsumedInputs::empty(),
/// })?;
/// let expected_fresh_err = KdfError::try_new(KdfErrorConstructorParams {
///     disposition: KdfDisposition::ValueRefusal,
///     member: Some(KdfIdentifier::Kmac256),
///     domain_profile: Some(KdfDomainProfile::PlaintextRootVerificationKey),
///     stage_key: Some(stage_key),
///     cause: KdfErrorCause::FamilyRefusal(KdfRefusalDetail::ReceiptFormRefusal {
///         expected_slot: KdfInputSlot::SecondaryKey,
///         mismatch: KdfReceiptFormMismatch::UnexpectedSecondaryKey {
///             operation_mode: KdfOperationMode::DomainSeparatedDerivation,
///             received_form: KdfKeyInputFormDescriptor::MultiUseSecret {
///                 secret_form: unexpected_secondary_form,
///             },
///         },
///     }),
///     unconsumed_inputs: KdfUnconsumedInputs {
///         primary_key: Some(KdfUnconsumedKeyInput::SecretMaterial(expected_recovered_single_use)),
///         secondary_key: None,
///     },
/// })?;
///
/// // Act
/// let resume_err = port
///     .derive(
///         params.clone(),
///         KdfPayload {
///             stage_key,
///             envelope: KdfInvocationEnvelope::ResumeByKey,
///         },
///     )
///     .expect_err("stateless KDF refuses ResumeByKey");
/// let fresh_err = port
///     .derive(
///         params.clone(),
///         KdfPayload {
///             stage_key,
///             envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
///                 primary_key: KdfKeyInput::SingleUseSecret(refused_single_use),
///                 secondary_key: Some(KdfKeyInput::MultiUseSecret(unexpected_secondary)),
///                 derivation_context: KdfContextInput::BoundedPublicTranscript(
///                     BoundedPublicTranscriptContext {
///                         transcript_bytes: b"context".to_vec(),
///                     },
///                 ),
///             })),
///         },
///     )
///     .expect_err("single-key derivation refuses unexpected secondary key");
/// let derived_output = port.derive(
///     params,
///     KdfPayload {
///         stage_key,
///         envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
///             primary_key: KdfKeyInput::SingleUseSecret(accepted_single_use),
///             secondary_key: None,
///             derivation_context: KdfContextInput::BoundedPublicTranscript(
///                 BoundedPublicTranscriptContext {
///                     transcript_bytes: b"context".to_vec(),
///                 },
///             ),
///         })),
///     },
/// )?;
///
/// // Assert
/// assert_eq!(resume_err, expected_resume_err);
/// assert_eq!(fresh_err, expected_fresh_err);
/// let recovered_inputs = fresh_err.into_unconsumed_inputs();
/// assert_eq!(recovered_inputs.count(), 1);
/// assert_eq!(
///     recovered_inputs.primary_key_form(),
///     Some(KdfKeyInputFormDescriptor::SingleUseSecret {
///         single_use_form: primary_single_use_form,
///     })
/// );
/// assert_eq!(recovered_inputs.secondary_key_form(), None);
/// assert_eq!(derived_output.form_descriptor(), expected_output_form);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IKdfPort: Send + Sync {
    /// Executes domain-separated single-key derivation or dual-PRF combining over `params` and `payload`.
    fn derive(&self, params: KdfPortParams, payload: KdfPayload) -> KdfPortReturn;
}
