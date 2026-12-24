//! Deterministic `BLAKE3` key-schedule and canonical `EvmAbiCodec` framing constants, concrete
//! constructor parameters, `Blake3KeyedKdf` concrete type, and private internal carrier and return
//! aliases for [`super`].

use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;
use canonical_codec::field_frame::MAX_FIELD_FRAME_BYTES;
use kdf_port::declaration::{
    KdfInputSlot, KdfOutputKind, MAX_KDF_CONTEXT_BYTES, MAX_KDF_CUSTOMIZATION_BYTES,
};
use kdf_port::error::{KdfReceiptFormMismatch, KdfUnconsumedInputs};
use kdf_port::port::KdfOutput;
use protocol_products::deployment_identity::DeploymentId;
use protocol_products::piece_geometry::{CounterLayout, GroupIndex};
use zeroize::Zeroizing;

use crate::declaration::Blake3KeyedKdfDeclaration;
use crate::error::Blake3KeyedKdfFailureDetail;

/// Fixed `256`-bit `BLAKE3` keyed-mode root key width in bytes (`32`) passed into private
/// `blake3::Hasher::new_keyed`.
pub const BLAKE3_KEYED_SUBKEY_BYTES: usize = 32;

/// Fixed domain-separated UTF-8 context string for private `blake3::derive_key`, normalizing
/// arbitrary `MIN_KDF_KEY_BYTES..=MAX_KDF_KEY_BYTES` (`16..=1_024` B) primary keys — including
/// `32`-byte symmetric keys, `384`-byte `BN254` `Fp12` keys, and `576`-byte `BLS12-381` `Fp12`
/// keys — into a uniform `32`-byte `Zeroizing<[u8; 32]>` keyed root.
pub const BLAKE3_KEYED_KEY_SCHEDULE_CONTEXT: &str = "chaintorrent.kdf.blake3-keyed.v1.key-schedule";

/// Exact `EvmAbiCodec` ceiling in bytes (`384`) for `DomainCustomization`
/// `[Uint8(operation_mode), Uint8(domain_profile), Bytes(1..=256)(customization_label)]`:
/// `96`-byte head plus `32`-byte length word and `256`-byte payload.
pub const BLAKE3_KEYED_DOMAIN_FRAME_MAX_BYTES: usize = 384;

/// Exact `EvmAbiCodec` ceiling in bytes (`262_240`) for `BoundedPublicTranscript`
/// `[Uint8(context_kind), Bytes(0..=262_144)(transcript_bytes)]`:
/// `64`-byte head plus `32`-byte length word and `262_144`-byte payload.
pub const BLAKE3_KEYED_PUBLIC_TRANSCRIPT_FRAME_MAX_BYTES: usize = 262_240;

/// Exact `EvmAbiCodec` static width in bytes (`160`) for `DeploymentPieceGroup`
/// `[Uint8(context_kind), Bytes64(deployment_id), Uint64(group_index), Uint8(counter_layout)]`.
pub const BLAKE3_KEYED_DEPLOYMENT_PIECE_GROUP_FRAME_BYTES: usize = 160;

/// Exact `EvmAbiCodec` static width in bytes (`288`) for `SidecarParameterSetGroup`
/// `[Uint8(context_kind), Bytes64(deployment_id), Bytes64(parameter_set_digest), Uint64(group_index), Uint8(counter_layout), Uint8(credential_form), Uint8(wrap_suite)]`.
pub const BLAKE3_KEYED_SIDECAR_GROUP_FRAME_BYTES: usize = 288;

/// Exact `EvmAbiCodec` static width in bytes (`96`) for `OutputDescriptor`
/// `[Uint8(output_width_kind), Uint64(output_byte_length), Uint8(output_kind)]`.
pub const BLAKE3_KEYED_OUTPUT_DESCRIPTOR_FRAME_BYTES: usize = 96;

const _: () = assert!(BLAKE3_KEYED_SUBKEY_BYTES == 32);
const _: () = assert!(!BLAKE3_KEYED_KEY_SCHEDULE_CONTEXT.is_empty());
const _: () = assert!(
    BLAKE3_KEYED_DOMAIN_FRAME_MAX_BYTES == 4 * EVM_ABI_WORD_BYTES + MAX_KDF_CUSTOMIZATION_BYTES
);
const _: () = assert!(
    BLAKE3_KEYED_PUBLIC_TRANSCRIPT_FRAME_MAX_BYTES
        == 3 * EVM_ABI_WORD_BYTES + MAX_KDF_CONTEXT_BYTES
);
const _: () = assert!(BLAKE3_KEYED_DEPLOYMENT_PIECE_GROUP_FRAME_BYTES == 5 * EVM_ABI_WORD_BYTES);
const _: () = assert!(BLAKE3_KEYED_SIDECAR_GROUP_FRAME_BYTES == 9 * EVM_ABI_WORD_BYTES);
const _: () = assert!(BLAKE3_KEYED_OUTPUT_DESCRIPTOR_FRAME_BYTES == 3 * EVM_ABI_WORD_BYTES);
const _: () = assert!(BLAKE3_KEYED_PUBLIC_TRANSCRIPT_FRAME_MAX_BYTES < MAX_FIELD_FRAME_BYTES);

/// Constructor parameters for [`Blake3KeyedKdf::new`], binding construction strictly to a
/// validated classical [`Blake3KeyedKdfDeclaration`] from [`crate::declaration`] with zero
/// process-boundary or inner family handles.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Blake3KeyedKdfConstructorParams {
    /// Validated classical `BLAKE3` keyed KDF declaration bound to admitted zero-setting
    /// [`crate::settings::Blake3KeyedSettings`].
    pub declaration: Blake3KeyedKdfDeclaration,
}

/// Synchronous classical `BLAKE3` keyed-derivation concrete implementing
/// [`kdf_port::port::IKdfPort`] whole for [`kdf_port::declaration::KdfIdentifier::Blake3Keyed`]
/// with zero inner family selections, zero process-boundary dependencies, zero leaked vendor
/// types, and zero `Arc`/`Rc` handles.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, CR-11, BRANCH-CONCRETE-CONSTRUCT-AND-ACCESSORS, BRANCH-DERIVE-SECRET-OUTPUT-EMITTED, BRANCH-DERIVE-PIECE-GROUP-KEY-OUTPUT-EMITTED
/// // Contract: Blake3KeyedKdf constructs from a validated Blake3KeyedKdfDeclaration, projects exact classical metadata, derives MultiUseSecret PublisherRoot output, and derives PieceGroupKeyProduct output inheriting DeploymentId, GroupIndex, and CounterLayout.
/// // Arrange: admit empty settings {}, declare Blake3KeyedKdfDeclaration, construct Blake3KeyedKdf, and build PublisherRoot (64 B) and PublisherPieceGroupKey (32 B) payloads.
/// // Act: inspect accessors and invoke IKdfPort::derive on both payloads.
/// // Assert: accessors match Blake3Keyed / admitted settings / port_declaration, PublisherRoot returns a 64-byte MultiUseSecret, and PublisherPieceGroupKey returns a MultiUsePieceGroupKey passing decode_receipt with matching DeploymentId, GroupIndex, and CounterLayout.
/// use boundary_wrappers::idempotency_primitives::{
///     IdempotencyScopeKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use concrete_kdf_blake3_keyed::concrete::{Blake3KeyedKdf, Blake3KeyedKdfConstructorParams};
/// use concrete_kdf_blake3_keyed::declaration::{
///     DeclareMemberDeps, DeclareMemberParams, DeclareMemberPayload, declare_member,
/// };
/// use concrete_kdf_blake3_keyed::settings::{
///     AdmitSettingsDeps, AdmitSettingsParams, admit_settings,
/// };
/// use kdf_port::declaration::{
///     KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES, KdfCustomizationPolicy, KdfDomainProfile,
///     KdfIdentifier, KdfOperationMode, KdfOutputFormDescriptor, KdfOutputWidthDescriptor,
///     KdfPlanParams, KdfPlanParamsConstructorParams,
/// };
/// use kdf_port::port::{
///     BoundedPublicTranscriptContext, DeploymentPieceGroupContext, IKdfPort, KdfContextInput,
///     KdfInput, KdfInvocationEnvelope, KdfKeyInput, KdfOutput, KdfPayload, KdfPortParams,
/// };
/// use protocol_products::capsule_and_key_forms::{
///     PieceGroupKeyFormDescriptor, PieceGroupKeyProductReceiptParams,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView,
/// };
/// use protocol_products::piece_geometry::{
///     CounterLayout, EncodeGroupIndexParams, GroupIndex, GroupIndexConstructorParams,
///     GroupIndexForm, GroupIndexProduct, GroupIndexView,
/// };
///
/// // Arrange
/// let settings = admit_settings(
///     &AdmitSettingsDeps {},
///     AdmitSettingsParams {},
///     serde_json::json!({}),
/// )?
/// .settings;
/// let declaration = declare_member(
///     &DeclareMemberDeps {},
///     DeclareMemberParams {},
///     DeclareMemberPayload { settings },
/// )?
/// .declaration;
/// let concrete = Blake3KeyedKdf::new(Blake3KeyedKdfConstructorParams {
///     declaration: declaration.clone(),
/// });
/// let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; 32],
///     stage_identity_digest: [0x22_u8; 64],
///     issued_at_unix_millis: 1,
/// })?;
/// let root_plan = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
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
/// let root_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::PublisherDerivationSeed {
///         declared_byte_length: 32,
///     },
///     secret_bytes: vec![0xA5_u8; 32],
/// })?;
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView {
///         bytes: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })?;
/// let group_index = GroupIndex::try_new(GroupIndexConstructorParams { index: 7 })?;
/// let group_index_product = GroupIndexProduct::encode(EncodeGroupIndexParams {
///     form: GroupIndexForm::EvmAbi,
///     view: GroupIndexView { group_index },
/// })?;
/// let pgk_plan = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
///     operation_mode: KdfOperationMode::DomainSeparatedDerivation,
///     domain_profile: KdfDomainProfile::PublisherPieceGroupKey,
///     customization_policy: KdfCustomizationPolicy::ProtocolDefault,
///     output_width: KdfOutputWidthDescriptor::Bits256,
///     target_output_form: KdfOutputFormDescriptor::MultiUsePieceGroupKey {
///         piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///     },
/// })?;
///
/// // Act
/// let root_output = concrete.derive(
///     KdfPortParams {
///         plan_params: root_plan,
///     },
///     KdfPayload {
///         stage_key,
///         envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
///             primary_key: KdfKeyInput::MultiUseSecret(root_key.clone()),
///             secondary_key: None,
///             derivation_context: KdfContextInput::BoundedPublicTranscript(
///                 BoundedPublicTranscriptContext {
///                     transcript_bytes: b"publisher-root-doctest".to_vec(),
///                 },
///             ),
///         })),
///     },
/// )?;
/// let pgk_output = concrete.derive(
///     KdfPortParams {
///         plan_params: pgk_plan,
///     },
///     KdfPayload {
///         stage_key,
///         envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
///             primary_key: KdfKeyInput::MultiUseSecret(root_key),
///             secondary_key: None,
///             derivation_context: KdfContextInput::DeploymentPieceGroup(
///                 DeploymentPieceGroupContext {
///                     deployment_id: deployment_id.clone(),
///                     group_index: group_index_product,
///                     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///                 },
///             ),
///         })),
///     },
/// )?;
///
/// // Assert
/// assert_eq!(concrete.member(), KdfIdentifier::Blake3Keyed);
/// assert_eq!(concrete.settings(), settings);
/// assert_eq!(concrete.declaration(), &declaration);
/// assert_eq!(concrete.port_declaration(), declaration.port_declaration());
/// assert_eq!(root_output.declared_output_byte_length(), KDF_OUTPUT_512_BYTES);
/// match pgk_output {
///     KdfOutput::MultiUsePieceGroupKey(product) => {
///         let view = product.decode_receipt(PieceGroupKeyProductReceiptParams {
///             accepted_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///         })?;
///         assert_eq!(view.deployment_id, deployment_id);
///         assert_eq!(view.group_index, group_index);
///         assert_eq!(view.counter_layout, CounterLayout::SixtyFourIvSixtyFour);
///         assert_eq!(
///             view.key_material.form_descriptor().declared_byte_length(),
///             KDF_OUTPUT_256_BYTES
///         );
///     }
///     KdfOutput::MultiUseSecret(_)
///     | KdfOutput::SingleUseSecret(_)
///     | KdfOutput::SingleUsePieceGroupKey(_)
///     | KdfOutput::MultiUseEncapsulatedKey(_)
///     | KdfOutput::SingleUseEncapsulatedKey(_) => {
///         return Err("expected MultiUsePieceGroupKey output".into());
///     }
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// ```
/// // Covers: CR-05, CR-11, BRANCH-DERIVE-RESUME-BY-KEY-REFUSED, BRANCH-DERIVE-PRE-DECODE-ACCEPTANCE-REFUSED, BRANCH-DERIVE-CONTEXT-OVER-CEILING-OR-MALFORMED-RECEIPT
/// // Contract: Blake3KeyedKdf refuses ResumeByKey with KeyPayloadMismatch, refuses post-quantum/dual-PRF plans with ReceiptFormRefusal recovering single-use inputs by move, and refuses oversized BoundedPublicTranscript with an opaque Blake3KeyedKdfError source recovering single-use inputs by move.
/// // Arrange: constructed Blake3KeyedKdf, a ResumeByKey payload, a DualPrfCombine AlternativeDDualKem plan with a single-use primary key, and a PublisherRoot plan with an oversized BoundedPublicTranscript and a single-use primary key.
/// // Act: invoke IKdfPort::derive on each invalid payload, compare each error against its whole expected KdfError, downcast the opaque member error to Blake3KeyedKdfError, and extract unconsumed single-use inputs.
/// // Assert: resume_err, dual_err, and oversized_err equal their whole expected KdfError values, oversized_err downcasts to the whole expected Blake3KeyedKdfError, and both Fresh refusals recover the original 32-byte single-use key intact by move.
/// use boundary_wrappers::idempotency_primitives::{
///     IdempotencyScopeKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     ReceiptInspectionParams, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use concrete_kdf_blake3_keyed::concrete::{Blake3KeyedKdf, Blake3KeyedKdfConstructorParams};
/// use concrete_kdf_blake3_keyed::declaration::{
///     DeclareMemberDeps, DeclareMemberParams, DeclareMemberPayload, declare_member,
/// };
/// use concrete_kdf_blake3_keyed::error::{
///     Blake3KeyedKdfError, Blake3KeyedKdfErrorParams, Blake3KeyedKdfFailureDetail,
/// };
/// use concrete_kdf_blake3_keyed::settings::{
///     AdmitSettingsDeps, AdmitSettingsParams, admit_settings,
/// };
/// use kdf_port::declaration::{
///     KDF_OUTPUT_512_BYTES, KdfCrossSlotRelation, KdfCustomizationPolicy, KdfDomainProfile,
///     KdfIdentifier, KdfInputSlot, KdfOperationMode, KdfOutputFormDescriptor,
///     KdfOutputWidthDescriptor, KdfPlanParams, KdfPlanParamsConstructorParams,
///     MAX_KDF_CONTEXT_BYTES,
/// };
/// use kdf_port::error::{
///     KdfError, KdfPreEffectDisposition, KdfPreEffectMemberErrorParams,
///     KdfPreEffectProtocolRefusalKind, KdfPreEffectProtocolRefusalParams, KdfReceiptFormMismatch,
///     KdfReceiptFormRefusalErrorParams, KdfUnconsumedInputs, KdfUnconsumedKeyInput,
/// };
/// use kdf_port::port::{
///     BoundedPublicTranscriptContext, IKdfPort, KdfContextInput, KdfInput, KdfInvocationEnvelope,
///     KdfKeyInput, KdfPayload, KdfPortParams,
/// };
/// use protocol_products::capsule_and_key_forms::EncapsulatedKeyFormDescriptor;
/// use protocol_products::compatibility_suite::SuiteKdfIdentifier;
///
/// // Arrange
/// let settings = admit_settings(
///     &AdmitSettingsDeps {},
///     AdmitSettingsParams {},
///     serde_json::json!({}),
/// )?
/// .settings;
/// let declaration = declare_member(
///     &DeclareMemberDeps {},
///     DeclareMemberParams {},
///     DeclareMemberPayload { settings },
/// )?
/// .declaration;
/// let concrete = Blake3KeyedKdf::new(Blake3KeyedKdfConstructorParams { declaration });
/// let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x44_u8; 32],
///     stage_identity_digest: [0x55_u8; 64],
///     issued_at_unix_millis: 1,
/// })?;
/// let root_plan = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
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
/// let dual_plan = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
///     operation_mode: KdfOperationMode::DualPrfCombine,
///     domain_profile: KdfDomainProfile::AlternativeDDualKem,
///     customization_policy: KdfCustomizationPolicy::ProtocolDefault,
///     output_width: KdfOutputWidthDescriptor::Bits512,
///     target_output_form: KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
///         encapsulated_key_form: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
///     },
/// })?;
/// let single_use_form = SingleUseFormDescriptor::Unscoped {
///     secret_form: SecretFormDescriptor::PublisherDerivationSeed {
///         declared_byte_length: 32,
///     },
/// };
/// let make_single_use_wrapper = || -> Result<SingleUseWrapper, Box<dyn std::error::Error>> {
///     let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///         form_descriptor: SecretFormDescriptor::PublisherDerivationSeed {
///             declared_byte_length: 32,
///         },
///         secret_bytes: vec![0x66_u8; 32],
///     })?;
///     Ok(SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///         form_descriptor: single_use_form,
///         material: SingleUseMaterial::Secret(secret),
///     })?)
/// };
///
/// // Act
/// let resume_err = concrete
///     .derive(
///         KdfPortParams {
///             plan_params: root_plan.clone(),
///         },
///         KdfPayload {
///             stage_key,
///             envelope: KdfInvocationEnvelope::ResumeByKey,
///         },
///     )
///     .expect_err("ResumeByKey must be refused");
/// let dual_err = concrete
///     .derive(
///         KdfPortParams {
///             plan_params: dual_plan,
///         },
///         KdfPayload {
///             stage_key,
///             envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
///                 primary_key: KdfKeyInput::SingleUseSecret(make_single_use_wrapper()?),
///                 secondary_key: None,
///                 derivation_context: KdfContextInput::BoundedPublicTranscript(
///                     BoundedPublicTranscriptContext {
///                         transcript_bytes: Vec::new(),
///                     },
///                 ),
///             })),
///         },
///     )
///     .expect_err("DualPrfCombine must be refused");
/// let oversized_err = concrete
///     .derive(
///         KdfPortParams {
///             plan_params: root_plan,
///         },
///         KdfPayload {
///             stage_key,
///             envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
///                 primary_key: KdfKeyInput::SingleUseSecret(make_single_use_wrapper()?),
///                 secondary_key: None,
///                 derivation_context: KdfContextInput::BoundedPublicTranscript(
///                     BoundedPublicTranscriptContext {
///                         transcript_bytes: vec![0x77_u8; MAX_KDF_CONTEXT_BYTES + 1],
///                     },
///                 ),
///             })),
///         },
///     )
///     .expect_err("oversized BoundedPublicTranscript must be refused");
///
/// // Assert
/// let expected_resume_err = KdfError::pre_effect_protocol_refusal(
///     KdfPreEffectProtocolRefusalParams {
///         disposition: KdfPreEffectDisposition::ValueRefusal,
///         member: Some(KdfIdentifier::Blake3Keyed),
///         domain_profile: Some(KdfDomainProfile::PublisherRoot),
///         stage_key: Some(stage_key),
///         refusal_kind: KdfPreEffectProtocolRefusalKind::KeyPayloadMismatch,
///         unconsumed_inputs: KdfUnconsumedInputs::empty(),
///     },
/// );
/// assert_eq!(resume_err, expected_resume_err);
/// let expected_dual_err = KdfError::receipt_form_refusal(KdfReceiptFormRefusalErrorParams {
///     disposition: KdfPreEffectDisposition::ValueRefusal,
///     member: Some(KdfIdentifier::Blake3Keyed),
///     domain_profile: Some(KdfDomainProfile::AlternativeDDualKem),
///     stage_key: Some(stage_key),
///     expected_slot: KdfInputSlot::PrimaryKey,
///     mismatch: KdfReceiptFormMismatch::CrossSlotRelationViolation {
///         relation: KdfCrossSlotRelation::ClassicalBlake3ExcludesPostQuantumForms,
///         suite_kdf: SuiteKdfIdentifier::Blake3Keyed,
///         capability_choice: None,
///         identity_scope: None,
///     },
///     unconsumed_inputs: KdfUnconsumedInputs {
///         primary_key: Some(KdfUnconsumedKeyInput::SecretMaterial(
///             make_single_use_wrapper()?,
///         )),
///         secondary_key: None,
///     },
/// });
/// assert_eq!(dual_err, expected_dual_err);
/// let dual_recovered = dual_err.into_unconsumed_inputs();
/// assert_eq!(dual_recovered.count(), 1_usize);
/// match dual_recovered.primary_key {
///     Some(KdfUnconsumedKeyInput::SecretMaterial(wrapper)) => {
///         assert_eq!(
///             wrapper.inspect_for_receipt(ReceiptInspectionParams {
///                 accepted_form: single_use_form,
///             })?,
///             &[0x66_u8; 32]
///         );
///     }
///     _ => return Err("expected recovered SecretMaterial on dual_err".into()),
/// }
/// let expected_oversized_member = Blake3KeyedKdfError::new(Blake3KeyedKdfErrorParams {
///     domain_profile: Some(KdfDomainProfile::PublisherRoot),
///     detail: Blake3KeyedKdfFailureDetail::DerivationContextOversized {
///         actual_bytes: MAX_KDF_CONTEXT_BYTES + 1,
///         max_bytes: MAX_KDF_CONTEXT_BYTES,
///     },
///     unconsumed_inputs: KdfUnconsumedInputs::empty(),
/// });
/// let expected_oversized_err = KdfError::pre_effect_member_source(KdfPreEffectMemberErrorParams {
///     disposition: KdfPreEffectDisposition::ValueRefusal,
///     member: KdfIdentifier::Blake3Keyed,
///     domain_profile: Some(KdfDomainProfile::PublisherRoot),
///     stage_key: Some(stage_key),
///     source: Box::new(Blake3KeyedKdfError::new(Blake3KeyedKdfErrorParams {
///         domain_profile: Some(KdfDomainProfile::PublisherRoot),
///         detail: Blake3KeyedKdfFailureDetail::DerivationContextOversized {
///             actual_bytes: MAX_KDF_CONTEXT_BYTES + 1,
///             max_bytes: MAX_KDF_CONTEXT_BYTES,
///         },
///         unconsumed_inputs: KdfUnconsumedInputs::empty(),
///     })),
///     unconsumed_inputs: KdfUnconsumedInputs {
///         primary_key: Some(KdfUnconsumedKeyInput::SecretMaterial(
///             make_single_use_wrapper()?,
///         )),
///         secondary_key: None,
///     },
/// });
/// assert_eq!(oversized_err, expected_oversized_err);
/// let downcast = oversized_err
///     .downcast_member_source::<Blake3KeyedKdfError>()
///     .expect("opaque source must downcast to Blake3KeyedKdfError");
/// assert_eq!(downcast, &expected_oversized_member);
/// let oversized_recovered = oversized_err.into_unconsumed_inputs();
/// assert_eq!(oversized_recovered.count(), 1_usize);
/// match oversized_recovered.primary_key {
///     Some(KdfUnconsumedKeyInput::SecretMaterial(wrapper)) => {
///         assert_eq!(
///             wrapper.inspect_for_receipt(ReceiptInspectionParams {
///                 accepted_form: single_use_form,
///             })?,
///             &[0x66_u8; 32]
///         );
///     }
///     _ => return Err("expected recovered SecretMaterial on oversized_err".into()),
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blake3KeyedKdf {
    pub(super) declaration: Blake3KeyedKdfDeclaration,
}

pub(super) struct DecodedPieceGroupBinding {
    pub(super) deployment_id: DeploymentId,
    pub(super) group_index: GroupIndex,
    pub(super) counter_layout: CounterLayout,
}

pub(super) struct DecodedContext {
    pub(super) frame: Vec<u8>,
    pub(super) piece_group_binding: Option<DecodedPieceGroupBinding>,
}

pub(super) struct FramedPrimaryKey {
    pub(super) framed_bytes: Zeroizing<Vec<u8>>,
}

pub(super) struct MappedReceiptRefusal {
    pub(super) expected_slot: KdfInputSlot,
    pub(super) mismatch: KdfReceiptFormMismatch,
}

pub(super) struct PrimaryKeyCommitFailure {
    pub(super) detail: Blake3KeyedKdfFailureDetail,
    pub(super) unconsumed_inputs: KdfUnconsumedInputs,
}

pub(super) struct DeriveSuccessTelemetry {
    pub(super) output_kind: KdfOutputKind,
    pub(super) output_form: String,
    pub(super) output_bytes: usize,
}

pub(super) type InternalFrameBytesReturn = Result<Vec<u8>, Blake3KeyedKdfFailureDetail>;
pub(super) type InternalDecodedContextReturn = Result<DecodedContext, Blake3KeyedKdfFailureDetail>;
pub(super) type InternalFramedKeyReturn = Result<FramedPrimaryKey, Blake3KeyedKdfFailureDetail>;
pub(super) type InternalDerivedBytesReturn =
    Result<Zeroizing<Vec<u8>>, Blake3KeyedKdfFailureDetail>;
pub(super) type InternalOutputBuildReturn = Result<KdfOutput, Blake3KeyedKdfFailureDetail>;
pub(super) type InternalCommitReturn = Result<(), Box<PrimaryKeyCommitFailure>>;
