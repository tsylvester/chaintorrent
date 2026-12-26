//! Public constructor parameters, two-arm constructor return, and post-fold [`Kmac256Kdf`] adapter struct for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use kdf_port::declaration::{KdfIdentifier, KdfInputSlot, KdfMemberDeclaration};
use kdf_port::error::{KdfReceiptFormMismatch, KdfUnconsumedInputs, KdfUnconsumedKeyInput};
use kdf_port::port::{KdfOutput, KdfPortParams};
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use protocol_products::piece_geometry::{CounterLayout, GroupIndex};
use zeroize::Zeroizing;

use crate::declaration::Kmac256StaticDeclaration;
use crate::error::Kmac256Error;
use crate::settings::Kmac256Settings;

/// Validated constructor parameters for [`Kmac256Kdf::try_new`], holding zero unused inner-family or process-boundary handles (`CR-05`, `CR-11`).
///
/// Omits [`Default`] in production so composition roots supply an explicit [`KdfIdentifier`] and admitted [`Kmac256Settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kmac256KdfConstructorParams {
    /// Selected `kdf-port` member identifier that must equal [`KdfIdentifier::Kmac256`].
    pub member: KdfIdentifier,
    /// Pre-admitted zero-setting configuration record from [`crate::settings`].
    pub settings: Kmac256Settings,
}

/// Direct two-arm constructor outcome returned by [`Kmac256Kdf::try_new`].
pub type Kmac256KdfTryNewReturn = Result<Kmac256Kdf, Kmac256Error>;

/// Post-fold pure-Rust `NIST SP 800-185` `KMAC256` concrete implementation of [`kdf_port::port::IKdfPort`] (`CR-05`, `CR-11`, `E93`).
///
/// Holds zero `tiny-keccak` vendor types on its public surface, zero algebraic-capability or pairing dependencies, zero inner-family handles, and zero process-boundary dependencies, exposing metadata projections, secret-free [`std::fmt::Debug`], [`kdf_port::call::KdfPortHandle`] conversion, and synchronous domain-separated derivation and dual-PRF combining.
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v2, CR-11, BRANCH-CONSTRUCTOR-MEMBER-MISMATCH@v2, BRANCH-CONSTRUCTOR-ADMITTED@v2, BRANCH-CONCRETE-METADATA-ACCESSORS-AND-HANDLE
/// // Contract: Kmac256Kdf::try_new refuses KdfIdentifier::Blake3Keyed, admits KdfIdentifier::Kmac256 with Kmac256Settings, exposes metadata projections and secret-free Debug, converts to KdfPortHandle, and orders Kmac256KdfConstructorParams deterministically.
/// // Arrange: admitted Kmac256Settings paired with both KdfIdentifier::Kmac256 and KdfIdentifier::Blake3Keyed constructor parameters.
/// // Act: call Kmac256Kdf::try_new on both parameter records, inspect accessors and Debug, convert via into_port_handle, and collect params in BTreeSet.
/// // Assert: Blake3Keyed fails closed with MemberMismatch, Kmac256 succeeds with expected metadata and secret-free Debug, KdfPortHandle is constructed, and BTreeSet orders Kmac256 before Blake3Keyed.
/// use std::collections::BTreeSet;
///
/// use concrete_kdf_kmac256::concrete::{Kmac256Kdf, Kmac256KdfConstructorParams};
/// use concrete_kdf_kmac256::declaration::Kmac256DeclarationError;
/// use concrete_kdf_kmac256::error::Kmac256Error;
/// use concrete_kdf_kmac256::settings::{Kmac256Settings, Kmac256SettingsConstructorParams};
/// use kdf_port::declaration::KdfIdentifier;
///
/// // Arrange
/// let settings = Kmac256Settings::try_new(Kmac256SettingsConstructorParams {
///     document: serde_json::Value::Object(serde_json::Map::new()),
/// })?;
/// let kmac_params = Kmac256KdfConstructorParams {
///     member: KdfIdentifier::Kmac256,
///     settings,
/// };
/// let blake3_params = Kmac256KdfConstructorParams {
///     member: KdfIdentifier::Blake3Keyed,
///     settings,
/// };
///
/// // Act
/// let refused = Kmac256Kdf::try_new(blake3_params);
/// let kdf = Kmac256Kdf::try_new(kmac_params)?;
/// let debug_text = format!("{kdf:?}");
/// let ordered: Vec<_> = BTreeSet::from([blake3_params, kmac_params])
///     .into_iter()
///     .collect();
/// let member = kdf.member();
/// let returned_settings = kdf.settings();
/// let static_decl = kdf.static_declaration();
/// let member_decl_id = kdf.member_declaration().member();
/// let _port_handle = kdf.into_port_handle();
///
/// // Assert
/// assert_eq!(
///     refused,
///     Err(Kmac256Error::Declaration(
///         Kmac256DeclarationError::MemberMismatch {
///             expected_member: KdfIdentifier::Kmac256,
///             actual_member: KdfIdentifier::Blake3Keyed,
///         }
///     ))
/// );
/// assert_eq!(member, KdfIdentifier::Kmac256);
/// assert_eq!(returned_settings, settings);
/// assert_eq!(static_decl.admitted_settings(), Some(settings));
/// assert_eq!(member_decl_id, KdfIdentifier::Kmac256);
/// assert!(debug_text.contains("kmac256"));
/// assert!(debug_text.contains("kmac256_option_h1"));
/// assert_eq!(ordered, vec![kmac_params, blake3_params]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// ```
/// // Covers: CR-05@v2, CR-11, E93, BRANCH-DERIVE-SINGLE-KEY-DOMAIN-SEPARATED-SUCCESS@v2, BRANCH-DERIVE-RESUME-BY-KEY-REFUSED@v2
/// // Contract: Kmac256Kdf invoked through call_kdf derives bit-for-bit NIST SP 800-185 KMAC256 outputs on Fresh single-key invocations and refuses ResumeByKey with ValueRefusal, KeyPayloadMismatch, and empty unconsumed inputs.
/// // Arrange: a Kmac256Kdf handle registered in KdfCallDeps, a 512-bit CustomDerivationLabel plan with customization "My Tagged Application", NIST SP 800-185 Sample #4 Fresh inputs (K = 0x40..=0x5F, X = 0x00..=0x03), and a ResumeByKey payload.
/// // Act: invoke call_kdf for both Fresh and ResumeByKey envelopes.
/// // Assert: Fresh emits a 64-byte MultiUseSecret matching NIST CSRC SP 800-185 KMAC256 Sample #4 bit-for-bit and ResumeByKey matches the whole expected KdfError::pre_effect_protocol_refusal with empty unconsumed inputs.
/// use std::collections::BTreeMap;
///
/// use boundary_wrappers::idempotency_primitives::{
///     IdempotencyScopeKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use concrete_kdf_kmac256::concrete::{Kmac256Kdf, Kmac256KdfConstructorParams};
/// use concrete_kdf_kmac256::settings::{Kmac256Settings, Kmac256SettingsConstructorParams};
/// use kdf_port::call::{KdfCallDeps, KdfCallParams, call_kdf};
/// use kdf_port::declaration::{
///     CustomDomainLabel, CustomDomainLabelConstructorParams, KDF_OUTPUT_512_BYTES,
///     KdfCustomizationPolicy, KdfDomainProfile, KdfIdentifier, KdfOperationMode,
///     KdfOutputFormDescriptor, KdfOutputWidthDescriptor, KdfPlanParams,
///     KdfPlanParamsConstructorParams,
/// };
/// use kdf_port::error::{
///     KdfError, KdfPreEffectDisposition, KdfPreEffectProtocolRefusalKind,
///     KdfPreEffectProtocolRefusalParams, KdfUnconsumedInputs,
/// };
/// use kdf_port::port::{
///     BoundedPublicTranscriptContext, KdfContextInput, KdfInput, KdfInvocationEnvelope,
///     KdfKeyInput, KdfOutput, KdfPayload,
/// };
///
/// const NIST_SAMPLE_4: [u8; 64] = [
///     0x20, 0xC5, 0x70, 0xC3, 0x13, 0x46, 0xF7, 0x03, 0xC9, 0xAC, 0x36, 0xC6, 0x1C, 0x03, 0xCB,
///     0x64, 0xC3, 0x97, 0x0D, 0x0C, 0xFC, 0x78, 0x7E, 0x9B, 0x79, 0x59, 0x9D, 0x27, 0x3A, 0x68,
///     0xD2, 0xF7, 0xF6, 0x9D, 0x4C, 0xC3, 0xDE, 0x9D, 0x10, 0x4A, 0x35, 0x16, 0x89, 0xF2, 0x7C,
///     0xF6, 0xF5, 0x95, 0x1F, 0x01, 0x03, 0xF3, 0x3F, 0x4F, 0x24, 0x87, 0x10, 0x24, 0xD9, 0xC2,
///     0x77, 0x73, 0xA8, 0xDD,
/// ];
///
/// // Arrange
/// let settings = Kmac256Settings::try_new(Kmac256SettingsConstructorParams {
///     document: serde_json::Value::Object(serde_json::Map::new()),
/// })?;
/// let kdf = Kmac256Kdf::try_new(Kmac256KdfConstructorParams {
///     member: KdfIdentifier::Kmac256,
///     settings,
/// })?;
/// let mut members = BTreeMap::new();
/// members.insert(KdfIdentifier::Kmac256, kdf.into_port_handle());
/// let deps = KdfCallDeps { members };
/// let label = CustomDomainLabel::try_new(CustomDomainLabelConstructorParams {
///     label: "My Tagged Application".to_owned(),
/// })?;
/// let plan_params = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
///     operation_mode: KdfOperationMode::DomainSeparatedDerivation,
///     domain_profile: KdfDomainProfile::CustomDerivationLabel,
///     customization_policy: KdfCustomizationPolicy::Custom(label),
///     output_width: KdfOutputWidthDescriptor::Bits512,
///     target_output_form: KdfOutputFormDescriptor::MultiUseSecret {
///         secret_form: SecretFormDescriptor::DerivedKeyMaterial {
///             declared_byte_length: KDF_OUTPUT_512_BYTES,
///         },
///     },
/// })?;
/// let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; 32],
///     stage_identity_digest: [0x22_u8; 64],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let primary_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
///         declared_byte_length: 32,
///     },
///     secret_bytes: (0x40_u8..=0x5F_u8).collect(),
/// })?;
/// let expected_resume_err =
///     KdfError::pre_effect_protocol_refusal(KdfPreEffectProtocolRefusalParams {
///         disposition: KdfPreEffectDisposition::ValueRefusal,
///         member: Some(KdfIdentifier::Kmac256),
///         domain_profile: Some(KdfDomainProfile::CustomDerivationLabel),
///         stage_key: Some(stage_key),
///         refusal_kind: KdfPreEffectProtocolRefusalKind::KeyPayloadMismatch,
///         unconsumed_inputs: KdfUnconsumedInputs::empty(),
///     });
///
/// // Act
/// let output = call_kdf(
///     &deps,
///     KdfCallParams {
///         identifier: KdfIdentifier::Kmac256,
///         plan_params: plan_params.clone(),
///     },
///     KdfPayload {
///         stage_key,
///         envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
///             primary_key: KdfKeyInput::MultiUseSecret(primary_key),
///             secondary_key: None,
///             derivation_context: KdfContextInput::BoundedPublicTranscript(
///                 BoundedPublicTranscriptContext {
///                     transcript_bytes: vec![0x00, 0x01, 0x02, 0x03],
///                 },
///             ),
///         })),
///     },
/// )?;
/// let resume_err = call_kdf(
///     &deps,
///     KdfCallParams {
///         identifier: KdfIdentifier::Kmac256,
///         plan_params,
///     },
///     KdfPayload {
///         stage_key,
///         envelope: KdfInvocationEnvelope::ResumeByKey,
///     },
/// )
/// .expect_err("stateless KMAC256 refuses ResumeByKey");
///
/// // Assert
/// assert_eq!(output.declared_output_byte_length(), KDF_OUTPUT_512_BYTES);
/// let KdfOutput::MultiUseSecret(derived) = output else {
///     unreachable!("expected MultiUseSecret output");
/// };
/// assert_eq!(derived.expose_secret_bytes(), &NIST_SAMPLE_4);
/// assert_eq!(resume_err, expected_resume_err);
/// assert!(resume_err.into_unconsumed_inputs().is_empty());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Kmac256Kdf {
    pub(super) settings: Kmac256Settings,
    pub(super) static_declaration: Kmac256StaticDeclaration,
    pub(super) member_declaration: KdfMemberDeclaration,
}

pub(super) struct MappedReceiptFormRefusal {
    pub(super) expected_slot: KdfInputSlot,
    pub(super) mismatch: KdfReceiptFormMismatch,
}

pub(super) enum DecodedKeyMaterial<'a> {
    Borrowed(&'a [u8]),
    Owned {
        secret: SecretWrapper,
        parameter_set_digest: ParameterSetDigest,
    },
}

impl DecodedKeyMaterial<'_> {
    pub(super) fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Owned { secret, .. } => secret.expose_secret_bytes(),
        }
    }

    pub(super) const fn parameter_set_digest(&self) -> Option<&ParameterSetDigest> {
        match self {
            Self::Borrowed(_) => None,
            Self::Owned {
                parameter_set_digest,
                ..
            } => Some(parameter_set_digest),
        }
    }
}

pub(super) struct PieceGroupProvenance {
    pub(super) deployment_id: DeploymentId,
    pub(super) group_index: GroupIndex,
    pub(super) counter_layout: CounterLayout,
}

pub(super) struct FramedContext<'a> {
    pub(super) message_bytes: FramedContextBytes<'a>,
    pub(super) piece_group_provenance: Option<PieceGroupProvenance>,
    pub(super) parameter_set_digest: Option<ParameterSetDigest>,
}

pub(super) enum FramedContextBytes<'a> {
    Borrowed(&'a [u8]),
    Owned(Vec<u8>),
}

impl FramedContextBytes<'_> {
    pub(super) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Owned(bytes) => bytes.as_slice(),
        }
    }
}

pub(super) struct ExtractedCapsuleFields {
    pub(super) capsule_digest: [u8; 64],
    pub(super) c_a: Vec<u8>,
    pub(super) c_u: Vec<u8>,
    pub(super) point_u_g2: Vec<u8>,
    pub(super) point_v_g1: Vec<u8>,
    pub(super) point_w_g1: Vec<u8>,
}

pub(super) struct EncodeTargetOutputParams<'a> {
    pub(super) port_params: &'a KdfPortParams,
    pub(super) public_context_bytes: &'a [u8],
    pub(super) piece_group_provenance: Option<PieceGroupProvenance>,
    pub(super) context_digest: Option<ParameterSetDigest>,
    pub(super) primary_key_digest: Option<ParameterSetDigest>,
}

pub(super) struct SingleUseKeyCommitFailure {
    pub(super) error: Kmac256Error,
    pub(super) unconsumed_key: Option<KdfUnconsumedKeyInput>,
}

pub(super) struct SingleUseCommitFailure {
    pub(super) error: Kmac256Error,
    pub(super) unconsumed_inputs: KdfUnconsumedInputs,
}

pub(super) type ZeroizedSecretBytes = Zeroizing<Vec<u8>>;
pub(super) type InternalKeyDecodeReturn<'a> = Result<DecodedKeyMaterial<'a>, Kmac256Error>;
pub(super) type InternalOptionalKeyDecodeReturn<'a> =
    Result<Option<DecodedKeyMaterial<'a>>, Kmac256Error>;
pub(super) type InternalEncodedBytesReturn = Result<Vec<u8>, Kmac256Error>;
pub(super) type InternalExtractedCapsuleFieldsReturn = Result<ExtractedCapsuleFields, Kmac256Error>;
pub(super) type InternalFramedContextReturn<'a> = Result<FramedContext<'a>, Kmac256Error>;
pub(super) type InternalDerivedBytesReturn = Result<ZeroizedSecretBytes, Kmac256Error>;
pub(super) type InternalKdfOutputReturn = Result<KdfOutput, Kmac256Error>;
pub(super) type InternalUnitErrorReturn = Result<(), Kmac256Error>;
pub(super) type InternalDigestReturn = Result<ParameterSetDigest, Kmac256Error>;
pub(super) type InternalCommitKeyReturn = Result<(), Box<SingleUseKeyCommitFailure>>;
pub(super) type InternalCommitInputsReturn = Result<(), Box<SingleUseCommitFailure>>;
