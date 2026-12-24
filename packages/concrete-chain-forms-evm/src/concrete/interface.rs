//! Public Stage-1 `Base` EVM domain-separation and `EIP-712` framing constants, constructor parameter struct, and [`EvmChainFormsConcrete`] surface for [`super`] (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).

use canonical_codec::evm_abi::EvmAbiCodec;
use chain_forms_port::declaration::ChainFormsIdentifier;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES,
};
use protocol_products::intent_and_voucher_forms::EIP712_HASH_BYTES;

use crate::declaration::EvmChainFormsDeclaration;
use crate::error::EvmChainFormsErrorDetail;
use crate::settings::EvmChainFormsSettings;

/// `19`-byte domain-separation tag isolating `keccak256`-derived `20`-byte `EvmBytes20` account addresses from statement and intent transcripts (`LC-13`, `X33`).
pub const EVM_PRINCIPAL_DERIVATION_DOMAIN_TAG: &[u8] = b"CT-EVM-PRINCIPAL-V1";

/// `20`-byte domain-separation tag isolating the `32`-byte `attachmentsDigest` folded from present protocol and borrow-inspected single-use intent attachments (`LC-13`, `BS33`, `X33`).
pub const EVM_INTENT_ATTACHMENTS_DOMAIN_TAG: &[u8] = b"CT-EVM-INTENT-ATT-V1";

/// `23`-byte domain-separation tag separating signature-byte-independent `unsigned_txid` from `eip712_signing_digest` so re-signing never mutates replay or deduplication keys (`X33`).
pub const EVM_UNSIGNED_TXID_DOMAIN_TAG: &[u8] = b"CT-EVM-UNSIGNED-TXID-V1";

/// Canonical `EIP-712` domain name bound into Stage-1 `Base` EVM intent domain separators (`LC-13`, `X33`).
pub const EVM_EIP712_DOMAIN_NAME: &str = "ChainTorrentBaseIntent";

/// Canonical `EIP-712` domain version bound into Stage-1 `Base` EVM intent domain separators (`LC-13`, `X33`).
pub const EVM_EIP712_DOMAIN_VERSION: &str = "1";

/// Canonical `EIP-712` domain typehash signature string hashed with private `keccak256` (`LC-13`, `X33`).
pub const EVM_EIP712_DOMAIN_TYPEHASH_SIGNATURE: &str =
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";

/// Canonical `EIP-712` primary intent typehash signature string hashed with private `keccak256` (`LC-13`, `BS33`, `X33`).
pub const EVM_EIP712_INTENT_TYPEHASH_SIGNATURE: &str = "ChainTorrentIntent(bytes32 caip2ChainIdHash,address targetContract,address actingIdentity,uint8 actionKind,uint64 intentNonce,uint64 expiresAtUnixSeconds,bytes32 callPayloadHash,bytes32 attachmentsDigest)";

/// Typed constructor parameters consumed by [`EvmChainFormsConcrete::new`] binding admitted zero-setting [`EvmChainFormsSettings`] (`CR-09`, `LC-13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsConcreteConstructorParams {
    /// Admitted Stage-1 `Base` EVM zero-setting configuration value from [`crate::settings`].
    pub settings: EvmChainFormsSettings,
}

/// Cohesive synchronous Stage-1 `Base` EVM implementation of [`chain_forms_port::port::IChainFormsPort`] (`ChainFormsIdentifier::Evm`, `EvmWords256`, `bytes20` principals, `uint256` entitlements, `CAIP-2` `eip155:<chain_id>` explicit-`IntentNonce` `EIP-712` intents; `CR-09`, `LC-13`, `BS33`, `S32`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, LC-13, BS33, S32, X33, BRANCH-CONCRETE-CONSTRUCT-AND-PROJECT
/// // Contract: EvmChainFormsConcrete::new constructs a Send + Sync + 'static Stage-1 Base EVM concrete member projecting its admitted settings, static declaration, EVM_CHAIN_FORMS_MEMBER_DECLARATION, and ChainFormsIdentifier::Evm.
/// // Arrange: admitted EvmChainFormsSettings inside EvmChainFormsConcreteConstructorParams.
/// // Act: construct EvmChainFormsConcrete::new and query settings(), declaration(), port_declaration(), and member_identifier().
/// // Assert: projections match the admitted settings, static Stage-1 Base EVM declaration, EVM_CHAIN_FORMS_MEMBER_DECLARATION, and ChainFormsIdentifier::Evm.
/// use chain_forms_port::declaration::{ChainFormsIdentifier, ChainWordLayout};
/// use concrete_chain_forms_evm::concrete::{
///     EvmChainFormsConcrete, EvmChainFormsConcreteConstructorParams,
/// };
/// use concrete_chain_forms_evm::declaration::EVM_CHAIN_FORMS_MEMBER_DECLARATION;
/// use concrete_chain_forms_evm::settings::{
///     EvmChainFormsSettings, EvmChainFormsSettingsConstructorParams,
/// };
///
/// // Arrange
/// let settings = EvmChainFormsSettings::new(EvmChainFormsSettingsConstructorParams {});
///
/// // Act
/// let concrete = EvmChainFormsConcrete::new(EvmChainFormsConcreteConstructorParams { settings });
///
/// // Assert
/// assert_eq!(concrete.settings(), settings);
/// assert_eq!(concrete.declaration().word_layout(), ChainWordLayout::EvmWords256);
/// assert_eq!(concrete.port_declaration(), EVM_CHAIN_FORMS_MEMBER_DECLARATION);
/// assert_eq!(concrete.member_identifier(), ChainFormsIdentifier::Evm);
/// ```
///
/// ```
/// // Covers: CR-09, LC-13, BS33, X33, BRANCH-DERIVE-PRINCIPAL-EVM-BYTES20-SUCCESS, BRANCH-DERIVE-PRINCIPAL-RESUME-BY-KEY-REFUSED
/// // Contract: EvmChainFormsConcrete implements IChainFormsPort::derive_principal deterministically over EvmBytes20/EvmWords256 and refuses ResumeByKey fail-closed with PreEffectFailure and KeyPayloadMismatch.
/// // Arrange: EvmChainFormsConcrete behind Arc<dyn IChainFormsPort>, Stage-1 Base EVM DerivePrincipalParams, one Fresh(EvmAccount) payload, and one ResumeByKey payload.
/// // Act: invoke derive_principal for both payloads through &dyn IChainFormsPort.
/// // Assert: Fresh returns EvmBytes20/EvmWords256 with a 20-byte PrincipalId, and ResumeByKey returns PreEffectFailure with Selected(Evm), Bound(stage_key), and KeyPayloadMismatch.
/// use std::sync::Arc;
///
/// use boundary_wrappers::idempotency_primitives::{
///     StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
/// };
/// use chain_forms_port::declaration::{
///     ChainFormsIdentifier, ChainIdentityFormDescriptor, ChainWordLayout,
/// };
/// use chain_forms_port::error::{
///     ChainFormsDisposition, ChainFormsMemberContext, ChainFormsRefusalDetail,
///     ChainFormsStageKeyContext,
/// };
/// use chain_forms_port::port::{
///     DerivePrincipalInput, DerivePrincipalInvocationEnvelope, DerivePrincipalParamsOverrides,
///     DerivePrincipalPayload, EvmPrincipalBindingInputOverrides, IChainFormsPort,
///     build_derive_principal_params, build_evm_principal_binding_input,
/// };
/// use concrete_chain_forms_evm::concrete::{
///     EvmChainFormsConcrete, EvmChainFormsConcreteConstructorParams,
/// };
/// use concrete_chain_forms_evm::settings::{
///     EvmChainFormsSettings, EvmChainFormsSettingsConstructorParams,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
///
/// // Arrange
/// let settings = EvmChainFormsSettings::new(EvmChainFormsSettingsConstructorParams {});
/// let port: Arc<dyn IChainFormsPort> = Arc::new(EvmChainFormsConcrete::new(
///     EvmChainFormsConcreteConstructorParams { settings },
/// ));
/// let stage_key =
///     build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
/// let params = build_derive_principal_params(DerivePrincipalParamsOverrides::default());
/// let fresh_payload = DerivePrincipalPayload {
///     idempotency_key: stage_key,
///     envelope: DerivePrincipalInvocationEnvelope::Fresh(DerivePrincipalInput::EvmAccount(
///         build_evm_principal_binding_input(EvmPrincipalBindingInputOverrides::default()),
///     )),
/// };
/// let resume_payload = DerivePrincipalPayload {
///     idempotency_key: stage_key,
///     envelope: DerivePrincipalInvocationEnvelope::ResumeByKey,
/// };
///
/// // Act
/// let derived = port.derive_principal(params, fresh_payload)?;
/// let resume_err = port.derive_principal(params, resume_payload).unwrap_err();
///
/// // Assert
/// assert_eq!(derived.identity_form, ChainIdentityFormDescriptor::EvmBytes20);
/// assert_eq!(derived.word_layout, ChainWordLayout::EvmWords256);
/// assert_eq!(
///     derived.derived_principal.form_descriptor(),
///     PrincipalIdFormDescriptor::EvmBytes20,
/// );
/// assert_eq!(resume_err.disposition(), ChainFormsDisposition::PreEffectFailure);
/// assert_eq!(
///     resume_err.member(),
///     ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm),
/// );
/// assert_eq!(resume_err.stage_key(), ChainFormsStageKeyContext::Bound(stage_key));
/// assert_eq!(
///     resume_err.refusal_detail(),
///     Some(&ChainFormsRefusalDetail::KeyPayloadMismatch),
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvmChainFormsConcrete {
    pub(super) declaration: EvmChainFormsDeclaration,
    pub(super) codec: EvmAbiCodec,
}

pub(super) type InternalConcreteReturn<T> = Result<T, EvmChainFormsErrorDetail>;
pub(super) type InternalBytes20Return =
    Result<[u8; EVM_PRINCIPAL_ID_BYTES], EvmChainFormsErrorDetail>;
pub(super) type InternalBytes32Return =
    Result<[u8; EVM_UINT256_ENTITLEMENT_ID_BYTES], EvmChainFormsErrorDetail>;
pub(super) type InternalBytes64Return =
    Result<[u8; BYTES64_IDENTIFIER_BYTES], EvmChainFormsErrorDetail>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct EvmUnsignedTranscriptFrameInput<'a> {
    pub(super) chain_id: u64,
    pub(super) target_contract: [u8; EVM_PRINCIPAL_ID_BYTES],
    pub(super) acting_identity: [u8; EVM_PRINCIPAL_ID_BYTES],
    pub(super) action_kind_code: u8,
    pub(super) intent_nonce_counter: u64,
    pub(super) expires_at_unix_seconds: u64,
    pub(super) eip712_domain_separator: [u8; EIP712_HASH_BYTES],
    pub(super) eip712_struct_hash: [u8; EIP712_HASH_BYTES],
    pub(super) eip712_signing_digest: [u8; EIP712_HASH_BYTES],
    pub(super) call_payload: &'a [u8],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct EvmUnsignedTranscriptFrameOutput {
    pub(super) canonical_unsigned_transcript_bytes: Vec<u8>,
    pub(super) unsigned_txid: [u8; EIP712_HASH_BYTES],
}

pub(super) const CONCRETE_TELEMETRY_TARGET: &str = "concrete_chain_forms_evm::concrete";
pub(super) const EVM_MEMBER_ID: ChainFormsIdentifier = ChainFormsIdentifier::Evm;
