//! Typed delivery, recipient PoP, and unsigned intent transcript views, constructor and receipt parameter structs, return aliases, and owned boundary product wrappers for [`super`].

use boundary_wrappers::secret_wrapper::KeyedDigest;
use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, EntitlementId, IntervalIndex,
    ParameterSetDigest, PrincipalId,
};
use protocol_products::envelope_and_pop_forms::PopStatementFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, EIP712_HASH_BYTES, IntentActionKind, IntentNonce,
};
use protocol_products::key_commitment::PqKeyCommitment;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRoot};

use super::interface::{
    ChainIntentTranscriptFormDescriptor, ChainPopTranscriptFormDescriptor,
    ChainStatementTranscriptFormDescriptor, EVM_TRANSCRIPT_DIGEST_BYTES,
    PQ_TRANSCRIPT_DIGEST_BYTES,
};
use super::interface_error::ChainFormsDeclarationError;

/// Two-arm `64`-byte `KMAC256` digest outcome returned by [`ChainStatementTranscriptProduct::keyed_digest`] and [`ChainIntentTranscriptProduct::keyed_digest`].
pub type ChainFormsKeyedDigestReturn = Result<KeyedDigest, ChainFormsDeclarationError>;

/// Validated delivery-statement metadata header bound into every delivery transcript view (`CR-09`, `LC04`, `BS33`, `S32`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeliveryTranscriptMetadataView {
    /// Non-zero numeric settlement chain identifier (`>= 1`).
    pub chain_id: u64,
    /// Non-zero `bytes64` [`CompatibilitySuiteId`] bound into the transcript header.
    pub suite_id: CompatibilitySuiteId,
    /// Source [`DeliveryStatementFormDescriptor`] admitted on the target chain.
    pub statement_form: DeliveryStatementFormDescriptor,
    /// Capability-isolated [`VerifierForm`] matching `statement_form.verifier_form()`.
    pub verifier_form: VerifierForm,
    /// Credential-KEM [`CredentialForm`] matching `statement_form.credential_form()`.
    pub credential_form: CredentialForm,
    /// Asset or entitlement [`IdentityScope`] matching `statement_form.identity_scope()`.
    pub identity_scope: IdentityScope,
    /// Settlement [`DeliveryPurpose`] admitted by `statement_form`.
    pub purpose: DeliveryPurpose,
    /// On-chain entitlement contract [`PrincipalId`] (`20` B on `evm`; `64` B on `pq`, `LC04`).
    pub entitlement_contract: PrincipalId,
    /// Option C1 [`CommitmentSchemeId`] matching `asset_root.scheme_id()`.
    pub asset_root_scheme: CommitmentSchemeId,
    /// Non-zero [`MerkleRoot`] asset commitment.
    pub asset_root: MerkleRoot,
    /// Non-zero `bytes64` [`ParameterSetDigest`] commitment.
    pub parameter_set_digest: ParameterSetDigest,
    /// Source [`EntitlementId`] (`32` B `uint256` on `evm`; `64` B `bytes64` on `pq`, `LC04`).
    pub source_entitlement: EntitlementId,
    /// Target [`EntitlementId`] (`32` B `uint256` on `evm`; `64` B `bytes64` on `pq`, `LC04`).
    pub target_entitlement: EntitlementId,
    /// Prior [`IntervalIndex`] before settlement transition.
    pub old_interval: IntervalIndex,
    /// Next [`IntervalIndex`] after settlement transition.
    pub new_interval: IntervalIndex,
    /// Author [`PrincipalId`] (`20` B on `evm`; `64` B on `pq`, `LC04`).
    pub author_principal: PrincipalId,
    /// Recipient [`PrincipalId`] (`20` B on `evm`; `64` B on `pq`, `LC04`).
    pub recipient_principal: PrincipalId,
    /// Mandatory initial `ML-DSA-87` recipient post-quantum anchor ([`PqKeyCommitment`]).
    pub recipient_pq_key_commitment: PqKeyCommitment,
    /// Non-zero settlement expiry Unix timestamp in seconds (`>= 1`).
    pub expiry_unix_seconds: u64,
}

/// Decoded `256`-bit-word `Base` EVM standard delivery transcript view (`EvmChainedSchnorr` and `EvmUnchainedLnp22`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EvmStandardDeliveryTranscriptView {
    /// Validated delivery metadata header (`20` B principals, `32` B `uint256` entitlements).
    pub metadata: DeliveryTranscriptMetadataView,
    /// Non-zero `32`-byte `keccak256` statement transcript digest.
    pub transcript_digest: [u8; EVM_TRANSCRIPT_DIGEST_BYTES],
    /// Non-zero `32`-byte-word-aligned canonical EVM transcript bytes (`64..=524_288` B, `BS33`).
    pub canonical_transcript_bytes: Vec<u8>,
}

/// Decoded `256`-bit-word `Base` EVM `Alternative D` conjunctive delivery transcript view (`EvmAlternativeDConjunctive`, `S32`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EvmConjunctiveDeliveryTranscriptView {
    /// Validated delivery metadata header (`20` B principals, `32` B `uint256` entitlements).
    pub metadata: DeliveryTranscriptMetadataView,
    /// Non-zero `64`-byte `Alternative D` `shared_t3_context_digest` (`S32`).
    pub shared_t3_context_digest: [u8; PQ_TRANSCRIPT_DIGEST_BYTES],
    /// Non-zero `32`-byte `keccak256` statement transcript digest.
    pub transcript_digest: [u8; EVM_TRANSCRIPT_DIGEST_BYTES],
    /// Non-zero `32`-byte-word-aligned canonical EVM transcript bytes (`64..=524_288` B, `BS33`).
    pub canonical_transcript_bytes: Vec<u8>,
}

/// Decoded `512`-bit-word `Chain_PQ` `QRVM` unchained `LNP22` delivery transcript view (`PqUnchainedLnp22`, `LC04`, `BS33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PqUnchainedDeliveryTranscriptView {
    /// Validated delivery metadata header (`64` B principals, `64` B entitlements, `LC04`).
    pub metadata: DeliveryTranscriptMetadataView,
    /// Non-zero `64`-byte `cSHAKE256-512` statement transcript digest.
    pub transcript_digest: [u8; PQ_TRANSCRIPT_DIGEST_BYTES],
    /// Non-zero `64`-byte-word-aligned canonical `QRVM` transcript bytes (`64..=524_288` B, `BS33`).
    pub canonical_transcript_bytes: Vec<u8>,
}

/// Decoded `512`-bit-word `Chain_PQ` `QRVM` `Alternative D` conjunctive delivery transcript view (`PqAlternativeDConjunctive`, `LC04`, `BS33`, `S32`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PqConjunctiveDeliveryTranscriptView {
    /// Validated delivery metadata header (`64` B principals, `64` B entitlements, `LC04`).
    pub metadata: DeliveryTranscriptMetadataView,
    /// Non-zero `64`-byte `Alternative D` `shared_t3_context_digest` (`S32`).
    pub shared_t3_context_digest: [u8; PQ_TRANSCRIPT_DIGEST_BYTES],
    /// Non-zero `64`-byte `cSHAKE256-512` statement transcript digest.
    pub transcript_digest: [u8; PQ_TRANSCRIPT_DIGEST_BYTES],
    /// Non-zero `64`-byte-word-aligned canonical `QRVM` transcript bytes (`64..=524_288` B, `BS33`).
    pub canonical_transcript_bytes: Vec<u8>,
}

/// Decoded `256`-bit-word `Base` EVM recipient key-registration PoP transcript view.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EvmRecipientPopTranscriptView {
    /// Specific EVM [`ChainPopTranscriptFormDescriptor`] (`EvmClassicalSchnorr`, `EvmMlweT1ShortKey`, or `EvmAlternativeDDual`).
    pub pop_form: ChainPopTranscriptFormDescriptor,
    /// Admitted recipient [`PopStatementFormDescriptor`] (`Q17g` pairwise PoPs refused).
    pub source_pop_form: PopStatementFormDescriptor,
    /// Non-zero numeric chain identifier (`>= 1`).
    pub chain_id: u64,
    /// Non-zero `bytes64` [`CompatibilitySuiteId`].
    pub suite_id: CompatibilitySuiteId,
    /// `20`-byte EVM key-registry contract [`PrincipalId`].
    pub registry_contract: PrincipalId,
    /// `20`-byte EVM recipient [`PrincipalId`].
    pub recipient_principal: PrincipalId,
    /// Mandatory initial `ML-DSA-87` recipient post-quantum anchor ([`PqKeyCommitment`]).
    pub recipient_pq_key_commitment: PqKeyCommitment,
    /// Non-zero `64`-byte digest of the registered recipient envelope public key.
    pub public_key_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `32`-byte `keccak256` PoP registration transcript digest.
    pub transcript_digest: [u8; EVM_TRANSCRIPT_DIGEST_BYTES],
    /// Non-zero `32`-byte-word-aligned canonical EVM transcript bytes (`64..=524_288` B, `BS33`).
    pub canonical_transcript_bytes: Vec<u8>,
}

/// Decoded `512`-bit-word `Chain_PQ` `QRVM` recipient key-registration PoP transcript view (`LC04`, `BS33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PqRecipientPopTranscriptView {
    /// Specific post-quantum [`ChainPopTranscriptFormDescriptor`] (`PqMlweT1ShortKey` or `PqAlternativeDDual`).
    pub pop_form: ChainPopTranscriptFormDescriptor,
    /// Admitted post-quantum recipient [`PopStatementFormDescriptor`] (`Q17g` pairwise and classical `Schnorr*` PoPs refused).
    pub source_pop_form: PopStatementFormDescriptor,
    /// Non-zero numeric chain identifier (`>= 1`).
    pub chain_id: u64,
    /// Non-zero `bytes64` [`CompatibilitySuiteId`].
    pub suite_id: CompatibilitySuiteId,
    /// `64`-byte `Chain_PQ` key-registry contract [`PrincipalId`] (`LC04`).
    pub registry_contract: PrincipalId,
    /// `64`-byte `Chain_PQ` recipient [`PrincipalId`] (`LC04`).
    pub recipient_principal: PrincipalId,
    /// Mandatory initial `ML-DSA-87` recipient post-quantum anchor ([`PqKeyCommitment`]).
    pub recipient_pq_key_commitment: PqKeyCommitment,
    /// Non-zero `64`-byte digest of the registered recipient envelope public key.
    pub public_key_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte `cSHAKE256-512` PoP registration transcript digest.
    pub transcript_digest: [u8; PQ_TRANSCRIPT_DIGEST_BYTES],
    /// Non-zero `64`-byte-word-aligned canonical `QRVM` transcript bytes (`64..=524_288` B, `BS33`).
    pub canonical_transcript_bytes: Vec<u8>,
}

/// Closed decoded typed view for [`ChainStatementTranscriptProduct`] exposing strictly form-declared properties with zero `Option` digest placeholders.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ChainStatementTranscriptView {
    /// `Base` EVM chained Schnorr delivery transcript ([`super::ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr`]).
    EvmChainedSchnorr(EvmStandardDeliveryTranscriptView),
    /// `Base` EVM unchained `LNP22` delivery transcript ([`super::ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22`]).
    EvmUnchainedLnp22(EvmStandardDeliveryTranscriptView),
    /// `Base` EVM `Alternative D` conjunctive delivery transcript ([`super::ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive`], `S32`).
    EvmAlternativeDConjunctive(EvmConjunctiveDeliveryTranscriptView),
    /// `Chain_PQ` unchained `LNP22` delivery transcript ([`super::ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22`]).
    PqUnchainedLnp22(PqUnchainedDeliveryTranscriptView),
    /// `Chain_PQ` `Alternative D` conjunctive delivery transcript ([`super::ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive`], `S32`).
    PqAlternativeDConjunctive(PqConjunctiveDeliveryTranscriptView),
    /// `Base` EVM recipient key-registration PoP transcript (`EvmClassicalSchnorr`, `EvmMlweT1ShortKey`, or `EvmAlternativeDDual`).
    EvmRecipientPop(EvmRecipientPopTranscriptView),
    /// `Chain_PQ` recipient key-registration PoP transcript (`PqMlweT1ShortKey` or `PqAlternativeDDual`).
    PqRecipientPop(PqRecipientPopTranscriptView),
}

/// Form-encoder input parameters for [`ChainStatementTranscriptProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainStatementTranscriptConstructorParams {
    /// Target closed [`ChainStatementTranscriptFormDescriptor`].
    pub form_descriptor: ChainStatementTranscriptFormDescriptor,
    /// Typed statement-transcript view matching `form_descriptor`.
    pub view: ChainStatementTranscriptView,
}

/// Receipt-decoder conformance parameters for [`ChainStatementTranscriptProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChainStatementTranscriptReceiptParams {
    /// Expected [`ChainStatementTranscriptFormDescriptor`] checked before wire decoding.
    pub accepted_form: ChainStatementTranscriptFormDescriptor,
}

/// Two-arm form-encoder return type for [`ChainStatementTranscriptProduct::try_new`].
pub type ChainStatementTranscriptTryNewReturn =
    Result<ChainStatementTranscriptProduct, ChainFormsDeclarationError>;

/// Two-arm receipt-decoder return type for [`ChainStatementTranscriptProduct::decode_receipt`].
pub type ChainStatementTranscriptDecodeReceiptReturn =
    Result<ChainStatementTranscriptView, ChainFormsDeclarationError>;

/// Owned chain-canonical delivery or recipient PoP statement transcript boundary product pairing [`ChainStatementTranscriptFormDescriptor`] with a private `V1`-prefixed canonical encoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainStatementTranscriptProduct {
    pub(super) form_descriptor: ChainStatementTranscriptFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded `Base` EVM `eip155:<chain_id>` `EIP-712` signature-free unsigned intent transcript view (`LC-13`, `BS32`, `BS33`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EvmIntentTranscriptView {
    /// Validated `CAIP-2` `eip155:<chain_id>` chain identifier (`BS32`).
    pub caip2_chain_id: Caip2ChainId,
    /// `20`-byte EVM target contract [`PrincipalId`].
    pub target_contract: PrincipalId,
    /// `20`-byte EVM acting account [`PrincipalId`].
    pub acting_identity: PrincipalId,
    /// Closed signed-intent action classification (`LC-13`).
    pub action_kind: IntentActionKind,
    /// Explicit monotonic `IntentCounter` [`IntentNonce`] (`X33`).
    pub intent_nonce: IntentNonce,
    /// Non-zero intent expiration Unix timestamp in seconds (`>= 1`).
    pub expires_at_unix_seconds: u64,
    /// Non-empty call payload (`1..=1_572_864` B).
    pub call_payload: Vec<u8>,
    /// Non-zero `32`-byte `EIP-712` domain separator digest.
    pub eip712_domain_separator: [u8; EIP712_HASH_BYTES],
    /// Non-zero `32`-byte `EIP-712` typed-data struct hash.
    pub eip712_struct_hash: [u8; EIP712_HASH_BYTES],
    /// Non-zero `32`-byte `EIP-712` `\x19\x01`-prefixed signing digest.
    pub eip712_signing_digest: [u8; EVM_TRANSCRIPT_DIGEST_BYTES],
    /// Non-zero `32`-byte signature-byte-independent `unsigned_txid` (`X33`).
    pub unsigned_txid: [u8; EVM_TRANSCRIPT_DIGEST_BYTES],
    /// Non-zero `32`-byte-word-aligned canonical unsigned EVM intent transcript bytes (`64..=1_573_504` B, `BS33`).
    pub canonical_unsigned_transcript_bytes: Vec<u8>,
}

/// Decoded `Chain_PQ` `chainpq:<chain_id>` `512`-bit `ML-DSA-87` signature-free unsigned intent transcript view (`LC04`, `BS32`, `BS33`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PqIntentTranscriptView {
    /// Validated `CAIP-2` `chainpq:<chain_id>` chain identifier (`BS32`).
    pub caip2_chain_id: Caip2ChainId,
    /// `64`-byte `Chain_PQ` target contract [`PrincipalId`] (`LC04`).
    pub target_contract: PrincipalId,
    /// `64`-byte `Chain_PQ` acting account [`PrincipalId`] (`LC04`).
    pub acting_identity: PrincipalId,
    /// Closed signed-intent action classification (`LC-13`).
    pub action_kind: IntentActionKind,
    /// Explicit monotonic `IntentCounter` [`IntentNonce`] (`X33`).
    pub intent_nonce: IntentNonce,
    /// Non-zero intent expiration Unix timestamp in seconds (`>= 1`).
    pub expires_at_unix_seconds: u64,
    /// Non-empty call payload (`1..=1_572_864` B).
    pub call_payload: Vec<u8>,
    /// Non-zero `64`-byte `cSHAKE256-512` `ct_signIntent` signing digest (`BS32`).
    pub unsigned_intent_digest: [u8; PQ_TRANSCRIPT_DIGEST_BYTES],
    /// Non-zero `64`-byte signature-byte-independent `unsigned_txid` (`X33`).
    pub unsigned_txid: [u8; PQ_TRANSCRIPT_DIGEST_BYTES],
    /// Non-zero `64`-byte-word-aligned canonical unsigned `QRVM` intent transcript bytes (`64..=1_573_504` B, `BS33`).
    pub canonical_unsigned_transcript_bytes: Vec<u8>,
}

/// Closed decoded typed view for [`ChainIntentTranscriptProduct`] holding zero signature, signer-scheme, or signer-commitment bytes (`X33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ChainIntentTranscriptView {
    /// `Base` EVM `eip155:<chain_id>` `EIP-712` unsigned intent transcript ([`ChainIntentTranscriptFormDescriptor::EvmEip712`]).
    EvmEip712(EvmIntentTranscriptView),
    /// `Chain_PQ` `chainpq:<chain_id>` `512`-bit `ML-DSA-87` unsigned intent transcript ([`ChainIntentTranscriptFormDescriptor::PqMlDsa87`]).
    PqMlDsa87(PqIntentTranscriptView),
}

/// Form-encoder input parameters for [`ChainIntentTranscriptProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainIntentTranscriptConstructorParams {
    /// Target closed [`ChainIntentTranscriptFormDescriptor`].
    pub form_descriptor: ChainIntentTranscriptFormDescriptor,
    /// Signature-free unsigned intent transcript view matching `form_descriptor`.
    pub view: ChainIntentTranscriptView,
}

/// Receipt-decoder conformance parameters for [`ChainIntentTranscriptProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChainIntentTranscriptReceiptParams {
    /// Expected [`ChainIntentTranscriptFormDescriptor`] checked before wire decoding.
    pub accepted_form: ChainIntentTranscriptFormDescriptor,
}

/// Two-arm form-encoder return type for [`ChainIntentTranscriptProduct::try_new`].
pub type ChainIntentTranscriptTryNewReturn =
    Result<ChainIntentTranscriptProduct, ChainFormsDeclarationError>;

/// Two-arm receipt-decoder return type for [`ChainIntentTranscriptProduct::decode_receipt`].
pub type ChainIntentTranscriptDecodeReceiptReturn =
    Result<ChainIntentTranscriptView, ChainFormsDeclarationError>;

/// Owned signature-free explicit-nonce chain intent transcript boundary product pairing [`ChainIntentTranscriptFormDescriptor`] with a private `V1`-prefixed canonical encoding (`X33`).
///
/// # Examples
///
/// ```
/// // Covers: LC-13, LC04, BS32, BS33, X33, BRANCH-INTENT-TRANSCRIPT-ENCODE-VALID, BRANCH-INTENT-TRANSCRIPT-DECODE-VALID, BRANCH-INTENT-TRANSCRIPT-INSPECT-AND-SINGLE-USE-PROJECTION
/// // Contract: ChainIntentTranscriptProduct::try_new encodes a signature-free 64-byte-word-aligned Chain_PQ unsigned intent transcript, projects its target SignedIntent SingleUseFormDescriptor, and round-trips via decode_receipt.
/// // Arrange: valid PqIntentTranscriptView over chainpq:512001, 64-byte PrincipalId slots, IntentCounter nonce 0, and 64-byte QRVM-aligned wire bytes.
/// // Act: encode ChainIntentTranscriptProduct, project target_signed_intent_single_use_form(4800), and decode via decode_receipt.
/// // Assert: decoded view equals the input view and single-use projection yields PublicUnscoped SignedIntent of length 4800.
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor,
/// };
/// use chain_forms_port::declaration::{
///     ChainFormsDeclarationError, ChainIntentTranscriptConstructorParams,
///     ChainIntentTranscriptFormDescriptor, ChainIntentTranscriptProduct,
///     ChainIntentTranscriptReceiptParams, ChainIntentTranscriptView, PQ_QRVM_WORD_BYTES,
///     PQ_TRANSCRIPT_DIGEST_BYTES, PqIntentTranscriptView,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalView,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, IntentActionKind,
///     IntentNonce, IntentNonceConstructorParams,
/// };
/// use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
///
/// // Arrange
/// let caip2_chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///     namespace: Caip2ChainNamespace::ChainPq,
///     chain_id: 512_001,
/// })
/// .map_err(ChainFormsDeclarationError::IntentAndVoucherForms)?;
/// let target_contract = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
///     view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///         bytes: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })
/// .map_err(ChainFormsDeclarationError::DeploymentIdentity)?;
/// let acting_identity = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
///     view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///         bytes: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })
/// .map_err(ChainFormsDeclarationError::DeploymentIdentity)?;
/// let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
///     replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     counter: 0,
/// })
/// .map_err(ChainFormsDeclarationError::IntentAndVoucherForms)?;
/// let expected_view = ChainIntentTranscriptView::PqMlDsa87(PqIntentTranscriptView {
///     caip2_chain_id,
///     target_contract,
///     acting_identity,
///     action_kind: IntentActionKind::Lock,
///     intent_nonce,
///     expires_at_unix_seconds: 1_900_000_000,
///     call_payload: vec![0xA1, 0xA2, 0xA3, 0xA4],
///     unsigned_intent_digest: [0x33_u8; PQ_TRANSCRIPT_DIGEST_BYTES],
///     unsigned_txid: [0x44_u8; PQ_TRANSCRIPT_DIGEST_BYTES],
///     canonical_unsigned_transcript_bytes: vec![0x55_u8; PQ_QRVM_WORD_BYTES],
/// });
///
/// // Act
/// let product = ChainIntentTranscriptProduct::try_new(ChainIntentTranscriptConstructorParams {
///     form_descriptor: ChainIntentTranscriptFormDescriptor::PqMlDsa87,
///     view: expected_view.clone(),
/// })?;
/// let single_use_form = product.target_signed_intent_single_use_form(4_800);
/// let decoded = product.decode_receipt(ChainIntentTranscriptReceiptParams {
///     accepted_form: ChainIntentTranscriptFormDescriptor::PqMlDsa87,
/// })?;
///
/// // Assert
/// assert_eq!(product.form_descriptor(), ChainIntentTranscriptFormDescriptor::PqMlDsa87);
/// assert_eq!(
///     single_use_form,
///     SingleUseFormDescriptor::PublicUnscoped {
///         material_kind: PublicSingleUseMaterialKind::SignedIntent,
///         declared_byte_length: 4_800,
///     }
/// );
/// assert_eq!(decoded, expected_view);
/// # Ok::<(), ChainFormsDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainIntentTranscriptProduct {
    pub(super) form_descriptor: ChainIntentTranscriptFormDescriptor,
    pub(super) encoding: Vec<u8>,
}
