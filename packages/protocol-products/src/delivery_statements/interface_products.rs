//! Typed statement and proof views, constructor and receipt parameter structs, return aliases, and owned boundary product wrappers [`DeliveryStatementProduct`] and [`DeliveryProofProduct`].

use boundary_wrappers::secret_wrapper::KeyedDigest;

use crate::credential_forms::{BN254_EIP197_G2_BYTES, CredentialForm, PAIRING_SCALAR_BYTES};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, EntitlementId, IntervalIndex,
    ParameterSetDigest, PrincipalId,
};
use crate::envelope_and_pop_forms::{EnvelopeProduct, EnvelopePublicKeyProduct};
use crate::key_commitment::PqKeyCommitment;
use crate::merkle_commitment::MerkleRoot;

use super::interface::{
    BN254_G2_FIRST_MESSAGE_COUNT, DeliveryProofFormDescriptor, DeliveryPurpose,
    DeliveryStatementFormDescriptor, LNP22_FIAT_SHAMIR_ROUND_COUNT, SCHNORR_MINT_SCALAR_COUNT,
    SCHNORR_TRANSFER_SCALAR_COUNT, VerifierForm,
};
use super::interface_error::DeliveryStatementsError;

/// Two-arm `64`-byte `KMAC256` digest outcome returned by [`DeliveryStatementProduct::keyed_digest`] and [`DeliveryProofProduct::keyed_digest`].
pub type DeliveryKeyedDigestReturn = Result<KeyedDigest, DeliveryStatementsError>;

/// Common `22`-field statement context shared across all [`DeliveryStatementView`] variants (`CD-01`, `CD-02`, `CR-09`, `S32`, `XA-01`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeliveryStatementCommonContext {
    /// Closed verifiable-delivery settlement purpose (`Mint`, `Resale`, `Grant`, or `Replacement`).
    pub purpose: DeliveryPurpose,
    /// Non-zero [`CompatibilitySuiteId`] bound across embedded envelope public keys.
    pub suite_id: CompatibilitySuiteId,
    /// Non-zero settlement chain identifier (`>= 1`).
    pub chain_id: u64,
    /// Non-zero entitlement contract [`PrincipalId`] defining the statement's chain-addressing width.
    pub entitlement_contract: PrincipalId,
    /// Non-zero canonical [`MerkleRoot`] committing the delivered asset.
    pub asset_root: MerkleRoot,
    /// Non-zero [`ParameterSetDigest`] bound across embedded wrapped-credential envelopes.
    pub parameter_set_digest: ParameterSetDigest,
    /// Non-zero source [`EntitlementId`] matching `entitlement_contract`'s addressing width.
    pub source_entitlement: EntitlementId,
    /// Non-zero target [`EntitlementId`] (`== source_entitlement` except on `Grant`, where `!=`).
    pub target_entitlement: EntitlementId,
    /// Prior interval counter [`IntervalIndex`] (`0` on `Mint`, `k` on `Resale`/`Replacement`, any `u64` on `Grant`).
    pub old_interval: IntervalIndex,
    /// New interval counter [`IntervalIndex`] (`0` on `Mint`/`Grant`, `k + 1` on `Resale`/`Replacement`).
    pub new_interval: IntervalIndex,
    /// Non-zero author [`PrincipalId`] matching `entitlement_contract`'s addressing width.
    pub author_principal: PrincipalId,
    /// Non-zero recipient [`PrincipalId`] (`!= author_principal` on `Resale` and `Grant`).
    pub recipient_principal: PrincipalId,
    /// Mandatory compact initial `ML-DSA-87` post-quantum anchor commitment ([`crate::key_commitment::PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`]).
    pub recipient_pq_key_commitment: PqKeyCommitment,
    /// Non-zero settlement expiry timestamp in Unix seconds (`>= 1`).
    pub expiry_unix_seconds: u64,
}

/// Decoded `ChainedSchnorr` mint or replacement statement view (`BLS12-381` or `BN254`, `AssetScope` or `EntitlementScope`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainedSchnorrMintStatementView {
    /// Admitted pairing [`VerifierForm`] (`SchnorrG2Direct` or `SchnorrBn254G2FirstMessage`).
    pub verifier_form: VerifierForm,
    /// Admitted `BonehBoyen` [`CredentialForm`] compatible with `verifier_form`.
    pub credential_form: CredentialForm,
    /// Validated `22`-field common delivery-statement context.
    pub common: DeliveryStatementCommonContext,
    /// Canonical recipient [`EnvelopePublicKeyProduct`] bound to `common.suite_id`.
    pub recipient_envelope_public_key: EnvelopePublicKeyProduct,
    /// Canonical recipient wrapped-credential [`EnvelopeProduct`] bound to `common.parameter_set_digest`.
    pub new_envelope: EnvelopeProduct,
}

/// Decoded `ChainedSchnorr` chained transfer (`Resale`, or `Grant` under `AssetScope`) statement view.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainedSchnorrTransferStatementView {
    /// Admitted pairing [`VerifierForm`] (`SchnorrG2Direct` or `SchnorrBn254G2FirstMessage`).
    pub verifier_form: VerifierForm,
    /// Admitted `BonehBoyen` [`CredentialForm`] compatible with `verifier_form`.
    pub credential_form: CredentialForm,
    /// Validated `22`-field common delivery-statement context.
    pub common: DeliveryStatementCommonContext,
    /// Canonical author [`EnvelopePublicKeyProduct`] bound to `common.suite_id`.
    pub author_envelope_public_key: EnvelopePublicKeyProduct,
    /// Canonical recipient [`EnvelopePublicKeyProduct`] bound to `common.suite_id`.
    pub recipient_envelope_public_key: EnvelopePublicKeyProduct,
    /// Non-zero `64`-byte stored digest of `previous_envelope` (`CD-02`).
    pub previous_envelope_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Canonical chained prior [`EnvelopeProduct`] `E_o` (`!= new_envelope`).
    pub previous_envelope: EnvelopeProduct,
    /// Canonical new [`EnvelopeProduct`] `E_n` (`!= previous_envelope`).
    pub new_envelope: EnvelopeProduct,
}

/// Decoded `UnchainedLnp22` (`C12-MP` Category 5 or Category 3 `IdentityScope::Asset`, `Regime B` or `Regime A`) statement view admitting all four [`DeliveryPurpose`] variants.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct UnchainedLnp22StatementView {
    /// Admitted lattice [`VerifierForm`] (`Lnp22VeCat5RegimeB`, `Lnp22VeCat5RegimeA`, `Lnp22VeCat3RegimeB`, or `Lnp22VeCat3RegimeA`).
    pub verifier_form: VerifierForm,
    /// Validated `22`-field common delivery-statement context.
    pub common: DeliveryStatementCommonContext,
    /// Canonical `ModuleLweCat5Recipient` or `ModuleLweCat3Recipient` [`EnvelopePublicKeyProduct`] bound to `common.suite_id`.
    pub recipient_envelope_public_key: EnvelopePublicKeyProduct,
    /// Canonical `C12MpCat5AssetMlwe` or `C12MpCat3AssetMlwe` [`EnvelopeProduct`] bound to `common.parameter_set_digest`.
    pub new_envelope: EnvelopeProduct,
}

/// Decoded `Alternative D` conjunctive hybrid mint or replacement statement view (`IdentityScope::Entitlement`, `S32@v2`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AlternativeDConjunctiveMintStatementView {
    /// Admitted conjunctive [`VerifierForm`] (`AlternativeDConjunctiveRegimeB` or `AlternativeDConjunctiveRegimeA`).
    pub verifier_form: VerifierForm,
    /// Validated `22`-field common delivery-statement context.
    pub common: DeliveryStatementCommonContext,
    /// Non-zero `64`-byte shared `T3` settlement context digest binding both conjunctive legs (`S32@v2`).
    pub shared_t3_context_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Canonical `AlternativeDDualRecipient` [`EnvelopePublicKeyProduct`] bound to `common.suite_id`.
    pub recipient_envelope_public_key: EnvelopePublicKeyProduct,
    /// Canonical `AlternativeDDualEntitlement` [`EnvelopeProduct`] bound to `common.parameter_set_digest`.
    pub new_envelope: EnvelopeProduct,
}

/// Decoded `Alternative D` conjunctive hybrid resale transfer statement view (`IdentityScope::Entitlement`, refusing `Grant` per `CD-08@v2` and `S32@v2`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AlternativeDConjunctiveTransferStatementView {
    /// Admitted conjunctive [`VerifierForm`] (`AlternativeDConjunctiveRegimeB` or `AlternativeDConjunctiveRegimeA`).
    pub verifier_form: VerifierForm,
    /// Validated `22`-field common delivery-statement context.
    pub common: DeliveryStatementCommonContext,
    /// Non-zero `64`-byte shared `T3` settlement context digest binding both conjunctive legs (`S32@v2`).
    pub shared_t3_context_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Canonical author `AlternativeDDualRecipient` [`EnvelopePublicKeyProduct`] bound to `common.suite_id`.
    pub author_envelope_public_key: EnvelopePublicKeyProduct,
    /// Canonical recipient `AlternativeDDualRecipient` [`EnvelopePublicKeyProduct`] bound to `common.suite_id`.
    pub recipient_envelope_public_key: EnvelopePublicKeyProduct,
    /// Non-zero `64`-byte stored digest of `previous_envelope` (`CD-02@v2`).
    pub previous_envelope_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Canonical chained prior `AlternativeDDualEntitlement` [`EnvelopeProduct`] `E_o` (`!= new_envelope`).
    pub previous_envelope: EnvelopeProduct,
    /// Canonical new `AlternativeDDualEntitlement` [`EnvelopeProduct`] `E_n` (`!= previous_envelope`).
    pub new_envelope: EnvelopeProduct,
}

/// Closed decoded typed view for [`DeliveryStatementProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DeliveryStatementView {
    /// `BLS12-381` `IdentityScope::Asset` mint/replacement statement ([`DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint`]).
    ChainedSchnorrBls12_381AssetMint(ChainedSchnorrMintStatementView),
    /// `BLS12-381` `IdentityScope::Asset` chained transfer statement ([`DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer`]).
    ChainedSchnorrBls12_381AssetTransfer(ChainedSchnorrTransferStatementView),
    /// `BLS12-381` `IdentityScope::Entitlement` mint/replacement statement ([`DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint`]).
    ChainedSchnorrBls12_381EntitlementMint(ChainedSchnorrMintStatementView),
    /// `BLS12-381` `IdentityScope::Entitlement` chained resale statement ([`DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer`]).
    ChainedSchnorrBls12_381EntitlementTransfer(ChainedSchnorrTransferStatementView),
    /// `BN254` `IdentityScope::Asset` mint/replacement statement ([`DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint`]).
    ChainedSchnorrBn254AssetMint(ChainedSchnorrMintStatementView),
    /// `BN254` `IdentityScope::Asset` chained transfer statement ([`DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer`]).
    ChainedSchnorrBn254AssetTransfer(ChainedSchnorrTransferStatementView),
    /// `BN254` `IdentityScope::Entitlement` mint/replacement statement ([`DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementMint`]).
    ChainedSchnorrBn254EntitlementMint(ChainedSchnorrMintStatementView),
    /// `BN254` `IdentityScope::Entitlement` chained resale statement ([`DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementTransfer`]).
    ChainedSchnorrBn254EntitlementTransfer(ChainedSchnorrTransferStatementView),
    /// `C12-MP` Category 5 `IdentityScope::Asset` unchained `LNP22` `Regime B` statement ([`DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset`]).
    UnchainedLnp22Cat5RegimeBAsset(UnchainedLnp22StatementView),
    /// `C12-MP` Category 5 `IdentityScope::Asset` unchained `LNP22` `Regime A` statement ([`DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeAAsset`]).
    UnchainedLnp22Cat5RegimeAAsset(UnchainedLnp22StatementView),
    /// `Alternative D` `IdentityScope::Entitlement` `Regime B` mint/replacement statement ([`DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint`]).
    AlternativeDConjunctiveRegimeBMint(AlternativeDConjunctiveMintStatementView),
    /// `Alternative D` `IdentityScope::Entitlement` `Regime B` chained resale statement ([`DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer`]).
    AlternativeDConjunctiveRegimeBTransfer(AlternativeDConjunctiveTransferStatementView),
    /// `Alternative D` `IdentityScope::Entitlement` `Regime A` mint/replacement statement ([`DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeAMint`]).
    AlternativeDConjunctiveRegimeAMint(AlternativeDConjunctiveMintStatementView),
    /// `Alternative D` `IdentityScope::Entitlement` `Regime A` chained resale statement ([`DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer`]).
    AlternativeDConjunctiveRegimeATransfer(AlternativeDConjunctiveTransferStatementView),
    /// `C12-MP` Category 3 `IdentityScope::Asset` unchained `LNP22` `Regime B` statement ([`DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset`]).
    UnchainedLnp22Cat3RegimeBAsset(UnchainedLnp22StatementView),
    /// `C12-MP` Category 3 `IdentityScope::Asset` unchained `LNP22` `Regime A` statement ([`DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset`]).
    UnchainedLnp22Cat3RegimeAAsset(UnchainedLnp22StatementView),
}

/// Form-encoder input parameters for [`DeliveryStatementProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeliveryStatementConstructorParams {
    /// Expected closed [`DeliveryStatementFormDescriptor`].
    pub form_descriptor: DeliveryStatementFormDescriptor,
    /// Typed delivery-statement view matching `form_descriptor`.
    pub view: DeliveryStatementView,
}

/// Receipt-decoder conformance parameters for [`DeliveryStatementProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeliveryStatementReceiptParams {
    /// Accepted [`DeliveryStatementFormDescriptor`] checked before wire decoding.
    pub accepted_form: DeliveryStatementFormDescriptor,
}

/// Two-arm form-encoder return type for [`DeliveryStatementProduct::try_new`].
pub type DeliveryStatementTryNewReturn = Result<DeliveryStatementProduct, DeliveryStatementsError>;

/// Two-arm receipt-decoder return type for [`DeliveryStatementProduct::decode_receipt`].
pub type DeliveryStatementDecodeReceiptReturn =
    Result<DeliveryStatementView, DeliveryStatementsError>;

/// Owned verifiable-delivery statement boundary product pairing [`DeliveryStatementFormDescriptor`] with a private `1`-byte-versioned canonical `EvmAbiCodec` encoding.
///
/// # Examples
///
/// ```
/// // Covers: CD-01@v2, XA-01@v2, BRANCH-STATEMENT-ENCODE-VALID@v2, BRANCH-STATEMENT-DECODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR@v2
/// // Contract: DeliveryStatementProduct::try_new canonically V1+ABI-encodes a validated BN254 IdentityScope::Asset mint delivery statement, exposes form_descriptor, and round-trips via decode_receipt.
/// // Arrange: matching BN254 CompatibilitySuiteId, ParameterSetDigest, EvmBytes20/EvmUint256 identities, MerkleRoot, InitialMlDsa87Anchor PqKeyCommitment, EnvelopePublicKeyProduct, and EnvelopeProduct.
/// // Act: construct DeliveryStatementProduct via try_new, read form_descriptor, and decode via decode_receipt.
/// // Assert: form_descriptor equals ChainedSchnorrBn254AssetMint and decoded DeliveryStatementView equals the arranged view.
/// use protocol_products::credential_forms::{
///     BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES, CredentialForm,
/// };
/// use protocol_products::delivery_statements::{
///     ChainedSchnorrMintStatementView, DeliveryPurpose, DeliveryStatementCommonContext,
///     DeliveryStatementConstructorParams, DeliveryStatementFormDescriptor,
///     DeliveryStatementProduct, DeliveryStatementReceiptParams, DeliveryStatementView,
///     DeliveryStatementsError, VerifierForm,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
///     CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView, EVM_PRINCIPAL_ID_BYTES,
///     EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId, EntitlementIdConstructorParams,
///     EntitlementIdFormDescriptor, EntitlementIdView, EvmBytes20PrincipalView,
///     EvmUint256EntitlementView, IntervalIndex, IntervalIndexConstructorParams,
///     IntervalIndexFormDescriptor, IntervalIndexView, ParameterSetDigest,
///     ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
///     ParameterSetDigestView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     ElGamalBn254EnvelopeView, ElGamalBn254PublicKeyView, EnvelopeProduct,
///     EnvelopeProductConstructorParams, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
///     EnvelopePublicKeyProduct, EnvelopePublicKeyProductConstructorParams, EnvelopePublicKeyView,
///     EnvelopeView,
/// };
/// use protocol_products::key_commitment::{
///     InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
///     PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
/// };
///
/// // Arrange
/// let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
///     form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///     view: CompatibilitySuiteIdView { bytes: [0x11_u8; BYTES64_IDENTIFIER_BYTES] },
/// }).map_err(DeliveryStatementsError::DeploymentIdentity)?;
/// let param_digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     view: ParameterSetDigestView { bytes: [0x22_u8; BYTES64_IDENTIFIER_BYTES] },
/// }).map_err(DeliveryStatementsError::DeploymentIdentity)?;
/// let contract = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x31_u8; EVM_PRINCIPAL_ID_BYTES] }),
/// }).map_err(DeliveryStatementsError::DeploymentIdentity)?;
/// let author = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x32_u8; EVM_PRINCIPAL_ID_BYTES] }),
/// }).map_err(DeliveryStatementsError::DeploymentIdentity)?;
/// let recipient = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x33_u8; EVM_PRINCIPAL_ID_BYTES] }),
/// }).map_err(DeliveryStatementsError::DeploymentIdentity)?;
/// let entitlement = EntitlementId::try_new(EntitlementIdConstructorParams {
///     form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
///     view: EntitlementIdView::EvmUint256(EvmUint256EntitlementView { bytes: [0x44_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES] }),
/// }).map_err(DeliveryStatementsError::DeploymentIdentity)?;
/// let genesis = IntervalIndex::try_new(IntervalIndexConstructorParams {
///     form_descriptor: IntervalIndexFormDescriptor::GenesisZero,
///     view: IntervalIndexView { interval: 0 },
/// }).map_err(DeliveryStatementsError::DeploymentIdentity)?;
/// let asset_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x55_u8; MERKLE_ROOT_BYTE_LENGTH],
/// }).map_err(DeliveryStatementsError::MerkleCommitment)?;
/// let pq_anchor = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
///     form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0x66_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// }).map_err(DeliveryStatementsError::KeyCommitment)?;
/// let recipient_pk = EnvelopePublicKeyProduct::try_new(EnvelopePublicKeyProductConstructorParams {
///     form_descriptor: EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
///     view: EnvelopePublicKeyView::ElGamalBn254Recipient(ElGamalBn254PublicKeyView {
///         suite_id: suite_id.clone(),
///         pk1_g1: [0x71_u8; BN254_EIP196_G1_BYTES],
///         pk2_g2: [0x72_u8; BN254_EIP197_G2_BYTES],
///     }),
/// }).map_err(DeliveryStatementsError::EnvelopeForms)?;
/// let new_envelope = EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
///     form_descriptor: EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal,
///     view: EnvelopeView::BonehBoyenBn254AssetElGamal(ElGamalBn254EnvelopeView {
///         credential_form: CredentialForm::BonehBoyenBn254Asset,
///         parameter_set_digest: param_digest.clone(),
///         recipient_public_key_digest: [0x81_u8; BYTES64_IDENTIFIER_BYTES],
///         c1_g1: [0x82_u8; BN254_EIP196_G1_BYTES],
///         c2_g1: [0x83_u8; BN254_EIP196_G1_BYTES],
///         d1_g2: [0x84_u8; BN254_EIP197_G2_BYTES],
///         d2_g2: [0x85_u8; BN254_EIP197_G2_BYTES],
///     }),
/// }).map_err(DeliveryStatementsError::EnvelopeForms)?;
/// let expected_view = DeliveryStatementView::ChainedSchnorrBn254AssetMint(ChainedSchnorrMintStatementView {
///     verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
///     credential_form: CredentialForm::BonehBoyenBn254Asset,
///     common: DeliveryStatementCommonContext {
///         purpose: DeliveryPurpose::Mint,
///         suite_id,
///         chain_id: 8453,
///         entitlement_contract: contract,
///         asset_root,
///         parameter_set_digest: param_digest,
///         source_entitlement: entitlement.clone(),
///         target_entitlement: entitlement,
///         old_interval: genesis.clone(),
///         new_interval: genesis,
///         author_principal: author,
///         recipient_principal: recipient,
///         recipient_pq_key_commitment: pq_anchor,
///         expiry_unix_seconds: 1_900_000_000,
///     },
///     recipient_envelope_public_key: recipient_pk,
///     new_envelope,
/// });
///
/// // Act
/// let statement = DeliveryStatementProduct::try_new(DeliveryStatementConstructorParams {
///     form_descriptor: DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint,
///     view: expected_view.clone(),
/// })?;
/// let decoded = statement.decode_receipt(DeliveryStatementReceiptParams {
///     accepted_form: DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint,
/// })?;
///
/// // Assert
/// assert_eq!(statement.form_descriptor(), DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint);
/// assert_eq!(decoded, expected_view);
/// # Ok::<(), DeliveryStatementsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeliveryStatementProduct {
    pub(super) form_descriptor: DeliveryStatementFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded `BLS12-381` `G2`-direct `5`-scalar mint or replacement proof view.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SchnorrG2DirectMintProofView {
    /// Admitted [`DeliveryPurpose`] (`Mint` or `Replacement`).
    pub purpose: DeliveryPurpose,
    /// Non-zero `BLS12-381`-reduced `32`-byte Schnorr challenge and response scalars (`5` scalars).
    pub schnorr_scalars: [[u8; PAIRING_SCALAR_BYTES]; SCHNORR_MINT_SCALAR_COUNT],
}

/// Decoded `BLS12-381` `G2`-direct `6`-scalar transfer (`Resale` or `Grant`) proof view.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SchnorrG2DirectTransferProofView {
    /// Admitted [`DeliveryPurpose`] (`Resale` or `Grant`).
    pub purpose: DeliveryPurpose,
    /// Non-zero `BLS12-381`-reduced `32`-byte Schnorr challenge and response scalars (`6` scalars).
    pub schnorr_scalars: [[u8; PAIRING_SCALAR_BYTES]; SCHNORR_TRANSFER_SCALAR_COUNT],
}

/// Decoded `BN254` `5`-scalar + `3` `EIP-197` `G2` first-message mint or replacement proof view.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SchnorrBn254G2FirstMessageMintProofView {
    /// Admitted [`DeliveryPurpose`] (`Mint` or `Replacement`).
    pub purpose: DeliveryPurpose,
    /// Non-zero `BN254`-reduced `32`-byte Schnorr challenge and response scalars (`5` scalars).
    pub schnorr_scalars: [[u8; PAIRING_SCALAR_BYTES]; SCHNORR_MINT_SCALAR_COUNT],
    /// Three non-zero `128`-byte `EIP-197` `BN254` `G2` first messages with coordinates `< BN254_BASE_FIELD_MODULUS_BE`.
    pub g2_first_messages: [[u8; BN254_EIP197_G2_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT],
}

/// Decoded `BN254` `6`-scalar + `3` `EIP-197` `G2` first-message transfer (`Resale` or `Grant`) proof view.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SchnorrBn254G2FirstMessageTransferProofView {
    /// Admitted [`DeliveryPurpose`] (`Resale` or `Grant`).
    pub purpose: DeliveryPurpose,
    /// Non-zero `BN254`-reduced `32`-byte Schnorr challenge and response scalars (`6` scalars).
    pub schnorr_scalars: [[u8; PAIRING_SCALAR_BYTES]; SCHNORR_TRANSFER_SCALAR_COUNT],
    /// Three non-zero `128`-byte `EIP-197` `BN254` `G2` first messages with coordinates `< BN254_BASE_FIELD_MODULUS_BE`.
    pub g2_first_messages: [[u8; BN254_EIP197_G2_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT],
}

/// Decoded Category 5 or Category 3 `LNP22` `ABDLOP` (`Regime B` or `Regime A`) verifiable-encryption delivery proof view.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Lnp22VeProofView {
    /// Admitted lattice [`VerifierForm`] (`Lnp22VeCat5RegimeB`, `Lnp22VeCat5RegimeA`, `Lnp22VeCat3RegimeB`, or `Lnp22VeCat3RegimeA`).
    pub verifier_form: VerifierForm,
    /// Admitted [`DeliveryPurpose`] (`Mint`, `Resale`, `Grant`, or `Replacement`).
    pub purpose: DeliveryPurpose,
    /// Four non-zero pairwise-distinct `64`-byte `E84` round-chained `cSHAKE256-512` challenge digests.
    pub round_challenge_digests: [[u8; BYTES64_IDENTIFIER_BYTES]; LNP22_FIAT_SHAMIR_ROUND_COUNT],
    /// Non-zero `ABDLOP` commitment and opening payload (`16_384..=524_288` B for `Regime B`; `32_768..=1_048_576` B for `Regime A`).
    pub abdlop_commitment_and_opening_bytes: Vec<u8>,
}

/// Decoded `Alternative D` conjunctive (`BLS12-381` + `LNP22`) mint or replacement proof view (`S32@v2`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AlternativeDConjunctiveMintProofView {
    /// Admitted conjunctive [`VerifierForm`] (`AlternativeDConjunctiveRegimeB` or `AlternativeDConjunctiveRegimeA`).
    pub verifier_form: VerifierForm,
    /// Admitted [`DeliveryPurpose`] (`Mint` or `Replacement`).
    pub purpose: DeliveryPurpose,
    /// Non-zero `64`-byte shared `T3` settlement context digest matching the companion statement (`S32@v2`).
    pub shared_t3_context_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `BLS12-381`-reduced `32`-byte Schnorr challenge and response scalars (`5` scalars).
    pub schnorr_scalars: [[u8; PAIRING_SCALAR_BYTES]; SCHNORR_MINT_SCALAR_COUNT],
    /// Four non-zero pairwise-distinct `64`-byte `E84` round-chained `cSHAKE256-512` challenge digests.
    pub round_challenge_digests: [[u8; BYTES64_IDENTIFIER_BYTES]; LNP22_FIAT_SHAMIR_ROUND_COUNT],
    /// Non-zero `ABDLOP` commitment and opening payload bounded by the selected `Regime B` or `Regime A`.
    pub abdlop_commitment_and_opening_bytes: Vec<u8>,
}

/// Decoded `Alternative D` conjunctive (`BLS12-381` + `LNP22`) resale transfer proof view (`S32@v2`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AlternativeDConjunctiveTransferProofView {
    /// Admitted conjunctive [`VerifierForm`] (`AlternativeDConjunctiveRegimeB` or `AlternativeDConjunctiveRegimeA`).
    pub verifier_form: VerifierForm,
    /// Admitted [`DeliveryPurpose`] (`Resale`).
    pub purpose: DeliveryPurpose,
    /// Non-zero `64`-byte shared `T3` settlement context digest matching the companion statement (`S32@v2`).
    pub shared_t3_context_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `BLS12-381`-reduced `32`-byte Schnorr challenge and response scalars (`6` scalars).
    pub schnorr_scalars: [[u8; PAIRING_SCALAR_BYTES]; SCHNORR_TRANSFER_SCALAR_COUNT],
    /// Four non-zero pairwise-distinct `64`-byte `E84` round-chained `cSHAKE256-512` challenge digests.
    pub round_challenge_digests: [[u8; BYTES64_IDENTIFIER_BYTES]; LNP22_FIAT_SHAMIR_ROUND_COUNT],
    /// Non-zero `ABDLOP` commitment and opening payload bounded by the selected `Regime B` or `Regime A`.
    pub abdlop_commitment_and_opening_bytes: Vec<u8>,
}

/// Closed decoded typed view for [`DeliveryProofProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DeliveryProofView {
    /// `BLS12-381` `G2`-direct mint/replacement proof ([`DeliveryProofFormDescriptor::SchnorrG2DirectMint`]).
    SchnorrG2DirectMint(SchnorrG2DirectMintProofView),
    /// `BLS12-381` `G2`-direct transfer proof ([`DeliveryProofFormDescriptor::SchnorrG2DirectTransfer`]).
    SchnorrG2DirectTransfer(SchnorrG2DirectTransferProofView),
    /// `BN254` `G2`-first-message mint/replacement proof ([`DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint`]).
    SchnorrBn254G2FirstMessageMint(SchnorrBn254G2FirstMessageMintProofView),
    /// `BN254` `G2`-first-message transfer proof ([`DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer`]).
    SchnorrBn254G2FirstMessageTransfer(SchnorrBn254G2FirstMessageTransferProofView),
    /// Category 5 `LNP22` `ABDLOP` `Regime B` proof ([`DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB`]).
    Lnp22VeCat5RegimeB(Lnp22VeProofView),
    /// Category 5 `LNP22` `ABDLOP` `Regime A` proof ([`DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA`]).
    Lnp22VeCat5RegimeA(Lnp22VeProofView),
    /// `Alternative D` conjunctive `Regime B` mint/replacement proof ([`DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint`]).
    AlternativeDConjunctiveRegimeBMint(AlternativeDConjunctiveMintProofView),
    /// `Alternative D` conjunctive `Regime B` resale proof ([`DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer`]).
    AlternativeDConjunctiveRegimeBTransfer(AlternativeDConjunctiveTransferProofView),
    /// `Alternative D` conjunctive `Regime A` mint/replacement proof ([`DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint`]).
    AlternativeDConjunctiveRegimeAMint(AlternativeDConjunctiveMintProofView),
    /// `Alternative D` conjunctive `Regime A` resale proof ([`DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer`]).
    AlternativeDConjunctiveRegimeATransfer(AlternativeDConjunctiveTransferProofView),
    /// Category 3 `LNP22` `ABDLOP` `Regime B` proof ([`DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB`]).
    Lnp22VeCat3RegimeB(Lnp22VeProofView),
    /// Category 3 `LNP22` `ABDLOP` `Regime A` proof ([`DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA`]).
    Lnp22VeCat3RegimeA(Lnp22VeProofView),
}

/// Form-encoder input parameters for [`DeliveryProofProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeliveryProofConstructorParams {
    /// Expected closed [`DeliveryProofFormDescriptor`].
    pub form_descriptor: DeliveryProofFormDescriptor,
    /// Typed delivery-proof view matching `form_descriptor`.
    pub view: DeliveryProofView,
}

/// Receipt-decoder conformance parameters for [`DeliveryProofProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeliveryProofReceiptParams<'a> {
    /// Accepted [`DeliveryProofFormDescriptor`] checked before wire decoding.
    pub accepted_form: DeliveryProofFormDescriptor,
    /// Optional companion [`DeliveryStatementProduct`] against which relational form, purpose, and `shared_t3_context_digest` agreement are enforced.
    pub expected_statement: Option<&'a DeliveryStatementProduct>,
}

/// Two-arm form-encoder return type for [`DeliveryProofProduct::try_new`].
pub type DeliveryProofTryNewReturn = Result<DeliveryProofProduct, DeliveryStatementsError>;

/// Two-arm receipt-decoder return type for [`DeliveryProofProduct::decode_receipt`].
pub type DeliveryProofDecodeReceiptReturn = Result<DeliveryProofView, DeliveryStatementsError>;

/// Owned verifiable-delivery proof boundary product pairing [`DeliveryProofFormDescriptor`] with a private `1`-byte-versioned canonical `EvmAbiCodec` encoding.
///
/// # Examples
///
/// ```
/// // Covers: CR-09@v2, XA-01@v2, BRANCH-PROOF-ENCODE-VALID@v2, BRANCH-PROOF-DECODE-VALID@v2
/// // Contract: DeliveryProofProduct::try_new V1+ABI-encodes reduced non-zero BLS12-381 Schnorr scalars under SchnorrG2DirectMint and round-trips via decode_receipt.
/// // Arrange: five non-zero BLS12-381-reduced 32-byte scalars under DeliveryPurpose::Mint and SchnorrG2DirectMint.
/// // Act: construct DeliveryProofProduct via try_new and decode standalone via decode_receipt.
/// // Assert: form_descriptor equals SchnorrG2DirectMint and decoded DeliveryProofView equals the input view.
/// use protocol_products::credential_forms::PAIRING_SCALAR_BYTES;
/// use protocol_products::delivery_statements::{
///     DeliveryProofConstructorParams, DeliveryProofFormDescriptor, DeliveryProofProduct,
///     DeliveryProofReceiptParams, DeliveryProofView, DeliveryPurpose, DeliveryStatementsError,
///     SCHNORR_MINT_SCALAR_COUNT, SchnorrG2DirectMintProofView,
/// };
///
/// // Arrange
/// let scalars = [[0x07_u8; PAIRING_SCALAR_BYTES]; SCHNORR_MINT_SCALAR_COUNT];
/// let expected_view = DeliveryProofView::SchnorrG2DirectMint(SchnorrG2DirectMintProofView {
///     purpose: DeliveryPurpose::Mint,
///     schnorr_scalars: scalars,
/// });
///
/// // Act
/// let proof = DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
///     form_descriptor: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
///     view: expected_view.clone(),
/// })?;
/// let decoded = proof.decode_receipt(DeliveryProofReceiptParams {
///     accepted_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
///     expected_statement: None,
/// })?;
///
/// // Assert
/// assert_eq!(proof.form_descriptor(), DeliveryProofFormDescriptor::SchnorrG2DirectMint);
/// assert_eq!(decoded, expected_view);
/// # Ok::<(), DeliveryStatementsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeliveryProofProduct {
    pub(super) form_descriptor: DeliveryProofFormDescriptor,
    pub(super) encoding: Vec<u8>,
}
