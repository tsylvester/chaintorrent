//! Domain-separation and framing constants, closed typed identifier enums, chain-addressing byte enums, validated [`SchnorrStatementContext`], and [`SchnorrProverSuiteDeclaration`] for [`super`].

use hash_to_scalar_capability::scalar_hash_trait::{HashToScalarAlgorithmId, ScalarFieldModulusId};
use pairing_capability::pairing_trait::{
    PairingCurveIdentifier, PairingVerifierFormIdentifier, TargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES,
};
use protocol_products::merkle_commitment::MERKLE_ROOT_BYTE_LENGTH;

use crate::elgamal_envelope::{EVM_PRINCIPAL_BYTE_LENGTH, PROTOCOL_PRINCIPAL_BYTE_LENGTH};

use super::interface_error::SchnorrProverError;

/// Visible printable-ASCII Fiat–Shamir challenge domain-separation label isolating `R_M` (`Mint`, `Replacement`) transcripts (`37` bytes).
pub const SCHNORR_MINT_DELIVERY_CHALLENGE_DOMAIN_TAG: &str =
    "chaintorrent.schnorr-delivery.mint.v1";

/// Visible printable-ASCII Fiat–Shamir challenge domain-separation label isolating `E_o`-chained `R_T` (`Resale`, `Grant`) transcripts (`41` bytes).
pub const SCHNORR_TRANSFER_DELIVERY_CHALLENGE_DOMAIN_TAG: &str =
    "chaintorrent.schnorr-delivery.transfer.v1";

/// Exact `u16` byte length of an EVM `uint256` entitlement identifier (`32_u16`).
pub const EVM_UINT256_ENTITLEMENT_BYTE_LENGTH_U16: u16 = 32_u16;

/// Exact `u16` byte length of a `bytes64` protocol entitlement identifier (`64_u16`).
pub const PROTOCOL_ENTITLEMENT_BYTE_LENGTH_U16: u16 = 64_u16;

/// Distinct nonzero framing tag (`1_u8`) partitioning `32`-byte EVM `uint256` entitlements in the challenge transcript.
pub const EVM_ENTITLEMENT_FRAME_TAG: u8 = 1_u8;

/// Distinct nonzero framing tag (`2_u8`) partitioning `64`-byte protocol entitlements in the challenge transcript.
pub const PROTOCOL_ENTITLEMENT_FRAME_TAG: u8 = 2_u8;

/// Distinct nonzero transcript presence tag (`1_u8`) indicating no `Alternative D` shared `T3` digest (`ChainedSchnorr`).
pub const SHARED_T3_DIGEST_ABSENT_TAG: u8 = 1_u8;

/// Distinct nonzero transcript presence tag (`2_u8`) preceding the `64`-byte `Alternative D` shared `T3` digest (`AlternativeDConjunctive`).
pub const SHARED_T3_DIGEST_PRESENT_TAG: u8 = 2_u8;

/// Required pairwise-distinct blinding nonce count `(k_alpha, k_r, k_rho, k_sigma)` for `R_M` (`4`).
pub const MINT_NONCE_COUNT: usize = 4;

/// Required pairwise-distinct blinding nonce count `(k_x_s, k_y_s, k_s, k_rho, k_sigma)` for `E_o`-chained `R_T` (`5`).
pub const TRANSFER_NONCE_COUNT: usize = 5;

pub(super) type InternalProverReturn<T> = Result<T, SchnorrProverError>;
pub(super) type InternalUnitReturn = Result<(), SchnorrProverError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, SchnorrProverError>;
pub(super) type InternalZeroizingScalarReturn<S> =
    Result<zeroize::Zeroizing<S>, SchnorrProverError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TranscriptLengthStep {
    pub(super) len_u32: u32,
    pub(super) next_total: usize,
}

pub(super) type InternalTranscriptLengthStepReturn =
    Result<TranscriptLengthStep, SchnorrProverError>;

pub(super) struct ExtractedParameterSetPoints<G1, G2> {
    pub(super) parameter_set_digest_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) g1: G1,
    pub(super) u0: G1,
    pub(super) u1: G1,
    pub(super) g2: G2,
    pub(super) hpub: G2,
}

pub(super) type InternalExtractedParamSetReturn<G1, G2> =
    Result<ExtractedParameterSetPoints<G1, G2>, SchnorrProverError>;

pub(super) struct DecodedMintNonces<S: zeroize::Zeroize> {
    pub(super) k_alpha: zeroize::Zeroizing<S>,
    pub(super) k_r: zeroize::Zeroizing<S>,
    pub(super) k_rho: zeroize::Zeroizing<S>,
    pub(super) k_sigma: zeroize::Zeroizing<S>,
}

pub(super) type InternalMintNoncesReturn<S> = Result<DecodedMintNonces<S>, SchnorrProverError>;

pub(super) struct DecodedTransferNonces<S: zeroize::Zeroize> {
    pub(super) k_x_s: zeroize::Zeroizing<S>,
    pub(super) k_y_s: zeroize::Zeroizing<S>,
    pub(super) k_s: zeroize::Zeroizing<S>,
    pub(super) k_rho: zeroize::Zeroizing<S>,
    pub(super) k_sigma: zeroize::Zeroizing<S>,
}

pub(super) type InternalTransferNoncesReturn<S> =
    Result<DecodedTransferNonces<S>, SchnorrProverError>;

/// Closed identifier domain classifying unknown boundary text refusals without holding domain names as text.
///
/// # Examples
///
/// ```
/// // Covers: CR-09, BRANCH-IDENTIFIER-SPELLING-AND-TAG, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// // Contract: SchnorrProverIdentifierDomain maps all nine closed variants to distinct snake-case spellings and nonzero tags, admits known names, and refuses unknown names.
/// // Arrange: SchnorrProverIdentifierDomain::SecretSlot spelling "secret_slot" and unknown text "unknown_domain".
/// // Act: admit "secret_slot" via try_from_name, inspect name() and tag(), and refuse "unknown_domain".
/// // Assert: "secret_slot" admits SecretSlot with tag 5_u8, ALL has 9 variants, and "unknown_domain" returns UnknownIdentifierName(Domain).
/// use pairing_protocol_capability::schnorr_prover::{
///     SchnorrProverError, SchnorrProverIdentifierDomain,
/// };
///
/// // Arrange
/// let valid_name = "secret_slot";
/// let invalid_name = "unknown_domain";
///
/// // Act
/// let admitted = SchnorrProverIdentifierDomain::try_from_name(valid_name)?;
/// let refused = SchnorrProverIdentifierDomain::try_from_name(invalid_name);
///
/// // Assert
/// assert_eq!(SchnorrProverIdentifierDomain::ALL.len(), 9);
/// assert_eq!(admitted, SchnorrProverIdentifierDomain::SecretSlot);
/// assert_eq!(admitted.name(), "secret_slot");
/// assert_eq!(admitted.tag(), 5_u8);
/// assert_eq!(
///     refused,
///     Err(SchnorrProverError::UnknownIdentifierName {
///         domain: SchnorrProverIdentifierDomain::Domain,
///         unrecognized_name: String::from("unknown_domain"),
///     })
/// );
/// # Ok::<(), SchnorrProverError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchnorrProverIdentifierDomain {
    /// Identifier-domain meta-classification (`"domain"`, tag `1_u8`).
    Domain,
    /// Credential identity-scope projection domain (`"identity_scope"`, tag `2_u8`).
    IdentityScope,
    /// Asset Merkle-root commitment scheme domain (`"asset_root_scheme"`, tag `3_u8`).
    AssetRootScheme,
    /// Post-quantum recipient anchor signature scheme domain (`"pq_anchor_scheme"`, tag `4_u8`).
    PqAnchorScheme,
    /// Witness, coin, and blinding-nonce secret-scalar slot domain (`"secret_slot"`, tag `5_u8`).
    SecretSlot,
    /// Statement-context field classification domain (`"context_field"`, tag `6_u8`).
    ContextField,
    /// `R_M` mint/replacement witness-equation slot domain (`"mint_equation"`, tag `7_u8`).
    MintEquation,
    /// `E_o`-chained `R_T` transfer/grant witness-equation slot domain (`"transfer_equation"`, tag `8_u8`).
    TransferEquation,
    /// `test-support` conformance-check identifier domain (`"conformance_check"`, tag `9_u8`).
    ConformanceCheck,
}

/// Named two-arm outcome of [`SchnorrProverIdentifierDomain::try_from_name`] and `TryFrom<&str>`.
pub type SchnorrProverIdentifierDomainAdmissionReturn =
    Result<SchnorrProverIdentifierDomain, SchnorrProverError>;

/// Closed two-variant credential identity-scope projection (`Asset` vs `Entitlement`) bijecting pairing `(VerifierForm, SchnorrIdentityScope)` pairs onto `CredentialForm`.
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-02, CR-09, BRANCH-IDENTITY-SCOPE-PROJECTIONS-AND-CREDENTIAL-FORM-RESOLVE
/// // Contract: SchnorrIdentityScope projects grant eligibility and resolves pairing VerifierForm values onto CredentialForm while refusing pure-lattice Lnp22Ve* and asset-scoped Alternative D.
/// // Arrange: SchnorrIdentityScope::Asset and SchnorrIdentityScope::Entitlement alongside SchnorrG2Direct, AlternativeDConjunctiveRegimeB, and Lnp22VeCat5RegimeB.
/// // Act: evaluate admits_holder_assisted_grant and resolve_credential_form across valid and invalid combinations.
/// // Assert: Asset admits grants and maps SchnorrG2Direct to BonehBoyenBls12_381Asset, Entitlement maps Alternative D to AlternativeDDualEntitlement, and Asset refuses Lnp22VeCat5RegimeB and Alternative D.
/// use pairing_protocol_capability::schnorr_prover::{
///     SchnorrIdentityScope, SchnorrProverError,
/// };
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::delivery_statements::VerifierForm;
///
/// // Arrange
/// let asset = SchnorrIdentityScope::Asset;
/// let entitlement = SchnorrIdentityScope::Entitlement;
///
/// // Act
/// let bls_asset = asset.resolve_credential_form(VerifierForm::SchnorrG2Direct)?;
/// let alt_d_ent = entitlement.resolve_credential_form(VerifierForm::AlternativeDConjunctiveRegimeB)?;
/// let lnp_refused = asset.resolve_credential_form(VerifierForm::Lnp22VeCat5RegimeB);
/// let alt_d_asset = asset.resolve_credential_form(VerifierForm::AlternativeDConjunctiveRegimeB);
///
/// // Assert
/// assert!(asset.admits_holder_assisted_grant());
/// assert!(!entitlement.admits_holder_assisted_grant());
/// assert_eq!(bls_asset, CredentialForm::BonehBoyenBls12_381Asset);
/// assert_eq!(alt_d_ent, CredentialForm::AlternativeDDualEntitlement);
/// assert_eq!(
///     lnp_refused,
///     Err(SchnorrProverError::NonPairingVerifierForm {
///         verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
///     })
/// );
/// assert_eq!(
///     alt_d_asset,
///     Err(SchnorrProverError::AlternativeDRequiresEntitlementScope {
///         verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
///         identity_scope: SchnorrIdentityScope::Asset,
///     })
/// );
/// # Ok::<(), SchnorrProverError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchnorrIdentityScope {
    /// Asset-scoped identity admitting holder-assisted zero-price grant authorship (`"asset_scope"`, tag `1_u8`).
    Asset,
    /// Per-entitlement-scoped identity refusing holder-assisted grant authorship (`"entitlement_scope"`, tag `2_u8`).
    Entitlement,
}

/// Named two-arm outcome of [`SchnorrIdentityScope::try_from_name`] and `TryFrom<&str>`.
pub type SchnorrIdentityScopeAdmissionReturn = Result<SchnorrIdentityScope, SchnorrProverError>;

/// Named two-arm outcome of [`SchnorrIdentityScope::resolve_credential_form`].
pub type SchnorrCredentialFormResolveReturn = Result<CredentialForm, SchnorrProverError>;

/// Closed asset Merkle-root commitment scheme projection (`CtMerkle512_4kV1` vs `Blake3Bao1k`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchnorrAssetRootScheme {
    /// `CT-Merkle-512` `4 KiB`-leaf commitment scheme (`"ct_merkle_512_4k_v1"`, tag `1_u8`, wire code `1_u8`).
    CtMerkle512_4kV1,
    /// `BLAKE3`/`Bao` `1 KiB`-leaf commitment scheme (`"blake3_bao_1k"`, tag `2_u8`, wire code `2_u8`).
    Blake3Bao1k,
}

/// Named two-arm outcome of [`SchnorrAssetRootScheme::try_from_name`] and `TryFrom<&str>`.
pub type SchnorrAssetRootSchemeAdmissionReturn = Result<SchnorrAssetRootScheme, SchnorrProverError>;

/// Closed post-quantum recipient anchor signature scheme projection (`MlDsa87`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchnorrPqAnchorScheme {
    /// Mandatory `FIPS 204` `ML-DSA-87` post-quantum anchor authority (`"ml_dsa_87"`, tag `1_u8`, wire code `0x0001_u16`).
    MlDsa87,
}

/// Named two-arm outcome of [`SchnorrPqAnchorScheme::try_from_name`] and `TryFrom<&str>`.
pub type SchnorrPqAnchorSchemeAdmissionReturn = Result<SchnorrPqAnchorScheme, SchnorrProverError>;

/// Named two-arm outcome of [`SchnorrPqAnchorScheme::try_from_signature_scheme_id`].
pub type SchnorrPqAnchorSchemeFromSignatureReturn =
    Result<SchnorrPqAnchorScheme, SchnorrProverError>;

/// Closed secret-scalar slot identifier classifying mint/transfer witnesses, ElGamal wrap coins, and Schnorr blinding nonces.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchnorrSecretSlot {
    /// Boneh–Boyen master issuance scalar `alpha` (`"mint_master_alpha"`, tag `1_u8`).
    MintMasterAlpha,
    /// Boneh–Boyen per-issuance scalar `r` (`"mint_issuance_r"`, tag `2_u8`).
    MintIssuanceR,
    /// Author `G1` ElGamal decryption scalar `x_s` (`"transfer_author_scalar_x"`, tag `3_u8`).
    TransferAuthorScalarX,
    /// Author `G2` ElGamal decryption scalar `y_s` (`"transfer_author_scalar_y"`, tag `4_u8`).
    TransferAuthorScalarY,
    /// Boneh–Boyen credential rerandomization scalar `s` (`"transfer_rerandomization_s"`, tag `5_u8`).
    TransferRerandomizationS,
    /// `G1` ElGamal encryption coin `rho` (`"wrap_coin_rho"`, tag `6_u8`).
    WrapCoinRho,
    /// `G2` ElGamal encryption coin `sigma` (`"wrap_coin_sigma"`, tag `7_u8`).
    WrapCoinSigma,
    /// Blinding nonce `k_alpha` for `alpha` (`"nonce_alpha"`, tag `8_u8`).
    NonceAlpha,
    /// Blinding nonce `k_r` for `r` (`"nonce_issuance_r"`, tag `9_u8`).
    NonceIssuanceR,
    /// Blinding nonce `k_x_s` for `x_s` (`"nonce_author_x"`, tag `10_u8`).
    NonceAuthorX,
    /// Blinding nonce `k_y_s` for `y_s` (`"nonce_author_y"`, tag `11_u8`).
    NonceAuthorY,
    /// Blinding nonce `k_s` for `s` (`"nonce_rerandomization_s"`, tag `12_u8`).
    NonceRerandomizationS,
    /// Blinding nonce `k_rho` for `rho` (`"nonce_wrap_rho"`, tag `13_u8`).
    NonceWrapRho,
    /// Blinding nonce `k_sigma` for `sigma` (`"nonce_wrap_sigma"`, tag `14_u8`).
    NonceWrapSigma,
}

/// Named two-arm outcome of [`SchnorrSecretSlot::try_from_name`] and `TryFrom<&str>`.
pub type SchnorrSecretSlotAdmissionReturn = Result<SchnorrSecretSlot, SchnorrProverError>;

/// Closed identifier naming each non-zero commitment component of [`SchnorrStatementContext`] and [`super::SchnorrVerificationAnchor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchnorrContextField {
    /// `64`-byte compatibility-suite identifier (`"suite_id"`, tag `1_u8`).
    SuiteId,
    /// `20`-byte EVM or `64`-byte protocol entitlement contract principal (`"entitlement_contract"`, tag `2_u8`).
    EntitlementContract,
    /// `64`-byte asset Merkle-root commitment (`"asset_root"`, tag `3_u8`).
    AssetRoot,
    /// `64`-byte public parameter-set digest (`"parameter_set_digest"`, tag `4_u8`).
    ParameterSetDigest,
    /// `32`-byte EVM `uint256` or `64`-byte protocol source entitlement (`"source_entitlement"`, tag `5_u8`).
    SourceEntitlement,
    /// `32`-byte EVM `uint256` or `64`-byte protocol target entitlement (`"target_entitlement"`, tag `6_u8`).
    TargetEntitlement,
    /// `20`-byte EVM or `64`-byte protocol author principal (`"author_principal"`, tag `7_u8`).
    AuthorPrincipal,
    /// `20`-byte EVM or `64`-byte protocol recipient principal (`"recipient_principal"`, tag `8_u8`).
    RecipientPrincipal,
    /// `64`-byte recipient `ML-DSA-87` post-quantum key commitment (`"recipient_pq_key_commitment"`, tag `9_u8`).
    RecipientPqKeyCommitment,
    /// `64`-byte `Alternative D` shared `T3` settlement context digest (`"shared_t3_context_digest"`, tag `10_u8`).
    SharedT3ContextDigest,
    /// `64`-byte chained prior settled envelope digest (`"previous_envelope_digest"`, tag `11_u8`).
    PreviousEnvelopeDigest,
}

/// Named two-arm outcome of [`SchnorrContextField::try_from_name`] and `TryFrom<&str>`.
pub type SchnorrContextFieldAdmissionReturn = Result<SchnorrContextField, SchnorrProverError>;

/// Closed identifier naming each of the five `R_M` mint/replacement source-group witness equations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchnorrMintEquationSlot {
    /// `hpub == g2^alpha` (`"master_public_key_hpub"`, tag `1_u8`).
    MasterPublicKeyHpub,
    /// `C1_n == g1^rho` (`"ciphertext_c1"`, tag `2_u8`).
    CiphertextC1,
    /// `C2_n == g1^alpha · F_I^r · pk1_b^rho` (`"ciphertext_c2"`, tag `3_u8`).
    CiphertextC2,
    /// `D1_n == g2^sigma` (`"ciphertext_d1"`, tag `4_u8`).
    CiphertextD1,
    /// `D2_n == g2^r · pk2_b^sigma` (`"ciphertext_d2"`, tag `5_u8`).
    CiphertextD2,
}

/// Named two-arm outcome of [`SchnorrMintEquationSlot::try_from_name`] and `TryFrom<&str>`.
pub type SchnorrMintEquationSlotAdmissionReturn =
    Result<SchnorrMintEquationSlot, SchnorrProverError>;

/// Closed identifier naming each of the six `E_o`-chained `R_T` transfer/grant source-group witness equations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchnorrTransferEquationSlot {
    /// `pk1_s == g1^{x_s}` (`"author_public_key_g1"`, tag `1_u8`).
    AuthorPublicKeyG1,
    /// `C1_n == g1^rho` (`"ciphertext_c1"`, tag `2_u8`).
    CiphertextC1,
    /// `C2_n · C2_o^{-1} == (-C1_o)^{x_s} · F_I^s · pk1_b^rho` (`"chained_ciphertext_c2"`, tag `3_u8`).
    ChainedCiphertextC2,
    /// `pk2_s == g2^{y_s}` (`"author_public_key_g2"`, tag `4_u8`).
    AuthorPublicKeyG2,
    /// `D1_n == g2^sigma` (`"ciphertext_d1"`, tag `5_u8`).
    CiphertextD1,
    /// `D2_n · D2_o^{-1} == (-D1_o)^{y_s} · g2^s · pk2_b^sigma` (`"chained_ciphertext_d2"`, tag `6_u8`).
    ChainedCiphertextD2,
}

/// Named two-arm outcome of [`SchnorrTransferEquationSlot::try_from_name`] and `TryFrom<&str>`.
pub type SchnorrTransferEquationSlotAdmissionReturn =
    Result<SchnorrTransferEquationSlot, SchnorrProverError>;

/// Closed principal-width byte enum partitioning `20`-byte EVM and `64`-byte post-quantum protocol principals.
///
/// # Examples
///
/// ```
/// // Covers: CR-09, BRANCH-ADDRESSING-BYTES-PROJECTIONS, BRANCH-CLOSED-SET-ORDER
/// // Contract: SchnorrPrincipalBytes projects nonzero frame_tag, exact byte_length_u16, borrowed byte slice, all-zero detection, and canonical ascending order.
/// // Arrange: nonzero Evm20, all-zero Protocol64, and nonzero Protocol64 principals.
/// // Act: inspect frame_tag, byte_length_u16, as_bytes, is_all_zero, and Ord comparison.
/// // Assert: Evm20 maps to (1_u8, 20_u16), Protocol64 maps to (2_u8, 64_u16), all-zero detection matches, and Evm20 < Protocol64.
/// use pairing_protocol_capability::elgamal_envelope::{
///     EVM_PRINCIPAL_BYTE_LENGTH, PROTOCOL_PRINCIPAL_BYTE_LENGTH,
/// };
/// use pairing_protocol_capability::schnorr_prover::SchnorrPrincipalBytes;
///
/// // Arrange
/// let evm = SchnorrPrincipalBytes::Evm20([0x22_u8; EVM_PRINCIPAL_BYTE_LENGTH]);
/// let zero_pq = SchnorrPrincipalBytes::Protocol64([0_u8; PROTOCOL_PRINCIPAL_BYTE_LENGTH]);
/// let pq = SchnorrPrincipalBytes::Protocol64([0x33_u8; PROTOCOL_PRINCIPAL_BYTE_LENGTH]);
///
/// // Act
/// let evm_info = (evm.frame_tag(), evm.byte_length_u16(), evm.as_bytes().len(), evm.is_all_zero());
/// let pq_info = (pq.frame_tag(), pq.byte_length_u16(), pq.as_bytes().len(), pq.is_all_zero());
///
/// // Assert
/// assert_eq!(evm_info, (1_u8, 20_u16, 20, false));
/// assert_eq!(pq_info, (2_u8, 64_u16, 64, false));
/// assert!(zero_pq.is_all_zero());
/// assert!(evm < pq);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchnorrPrincipalBytes {
    /// `20`-byte EVM principal framed under `EVM_PRINCIPAL_FRAME_TAG` (`1_u8`).
    Evm20([u8; EVM_PRINCIPAL_BYTE_LENGTH]),
    /// `64`-byte protocol principal framed under `PROTOCOL_PRINCIPAL_FRAME_TAG` (`2_u8`).
    Protocol64([u8; PROTOCOL_PRINCIPAL_BYTE_LENGTH]),
}

/// Closed entitlement-width byte enum partitioning `32`-byte EVM `uint256` and `64`-byte protocol entitlements.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchnorrEntitlementBytes {
    /// `32`-byte EVM `uint256` entitlement framed under [`EVM_ENTITLEMENT_FRAME_TAG`] (`1_u8`).
    EvmUint256([u8; EVM_UINT256_ENTITLEMENT_ID_BYTES]),
    /// `64`-byte protocol entitlement framed under [`PROTOCOL_ENTITLEMENT_FRAME_TAG`] (`2_u8`).
    Protocol64([u8; BYTES64_IDENTIFIER_BYTES]),
}

/// Constructor parameters for [`SchnorrStatementContext::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SchnorrStatementContextConstructorParams {
    /// Target pairing [`VerifierForm`].
    pub verifier_form: VerifierForm,
    /// Target [`SchnorrIdentityScope`] (`Asset` vs `Entitlement`).
    pub identity_scope: SchnorrIdentityScope,
    /// Closed settlement [`DeliveryPurpose`] (`Mint`, `Resale`, `Grant`, or `Replacement`).
    pub purpose: DeliveryPurpose,
    /// Non-zero `64`-byte compatibility-suite identifier digest.
    pub suite_id_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero settlement chain identifier (`>= 1`).
    pub chain_id: u64,
    /// Non-zero entitlement contract principal defining the statement's chain-addressing width.
    pub entitlement_contract: SchnorrPrincipalBytes,
    /// Closed asset Merkle-root commitment scheme (`CtMerkle512_4kV1` or `Blake3Bao1k`).
    pub asset_root_scheme: SchnorrAssetRootScheme,
    /// Non-zero `64`-byte asset Merkle-root commitment bytes.
    pub asset_root_bytes: [u8; MERKLE_ROOT_BYTE_LENGTH],
    /// Non-zero `64`-byte public parameter-set digest bytes.
    pub parameter_set_digest_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero source entitlement matching `entitlement_contract`'s addressing width.
    pub source_entitlement: SchnorrEntitlementBytes,
    /// Non-zero target entitlement (`== source_entitlement` except on `Grant`, where `!=`).
    pub target_entitlement: SchnorrEntitlementBytes,
    /// Prior interval counter (`0` on `Mint`, `k` on `Resale`/`Replacement`, any `u64` on `Grant`).
    pub old_interval: u64,
    /// New interval counter (`0` on `Mint`/`Grant`, `k + 1` on `Resale`/`Replacement`).
    pub new_interval: u64,
    /// Non-zero author principal matching `entitlement_contract`'s addressing width.
    pub author_principal: SchnorrPrincipalBytes,
    /// Non-zero recipient principal (`!= author_principal` on `Resale` and `Grant`).
    pub recipient_principal: SchnorrPrincipalBytes,
    /// Closed post-quantum recipient anchor signature scheme (`MlDsa87`).
    pub pq_anchor_scheme: SchnorrPqAnchorScheme,
    /// Non-zero `64`-byte recipient `ML-DSA-87` post-quantum key commitment digest.
    pub recipient_pq_key_commitment_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero settlement expiry timestamp in Unix seconds (`>= 1`).
    pub expiry_unix_seconds: u64,
    /// Mandatory `64`-byte shared `T3` settlement context digest on `AlternativeDConjunctive*` (`None` on `ChainedSchnorr`).
    pub shared_t3_context_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Mandatory `64`-byte stored digest of `E_o` on `Resale`/`Grant` (`None` on `Mint`/`Replacement`).
    pub previous_envelope_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Validated Schnorr Fiat–Shamir delivery-statement transcript context constructed exclusively via [`SchnorrStatementContext::try_new`].
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-02, CR-09, BRANCH-STATEMENT-CONTEXT-VERIFIER-OR-SCOPE-REFUSAL, BRANCH-STATEMENT-CONTEXT-VALID-AND-PROJECTIONS
/// // Contract: SchnorrStatementContext::try_new validates pairing verifier forms, CD-08 grant scope, and per-purpose transitions, exposing value accessors and resolved statement/proof form descriptors.
/// // Arrange: valid BN254 Asset Mint constructor params and invalid Entitlement Grant params.
/// // Act: invoke SchnorrStatementContext::try_new on both parameter sets.
/// // Assert: valid params return Ok projecting ChainedSchnorrBn254AssetMint and SchnorrBn254G2FirstMessageMint, while Entitlement Grant returns HolderAssistedGrantRefusedForScope.
/// use pairing_protocol_capability::elgamal_envelope::EVM_PRINCIPAL_BYTE_LENGTH;
/// use pairing_protocol_capability::schnorr_prover::{
///     SchnorrAssetRootScheme, SchnorrEntitlementBytes, SchnorrIdentityScope,
///     SchnorrPqAnchorScheme, SchnorrPrincipalBytes, SchnorrProverError, SchnorrStatementContext,
///     SchnorrStatementContextConstructorParams,
/// };
/// use protocol_products::delivery_statements::{
///     DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES,
/// };
/// use protocol_products::merkle_commitment::MERKLE_ROOT_BYTE_LENGTH;
///
/// // Arrange
/// let valid_params = SchnorrStatementContextConstructorParams {
///     verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
///     identity_scope: SchnorrIdentityScope::Asset,
///     purpose: DeliveryPurpose::Mint,
///     suite_id_bytes: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
///     chain_id: 8_453,
///     entitlement_contract: SchnorrPrincipalBytes::Evm20([0x21_u8; EVM_PRINCIPAL_BYTE_LENGTH]),
///     asset_root_scheme: SchnorrAssetRootScheme::CtMerkle512_4kV1,
///     asset_root_bytes: [0x31_u8; MERKLE_ROOT_BYTE_LENGTH],
///     parameter_set_digest_bytes: [0x41_u8; BYTES64_IDENTIFIER_BYTES],
///     source_entitlement: SchnorrEntitlementBytes::EvmUint256([0x51_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES]),
///     target_entitlement: SchnorrEntitlementBytes::EvmUint256([0x51_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES]),
///     old_interval: 0,
///     new_interval: 0,
///     author_principal: SchnorrPrincipalBytes::Evm20([0x22_u8; EVM_PRINCIPAL_BYTE_LENGTH]),
///     recipient_principal: SchnorrPrincipalBytes::Evm20([0x23_u8; EVM_PRINCIPAL_BYTE_LENGTH]),
///     pq_anchor_scheme: SchnorrPqAnchorScheme::MlDsa87,
///     recipient_pq_key_commitment_bytes: [0x61_u8; BYTES64_IDENTIFIER_BYTES],
///     expiry_unix_seconds: 1_900_000_000,
///     shared_t3_context_digest: None,
///     previous_envelope_digest: None,
/// };
/// let entitlement_grant_params = SchnorrStatementContextConstructorParams {
///     identity_scope: SchnorrIdentityScope::Entitlement,
///     purpose: DeliveryPurpose::Grant,
///     target_entitlement: SchnorrEntitlementBytes::EvmUint256([0x52_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES]),
///     previous_envelope_digest: Some([0x81_u8; BYTES64_IDENTIFIER_BYTES]),
///     ..valid_params
/// };
///
/// // Act
/// let ctx = SchnorrStatementContext::try_new(valid_params)?;
/// let refused = SchnorrStatementContext::try_new(entitlement_grant_params);
///
/// // Assert
/// assert_eq!(
///     ctx.expected_statement_form(),
///     DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint
/// );
/// assert_eq!(
///     ctx.expected_proof_form(),
///     DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint
/// );
/// assert_eq!(
///     refused,
///     Err(SchnorrProverError::HolderAssistedGrantRefusedForScope {
///         identity_scope: SchnorrIdentityScope::Entitlement,
///     })
/// );
/// # Ok::<(), SchnorrProverError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SchnorrStatementContext {
    pub(super) verifier_form: VerifierForm,
    pub(super) identity_scope: SchnorrIdentityScope,
    pub(super) credential_form: CredentialForm,
    pub(super) purpose: DeliveryPurpose,
    pub(super) expected_statement_form: DeliveryStatementFormDescriptor,
    pub(super) expected_proof_form: DeliveryProofFormDescriptor,
    pub(super) suite_id_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) chain_id: u64,
    pub(super) entitlement_contract: SchnorrPrincipalBytes,
    pub(super) asset_root_scheme: SchnorrAssetRootScheme,
    pub(super) asset_root_bytes: [u8; MERKLE_ROOT_BYTE_LENGTH],
    pub(super) parameter_set_digest_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) source_entitlement: SchnorrEntitlementBytes,
    pub(super) target_entitlement: SchnorrEntitlementBytes,
    pub(super) old_interval: u64,
    pub(super) new_interval: u64,
    pub(super) author_principal: SchnorrPrincipalBytes,
    pub(super) recipient_principal: SchnorrPrincipalBytes,
    pub(super) pq_anchor_scheme: SchnorrPqAnchorScheme,
    pub(super) recipient_pq_key_commitment_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) expiry_unix_seconds: u64,
    pub(super) shared_t3_context_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    pub(super) previous_envelope_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Named two-arm outcome of [`SchnorrStatementContext::try_new`].
pub type SchnorrStatementContextTryNewReturn = Result<SchnorrStatementContext, SchnorrProverError>;

/// Parameter-free validated capability descriptor projecting curve, pairing verifier form, target-group encoding, scalar modulus, and scalar-hash algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SchnorrProverSuiteDeclaration {
    pub(super) curve: PairingCurveIdentifier,
    pub(super) pairing_verifier_form: PairingVerifierFormIdentifier,
    pub(super) target_group_encoding: TargetGroupEncodingIdentifier,
    pub(super) scalar_modulus_id: ScalarFieldModulusId,
    pub(super) scalar_hash_algorithm: HashToScalarAlgorithmId,
}
