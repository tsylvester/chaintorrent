//! Domain-separation and dual-form operation-count constants, closed typed identifier enums, [`SchnorrVerifierSuiteDeclaration`], and [`SchnorrExpectedContractState`] for [`super`].

use pairing_capability::pairing_trait::{BN254_G2_EVM_BYTES, SCALAR_CANONICAL_BYTES};
use protocol_products::delivery_statements::BN254_G2_FIRST_MESSAGE_COUNT;
use protocol_products::envelope_and_pop_forms::{EnvelopeProduct, EnvelopePublicKeyProduct};

use crate::schnorr_prover::{SchnorrProverSuiteDeclaration, SchnorrStatementContext};

use super::interface_error::SchnorrVerifierError;

/// Visible printable-ASCII Fiat–Shamir domain-separation label (`0x21..=0x7E`, `45` bytes) isolating `BN254` `G2`-equation batching weights `(eta_1, eta_2)` from [`crate::schnorr_prover::SCHNORR_MINT_DELIVERY_CHALLENGE_DOMAIN_TAG`] and [`crate::schnorr_prover::SCHNORR_TRANSFER_DELIVERY_CHALLENGE_DOMAIN_TAG`].
pub const SCHNORR_BN254_PAIRING_WEIGHT_DOMAIN_TAG: &str =
    "chaintorrent.schnorr-delivery.bn254-weight.v1";

/// Fixed `64`-byte width of the `Alternative D` `T3` shared settlement context digest and `ParameterSetDigest`.
pub const SHARED_T3_CONTEXT_DIGEST_BYTES: usize = 64;

/// Exact source-group MSM count (`2` in `G1` + `3` in `G2` = `5`) evaluated by `G2DirectMsm` on `R_M` (`Mint`, `Replacement`).
pub const G2_DIRECT_MINT_MSM_COUNT: usize = 5;

/// Exact source-group scalar-multiplication term count (`2 + 4 + 2 + 2 + 3 = 13`) evaluated by `G2DirectMsm` on `R_M`.
pub const G2_DIRECT_MINT_SCALAR_MUL_COUNT: usize = 13;

/// Exact source-group MSM count (`3` in `G1` + `3` in `G2` = `6`) evaluated by `G2DirectMsm` on `E_o`-chained `R_T` (`Resale`, `Asset`-scoped `Grant`).
pub const G2_DIRECT_TRANSFER_MSM_COUNT: usize = 6;

/// Exact source-group scalar-multiplication term count (`2 + 2 + 4 + 2 + 2 + 4 = 16`) evaluated by `G2DirectMsm` on `E_o`-chained `R_T`.
pub const G2_DIRECT_TRANSFER_SCALAR_MUL_COUNT: usize = 16;

/// Exact `G1` MSM count (`2`, with `0` `G2` arithmetic operations) evaluated by `Bn254HashWeightedPairing` on `R_M`.
pub const BN254_WEIGHTED_MINT_G1_MSM_COUNT: usize = 2;

/// Exact single-call pairing-product pair count (`8`) evaluated by `Bn254HashWeightedPairing` on `R_M`.
pub const BN254_WEIGHTED_MINT_PAIRING_TERM_COUNT: usize = 8;

/// Exact `G1` MSM count (`3`, with `0` `G2` arithmetic operations) evaluated by `Bn254HashWeightedPairing` on `E_o`-chained `R_T`.
pub const BN254_WEIGHTED_TRANSFER_G1_MSM_COUNT: usize = 3;

/// Exact single-call pairing-product pair count (`10`) evaluated by `Bn254HashWeightedPairing` on `E_o`-chained `R_T`.
pub const BN254_WEIGHTED_TRANSFER_PAIRING_TERM_COUNT: usize = 10;

pub(super) type InternalVerifierReturn<T> = Result<T, SchnorrVerifierError>;
pub(super) type InternalUnitReturn = Result<(), SchnorrVerifierError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, SchnorrVerifierError>;
pub(super) type InternalCapacityReturn = Result<usize, SchnorrVerifierError>;
pub(super) type OptionalStdErrorSource<'a> = Option<&'a (dyn std::error::Error + 'static)>;
#[cfg(test)]
pub(super) type InternalDecodedDlogReturn =
    Result<[u8; SCALAR_CANONICAL_BYTES], pairing_capability::pairing_trait::PairingCapabilityError>;

pub(super) struct DerivedBn254Weights<S> {
    pub(super) eta1: S,
    pub(super) eta1_be_bytes: [u8; SCALAR_CANONICAL_BYTES],
    pub(super) eta2: S,
    pub(super) eta2_be_bytes: [u8; SCALAR_CANONICAL_BYTES],
}

pub(super) type InternalDerivedWeightsReturn<S> =
    Result<DerivedBn254Weights<S>, SchnorrVerifierError>;

pub(super) struct DecodedBn254G2Triplet<G2> {
    pub(super) points: [G2; BN254_G2_FIRST_MESSAGE_COUNT],
    pub(super) evm_bytes: [[u8; BN254_G2_EVM_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT],
}

pub(super) type InternalDecodedBn254G2TripletReturn<G2> =
    Result<DecodedBn254G2Triplet<G2>, SchnorrVerifierError>;

pub(super) struct ExtractedMintEmbeddedProducts<'a> {
    pub(super) recipient_public_key: &'a EnvelopePublicKeyProduct,
    pub(super) new_envelope: &'a EnvelopeProduct,
}

pub(super) type InternalExtractedMintProductsReturn<'a> =
    Result<ExtractedMintEmbeddedProducts<'a>, SchnorrVerifierError>;

pub(super) struct ExtractedTransferEmbeddedProducts<'a> {
    pub(super) author_public_key: &'a EnvelopePublicKeyProduct,
    pub(super) recipient_public_key: &'a EnvelopePublicKeyProduct,
    pub(super) previous_envelope: &'a EnvelopeProduct,
    pub(super) new_envelope: &'a EnvelopeProduct,
}

pub(super) type InternalExtractedTransferProductsReturn<'a> =
    Result<ExtractedTransferEmbeddedProducts<'a>, SchnorrVerifierError>;

/// Closed identifier domain classifying unknown boundary text refusals without holding domain names as text.
///
/// # Examples
///
/// ```
/// // Covers: CR-09, CD-03, BRANCH-IDENTIFIER-SPELLING-AND-TAG, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-CLOSED-SET-ORDER
/// // Contract: SchnorrVerifierIdentifierDomain maps all six closed variants to distinct snake-case spellings and nonzero tags in strictly ascending order, admits known names, and refuses unknown names.
/// // Arrange: SchnorrVerifierIdentifierDomain::ContractStateSlot spelling "contract_state_slot" and unknown text "unknown_domain".
/// // Act: admit "contract_state_slot" via try_from_name, inspect name(), tag(), and ALL ordering, and refuse "unknown_domain".
/// // Assert: "contract_state_slot" admits ContractStateSlot with tag 5_u8, ALL has 6 ascending variants, and "unknown_domain" returns UnknownIdentifierName(Domain).
/// use pairing_protocol_capability::schnorr_verifier::{
///     SchnorrVerifierError, SchnorrVerifierIdentifierDomain,
/// };
///
/// // Arrange
/// let valid_name = "contract_state_slot";
/// let invalid_name = "unknown_domain";
///
/// // Act
/// let admitted = SchnorrVerifierIdentifierDomain::try_from_name(valid_name)?;
/// let refused = SchnorrVerifierIdentifierDomain::try_from_name(invalid_name);
///
/// // Assert
/// assert_eq!(SchnorrVerifierIdentifierDomain::ALL.len(), 6);
/// assert!(SchnorrVerifierIdentifierDomain::ALL.windows(2).all(|w| w[0] < w[1]));
/// assert_eq!(admitted, SchnorrVerifierIdentifierDomain::ContractStateSlot);
/// assert_eq!(admitted.name(), "contract_state_slot");
/// assert_eq!(admitted.tag(), 5_u8);
/// assert_eq!(
///     refused,
///     Err(SchnorrVerifierError::UnknownIdentifierName {
///         domain: SchnorrVerifierIdentifierDomain::Domain,
///         unrecognized_name: String::from("unknown_domain"),
///     })
/// );
/// # Ok::<(), SchnorrVerifierError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchnorrVerifierIdentifierDomain {
    /// Identifier-domain meta-classification (`"domain"`, tag `1_u8`).
    Domain,
    /// Dual-form verification-mode identifier domain (`"verification_form"`, tag `2_u8`).
    VerificationForm,
    /// `BN254` `G2`-equation batching-weight slot domain (`"bn254_weight_slot"`, tag `3_u8`).
    Bn254WeightSlot,
    /// First-message commitment slot domain (`"first_message_slot"`, tag `4_u8`).
    FirstMessageSlot,
    /// Contract-state binding slot domain (`"contract_state_slot"`, tag `5_u8`).
    ContractStateSlot,
    /// `test-support` conformance-check identifier domain (`"conformance_check"`, tag `6_u8`).
    ConformanceCheck,
}

/// Named two-arm outcome of [`SchnorrVerifierIdentifierDomain::try_from_name`] and `TryFrom<&str>`.
pub type SchnorrVerifierIdentifierDomainAdmissionReturn =
    Result<SchnorrVerifierIdentifierDomain, SchnorrVerifierError>;

/// Closed dual-form Schnorr verification mode dispatching deterministically between `G2`-direct MSM (`BLS12-381`) and `G1`-arithmetic plus single-call hash-weighted pairing-product verification (`BN254`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, CD-03, BRANCH-VERIFICATION-FORM-AND-SLOT-PROJECTIONS
/// // Contract: SchnorrVerificationForm bijects PairingVerifierFormIdentifier onto exact dual-form MSM and pairing-term counts, and SchnorrFirstMessageSlot projects G1 vs G2 group membership.
/// // Arrange: BothSourceGroupsMsm and G1ArithmeticOnly pairing forms alongside MintCiphertextC1G1 and TransferChainedD2G2 slots.
/// // Act: resolve SchnorrVerificationForm projections across mint and transfer modes and query SchnorrFirstMessageSlot::group.
/// // Assert: G2DirectMsm projects (5, 6) MSMs and 0 pairings, Bn254HashWeightedPairing projects (2, 3) G1 MSMs and (8, 10) pairing pairs, and slots project G1 and G2.
/// use pairing_capability::pairing_trait::{
///     PairingGroupIdentifier, PairingVerifierFormIdentifier,
/// };
/// use pairing_protocol_capability::schnorr_verifier::{
///     SchnorrFirstMessageSlot, SchnorrVerificationForm,
/// };
///
/// // Arrange
/// let bls_pairing_form = PairingVerifierFormIdentifier::BothSourceGroupsMsm;
/// let bn_pairing_form = PairingVerifierFormIdentifier::G1ArithmeticOnly;
///
/// // Act
/// let g2_direct = SchnorrVerificationForm::from_pairing_verifier_form(bls_pairing_form);
/// let bn_weighted = SchnorrVerificationForm::from_pairing_verifier_form(bn_pairing_form);
/// let g1_group = SchnorrFirstMessageSlot::MintCiphertextC1G1.group();
/// let g2_group = SchnorrFirstMessageSlot::TransferChainedD2G2.group();
///
/// // Assert
/// assert_eq!(g2_direct, SchnorrVerificationForm::G2DirectMsm);
/// assert_eq!(g2_direct.pairing_verifier_form(), bls_pairing_form);
/// assert!(!g2_direct.uses_pairing_product());
/// assert_eq!(g2_direct.expected_msm_count(false), 5);
/// assert_eq!(g2_direct.expected_msm_count(true), 6);
/// assert_eq!(g2_direct.expected_pairing_term_count(false), 0);
/// assert_eq!(bn_weighted, SchnorrVerificationForm::Bn254HashWeightedPairing);
/// assert!(bn_weighted.uses_pairing_product());
/// assert_eq!(bn_weighted.expected_msm_count(false), 2);
/// assert_eq!(bn_weighted.expected_msm_count(true), 3);
/// assert_eq!(bn_weighted.expected_pairing_term_count(false), 8);
/// assert_eq!(bn_weighted.expected_pairing_term_count(true), 10);
/// assert_eq!(g1_group, PairingGroupIdentifier::G1);
/// assert_eq!(g2_group, PairingGroupIdentifier::G2);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchnorrVerificationForm {
    /// Source-group `G1` and `G2` multi-scalar multiplication (`"g2_direct_msm"`, tag `1_u8`, `0` pairings).
    G2DirectMsm,
    /// `BN254` `G1`-arithmetic plus single-call hash-weighted pairing product (`"bn254_hash_weighted_pairing"`, tag `2_u8`, `0` `G2` arithmetic operations).
    Bn254HashWeightedPairing,
}

/// Named two-arm outcome of [`SchnorrVerificationForm::try_from_name`] and `TryFrom<&str>`.
pub type SchnorrVerificationFormAdmissionReturn =
    Result<SchnorrVerificationForm, SchnorrVerifierError>;

/// Closed `BN254` post-response `G2`-equation batching-weight slot isolating `(eta_1, eta_2)` under [`SCHNORR_BN254_PAIRING_WEIGHT_DOMAIN_TAG`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchnorrBn254WeightSlot {
    /// Linear-combination weight `eta_1 in Fr \ {0}` scaling the second `G2` equation (`R_d1_g2`, `"second_g2_equation_eta1"`, tag `1_u8`).
    SecondG2EquationEta1,
    /// Linear-combination weight `eta_2 in Fr \ {0}` scaling the third `G2` equation (`R_d2_g2`, `"third_g2_equation_eta2"`, tag `2_u8`).
    ThirdG2EquationEta2,
}

/// Named two-arm outcome of [`SchnorrBn254WeightSlot::try_from_name`] and `TryFrom<&str>`.
pub type SchnorrBn254WeightSlotAdmissionReturn =
    Result<SchnorrBn254WeightSlot, SchnorrVerifierError>;

/// Closed identifier naming each `R_M` (`5` commitments) and `E_o`-chained `R_T` (`6` commitments) Schnorr first-message commitment slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchnorrFirstMessageSlot {
    /// `R_M` `G1` commitment `R_c1_g1` (`"mint_ciphertext_c1_g1"`, tag `1_u8`).
    MintCiphertextC1G1,
    /// `R_M` `G1` commitment `R_c2_g1` (`"mint_ciphertext_c2_g1"`, tag `2_u8`).
    MintCiphertextC2G1,
    /// `R_M` `G2` commitment `R_hpub_g2` (`"mint_master_hpub_g2"`, tag `3_u8`).
    MintMasterHpubG2,
    /// `R_M` `G2` commitment `R_d1_g2` (`"mint_ciphertext_d1_g2"`, tag `4_u8`).
    MintCiphertextD1G2,
    /// `R_M` `G2` commitment `R_d2_g2` (`"mint_ciphertext_d2_g2"`, tag `5_u8`).
    MintCiphertextD2G2,
    /// `R_T` `G1` commitment `R_pk1_g1` (`"transfer_author_pk1_g1"`, tag `6_u8`).
    TransferAuthorPk1G1,
    /// `R_T` `G1` commitment `R_c1_g1` (`"transfer_ciphertext_c1_g1"`, tag `7_u8`).
    TransferCiphertextC1G1,
    /// `R_T` `G1` commitment `R_c2_g1` (`"transfer_chained_c2_g1"`, tag `8_u8`).
    TransferChainedC2G1,
    /// `R_T` `G2` commitment `R_pk2_g2` (`"transfer_author_pk2_g2"`, tag `9_u8`).
    TransferAuthorPk2G2,
    /// `R_T` `G2` commitment `R_d1_g2` (`"transfer_ciphertext_d1_g2"`, tag `10_u8`).
    TransferCiphertextD1G2,
    /// `R_T` `G2` commitment `R_d2_g2` (`"transfer_chained_d2_g2"`, tag `11_u8`).
    TransferChainedD2G2,
}

/// Named two-arm outcome of [`SchnorrFirstMessageSlot::try_from_name`] and `TryFrom<&str>`.
pub type SchnorrFirstMessageSlotAdmissionReturn =
    Result<SchnorrFirstMessageSlot, SchnorrVerifierError>;

/// Closed identifier naming each contract-state slot verified against [`SchnorrExpectedContractState`] (`CD-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchnorrContractStateSlot {
    /// Decoded `22`-field [`SchnorrStatementContext`] (`"statement_context"`, tag `1_u8`).
    StatementContext,
    /// Registered author [`EnvelopePublicKeyProduct`] on `E_o`-chained `R_T` (`"author_public_key"`, tag `2_u8`).
    AuthorPublicKey,
    /// Registered recipient [`EnvelopePublicKeyProduct`] (`"recipient_public_key"`, tag `3_u8`).
    RecipientPublicKey,
    /// Prior settled [`EnvelopeProduct`] `E_o` on `E_o`-chained `R_T` (`"previous_settled_envelope"`, tag `4_u8`).
    PreviousSettledEnvelope,
    /// Newly delivered [`EnvelopeProduct`] `E_n` (`"new_delivered_envelope"`, tag `5_u8`).
    NewDeliveredEnvelope,
}

/// Named two-arm outcome of [`SchnorrContractStateSlot::try_from_name`] and `TryFrom<&str>`.
pub type SchnorrContractStateSlotAdmissionReturn =
    Result<SchnorrContractStateSlot, SchnorrVerifierError>;

/// Parameter-free validated verifier capability descriptor projecting curve, pairing/Schnorr verification forms, target-group encoding, scalar modulus, scalar-hash algorithm, and underlying [`SchnorrProverSuiteDeclaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SchnorrVerifierSuiteDeclaration {
    pub(super) prover_declaration: SchnorrProverSuiteDeclaration,
}

/// Optional contract-state binding bundle enforcing exact contract-record equality across context, registered author/recipient keys, and settled `E_o`/`E_n` envelopes when populated (`CD-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchnorrExpectedContractState<'a> {
    /// Optional expected [`SchnorrStatementContext`] verified against the decoded statement.
    pub expected_context: Option<SchnorrStatementContext>,
    /// Optional registered author [`EnvelopePublicKeyProduct`] (`None` required on unchained `R_M`).
    pub expected_author_public_key: Option<&'a EnvelopePublicKeyProduct>,
    /// Optional registered recipient [`EnvelopePublicKeyProduct`].
    pub expected_recipient_public_key: Option<&'a EnvelopePublicKeyProduct>,
    /// Optional prior settled [`EnvelopeProduct`] `E_o` (`None` required on unchained `R_M`).
    pub expected_previous_envelope: Option<&'a EnvelopeProduct>,
    /// Optional newly delivered [`EnvelopeProduct`] `E_n`.
    pub expected_new_envelope: Option<&'a EnvelopeProduct>,
}
