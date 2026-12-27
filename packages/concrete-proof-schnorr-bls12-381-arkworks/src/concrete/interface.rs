//! Public masking-entropy constants, collaborator-injection and constructor parameter types, return alias, and [`SchnorrBls12_381ArkworksConcrete`] handle for [`super`].

use chain_forms_port::call::ChainFormsCallDeps;
use entropy_port::call::EntropyCallDeps;
use envelope_port::call::EnvelopeCallDeps;
use hash_to_scalar_capability::keccak256_scalar::Keccak256ScalarHasher;
use hashing_port::call::HashingCallDeps;
use kem_port::call::KemCallDeps;
use pairing_capability::bls12_381_arkworks::Bls12_381ArkworksCapability;
use pairing_capability::pairing_trait::WIDE_SCALAR_REDUCTION_BYTES;
use pairing_protocol_capability::schnorr_prover::{MINT_NONCE_COUNT, TRANSFER_NONCE_COUNT};
use pairing_protocol_capability::schnorr_verifier::SchnorrVerifierCapability;

use crate::declaration::SchnorrBls12_381ArkworksDeclaration;
use crate::error::SchnorrBls12_381ArkworksError;

/// Wide-reduction masking-entropy draw byte width (`64`, reusing [`WIDE_SCALAR_REDUCTION_BYTES`]) drawn per Schnorr blinding nonce through `call_entropy` (`CD-01`, `CD-02`, `CR-09`).
pub const PROVER_MASKING_NONCE_DRAW_BYTES: usize = WIDE_SCALAR_REDUCTION_BYTES;

/// Distinct per-nonce child-key labels for `StageIdempotencyKey::derive_child` across the four `R_M` (`Mint`, `Replacement`) blinding nonces `(alpha, r, rho, sigma)` (`CD-01`, `CR-09`).
pub const MINT_NONCE_LABELS: [&[u8]; MINT_NONCE_COUNT] = [b"alpha", b"r", b"rho", b"sigma"];

/// Distinct per-nonce child-key labels for `StageIdempotencyKey::derive_child` across the five `E_o`-chained `R_T` (`Resale`, `Asset`-scoped `Grant`) blinding nonces `(x_s, y_s, s, rho, sigma)` (`CD-02`, `CR-09`).
pub const TRANSFER_NONCE_LABELS: [&[u8]; TRANSFER_NONCE_COUNT] =
    [b"x_s", b"y_s", b"s", b"rho", b"sigma"];

/// Collaborator-injection bundle wiring all five declared inner family call registries from [`crate::declaration::SchnorrBls12_381ArkworksInnerSelections`] (`Clone`, secret-free `Debug`, `Send + Sync + 'static`, `CR-09`).
#[derive(Clone)]
pub struct SchnorrBls12_381ArkworksConcreteDeps {
    /// Declared `entropy-port` family call collaborators (requiring `EntropyIdentifier::Os`).
    pub entropy_call_deps: EntropyCallDeps,
    /// Declared `hashing-port` family call collaborators (requiring `HashingIdentifier::CtMerkle`).
    pub hashing_call_deps: HashingCallDeps,
    /// Declared `chain-forms-port` family call collaborators (requiring `ChainFormsIdentifier::Evm`).
    pub chain_forms_call_deps: ChainFormsCallDeps,
    /// Declared `kem-port` family call collaborators (requiring `KemIdentifier::Bb1Bls12_381Arkworks`).
    pub kem_call_deps: KemCallDeps,
    /// Declared `envelope-port` family call collaborators (requiring `EnvelopeIdentifier::ElgamalBls12_381Arkworks`).
    pub envelope_call_deps: EnvelopeCallDeps,
}

/// Construction parameters carrying an already-validated [`SchnorrBls12_381ArkworksDeclaration`] (`CR-09`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchnorrBls12_381ArkworksConcreteParams {
    /// Validated static member declaration carrying the admitted zero-setting witness and least-authority `EntropyHandleScope`.
    pub declaration: SchnorrBls12_381ArkworksDeclaration,
}

/// Direct two-arm constructor return type for [`SchnorrBls12_381ArkworksConcrete::try_new`] (`CR-09`).
pub type SchnorrBls12_381ArkworksConcreteReturn =
    Result<SchnorrBls12_381ArkworksConcrete, SchnorrBls12_381ArkworksError>;

/// Pure-Rust `Send`-future [`proof_port::port::IDeliveryProofPort`] concrete implementing `BLS12-381` `arkworks` `E_o`-chained `G2DirectMsm` Schnorr verifiable delivery proofs (`CD-01`, `CD-02`, `CD-03`, `CD-08`, `CR-09`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-03, CR-09, BRANCH-CONCRETE-TRY-NEW-VALID, BRANCH-CONCRETE-PROJECTIONS-AND-SECRET-FREE-DEBUG
/// // Contract: SchnorrBls12_381ArkworksConcrete::try_new constructs a ready IDeliveryProofPort concrete over declared inner collaborators, projects declaration metadata, formats secret-free Debug, and boxes into DeliveryProofPortBox.
/// // Arrange: test-support concrete deps, params carrying a validated declaration, and expected DeliveryProofIdentifier::SchnorrBls12_381Arkworks.
/// // Act: construct SchnorrBls12_381ArkworksConcrete::try_new, inspect getters and Debug formatting, and convert via into_port_box().
/// // Assert: try_new succeeds, projections match SchnorrBls12_381Arkworks and VerifierForm::SchnorrG2Direct, Debug renders concrete and deps names without leaking internals, and into_port_box produces a DeliveryProofPortBox.
/// use concrete_proof_schnorr_bls12_381_arkworks::concrete::{
///     SchnorrBls12_381ArkworksConcrete, SchnorrBls12_381ArkworksConcreteDepsOverrides,
///     SchnorrBls12_381ArkworksConcreteParamsOverrides,
///     build_schnorr_bls12_381_arkworks_concrete_deps,
///     build_schnorr_bls12_381_arkworks_concrete_params,
/// };
/// use concrete_proof_schnorr_bls12_381_arkworks::error::SchnorrBls12_381ArkworksError;
/// use proof_port::declaration::DeliveryProofIdentifier;
/// use proof_port::port::DeliveryProofPortBox;
/// use protocol_products::delivery_statements::VerifierForm;
///
/// // Arrange
/// let deps = build_schnorr_bls12_381_arkworks_concrete_deps(
///     SchnorrBls12_381ArkworksConcreteDepsOverrides::default(),
/// );
/// let params = build_schnorr_bls12_381_arkworks_concrete_params(
///     SchnorrBls12_381ArkworksConcreteParamsOverrides::default(),
/// );
///
/// // Act
/// let deps_debug = format!("{deps:?}");
/// let concrete = SchnorrBls12_381ArkworksConcrete::try_new(deps, params)?;
/// let concrete_debug = format!("{concrete:?}");
/// let identifier = concrete.member_declaration().identifier();
/// let verifier_form = concrete.declaration().verifier_form();
/// let settings_id = concrete.admitted_settings().member_identifier();
/// let inner_entropy = concrete.inner_selections().entropy_identifier();
/// let _boxed: DeliveryProofPortBox = concrete.into_port_box();
///
/// // Assert
/// assert!(deps_debug.contains("SchnorrBls12_381ArkworksConcreteDeps"));
/// assert!(concrete_debug.contains("SchnorrBls12_381ArkworksConcrete"));
/// assert_eq!(identifier, DeliveryProofIdentifier::SchnorrBls12_381Arkworks);
/// assert_eq!(verifier_form, VerifierForm::SchnorrG2Direct);
/// assert_eq!(settings_id, DeliveryProofIdentifier::SchnorrBls12_381Arkworks);
/// assert_eq!(inner_entropy, entropy_port::declaration::EntropyIdentifier::Os);
/// # Ok::<(), SchnorrBls12_381ArkworksError>(())
/// ```
pub struct SchnorrBls12_381ArkworksConcrete {
    pub(super) deps: SchnorrBls12_381ArkworksConcreteDeps,
    pub(super) declaration: SchnorrBls12_381ArkworksDeclaration,
    pub(super) verifier:
        SchnorrVerifierCapability<Bls12_381ArkworksCapability, Keccak256ScalarHasher>,
}
