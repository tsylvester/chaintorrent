//! Public injected inner collaborator bundle, constructor parameter record, constructor return alias, and [`Bb1Bls12_381ArkworksConcrete`] struct for [`super`].

use entropy_port::call::EntropyCallDeps;
use hash_to_scalar_capability::keccak256_scalar::Keccak256ScalarHasher;
use hashing_port::call::HashingCallDeps;
use kdf_port::call::KdfCallDeps;
use pairing_capability::bls12_381_arkworks::Bls12_381ArkworksCapability;
use pairing_protocol_capability::bb1_kem::Bb1KemCapability;

use crate::declaration::Bb1Bls12_381ArkworksDeclaration;
use crate::error::Bb1Bls12_381ArkworksError;
use crate::settings::Bb1Bls12_381ArkworksSettings;

/// Injected inner family-call collaborator bundle holding only the `entropy-port`, `hashing-port`, and `kdf-port` collaborator maps invoked by [`Bb1Bls12_381ArkworksConcrete`] (`CR-08`).
///
/// Omits production `Default` so composition roots wire explicit least-authority collaborator maps with zero concrete-to-concrete production coupling.
#[derive(Clone)]
pub struct Bb1Bls12_381ArkworksConcreteDeps {
    /// Inner `entropy-port` collaborator map carrying `EntropyIdentifier::Os` scoped to `[32, 64]` bytes.
    pub entropy_call_deps: EntropyCallDeps,
    /// Inner `hashing-port` collaborator map carrying `HashingIdentifier::CtMerkle` with `PostQuantumCategory5` and `DomainSeparated`.
    pub hashing_call_deps: HashingCallDeps,
    /// Inner `kdf-port` collaborator map carrying `KdfIdentifier::Kmac256` with `DomainSeparatedDerivation` and required profiles.
    pub kdf_call_deps: KdfCallDeps,
}

/// Constructor parameter record for [`Bb1Bls12_381ArkworksConcrete::try_new`] pairing admitted zero settings, static concrete declaration, and injected inner collaborator maps (`CR-08`).
///
/// Omits production `Default` so callers supply validated settings, declaration, and inner collaborators explicitly.
#[derive(Clone, Debug)]
pub struct Bb1Bls12_381ArkworksConcreteConstructorParams {
    /// Admitted zero-setting configuration value bound to `KemIdentifier::Bb1Bls12_381Arkworks`.
    pub settings: Bb1Bls12_381ArkworksSettings,
    /// Validated static `BLS12-381` `arkworks` Boneh–Boyen concrete member declaration.
    pub declaration: Bb1Bls12_381ArkworksDeclaration,
    /// Injected inner `entropy-port`, `hashing-port`, and `kdf-port` collaborator maps.
    pub deps: Bb1Bls12_381ArkworksConcreteDeps,
}

/// Direct two-arm constructor outcome alias for [`Bb1Bls12_381ArkworksConcrete::try_new`].
pub type Bb1Bls12_381ArkworksConcreteReturn =
    Result<Bb1Bls12_381ArkworksConcrete, Bb1Bls12_381ArkworksError>;

/// Thin pure-Rust `Send`-future `IKemPort` concrete implementation for `BLS12-381` `arkworks` depth-one Boneh–Boyen credential KEM (`CR-08`, `CD-08`, `EC-06`, `R01`, `R09`).
///
/// Keeps all fields private so external callers never observe or inject algebraic-capability or vendor types.
///
/// # Examples
///
/// ```
/// // Covers: CR-08, BRANCH-TRY-NEW-COLLABORATOR-REFUSAL, BRANCH-CONCRETE-ACCESSORS-AND-METADATA-DEBUG
/// // Contract: Bb1Bls12_381ArkworksConcrete::try_new refuses missing inner collaborators with typed Bb1Bls12_381ArkworksErrorKind::Entropy, and Bb1Bls12_381ArkworksConcreteDeps formats metadata-only Debug without exposing internals.
/// // Arrange: admitted zero settings, declared Bb1Bls12_381ArkworksDeclaration, and empty inner CallDeps maps.
/// // Act: format Bb1Bls12_381ArkworksConcreteDeps via Debug and invoke Bb1Bls12_381ArkworksConcrete::try_new.
/// // Assert: Debug output names Bb1Bls12_381ArkworksConcreteDeps and inner CallDeps metadata, and try_new returns Err with Bb1Bls12_381ArkworksErrorKind::Entropy.
/// use std::collections::BTreeMap;
///
/// use concrete_kem_bb1_bls12_381_arkworks::concrete::{
///     Bb1Bls12_381ArkworksConcrete, Bb1Bls12_381ArkworksConcreteConstructorParams,
///     Bb1Bls12_381ArkworksConcreteDeps,
/// };
/// use concrete_kem_bb1_bls12_381_arkworks::declaration::{
///     Bb1Bls12_381ArkworksDeclarationDeps, Bb1Bls12_381ArkworksDeclarationParams,
///     declare_bb1_bls12_381_arkworks_member,
/// };
/// use concrete_kem_bb1_bls12_381_arkworks::error::Bb1Bls12_381ArkworksErrorKind;
/// use concrete_kem_bb1_bls12_381_arkworks::settings::{
///     Bb1Bls12_381ArkworksSettings, Bb1Bls12_381ArkworksZeroSettingsParams,
/// };
/// use entropy_port::call::EntropyCallDeps;
/// use entropy_port::declaration::{
///     EntropyDrawBounds, EntropyDrawBoundsConstructorParams, MAX_ENTROPY_DRAW_BYTE_LENGTH,
///     MIN_ENTROPY_DRAW_BYTE_LENGTH,
/// };
/// use hashing_port::call::HashingCallDeps;
/// use kdf_port::call::KdfCallDeps;
///
/// // Arrange
/// let settings = Bb1Bls12_381ArkworksSettings::new(Bb1Bls12_381ArkworksZeroSettingsParams {});
/// let bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: MIN_ENTROPY_DRAW_BYTE_LENGTH,
///     max_draw_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
/// })?;
/// let declaration = declare_bb1_bls12_381_arkworks_member(
///     &Bb1Bls12_381ArkworksDeclarationDeps {},
///     Bb1Bls12_381ArkworksDeclarationParams {
///         entropy_member_draw_bounds: bounds,
///     },
///     settings,
/// )?;
/// let deps = Bb1Bls12_381ArkworksConcreteDeps {
///     entropy_call_deps: EntropyCallDeps {
///         members: BTreeMap::new(),
///     },
///     hashing_call_deps: HashingCallDeps {
///         members: BTreeMap::new(),
///     },
///     kdf_call_deps: KdfCallDeps {
///         members: BTreeMap::new(),
///     },
/// };
///
/// // Act
/// let debug_text = format!("{deps:?}");
/// let outcome = Bb1Bls12_381ArkworksConcrete::try_new(
///     Bb1Bls12_381ArkworksConcreteConstructorParams {
///         settings,
///         declaration,
///         deps,
///     },
/// );
///
/// // Assert
/// assert!(debug_text.contains("Bb1Bls12_381ArkworksConcreteDeps"));
/// assert!(debug_text.contains("EntropyCallDeps"));
/// let err = outcome.expect_err("empty entropy collaborator map must be refused");
/// assert_eq!(err.kind(), Bb1Bls12_381ArkworksErrorKind::Entropy);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Bb1Bls12_381ArkworksConcrete {
    pub(super) declaration: Bb1Bls12_381ArkworksDeclaration,
    pub(super) deps: Bb1Bls12_381ArkworksConcreteDeps,
    pub(super) bb1_capability: Bb1KemCapability<Bls12_381ArkworksCapability, Keccak256ScalarHasher>,
}
