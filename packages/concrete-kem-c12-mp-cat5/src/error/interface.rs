//! Closed failure-classification identifiers, secret-free refusal details, named signature aliases, move-only failure origins, constructor parameters, and uniquely owned [`C12MpCat5Error`] types for [`super`].

use entropy_port::declaration::{EntropyDeclarationError, EntropyIdentifier};
use entropy_port::error::EntropyError;
use hashing_port::declaration::{HashingDeclarationError, HashingIdentifier, HashingOperationKind};
use hashing_port::error::HashingError;
use kdf_port::declaration::{
    KdfDeclarationError, KdfDomainProfile, KdfIdentifier, KdfOperationMode,
};
use kdf_port::error::KdfError;
use kem_port::declaration::{
    KemCrossSlotRelation, KemDeclarationError, KemInputSlot, KemOperation, KemOutputSlot,
};
use kem_port::error::KemSingleUseProductKind;

use crate::declaration::C12MpCat5DeclarationError;

/// Closed in-memory failure-classification identifier partitioning every [`C12MpCat5ErrorOrigin`] arm (`CR-08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-08, BRANCH-CLASSIFICATION-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-CLASSIFICATION-INNER-FAMILY-MATCH, BRANCH-CLASSIFICATION-INNER-FAMILY-NONE, BRANCH-CLOSED-SET-ORDER
/// // Contract: C12MpCat5ErrorKind orders ALL strictly ascending, formats canonical snake-case spellings via Display, and maps inner collaborator kinds onto C12MpCat5InnerFamily while returning None for local kinds.
/// // Arrange: all nine closed C12MpCat5ErrorKind variants from C12MpCat5ErrorKind::ALL.
/// // Act: inspect name(), Display text, inner_family(), and pairwise Ord ordering.
/// // Assert: spellings match canonical literals, inner families match Entropy/Hashing/Kdf or None, and ALL is strictly ascending.
/// use concrete_kem_c12_mp_cat5::declaration::C12MpCat5InnerFamily;
/// use concrete_kem_c12_mp_cat5::error::C12MpCat5ErrorKind;
///
/// // Arrange
/// let all = C12MpCat5ErrorKind::ALL;
///
/// // Act
/// let names = all.map(C12MpCat5ErrorKind::name);
/// let families = all.map(C12MpCat5ErrorKind::inner_family);
///
/// // Assert
/// assert_eq!(
///     names,
///     [
///         "entropy",
///         "hashing",
///         "kdf",
///         "declaration",
///         "kem_declaration",
///         "entropy_declaration",
///         "hashing_declaration",
///         "kdf_declaration",
///         "refusal",
///     ]
/// );
/// assert_eq!(C12MpCat5ErrorKind::KemDeclaration.to_string(), "kem_declaration");
/// assert_eq!(
///     families,
///     [
///         Some(C12MpCat5InnerFamily::Entropy),
///         Some(C12MpCat5InnerFamily::Hashing),
///         Some(C12MpCat5InnerFamily::Kdf),
///         None,
///         None,
///         Some(C12MpCat5InnerFamily::Entropy),
///         Some(C12MpCat5InnerFamily::Hashing),
///         Some(C12MpCat5InnerFamily::Kdf),
///         None,
///     ]
/// );
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum C12MpCat5ErrorKind {
    /// Inner `entropy-port` family failure (`"entropy"`).
    Entropy,
    /// Inner `hashing-port` family failure (`"hashing"`).
    Hashing,
    /// Inner `kdf-port` family failure (`"kdf"`).
    Kdf,
    /// Static `concrete-kem-c12-mp-cat5` declaration or collaborator-admission refusal (`"declaration"`).
    Declaration,
    /// Upstream `kem-port` declaration refusal (`"kem_declaration"`).
    KemDeclaration,
    /// Inner `entropy-port` declaration or product-framing refusal (`"entropy_declaration"`).
    EntropyDeclaration,
    /// Inner `hashing-port` declaration or product-framing refusal (`"hashing_declaration"`).
    HashingDeclaration,
    /// Inner `kdf-port` declaration or product-framing refusal (`"kdf_declaration"`).
    KdfDeclaration,
    /// Category 5 `C12-MP` concrete refusal detail (`"refusal"`).
    Refusal,
}

/// Closed in-memory refusal-kind identifier partitioning every [`C12MpCat5RefusalDetail`] variant (`CR-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum C12MpCat5RefusalKind {
    /// Input-slot canonical framing or form-descriptor receipt refusal (`"input_product_receipt"`).
    InputProductReceipt,
    /// Cross-slot parameter-set digest, deployment binding, or asset-scope credential mismatch (`"cross_slot_binding"`).
    CrossSlotBinding,
    /// Move-only single-use wrapper custody commit or scope-transition refusal (`"single_use_custody"`).
    SingleUseCustody,
    /// Output-slot canonical product framing refusal prior to output emission (`"output_product_encoding"`).
    OutputProductEncoding,
    /// Inner `entropy-port` draw width disagreement (`"entropy_output_width"`).
    EntropyOutputWidth,
    /// Inner `hashing-port` output variant or byte-width disagreement (`"hashing_output_form"`).
    HashingOutputForm,
    /// Inner `kdf-port` derived output product or byte-width disagreement (`"kdf_output_form"`).
    KdfOutputForm,
    /// Category 5 `[MP12]` `Module-LWE` `C12-MP` structured-lattice or Fujisaki–Okamoto refusal (`"algebraic_invariant"`).
    AlgebraicInvariant,
}

/// Closed in-memory algebraic and Fujisaki–Okamoto refusal reason confining `lattice-capability` failures inside `concrete-kem-c12-mp-cat5` (`CR-08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-08, BRANCH-CLASSIFICATION-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-ALGEBRAIC-REASON-VALUE-REFUSAL, BRANCH-ALGEBRAIC-REASON-PRE-EFFECT-FAILURE
/// // Contract: C12MpCat5AlgebraicReason classifies sampling and trapdoor-generation failures as PreEffectFailure and decoded geometry, coset invariant, and Fujisaki-Okamoto verification failures as ValueRefusal.
/// // Arrange: TrapdoorGeneration and FoCapsuleReencryptionMismatch reasons.
/// // Act: inspect name(), Display formatting, and kem_disposition() on both reasons.
/// // Assert: TrapdoorGeneration maps to PreEffectFailure and FoCapsuleReencryptionMismatch maps to ValueRefusal with canonical snake-case spellings.
/// use concrete_kem_c12_mp_cat5::error::C12MpCat5AlgebraicReason;
/// use kem_port::error::KemDisposition;
///
/// // Arrange
/// let trapdoor = C12MpCat5AlgebraicReason::TrapdoorGeneration;
/// let fo_mismatch = C12MpCat5AlgebraicReason::FoCapsuleReencryptionMismatch;
///
/// // Act
/// let trapdoor_disposition = trapdoor.kem_disposition();
/// let fo_disposition = fo_mismatch.kem_disposition();
///
/// // Assert
/// assert_eq!(trapdoor.name(), "trapdoor_generation");
/// assert_eq!(trapdoor.to_string(), "trapdoor_generation");
/// assert_eq!(trapdoor_disposition, KemDisposition::PreEffectFailure);
/// assert_eq!(fo_mismatch.name(), "fo_capsule_reencryption_mismatch");
/// assert_eq!(fo_disposition, KemDisposition::ValueRefusal);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum C12MpCat5AlgebraicReason {
    /// Pre-output `[MP12]` gadget trapdoor generation failure (`"trapdoor_generation"`).
    TrapdoorGeneration,
    /// Decoded public parameter-set matrix or geometry refusal (`"parameter_set_geometry"`).
    ParameterSetGeometry,
    /// Decoded issuance-secret trapdoor matrix or geometry refusal (`"issuance_trapdoor_geometry"`).
    IssuanceTrapdoorGeometry,
    /// Pre-output discrete Gaussian preimage sampling failure during `issue` (`"preimage_gaussian_sampling"`).
    PreimageGaussianSampling,
    /// Compact `e_{rest}` credential `a_head` reconstruction refusal modulo `p` (`"credential_head_reconstruction"`).
    CredentialHeadReconstruction,
    /// Pre-output `R09` 1D integer Gaussian coset resampling failure during `reissue` (`"coset_reissue_sampling"`).
    CosetReissueSampling,
    /// `R09` 1D integer coset invariant mismatch during `reissue` (`"coset_invariant_mismatch"`).
    CosetInvariantMismatch,
    /// `SHAKE256` Fujisaki–Okamoto derandomized noise-box norm bound refusal (`"fo_derandomized_noise_bounds"`).
    FoDerandomizedNoiseBounds,
    /// `SHAKE256` Fujisaki–Okamoto `0`-byte `checkCapsule` re-encryption verification mismatch (`"fo_capsule_reencryption_mismatch"`).
    FoCapsuleReencryptionMismatch,
}

/// Closed secret-free refusal detail confined to `concrete-kem-c12-mp-cat5` with zero `lattice-capability` or vendor type exposure (`CR-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum C12MpCat5RefusalDetail {
    /// Input product failed canonical framing or form-descriptor receipt verification (`KemDisposition::ValueRefusal`).
    InputProductReceipt {
        /// Target `kem-port` operation whose input slot failed receipt verification.
        operation: KemOperation,
        /// Input slot whose received product failed receipt verification.
        slot: KemInputSlot,
    },
    /// Decoded parameter-set digests, deployment bindings, or asset-scope credential forms disagreed across slots (`KemDisposition::ValueRefusal`).
    CrossSlotBinding {
        /// Target `kem-port` operation whose cross-slot binding check failed.
        operation: KemOperation,
        /// Violated `kem-port` cross-slot relation.
        relation: KemCrossSlotRelation,
        /// Input slot participating in the violated cross-slot relation.
        slot: KemInputSlot,
    },
    /// Move-only single-use wrapper commit or scope transition failed prior to output emission (`KemDisposition::PreEffectFailure`).
    SingleUseCustody {
        /// Target `kem-port` operation where single-use custody failed.
        operation: KemOperation,
        /// Single-use product kind whose custody transition failed.
        product_kind: KemSingleUseProductKind,
    },
    /// Output product canonical framing failed prior to output emission (`KemDisposition::PreEffectFailure`).
    OutputProductEncoding {
        /// Target `kem-port` operation whose output product encoding failed.
        operation: KemOperation,
        /// Output slot whose product encoding failed.
        slot: KemOutputSlot,
    },
    /// Inner `entropy-port` draw returned a byte width disagreeing with the requested Category 5 draw length (`KemDisposition::PreEffectFailure`).
    EntropyOutputWidth {
        /// Inner `entropy-port` member identifier that returned the mismatched width.
        member: EntropyIdentifier,
        /// Requested Category 5 draw byte width.
        expected_bytes: usize,
        /// Actual byte width returned by the inner entropy draw.
        actual_bytes: usize,
    },
    /// Inner `hashing-port` call returned an output variant or byte width disagreeing with the requested operation (`KemDisposition::PreEffectFailure`).
    HashingOutputForm {
        /// Inner `hashing-port` member identifier that returned the mismatched output form.
        member: HashingIdentifier,
        /// Requested `hashing-port` operation (`DigestBytes64` or `ExpandXof`).
        expected_operation: HashingOperationKind,
        /// Requested output byte width.
        expected_bytes: usize,
        /// Actual byte width returned by the inner hashing call.
        actual_bytes: usize,
    },
    /// Inner `kdf-port` call returned a derived output product or byte width disagreeing with Category 5 `KMAC256` derivation (`KemDisposition::PreEffectFailure`).
    KdfOutputForm {
        /// Inner `kdf-port` member identifier that returned the mismatched output form.
        member: KdfIdentifier,
        /// Requested `kdf-port` operation mode.
        operation_mode: KdfOperationMode,
        /// Requested `kdf-port` domain profile.
        domain_profile: KdfDomainProfile,
        /// Requested derived key byte width.
        expected_bytes: usize,
        /// Actual byte width returned by the inner KDF call.
        actual_bytes: usize,
    },
    /// Structured-lattice `[MP12]` or Fujisaki–Okamoto algebraic invariant refusal (`reason.kem_disposition()`).
    AlgebraicInvariant {
        /// Target `kem-port` operation where the algebraic invariant failed.
        operation: KemOperation,
        /// Closed Category 5 `C12-MP` algebraic or Fujisaki–Okamoto refusal reason.
        reason: C12MpCat5AlgebraicReason,
    },
}

/// Shared trait-object error source reference returned by [`std::error::Error::source`] on [`C12MpCat5Error`].
pub type C12MpCat5StdErrorSource<'a> = &'a (dyn std::error::Error + 'static);

/// Two-arm consuming extractor return type for [`C12MpCat5Error::try_into_entropy_error`].
pub type C12MpCat5ExtractEntropyErrorReturn = Result<EntropyError, C12MpCat5Error>;

/// Two-arm consuming extractor return type for [`C12MpCat5Error::try_into_hashing_error`].
pub type C12MpCat5ExtractHashingErrorReturn = Result<HashingError, C12MpCat5Error>;

/// Two-arm consuming extractor return type for [`C12MpCat5Error::try_into_kdf_error`].
pub type C12MpCat5ExtractKdfErrorReturn = Result<KdfError, C12MpCat5Error>;

/// Closed move-only failure origin preserving inner `EntropyError`, `HashingError`, `KdfError`, declaration errors, and [`C12MpCat5RefusalDetail`] unchanged (`!Clone`, `!Copy`, `CR-08`).
#[derive(Debug, PartialEq, Eq)]
pub enum C12MpCat5ErrorOrigin {
    /// Inner `entropy-port` family failure preserved unchanged by value.
    Entropy(EntropyError),
    /// Inner `hashing-port` family failure preserved unchanged by value.
    Hashing(HashingError),
    /// Inner `kdf-port` family failure preserved unchanged by value.
    Kdf(KdfError),
    /// Static `concrete-kem-c12-mp-cat5` declaration or collaborator-admission refusal preserved unchanged.
    Declaration(C12MpCat5DeclarationError),
    /// Upstream `kem-port` declaration refusal preserved unchanged.
    KemDeclaration(KemDeclarationError),
    /// Inner `entropy-port` declaration or product-framing refusal preserved unchanged.
    EntropyDeclaration(EntropyDeclarationError),
    /// Inner `hashing-port` declaration or product-framing refusal preserved unchanged.
    HashingDeclaration(HashingDeclarationError),
    /// Inner `kdf-port` declaration or product-framing refusal preserved unchanged.
    KdfDeclaration(KdfDeclarationError),
    /// Closed secret-free Category 5 `C12-MP` refusal detail.
    Refusal(C12MpCat5RefusalDetail),
}

/// Move-only constructor parameter struct for [`C12MpCat5Error::new`] (`!Clone`, `!Copy`).
#[derive(Debug, PartialEq, Eq)]
pub struct C12MpCat5ErrorConstructorParams {
    /// Closed move-only failure origin carried into private [`C12MpCat5Error`] custody.
    pub origin: C12MpCat5ErrorOrigin,
}

/// Uniquely owned secret-safe thread-safe member error for `concrete-kem-c12-mp-cat5` (`!Clone`, `!Copy`, `CR-08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-08, BRANCH-ERROR-CONSTRUCT-AND-PROJECT-METADATA, BRANCH-ERROR-INSPECT-TYPED-ARM-MATCH, BRANCH-ERROR-INTO-KEM-ERROR-VALUE-REFUSAL, BRANCH-ERROR-RECOVER-FROM-KEM-ERROR-MATCH, BRANCH-ERROR-SECRET-FREE-DISPLAY, BRANCH-ERROR-STD-SOURCE-REFUSAL-NONE
/// // Contract: C12MpCat5Error wraps a closed Category 5 C12-MP refusal detail, renders secret-free diagnostics, lifts into KemError, and recovers &C12MpCat5Error by reference without vendor or algebraic-capability leakage.
/// // Arrange: an AlgebraicInvariant refusal detail for Decapsulate FoCapsuleReencryptionMismatch wrapped in C12MpCat5Error.
/// // Act: inspect metadata, Display text, Error::source, lift into KemError, and recover &C12MpCat5Error via recover_from_kem_error.
/// // Assert: member is C12MpCat5, kind is Refusal, disposition is ValueRefusal, Error::source is None, Display contains canonical names, kem_err has ValueRefusal disposition, and recover_from_kem_error returns Some(&expected) with matching refusal_detail.
/// use std::error::Error;
/// use concrete_kem_c12_mp_cat5::error::{
///     C12MpCat5AlgebraicReason, C12MpCat5Error, C12MpCat5ErrorKind, C12MpCat5RefusalDetail,
/// };
/// use kem_port::declaration::{KemIdentifier, KemOperation};
/// use kem_port::error::KemDisposition;
///
/// // Arrange
/// let detail = C12MpCat5RefusalDetail::AlgebraicInvariant {
///     operation: KemOperation::Decapsulate,
///     reason: C12MpCat5AlgebraicReason::FoCapsuleReencryptionMismatch,
/// };
/// let err = C12MpCat5Error::from(detail);
///
/// // Act
/// let member = err.member_identifier();
/// let kind = err.kind();
/// let disposition = err.kem_disposition();
/// let std_source_is_none = err.source().is_none();
/// let rendered = err.to_string();
/// let kem_err = err.into_kem_error(None);
/// let recovered = C12MpCat5Error::recover_from_kem_error(&kem_err);
///
/// // Assert
/// assert_eq!(member, KemIdentifier::C12MpCat5);
/// assert_eq!(kind, C12MpCat5ErrorKind::Refusal);
/// assert_eq!(disposition, KemDisposition::ValueRefusal);
/// assert!(std_source_is_none);
/// assert!(rendered.contains("c12_mp_cat5"));
/// assert!(rendered.contains("algebraic_invariant"));
/// assert!(rendered.contains("fo_capsule_reencryption_mismatch"));
/// assert_eq!(kem_err.disposition(), KemDisposition::ValueRefusal);
/// assert_eq!(recovered, Some(&C12MpCat5Error::from(detail)));
/// assert_eq!(recovered.and_then(C12MpCat5Error::refusal_detail), Some(detail));
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct C12MpCat5Error {
    pub(super) origin: C12MpCat5ErrorOrigin,
}
