//! Secret-free uniquely owned thread-safe [`C12MpCat5DeclarationError`] surface for [`super`].

use std::collections::BTreeSet;

use entropy_port::declaration::{EntropyDeclarationError, EntropyDrawBounds};
use hashing_port::declaration::{
    HashingByteInputRole, HashingCustomizationMode, HashingIdentifier, HashingOperationKind,
    HashingSecurityTier,
};
use kdf_port::declaration::{
    KdfCrossSlotRelation, KdfDomainProfile, KdfIdentifier, KdfOperationMode,
    KdfOutputWidthDescriptor,
};
use kem_port::declaration::{KemDeclarationError, KemIdentifier, KemOperation};
use protocol_products::credential_forms::IdentityScope;
use protocol_products::delivery_statements::DeliveryPurpose;

#[cfg(doc)]
use super::interface::C12MpCat5InnerSelections;
use super::interface::{C12MpCat5DeclarationDomain, C12MpCat5InnerFamily};

/// Secret-free uniquely owned thread-safe declaration and pre-fold collaborator-admission error for `concrete-kem-c12-mp-cat5` (`CD-08`, `CR-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum C12MpCat5DeclarationError {
    /// Boundary text matched no closed variant spelling in `domain`.
    UnknownIdentifierName {
        /// Identifier domain whose closed spelling scan refused `unrecognized_name`.
        domain: C12MpCat5DeclarationDomain,
        /// Unrecognized boundary spelling text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain` (`0_u8` reserved outside `ALL`).
    UnknownWireCode {
        /// Identifier domain whose closed wire-code scan refused `wire_code`.
        domain: C12MpCat5DeclarationDomain,
        /// Unrecognized or reserved zero `u8` wire code.
        wire_code: u8,
    },
    /// Supplied `kem-port` member identifier disagreed with `KemIdentifier::C12MpCat5`.
    MemberSelectionMismatch {
        /// Expected `KemIdentifier::C12MpCat5` member identifier.
        expected: KemIdentifier,
        /// Mismatched member identifier supplied to declaration construction or resolution.
        actual: KemIdentifier,
    },
    /// Declared inner collaborator family set disagreed with `{ Entropy, Hashing, Kdf }` (`CR-08`).
    InnerFamiliesSetMismatch {
        /// Required closed inner-family set (`{ Entropy, Hashing, Kdf }`).
        expected: BTreeSet<C12MpCat5InnerFamily>,
        /// Mismatched inner-family set supplied to [`C12MpCat5InnerSelections::try_new`].
        actual: BTreeSet<C12MpCat5InnerFamily>,
    },
    /// Inner entropy draw-width interval disagreed with `32..=512` bytes (`CR-08`).
    InvalidEntropyDrawInterval {
        /// Rejected lower draw byte width bound.
        min_draw_bytes: usize,
        /// Rejected upper draw byte width bound.
        max_draw_bytes: usize,
    },
    /// Holder `EntropyHandleScope` draw bounds disagreed with `entropy_draw_bounds` (`CR-08`).
    EntropyHandleScopeDisagreement {
        /// Expected `32..=512`-byte entropy draw bounds.
        expected_bounds: EntropyDrawBounds,
        /// Mismatched draw bounds carried by `entropy_handle_scope`.
        actual_bounds: EntropyDrawBounds,
    },
    /// Requested entropy draw byte width fell outside the narrowed `32..=512`-byte handle scope.
    EntropyDrawWidthOutOfScope {
        /// Rejected entropy draw byte width.
        requested_draw_bytes: usize,
        /// Allowed narrowed `32..=512`-byte entropy draw bounds.
        allowed_bounds: EntropyDrawBounds,
    },
    /// Inner `hashing-port` member disagreed with `HashingIdentifier::CtMerkle` (`CR-08`).
    UnexpectedHashingMember {
        /// Required post-quantum Category 5 `HashingIdentifier::CtMerkle` member.
        expected: HashingIdentifier,
        /// Rejected `HashingIdentifier` member.
        actual: HashingIdentifier,
    },
    /// Inner `hashing-port` security tier fell below `HashingSecurityTier::PostQuantumCategory5` (`CR-08`).
    InsufficientHashingSecurityTier {
        /// Required `HashingSecurityTier::PostQuantumCategory5` security tier.
        expected: HashingSecurityTier,
        /// Rejected lower security tier.
        actual: HashingSecurityTier,
    },
    /// Inner `hashing-port` customization profile lacked `HashingCustomizationMode::DomainSeparated` (`CR-08`).
    UnsupportedHashingCustomization {
        /// Required `HashingCustomizationMode::DomainSeparated` mode.
        required_mode: HashingCustomizationMode,
    },
    /// Inner `hashing-port` input-role profile lacked `HashingByteInputRole::DomainMessage` (`CR-08`).
    UnsupportedHashingInputRole {
        /// Required `HashingByteInputRole::DomainMessage` byte-input role.
        required_role: HashingByteInputRole,
    },
    /// Inner `hashing-port` operation set disagreed with `{ DigestBytes64, ExpandXof }` (`CR-08`).
    HashingOperationsSetMismatch {
        /// Required `{ DigestBytes64, ExpandXof }` operation set.
        expected: BTreeSet<HashingOperationKind>,
        /// Mismatched operation set supplied to [`C12MpCat5InnerSelections::try_new`].
        actual: BTreeSet<HashingOperationKind>,
    },
    /// Inner `hashing-port` XOF ceiling floor disagreed with `131_072` bytes (`CR-08`).
    InvalidHashingXofCeilingFloor {
        /// Required `131_072`-byte XOF ceiling floor.
        expected_min_bytes: usize,
        /// Rejected XOF ceiling floor supplied to [`C12MpCat5InnerSelections::try_new`].
        actual_min_bytes: usize,
    },
    /// Inner `HashingMemberDeclaration` public or secret XOF ceiling fell below `131_072` bytes (`CR-08`).
    InsufficientHashingXofCeiling {
        /// Required `131_072`-byte minimum public and secret XOF ceiling.
        required_min_bytes: usize,
        /// Actual public XOF ceiling declared by the inner hashing member.
        actual_public_xof_bytes: usize,
        /// Actual secret XOF ceiling declared by the inner hashing member.
        actual_secret_xof_bytes: usize,
    },
    /// Inner `kdf-port` member disagreed with `KdfIdentifier::Kmac256` (`CR-08`).
    UnexpectedKdfMember {
        /// Required Option H1 `KdfIdentifier::Kmac256` member.
        expected: KdfIdentifier,
        /// Rejected `KdfIdentifier` member.
        actual: KdfIdentifier,
    },
    /// Inner `kdf-port` profile lacked `KdfOperationMode::DomainSeparatedDerivation` (`CR-08`).
    UnsupportedKdfOperationMode {
        /// Required `KdfOperationMode::DomainSeparatedDerivation` mode.
        required_mode: KdfOperationMode,
    },
    /// Inner `kdf-port` profile lacked `KdfDomainProfile::KemEncapsulatedKey` (`CR-08`).
    UnsupportedKdfDomainProfile {
        /// Required `KdfDomainProfile::KemEncapsulatedKey` profile.
        required_profile: KdfDomainProfile,
    },
    /// Inner `kdf-port` output-width descriptor disagreed with `KdfOutputWidthDescriptor::Bits512` (`CR-08`).
    InvalidKdfOutputWidth {
        /// Required `KdfOutputWidthDescriptor::Bits512` width descriptor.
        expected_width: KdfOutputWidthDescriptor,
        /// Rejected `KdfOutputWidthDescriptor` supplied to [`C12MpCat5InnerSelections::try_new`].
        actual_width: KdfOutputWidthDescriptor,
    },
    /// Inner `KdfMemberDeclaration` output byte interval excluded `C12_MP_ENCAPSULATED_KEY_BYTES` (`64`, `CR-08`).
    IncompatibleKdfOutputBounds {
        /// Required `64`-byte (`512`-bit) encapsulated-key output length.
        required_bytes: usize,
        /// Declared minimum output byte length on the inner KDF member.
        min_output_bytes: usize,
        /// Declared maximum output byte length on the inner KDF member.
        max_output_bytes: usize,
    },
    /// Inner `kdf-port` profile lacked `KdfCrossSlotRelation::KemEncapsulatedLatticeWidthAndForm` (`CR-08`).
    MissingKdfCrossSlotRelation {
        /// Required `KdfCrossSlotRelation::KemEncapsulatedLatticeWidthAndForm` relation.
        required_relation: KdfCrossSlotRelation,
    },
    /// Holder-assisted zero-price grant authorship (`DeliveryPurpose::Grant`) was requested under `IdentityScope::Entitlement` (`CD-08`).
    HolderAssistedGrantRefusedForEntitlementScope,
    /// Stage plan requested an unsupported [`IdentityScope`] on asset-only Category 5 `C12-MP` (`CD-08`).
    UnsupportedIdentityScope {
        /// Unsupported [`IdentityScope`] requested by the stage plan.
        attempted_scope: IdentityScope,
    },
    /// Stage plan paired `operation` with an incompatible optional `delivery_purpose`.
    IncompatibleOperationDeliveryPurpose {
        /// Selected `kem-port` operation.
        operation: KemOperation,
        /// Incompatible optional delivery purpose supplied for `operation`.
        delivery_purpose: Option<DeliveryPurpose>,
    },
    /// Upstream [`kem_port::declaration::KemDeclarationError`] surfaced intact.
    KemDeclaration(KemDeclarationError),
    /// Upstream [`entropy_port::declaration::EntropyDeclarationError`] surfaced intact.
    EntropyDeclaration(EntropyDeclarationError),
}
