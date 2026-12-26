//! Public least-authority entropy draw-width constants, inner KDF profile list, verification posture, inner-selection record, static concrete member declaration, secret-free declaration error, and four-slot standalone declaration-resolution signature types for [`super`].

use std::collections::BTreeSet;

use entropy_port::declaration::{
    EntropyDeclaration, EntropyDeclarationError, EntropyDrawBounds, EntropyHandleScope,
    EntropyIdentifier,
};
use hashing_port::declaration::{
    HashingCustomizationMode, HashingIdentifier, HashingOperationKind, HashingSecurityTier,
};
use kdf_port::declaration::{KdfDomainProfile, KdfIdentifier, KdfOperationMode};
use kem_port::declaration::{
    KemDeclarationError, KemMemberDeclaration, KemOperation, KemOutputSlotForms,
};
use protocol_products::credential_forms::{IdentityScope, PAIRING_SCALAR_BYTES};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::settings::Bb1Bls12_381ArkworksSettings;

/// Minimum holder-scoped entropy draw width in bytes (`32`, matching the `256`-bit `BLS12-381` scalar and seed floor from [`protocol_products::credential_forms`], strictly above `MIN_ENTROPY_DRAW_BYTE_LENGTH` `1` from [`entropy_port::declaration`]).
pub const BB1_BLS12_381_ARKWORKS_MIN_ENTROPY_DRAW_BYTES: usize = PAIRING_SCALAR_BYTES;

/// Maximum holder-scoped entropy draw width in bytes (`64`, matching `512`-bit wide-reduction scalar draws and `KDF_OUTPUT_512_BYTES` seed widths from [`protocol_products::deployment_identity`] and [`kdf_port::declaration`], strictly narrowing `MAX_ENTROPY_DRAW_BYTE_LENGTH` `4096` from [`entropy_port::declaration`]).
pub const BB1_BLS12_381_ARKWORKS_MAX_ENTROPY_DRAW_BYTES: usize = BYTES64_IDENTIFIER_BYTES;

/// Fixed inner `kdf-port` domain-separation profiles required by `concrete-kem-bb1-bls12-381-arkworks` in strictly ascending `Ord` and `wire_code` order from [`kdf_port::declaration`].
pub const BB1_BLS12_381_ARKWORKS_INNER_KDF_PROFILES: [KdfDomainProfile; 3] = [
    KdfDomainProfile::ParameterSetIssuanceSeed,
    KdfDomainProfile::ParameterSetPublicCoins,
    KdfDomainProfile::PieceGroupCapsuleCoins,
];

/// Closed verification posture declaring `EC-06`'s mandatory public pairing credential validity check and public pairing capsule well-formedness check ahead of emitting the `576`-byte `Bls12_381CfrgEip2537` `Fp12` encapsulated key (`EC-06`).
///
/// # Examples
///
/// ```
/// // Covers: EC-06, BRANCH-VERIFICATION-POSTURE-NAME, BRANCH-CLOSED-SET-ORDER
/// // Contract: Bb1Bls12_381ArkworksVerificationPosture::ALL enumerates PublicPairingCredentialAndCapsuleCheck in canonical order and name(self) returns "public_pairing_credential_and_capsule_check".
/// // Arrange: Bb1Bls12_381ArkworksVerificationPosture::ALL.
/// // Act: query name(self) across ALL and collect into a BTreeSet.
/// // Assert: ALL has length 1 with canonical spelling "public_pairing_credential_and_capsule_check".
/// use std::collections::BTreeSet;
///
/// use concrete_kem_bb1_bls12_381_arkworks::declaration::Bb1Bls12_381ArkworksVerificationPosture;
///
/// // Arrange
/// let all = Bb1Bls12_381ArkworksVerificationPosture::ALL;
///
/// // Act
/// let spellings = all.map(Bb1Bls12_381ArkworksVerificationPosture::name);
/// let ordered: BTreeSet<Bb1Bls12_381ArkworksVerificationPosture> = all.into_iter().collect();
///
/// // Assert
/// assert_eq!(spellings, ["public_pairing_credential_and_capsule_check"]);
/// assert_eq!(ordered.len(), 1);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bb1Bls12_381ArkworksVerificationPosture {
    /// Mandatory public pairing credential validity and capsule well-formedness check ahead of emitting the `576`-byte `Fp12` target-group key (`"public_pairing_credential_and_capsule_check"`).
    PublicPairingCredentialAndCapsuleCheck,
}

/// Fixed least-authority inner `entropy-port`, `hashing-port`, and `kdf-port` selections bound to `concrete-kem-bb1-bls12-381-arkworks` with private fields so callers cannot widen or construct inconsistent inner selections (`CR-08`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bb1Bls12_381ArkworksInnerSelections {
    pub(super) entropy_member: EntropyIdentifier,
    pub(super) entropy_handle_scope: EntropyHandleScope,
    pub(super) hashing_member: HashingIdentifier,
    pub(super) hashing_security_tier: HashingSecurityTier,
    pub(super) hashing_operation_kind: HashingOperationKind,
    pub(super) hashing_customization_mode: HashingCustomizationMode,
    pub(super) kdf_member: KdfIdentifier,
    pub(super) kdf_operation_mode: KdfOperationMode,
    pub(super) kdf_domain_profiles: BTreeSet<KdfDomainProfile>,
}

/// Static `BLS12-381` `arkworks` Boneh–Boyen concrete member declaration binding `KemIdentifier::Bb1Bls12_381Arkworks`, admitted zero settings, least-authority inner selections, and `PublicPairingCredentialAndCapsuleCheck` by construction (`CR-08`, `CD-08`, `EC-06`, `R01`, `R09`).
///
/// # Examples
///
/// ```
/// // Covers: CR-08, CD-08, EC-06, R01, R09, BRANCH-DECLARE-MEMBER-VALID, BRANCH-DECLARATION-READ-ONLY-ACCESSORS, BRANCH-DECLARATION-SCOPE-AND-IDENTITY-ADMITTED, BRANCH-RESOLVE-STAGE-OUTPUT-FORMS-ADMITTED
/// // Contract: declare_bb1_bls12_381_arkworks_member binds KemIdentifier::Bb1Bls12_381Arkworks, 576-byte GT key width, 833-byte O(1) capsule width, Asset+Entitlement scopes, and holder-assisted Asset grant commit mode.
/// // Arrange: member entropy draw bounds [1, 4096], admitted zero settings, and an Asset-scoped Reissue Grant stage plan.
/// // Act: declare the concrete member, inspect byte widths and verification posture, query admits_single_use_commit_mode, and resolve Encapsulate output forms.
/// // Assert: declaration reports 576-byte encapsulated key, 833-byte capsule, HolderAssistedGrantEmission for Asset Reissue Grant, and BonehBoyenBls12_381Asset Encapsulate forms.
/// use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
/// use concrete_kem_bb1_bls12_381_arkworks::declaration::{
///     Bb1Bls12_381ArkworksDeclarationDeps, Bb1Bls12_381ArkworksDeclarationError,
///     Bb1Bls12_381ArkworksDeclarationParams, Bb1Bls12_381ArkworksVerificationPosture,
///     declare_bb1_bls12_381_arkworks_member,
/// };
/// use concrete_kem_bb1_bls12_381_arkworks::settings::{
///     Bb1Bls12_381ArkworksSettings, Bb1Bls12_381ArkworksZeroSettingsParams,
/// };
/// use entropy_port::declaration::{
///     EntropyDrawBounds, EntropyDrawBoundsConstructorParams, MAX_ENTROPY_DRAW_BYTE_LENGTH,
///     MIN_ENTROPY_DRAW_BYTE_LENGTH,
/// };
/// use kem_port::declaration::{
///     KemIdentifier, KemOperation, KemOutputSlotForms, KemStagePlanParams,
/// };
/// use protocol_products::capsule_and_key_forms::{
///     BLS12_381_CAPSULE_ENCODED_BYTES, BLS12_381_GT_ENCAPSULATED_KEY_BYTES,
///     CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor,
/// };
/// use protocol_products::credential_forms::IdentityScope;
/// use protocol_products::delivery_statements::DeliveryPurpose;
///
/// // Arrange
/// let deps = Bb1Bls12_381ArkworksDeclarationDeps {};
/// let bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: MIN_ENTROPY_DRAW_BYTE_LENGTH,
///     max_draw_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
/// })
/// .map_err(Bb1Bls12_381ArkworksDeclarationError::EntropyScope)?;
/// let params = Bb1Bls12_381ArkworksDeclarationParams {
///     entropy_member_draw_bounds: bounds,
/// };
/// let settings = Bb1Bls12_381ArkworksSettings::new(Bb1Bls12_381ArkworksZeroSettingsParams {});
/// let asset_grant = KemStagePlanParams {
///     operation: KemOperation::Reissue,
///     identity_scope: IdentityScope::Asset,
///     delivery_purpose: Some(DeliveryPurpose::Grant),
/// };
/// let asset_encap = KemStagePlanParams {
///     operation: KemOperation::Encapsulate,
///     identity_scope: IdentityScope::Asset,
///     delivery_purpose: None,
/// };
///
/// // Act
/// let declaration = declare_bb1_bls12_381_arkworks_member(&deps, params, settings)?;
/// let commit_mode = declaration.admits_single_use_commit_mode(asset_grant);
/// let encap_outputs = declaration.resolve_stage_output_forms(asset_encap)?;
///
/// // Assert
/// assert_eq!(
///     declaration.member_declaration().identifier(),
///     KemIdentifier::Bb1Bls12_381Arkworks
/// );
/// assert_eq!(
///     declaration.verification_posture(),
///     Bb1Bls12_381ArkworksVerificationPosture::PublicPairingCredentialAndCapsuleCheck
/// );
/// assert_eq!(
///     declaration.expected_encapsulated_key_bytes(),
///     BLS12_381_GT_ENCAPSULATED_KEY_BYTES
/// );
/// assert_eq!(
///     declaration.expected_capsule_encoded_bytes(),
///     BLS12_381_CAPSULE_ENCODED_BYTES
/// );
/// assert_eq!(commit_mode, Some(SingleUseCommitMode::HolderAssistedGrantEmission));
/// assert_eq!(
///     encap_outputs,
///     KemOutputSlotForms::Encapsulate {
///         capsule_form: CapsuleFormDescriptor::BonehBoyenBls12_381Asset,
///         encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
///     }
/// );
/// # Ok::<(), Bb1Bls12_381ArkworksDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bb1Bls12_381ArkworksDeclaration {
    pub(super) member_declaration: KemMemberDeclaration,
    pub(super) settings: Bb1Bls12_381ArkworksSettings,
    pub(super) inner_selections: Bb1Bls12_381ArkworksInnerSelections,
    pub(super) verification_posture: Bb1Bls12_381ArkworksVerificationPosture,
}

/// Secret-free, uniquely owned, thread-safe pre-fold declaration error for `concrete-kem-bb1-bls12-381-arkworks` (`CR-08`, `CD-08`).
///
/// # Examples
///
/// ```
/// // Covers: CD-08, BRANCH-RESOLVE-STAGE-HOLDER-GRANT-REFUSED-ENTITLEMENT, BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE, BRANCH-DECLARATION-ERROR-SOURCE-DELEGATE
/// // Contract: Bb1Bls12_381ArkworksDeclarationError refuses Entitlement-scoped holder-assisted Grant with HolderGrantRefusedUnderEntitlementScope, renders secret-free Display text, and returns None from Error::source on locally originated variants.
/// // Arrange: declared Bb1Bls12_381ArkworksDeclaration and an Entitlement-scoped Reissue Grant KemStagePlanParams.
/// // Act: call resolve_stage_output_forms, format Display text, and inspect Error::source.
/// // Assert: returns Err(HolderGrantRefusedUnderEntitlementScope), Display names reissue and entitlement_scope, and Error::source is None.
/// use std::error::Error;
///
/// use concrete_kem_bb1_bls12_381_arkworks::declaration::{
///     Bb1Bls12_381ArkworksDeclarationDeps, Bb1Bls12_381ArkworksDeclarationError,
///     Bb1Bls12_381ArkworksDeclarationParams, declare_bb1_bls12_381_arkworks_member,
/// };
/// use concrete_kem_bb1_bls12_381_arkworks::settings::{
///     Bb1Bls12_381ArkworksSettings, Bb1Bls12_381ArkworksZeroSettingsParams,
/// };
/// use entropy_port::declaration::{
///     EntropyDrawBounds, EntropyDrawBoundsConstructorParams, MAX_ENTROPY_DRAW_BYTE_LENGTH,
///     MIN_ENTROPY_DRAW_BYTE_LENGTH,
/// };
/// use kem_port::declaration::{KemOperation, KemStagePlanParams};
/// use protocol_products::credential_forms::IdentityScope;
/// use protocol_products::delivery_statements::DeliveryPurpose;
///
/// // Arrange
/// let deps = Bb1Bls12_381ArkworksDeclarationDeps {};
/// let bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: MIN_ENTROPY_DRAW_BYTE_LENGTH,
///     max_draw_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
/// })
/// .map_err(Bb1Bls12_381ArkworksDeclarationError::EntropyScope)?;
/// let declaration = declare_bb1_bls12_381_arkworks_member(
///     &deps,
///     Bb1Bls12_381ArkworksDeclarationParams {
///         entropy_member_draw_bounds: bounds,
///     },
///     Bb1Bls12_381ArkworksSettings::new(Bb1Bls12_381ArkworksZeroSettingsParams {}),
/// )?;
/// let entitlement_grant = KemStagePlanParams {
///     operation: KemOperation::Reissue,
///     identity_scope: IdentityScope::Entitlement,
///     delivery_purpose: Some(DeliveryPurpose::Grant),
/// };
///
/// // Act
/// let refusal = declaration.resolve_stage_output_forms(entitlement_grant);
///
/// // Assert
/// assert_eq!(
///     refusal,
///     Err(
///         Bb1Bls12_381ArkworksDeclarationError::HolderGrantRefusedUnderEntitlementScope {
///             operation: KemOperation::Reissue,
///             identity_scope: IdentityScope::Entitlement,
///         }
///     )
/// );
/// if let Err(error) = refusal {
///     let rendered = error.to_string();
///     assert!(rendered.contains(KemOperation::Reissue.name()));
///     assert!(rendered.contains(IdentityScope::Entitlement.name()));
///     assert!(error.source().is_none());
/// }
/// # Ok::<(), Bb1Bls12_381ArkworksDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bb1Bls12_381ArkworksDeclarationError {
    /// Upstream [`entropy_port::declaration::EntropyDeclarationError`] surfaced intact when holder draw-bound narrowing is refused.
    EntropyScope(EntropyDeclarationError),
    /// Upstream [`kem_port::declaration::KemDeclarationError`] surfaced intact when a `kem-port` declaration operation fails.
    KemDeclaration(KemDeclarationError),
    /// Candidate `(operation, delivery_purpose)` combination violates `kem-port` operation-purpose rules.
    InvalidOperationPurpose {
        /// Candidate `kem-port` operation.
        operation: KemOperation,
        /// Candidate optional delivery purpose.
        delivery_purpose: Option<DeliveryPurpose>,
    },
    /// Holder-assisted zero-price `DeliveryPurpose::Grant` was requested under `IdentityScope::Entitlement` (`CD-08`).
    HolderGrantRefusedUnderEntitlementScope {
        /// Candidate `kem-port` operation (`KemOperation::Reissue`).
        operation: KemOperation,
        /// Refused entitlement identity scope (`IdentityScope::Entitlement`).
        identity_scope: IdentityScope,
    },
    /// Inner `hashing-port` declaration identified a member other than [`HashingIdentifier::CtMerkle`].
    UnexpectedInnerHashingMember {
        /// Required inner hashing member (`HashingIdentifier::CtMerkle`).
        expected: HashingIdentifier,
        /// Actual inner hashing member supplied.
        actual: HashingIdentifier,
    },
    /// Inner `hashing-port` declaration lacked [`HashingSecurityTier::PostQuantumCategory5`].
    InsufficientInnerHashingSecurityTier {
        /// Required hashing security tier (`HashingSecurityTier::PostQuantumCategory5`).
        expected: HashingSecurityTier,
        /// Actual hashing security tier supplied.
        actual: HashingSecurityTier,
    },
    /// Inner `hashing-port` declaration did not admit [`HashingCustomizationMode::DomainSeparated`].
    MissingDomainSeparatedHashingMode {
        /// Inner hashing member whose declaration omitted `DomainSeparated`.
        member: HashingIdentifier,
    },
    /// Inner `kdf-port` declaration identified a member other than [`KdfIdentifier::Kmac256`].
    UnexpectedInnerKdfMember {
        /// Required inner KDF member (`KdfIdentifier::Kmac256`).
        expected: KdfIdentifier,
        /// Actual inner KDF member supplied.
        actual: KdfIdentifier,
    },
    /// Inner `kdf-port` declaration omitted a required domain profile from [`BB1_BLS12_381_ARKWORKS_INNER_KDF_PROFILES`].
    MissingInnerKdfDomainProfile {
        /// Inner KDF member whose declaration omitted `missing_profile`.
        member: KdfIdentifier,
        /// First missing required [`KdfDomainProfile`] in ascending canonical order.
        missing_profile: KdfDomainProfile,
    },
}

/// Fieldless collaborator dependencies for [`super::declare_bb1_bls12_381_arkworks_member`], holding zero collaborator handles because static declaration assembly invokes no port (`CR-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bb1Bls12_381ArkworksDeclarationDeps {}

/// Trusted control parameters for [`super::declare_bb1_bls12_381_arkworks_member`], supplying the enclosing `entropy-port` member draw bounds (`CR-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bb1Bls12_381ArkworksDeclarationParams {
    /// Member-admitted `entropy-port` draw bounds that must enclose `[BB1_BLS12_381_ARKWORKS_MIN_ENTROPY_DRAW_BYTES, BB1_BLS12_381_ARKWORKS_MAX_ENTROPY_DRAW_BYTES]` (`[32, 64]`).
    pub entropy_member_draw_bounds: EntropyDrawBounds,
}

/// Named two-arm return alias for [`super::declare_bb1_bls12_381_arkworks_member`].
pub type Bb1Bls12_381ArkworksDeclarationReturn =
    Result<Bb1Bls12_381ArkworksDeclaration, Bb1Bls12_381ArkworksDeclarationError>;

/// Named two-arm return alias for [`Bb1Bls12_381ArkworksDeclaration::resolve_stage_output_forms`].
pub type Bb1Bls12_381ArkworksStageOutputFormsReturn =
    Result<KemOutputSlotForms, Bb1Bls12_381ArkworksDeclarationError>;

/// Named two-arm return alias for [`Bb1Bls12_381ArkworksDeclaration::narrow_entropy_declaration`].
pub type Bb1Bls12_381ArkworksEntropyScopeReturn =
    Result<EntropyDeclaration, Bb1Bls12_381ArkworksDeclarationError>;

/// Named two-arm return alias for [`Bb1Bls12_381ArkworksDeclaration::verify_inner_hashing_declaration`].
pub type Bb1Bls12_381ArkworksHashingCheckReturn =
    Result<HashingIdentifier, Bb1Bls12_381ArkworksDeclarationError>;

/// Named two-arm return alias for [`Bb1Bls12_381ArkworksDeclaration::verify_inner_kdf_declaration`].
pub type Bb1Bls12_381ArkworksKdfCheckReturn =
    Result<KdfIdentifier, Bb1Bls12_381ArkworksDeclarationError>;

/// Named four-slot standalone function pointer type for [`super::declare_bb1_bls12_381_arkworks_member`].
pub type Bb1Bls12_381ArkworksDeclarationFn = fn(
    &Bb1Bls12_381ArkworksDeclarationDeps,
    Bb1Bls12_381ArkworksDeclarationParams,
    Bb1Bls12_381ArkworksSettings,
) -> Bb1Bls12_381ArkworksDeclarationReturn;
