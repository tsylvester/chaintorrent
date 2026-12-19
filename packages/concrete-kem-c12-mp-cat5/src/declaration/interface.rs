//! Public constants, closed domain and inner-family identifiers, validated inner-selection and static member declaration types, standalone four-slot resolution signature types, and secret-free declaration errors for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use entropy_port::declaration::{
    EntropyDeclaration, EntropyDrawBounds, EntropyDrawFormDescriptor, EntropyHandleScope,
    EntropyIdentifier, EntropyRequestFormDescriptor,
};
use hashing_port::declaration::{
    HashingByteInputRole, HashingCustomizationMode, HashingIdentifier, HashingOperationKind,
    HashingSecurityTier,
};
use kdf_port::declaration::{
    KdfCrossSlotRelation, KdfDomainProfile, KdfIdentifier, KdfOperationMode,
    KdfOutputWidthDescriptor,
};
use kem_port::declaration::{KemIdentifier, KemMemberDeclaration, KemOutputSlotForms};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteKemConstructionIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};

use crate::settings::{C12_MP_CAT5_MEMBER_IDENTIFIER, C12MpCat5Settings};

pub use super::interface_error::C12MpCat5DeclarationError;

/// Fixed `kem-port` member identifier bound to `concrete-kem-c12-mp-cat5` (`KemIdentifier::C12MpCat5`, aligned with [`crate::settings`]).
pub const C12_MP_CAT5_DECLARATION_MEMBER: KemIdentifier = C12_MP_CAT5_MEMBER_IDENTIFIER;

/// Fixed algebraic capability choice realized by `concrete-kem-c12-mp-cat5` (`AlgebraicCapabilityChoice::ModuleLweCat5`).
pub const C12_MP_CAT5_CAPABILITY_CHOICE: AlgebraicCapabilityChoice =
    AlgebraicCapabilityChoice::ModuleLweCat5;

/// Fixed credential identity scope supported by pure post-quantum Category 5 `C12-MP` (`IdentityScope::Asset`, `CD-08`).
pub const C12_MP_CAT5_IDENTITY_SCOPE: IdentityScope = IdentityScope::Asset;

/// Sole credential-KEM suite form admitted by `concrete-kem-c12-mp-cat5` (`CredentialForm::C12MpCat5Asset`).
pub const C12_MP_CAT5_CREDENTIAL_FORM: CredentialForm = CredentialForm::C12MpCat5Asset;

/// Fixed compatibility-suite KEM construction realized by `concrete-kem-c12-mp-cat5` (`SuiteKemConstructionIdentifier::C12Mp`).
pub const C12_MP_CAT5_SUITE_CONSTRUCTION: SuiteKemConstructionIdentifier =
    SuiteKemConstructionIdentifier::C12Mp;

/// Fixed compatibility-statement form required by pure post-quantum Category 5 `C12-MP` (`CompatibilityStatementFormDescriptor::PurePostQuantumLattice`).
pub const C12_MP_CAT5_STATEMENT_FORM: CompatibilityStatementFormDescriptor =
    CompatibilityStatementFormDescriptor::PurePostQuantumLattice;

/// Inclusive `32`-byte (`256`-bit) minimum secret entropy draw width required by Category 5 `C12-MP` (`CR-08`).
pub const C12_MP_CAT5_MIN_ENTROPY_DRAW_BYTES: usize = 32;

/// Inclusive `512`-byte (`4,096`-bit) maximum secret entropy draw width scoping Category 5 `C12-MP` `EntropyHandleScope` to one eighth of the `4 KiB` family ceiling (`CR-08`).
pub const C12_MP_CAT5_MAX_ENTROPY_DRAW_BYTES: usize = 512;

/// Fixed inner `entropy-port` member selection (`EntropyIdentifier::Os`, `CR-08`).
pub const C12_MP_CAT5_INNER_ENTROPY_MEMBER: EntropyIdentifier = EntropyIdentifier::Os;

/// Fixed inner `hashing-port` member selection (`HashingIdentifier::CtMerkle`, `CR-08`).
pub const C12_MP_CAT5_INNER_HASHING_MEMBER: HashingIdentifier = HashingIdentifier::CtMerkle;

/// Fixed Category 5 security tier required on the inner `hashing-port` selection (`HashingSecurityTier::PostQuantumCategory5`, `CR-08`).
pub const C12_MP_CAT5_HASHING_SECURITY_TIER: HashingSecurityTier =
    HashingSecurityTier::PostQuantumCategory5;

/// Fixed domain-separated customization mode required on the inner `hashing-port` selection (`HashingCustomizationMode::DomainSeparated`, `CR-08`).
pub const C12_MP_CAT5_HASHING_CUSTOMIZATION_MODE: HashingCustomizationMode =
    HashingCustomizationMode::DomainSeparated;

/// Fixed byte-only input payload role required on inner `hashing-port` digest and XOF calls (`HashingByteInputRole::DomainMessage`, `CR-08`).
pub const C12_MP_CAT5_HASHING_INPUT_ROLE: HashingByteInputRole =
    HashingByteInputRole::DomainMessage;

/// Fixed inner `hashing-port` operations invoked by Category 5 `C12-MP` in strictly ascending `Ord` and `wire_code` order (`CR-08`).
pub const C12_MP_CAT5_HASHING_OPERATIONS: [HashingOperationKind; 2] = [
    HashingOperationKind::DigestBytes64,
    HashingOperationKind::ExpandXof,
];

/// Minimum `131_072`-byte (`128 KiB`) public and secret XOF output ceiling required on the inner `hashing-port` declaration (`CR-08`).
pub const C12_MP_CAT5_MIN_HASHING_XOF_CEILING_BYTES: usize = 131_072;

/// Fixed inner `kdf-port` member selection (`KdfIdentifier::Kmac256`, `CR-08`).
pub const C12_MP_CAT5_INNER_KDF_MEMBER: KdfIdentifier = KdfIdentifier::Kmac256;

/// Fixed single-key domain-separated derivation mode required on the inner `kdf-port` selection (`KdfOperationMode::DomainSeparatedDerivation`, `CR-08`).
pub const C12_MP_CAT5_KDF_OPERATION_MODE: KdfOperationMode =
    KdfOperationMode::DomainSeparatedDerivation;

/// Fixed `C12-MP` encapsulated-key domain profile required on the inner `kdf-port` selection (`KdfDomainProfile::KemEncapsulatedKey`, `"ct.kem.encaps.v1"`, `CR-08`).
pub const C12_MP_CAT5_KDF_ENCAPS_PROFILE: KdfDomainProfile = KdfDomainProfile::KemEncapsulatedKey;

/// Fixed `512`-bit (`64`-byte) output width descriptor required for Category 5 `C12-MP` encapsulated keys (`KdfOutputWidthDescriptor::Bits512`, `CR-08`).
pub const C12_MP_CAT5_KDF_ENCAPS_WIDTH: KdfOutputWidthDescriptor =
    KdfOutputWidthDescriptor::Bits512;

/// Fixed cross-slot width and lattice encapsulated-key form relation required on the inner `kdf-port` selection (`KdfCrossSlotRelation::KemEncapsulatedLatticeWidthAndForm`, `CR-08`).
pub const C12_MP_CAT5_KDF_CROSS_SLOT_RELATION: KdfCrossSlotRelation =
    KdfCrossSlotRelation::KemEncapsulatedLatticeWidthAndForm;

/// Closed identifier naming every identifier domain in [`super`] for typed boundary refusals (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum C12MpCat5DeclarationDomain {
    /// Declaration domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Inner collaborator family identifier set (`"inner_family"`, wire code `2_u8`).
    InnerFamily,
}

/// Two-arm boundary admission return type for [`C12MpCat5DeclarationDomain`].
pub type C12MpCat5DeclarationDomainAdmissionReturn =
    Result<C12MpCat5DeclarationDomain, C12MpCat5DeclarationError>;

/// Closed identifier naming the three fixed inner collaborator families required by `concrete-kem-c12-mp-cat5`, holding zero pairing, hash-to-scalar, or store variants (`1_u8..=3_u8`, `CR-08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-08, BRANCH-DECLARATION-IDENTIFIER-SPELLING, BRANCH-DECLARATION-IDENTIFIER-WIRE-CODE, BRANCH-DECLARATION-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-DECLARATION-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// // Contract: C12MpCat5InnerFamily exposes exclusively Entropy, Hashing, and Kdf across wire codes 1..=3, admits canonical spellings, and refuses pairing collaborator names closed.
/// // Arrange: C12MpCat5InnerFamily::ALL and unrecognized boundary spelling "pairing_capability".
/// // Act: inspect spellings and wire codes across ALL, admit "kdf_port", and evaluate try_from_name on "pairing_capability".
/// // Assert: spellings equal ["entropy_port", "hashing_port", "kdf_port"], wire codes equal [1, 2, 3], "kdf_port" admits to Ok(Kdf), and "pairing_capability" returns Err(UnknownIdentifierName).
/// use concrete_kem_c12_mp_cat5::declaration::{
///     C12MpCat5DeclarationDomain, C12MpCat5DeclarationError, C12MpCat5InnerFamily,
/// };
///
/// // Arrange
/// let all = C12MpCat5InnerFamily::ALL;
///
/// // Act
/// let spellings = all.map(C12MpCat5InnerFamily::name);
/// let codes = all.map(C12MpCat5InnerFamily::wire_code);
/// let admitted = C12MpCat5InnerFamily::try_from_name("kdf_port")?;
/// let refused = C12MpCat5InnerFamily::try_from_name("pairing_capability");
///
/// // Assert
/// assert_eq!(spellings, ["entropy_port", "hashing_port", "kdf_port"]);
/// assert_eq!(codes, [1_u8, 2_u8, 3_u8]);
/// assert_eq!(admitted, C12MpCat5InnerFamily::Kdf);
/// assert_eq!(
///     refused,
///     Err(C12MpCat5DeclarationError::UnknownIdentifierName {
///         domain: C12MpCat5DeclarationDomain::InnerFamily,
///         unrecognized_name: String::from("pairing_capability"),
///     })
/// );
/// # Ok::<(), C12MpCat5DeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum C12MpCat5InnerFamily {
    /// Operating-system randomness family (`"entropy_port"`, wire code `1_u8`).
    Entropy,
    /// Post-quantum Category 5 hashing and XOF family (`"hashing_port"`, wire code `2_u8`).
    Hashing,
    /// Post-quantum Option H1 `KMAC256` key-derivation family (`"kdf_port"`, wire code `3_u8`).
    Kdf,
}

/// Two-arm boundary admission return type for [`C12MpCat5InnerFamily`].
pub type C12MpCat5InnerFamilyAdmissionReturn =
    Result<C12MpCat5InnerFamily, C12MpCat5DeclarationError>;

/// Constructor input parameters validated by [`C12MpCat5InnerSelections::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct C12MpCat5InnerSelectionsConstructorParams {
    /// Closed set of inner collaborator families declared by `concrete-kem-c12-mp-cat5` (`{ Entropy, Hashing, Kdf }`).
    pub declared_families: BTreeSet<C12MpCat5InnerFamily>,
    /// Selected inner `entropy-port` member identifier (`EntropyIdentifier::Os`).
    pub entropy_member: EntropyIdentifier,
    /// Narrowed secret entropy draw-width interval (`32..=512` bytes).
    pub entropy_draw_bounds: EntropyDrawBounds,
    /// Holder least-authority `EntropyHandleScope` matching `entropy_draw_bounds`.
    pub entropy_handle_scope: EntropyHandleScope,
    /// Selected inner `hashing-port` member identifier (`HashingIdentifier::CtMerkle`).
    pub hashing_member: HashingIdentifier,
    /// Required inner `hashing-port` security tier (`HashingSecurityTier::PostQuantumCategory5`).
    pub hashing_security_tier: HashingSecurityTier,
    /// Required inner `hashing-port` domain-customization mode (`HashingCustomizationMode::DomainSeparated`).
    pub hashing_customization_mode: HashingCustomizationMode,
    /// Required inner `hashing-port` byte-input role (`HashingByteInputRole::DomainMessage`).
    pub hashing_byte_input_role: HashingByteInputRole,
    /// Closed set of inner `hashing-port` operations invoked by Category 5 `C12-MP` (`{ DigestBytes64, ExpandXof }`).
    pub hashing_operations: BTreeSet<HashingOperationKind>,
    /// Minimum public and secret XOF output byte ceiling required on the inner `hashing-port` declaration (`131_072`).
    pub min_hashing_xof_ceiling_bytes: usize,
    /// Selected inner `kdf-port` member identifier (`KdfIdentifier::Kmac256`).
    pub kdf_member: KdfIdentifier,
    /// Required inner `kdf-port` invocation mode (`KdfOperationMode::DomainSeparatedDerivation`).
    pub kdf_operation_mode: KdfOperationMode,
    /// Required inner `kdf-port` domain profile (`KdfDomainProfile::KemEncapsulatedKey`).
    pub kdf_domain_profile: KdfDomainProfile,
    /// Required inner `kdf-port` output-width descriptor (`KdfOutputWidthDescriptor::Bits512`).
    pub kdf_output_width: KdfOutputWidthDescriptor,
    /// Required inner `kdf-port` cross-slot relation (`KdfCrossSlotRelation::KemEncapsulatedLatticeWidthAndForm`).
    pub kdf_cross_slot_relation: KdfCrossSlotRelation,
}

/// Validated fixed inner-family selection profile for Category 5 `[MP12]` `Module-LWE` `C12-MP` (`CR-08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-08, BRANCH-INNER-SELECTIONS-ADMIT-CANONICAL, BRANCH-INNER-SELECTIONS-GETTERS, BRANCH-INNER-SELECTIONS-ENTROPY-FORM-ADMITTED, BRANCH-INNER-SELECTIONS-ENTROPY-FORM-OUT-OF-SCOPE
/// // Contract: C12MpCat5InnerSelections::try_new seals canonical Category 5 inner family selections, exposes read-only getters, constructs memory-only 32..=512-byte entropy forms, and refuses out-of-scope entropy widths.
/// // Arrange: canonical 1..=4096 member bounds narrowed to 32..=512 holder bounds and canonical CtMerkle / Kmac256 C12MpCat5InnerSelectionsConstructorParams.
/// // Act: construct C12MpCat5InnerSelections via try_new, inspect getters, and evaluate expected_entropy_request_form(64), expected_entropy_draw_form(64), and expected_entropy_request_form(16).
/// // Assert: getters match Os, CtMerkle, and Kmac256, 64-byte forms return FreshDraw(64) and MemoryOnly EntropyDraw SecretRandomBytes(64), and 16 bytes returns Err(EntropyDrawWidthOutOfScope).
/// use std::collections::BTreeSet;
///
/// use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
/// use concrete_kem_c12_mp_cat5::declaration::{
///     C12_MP_CAT5_HASHING_CUSTOMIZATION_MODE, C12_MP_CAT5_HASHING_INPUT_ROLE,
///     C12_MP_CAT5_HASHING_OPERATIONS, C12_MP_CAT5_HASHING_SECURITY_TIER,
///     C12_MP_CAT5_INNER_ENTROPY_MEMBER, C12_MP_CAT5_INNER_HASHING_MEMBER,
///     C12_MP_CAT5_INNER_KDF_MEMBER, C12_MP_CAT5_KDF_CROSS_SLOT_RELATION,
///     C12_MP_CAT5_KDF_ENCAPS_PROFILE, C12_MP_CAT5_KDF_ENCAPS_WIDTH,
///     C12_MP_CAT5_KDF_OPERATION_MODE, C12_MP_CAT5_MAX_ENTROPY_DRAW_BYTES,
///     C12_MP_CAT5_MIN_ENTROPY_DRAW_BYTES, C12_MP_CAT5_MIN_HASHING_XOF_CEILING_BYTES,
///     C12MpCat5DeclarationError, C12MpCat5InnerFamily, C12MpCat5InnerSelections,
///     C12MpCat5InnerSelectionsConstructorParams,
/// };
/// use entropy_port::declaration::{
///     EntropyDrawBounds, EntropyDrawBoundsConstructorParams, EntropyDrawFormDescriptor,
///     EntropyHandleScope, EntropyHandleScopeConstructorParams, EntropyRequestFormDescriptor,
///     MAX_ENTROPY_DRAW_BYTE_LENGTH, MIN_ENTROPY_DRAW_BYTE_LENGTH,
/// };
///
/// // Arrange
/// let member_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: MIN_ENTROPY_DRAW_BYTE_LENGTH,
///     max_draw_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
/// })
/// .map_err(C12MpCat5DeclarationError::EntropyDeclaration)?;
/// let holder_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: C12_MP_CAT5_MIN_ENTROPY_DRAW_BYTES,
///     max_draw_byte_length: C12_MP_CAT5_MAX_ENTROPY_DRAW_BYTES,
/// })
/// .map_err(C12MpCat5DeclarationError::EntropyDeclaration)?;
/// let handle_scope = EntropyHandleScope::try_new(EntropyHandleScopeConstructorParams {
///     member_draw_bounds: member_bounds,
///     holder_draw_bounds: holder_bounds,
/// })
/// .map_err(C12MpCat5DeclarationError::EntropyDeclaration)?;
///
/// // Act
/// let selections = C12MpCat5InnerSelections::try_new(C12MpCat5InnerSelectionsConstructorParams {
///     declared_families: BTreeSet::from(C12MpCat5InnerFamily::ALL),
///     entropy_member: C12_MP_CAT5_INNER_ENTROPY_MEMBER,
///     entropy_draw_bounds: holder_bounds,
///     entropy_handle_scope: handle_scope,
///     hashing_member: C12_MP_CAT5_INNER_HASHING_MEMBER,
///     hashing_security_tier: C12_MP_CAT5_HASHING_SECURITY_TIER,
///     hashing_customization_mode: C12_MP_CAT5_HASHING_CUSTOMIZATION_MODE,
///     hashing_byte_input_role: C12_MP_CAT5_HASHING_INPUT_ROLE,
///     hashing_operations: BTreeSet::from(C12_MP_CAT5_HASHING_OPERATIONS),
///     min_hashing_xof_ceiling_bytes: C12_MP_CAT5_MIN_HASHING_XOF_CEILING_BYTES,
///     kdf_member: C12_MP_CAT5_INNER_KDF_MEMBER,
///     kdf_operation_mode: C12_MP_CAT5_KDF_OPERATION_MODE,
///     kdf_domain_profile: C12_MP_CAT5_KDF_ENCAPS_PROFILE,
///     kdf_output_width: C12_MP_CAT5_KDF_ENCAPS_WIDTH,
///     kdf_cross_slot_relation: C12_MP_CAT5_KDF_CROSS_SLOT_RELATION,
/// })?;
/// let request_form = selections.expected_entropy_request_form(64)?;
/// let draw_form = selections.expected_entropy_draw_form(64)?;
/// let out_of_scope = selections.expected_entropy_request_form(16);
///
/// // Assert
/// assert_eq!(selections.entropy_member(), C12_MP_CAT5_INNER_ENTROPY_MEMBER);
/// assert_eq!(selections.hashing_member(), C12_MP_CAT5_INNER_HASHING_MEMBER);
/// assert_eq!(selections.kdf_member(), C12_MP_CAT5_INNER_KDF_MEMBER);
/// assert_eq!(request_form, EntropyRequestFormDescriptor::FreshDraw { draw_byte_length: 64 });
/// assert_eq!(draw_form, EntropyDrawFormDescriptor::SecretRandomBytes { draw_byte_length: 64 });
/// assert_eq!(draw_form.secret_form_descriptor().material_kind(), SecretMaterialKind::EntropyDraw);
/// assert_eq!(draw_form.custody_class(), SecretCustodyClass::MemoryOnly);
/// assert_eq!(
///     out_of_scope,
///     Err(C12MpCat5DeclarationError::EntropyDrawWidthOutOfScope {
///         requested_draw_bytes: 16,
///         allowed_bounds: holder_bounds,
///     })
/// );
/// # Ok::<(), C12MpCat5DeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct C12MpCat5InnerSelections {
    /// Validated closed set of declared inner families (`{ Entropy, Hashing, Kdf }`).
    pub(super) declared_families: BTreeSet<C12MpCat5InnerFamily>,
    /// Validated inner `entropy-port` member (`EntropyIdentifier::Os`).
    pub(super) entropy_member: EntropyIdentifier,
    /// Validated narrowed entropy draw-width interval (`32..=512` bytes).
    pub(super) entropy_draw_bounds: EntropyDrawBounds,
    /// Validated holder `EntropyHandleScope` (`32..=512` bytes).
    pub(super) entropy_handle_scope: EntropyHandleScope,
    /// Validated inner `hashing-port` member (`HashingIdentifier::CtMerkle`).
    pub(super) hashing_member: HashingIdentifier,
    /// Validated Category 5 hashing security tier (`PostQuantumCategory5`).
    pub(super) hashing_security_tier: HashingSecurityTier,
    /// Validated domain-separated hashing customization mode (`DomainSeparated`).
    pub(super) hashing_customization_mode: HashingCustomizationMode,
    /// Validated byte-only hashing input role (`DomainMessage`).
    pub(super) hashing_byte_input_role: HashingByteInputRole,
    /// Validated inner hashing operation set (`{ DigestBytes64, ExpandXof }`).
    pub(super) hashing_operations: BTreeSet<HashingOperationKind>,
    /// Validated `131_072`-byte XOF output ceiling floor.
    pub(super) min_hashing_xof_ceiling_bytes: usize,
    /// Validated inner `kdf-port` member (`KdfIdentifier::Kmac256`).
    pub(super) kdf_member: KdfIdentifier,
    /// Validated single-key KDF operation mode (`DomainSeparatedDerivation`).
    pub(super) kdf_operation_mode: KdfOperationMode,
    /// Validated KDF domain profile (`KemEncapsulatedKey`).
    pub(super) kdf_domain_profile: KdfDomainProfile,
    /// Validated `512`-bit KDF output-width descriptor (`Bits512`).
    pub(super) kdf_output_width: KdfOutputWidthDescriptor,
    /// Validated KDF cross-slot relation (`KemEncapsulatedLatticeWidthAndForm`).
    pub(super) kdf_cross_slot_relation: KdfCrossSlotRelation,
}

/// Two-arm construction return type for [`C12MpCat5InnerSelections::try_new`].
pub type C12MpCat5InnerSelectionsConstructReturn =
    Result<C12MpCat5InnerSelections, C12MpCat5DeclarationError>;

/// Two-arm form-resolution return type for [`C12MpCat5InnerSelections::expected_entropy_request_form`].
pub type C12MpCat5EntropyRequestFormReturn =
    Result<EntropyRequestFormDescriptor, C12MpCat5DeclarationError>;

/// Two-arm form-resolution return type for [`C12MpCat5InnerSelections::expected_entropy_draw_form`].
pub type C12MpCat5EntropyDrawFormReturn =
    Result<EntropyDrawFormDescriptor, C12MpCat5DeclarationError>;

/// Constructor input parameters validated by [`C12MpCat5Declaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct C12MpCat5DeclarationConstructorParams {
    /// Boundary-validated zero-setting configuration value from [`crate::settings`].
    pub settings: C12MpCat5Settings,
    /// Canonical `kem-port` member declaration expected to identify `KemIdentifier::C12MpCat5`.
    pub kem_declaration: KemMemberDeclaration,
    /// Validated Category 5 `C12-MP` inner-family selection profile.
    pub inner_selections: C12MpCat5InnerSelections,
}

/// Validated static Category 5 `[MP12]` `Module-LWE` `C12-MP` member declaration (`CD-08`, `CR-08`).
///
/// # Examples
///
/// ```
/// // Covers: CD-08, CR-08, BRANCH-DECLARATION-TRY-NEW-ADMIT-VALID, BRANCH-DECLARATION-STATIC-PROJECTIONS, BRANCH-STAGE-PLAN-ADMIT-ASSET-OPERATION-AND-COMMIT-MODE, BRANCH-STAGE-PLAN-REFUSE-HOLDER-GRANT-UNDER-ENTITLEMENT-SCOPE
/// // Contract: C12MpCat5Declaration projects Asset-only O(1) capsule and unbounded-hop reissue invariants with zero pairing collaborators, admits Asset-scope holder-assisted grants, and refuses Entitlement-scope grants.
/// // Arrange: zero-setting C12MpCat5Settings, resolved C12MpCat5Declaration, Asset-scoped Reissue Grant KemStagePlanParams, and Entitlement-scoped Reissue Grant KemStagePlanParams.
/// // Act: inspect static projections and evaluate admit_stage_plan_params on both stage plans.
/// // Assert: projections report Asset, AssetScope, SupplyIndependentConstant, Unbounded, and uses_pairing_collaborators == false; Asset grant returns Ok(Some(HolderAssistedGrantEmission)); Entitlement grant returns Err(HolderAssistedGrantRefusedForEntitlementScope).
/// use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
/// use concrete_kem_c12_mp_cat5::declaration::{
///     C12MpCat5DeclarationError, ResolveC12MpCat5DeclarationDeps,
///     ResolveC12MpCat5DeclarationParams, ResolveC12MpCat5DeclarationPayload,
///     resolve_c12_mp_cat5_declaration,
/// };
/// use concrete_kem_c12_mp_cat5::settings::{
///     AdmitC12MpCat5SettingsDeps, AdmitC12MpCat5SettingsParams, admit_c12_mp_cat5_settings,
/// };
/// use kem_port::declaration::{
///     KemCapsuleGeometry, KemIdentifier, KemOperation, KemReissueHopBound, KemStagePlanParams,
/// };
/// use protocol_products::credential_forms::IdentityScope;
/// use protocol_products::delivery_statements::DeliveryPurpose;
///
/// // Arrange
/// let settings = admit_c12_mp_cat5_settings(
///     &AdmitC12MpCat5SettingsDeps {},
///     AdmitC12MpCat5SettingsParams {
///         expected_member: KemIdentifier::C12MpCat5,
///     },
///     serde_json::json!({}),
/// )
/// .expect("empty JSON object satisfies zero-setting admission")
/// .settings;
/// let resolved = resolve_c12_mp_cat5_declaration(
///     &ResolveC12MpCat5DeclarationDeps {},
///     ResolveC12MpCat5DeclarationParams {
///         expected_member: KemIdentifier::C12MpCat5,
///     },
///     ResolveC12MpCat5DeclarationPayload { settings },
/// )?;
/// let declaration = resolved.declaration;
/// let asset_grant = KemStagePlanParams {
///     operation: KemOperation::Reissue,
///     identity_scope: IdentityScope::Asset,
///     delivery_purpose: Some(DeliveryPurpose::Grant),
/// };
/// let entitlement_grant = KemStagePlanParams {
///     operation: KemOperation::Reissue,
///     identity_scope: IdentityScope::Entitlement,
///     delivery_purpose: Some(DeliveryPurpose::Grant),
/// };
///
/// // Act
/// let admitted_grant = declaration.admit_stage_plan_params(asset_grant)?;
/// let refused_grant = declaration.admit_stage_plan_params(entitlement_grant);
///
/// // Assert
/// assert_eq!(declaration.identity_scope(), IdentityScope::Asset);
/// assert_eq!(declaration.single_use_scope(), SingleUseScope::AssetScope);
/// assert_eq!(declaration.capsule_geometry(), KemCapsuleGeometry::SupplyIndependentConstant);
/// assert_eq!(declaration.reissue_hop_bound(), KemReissueHopBound::Unbounded);
/// assert!(!declaration.uses_pairing_collaborators());
/// assert_eq!(admitted_grant, Some(SingleUseCommitMode::HolderAssistedGrantEmission));
/// assert_eq!(
///     refused_grant,
///     Err(C12MpCat5DeclarationError::HolderAssistedGrantRefusedForEntitlementScope)
/// );
/// # Ok::<(), C12MpCat5DeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct C12MpCat5Declaration {
    /// Validated zero-setting configuration value for `KemIdentifier::C12MpCat5`.
    pub(super) settings: C12MpCat5Settings,
    /// Validated canonical `KemMemberDeclaration` for `KemIdentifier::C12MpCat5`.
    pub(super) kem_declaration: KemMemberDeclaration,
    /// Validated fixed inner-family selections (`Entropy`, `Hashing`, `Kdf`).
    pub(super) inner_selections: C12MpCat5InnerSelections,
}

/// Two-arm construction return type for [`C12MpCat5Declaration::try_new`].
pub type C12MpCat5DeclarationConstructReturn =
    Result<C12MpCat5Declaration, C12MpCat5DeclarationError>;

/// Two-arm output-slot form resolution return type for [`C12MpCat5Declaration::compute_output_slot_forms`].
pub type C12MpCat5OutputFormsReturn = Result<KemOutputSlotForms, C12MpCat5DeclarationError>;

/// Two-arm stage-plan admission return type for [`C12MpCat5Declaration::admit_stage_plan_params`].
pub type C12MpCat5StagePlanAdmissionReturn =
    Result<Option<SingleUseCommitMode>, C12MpCat5DeclarationError>;

/// Two-arm holder-scoped inner entropy declaration admission return type for [`C12MpCat5Declaration::admit_inner_entropy_declaration`].
pub type C12MpCat5ScopedEntropyDeclarationReturn =
    Result<EntropyDeclaration, C12MpCat5DeclarationError>;

/// Two-arm inner hashing declaration admission return type for [`C12MpCat5Declaration::admit_inner_hashing_declaration`].
pub type C12MpCat5HashingAdmissionReturn = Result<HashingIdentifier, C12MpCat5DeclarationError>;

/// Two-arm inner KDF declaration admission return type for [`C12MpCat5Declaration::admit_inner_kdf_declaration`].
pub type C12MpCat5KdfAdmissionReturn = Result<KdfIdentifier, C12MpCat5DeclarationError>;

/// Collaborator dependencies for [`super::resolve_c12_mp_cat5_declaration`], holding zero handles because Category 5 `C12-MP` declaration resolution is static and in-process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolveC12MpCat5DeclarationDeps {}

/// Trusted control parameters for [`super::resolve_c12_mp_cat5_declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolveC12MpCat5DeclarationParams {
    /// Plan-selected `kem-port` member identifier expected to match [`C12_MP_CAT5_DECLARATION_MEMBER`].
    pub expected_member: KemIdentifier,
}

/// Validated settings payload consumed by [`super::resolve_c12_mp_cat5_declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolveC12MpCat5DeclarationPayload {
    /// Boundary-admitted zero-setting configuration value from [`crate::settings`].
    pub settings: C12MpCat5Settings,
}

/// Success arm of [`ResolveC12MpCat5DeclarationReturn`] carrying the validated [`C12MpCat5Declaration`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolveC12MpCat5DeclarationSuccessReturn {
    /// Validated static Category 5 `C12-MP` member declaration.
    pub declaration: C12MpCat5Declaration,
}

/// Error arm of [`ResolveC12MpCat5DeclarationReturn`].
pub type ResolveC12MpCat5DeclarationErrorReturn = C12MpCat5DeclarationError;

/// Two-arm return type for [`super::resolve_c12_mp_cat5_declaration`].
pub type ResolveC12MpCat5DeclarationReturn =
    Result<ResolveC12MpCat5DeclarationSuccessReturn, ResolveC12MpCat5DeclarationErrorReturn>;

/// Standalone four-slot function pointer signature for [`super::resolve_c12_mp_cat5_declaration`].
///
/// # Examples
///
/// ```
/// // Covers: CD-08, CR-08, BRANCH-RESOLVE-STATIC-DECLARATION-ADMITTED, BRANCH-RESOLVE-REFUSE-MEMBER-SELECTION-MISMATCH
/// // Contract: resolve_c12_mp_cat5_declaration conforms to ResolveC12MpCat5DeclarationFn, resolves the static C12MpCat5Declaration for KemIdentifier::C12MpCat5, and refuses foreign member selections closed.
/// // Arrange: ResolveC12MpCat5DeclarationFn binding, validated zero-setting C12MpCat5Settings, C12MpCat5 params, and foreign C12MpCat3 params.
/// // Act: invoke resolve_c12_mp_cat5_declaration via the function pointer on both parameter records.
/// // Assert: C12MpCat5 returns Ok carrying C12MpCat5Declaration for KemIdentifier::C12MpCat5, and C12MpCat3 returns Err(MemberSelectionMismatch).
/// use concrete_kem_c12_mp_cat5::declaration::{
///     C12MpCat5DeclarationError, ResolveC12MpCat5DeclarationDeps,
///     ResolveC12MpCat5DeclarationFn, ResolveC12MpCat5DeclarationParams,
///     ResolveC12MpCat5DeclarationPayload, resolve_c12_mp_cat5_declaration,
/// };
/// use concrete_kem_c12_mp_cat5::settings::{
///     C12MpCat5Settings, C12MpCat5SettingsConstructorParams,
/// };
/// use kem_port::declaration::KemIdentifier;
///
/// // Arrange
/// let resolve: ResolveC12MpCat5DeclarationFn = resolve_c12_mp_cat5_declaration;
/// let settings = C12MpCat5Settings::try_new(C12MpCat5SettingsConstructorParams {
///     expected_member: KemIdentifier::C12MpCat5,
///     raw_document: serde_json::json!({}),
/// })
/// .expect("empty JSON object satisfies zero-setting admission");
/// let deps = ResolveC12MpCat5DeclarationDeps {};
/// let payload = ResolveC12MpCat5DeclarationPayload { settings };
///
/// // Act
/// let ok_outcome = resolve(
///     &deps,
///     ResolveC12MpCat5DeclarationParams {
///         expected_member: KemIdentifier::C12MpCat5,
///     },
///     payload,
/// )?;
/// let err_outcome = resolve(
///     &deps,
///     ResolveC12MpCat5DeclarationParams {
///         expected_member: KemIdentifier::C12MpCat3,
///     },
///     payload,
/// );
///
/// // Assert
/// assert_eq!(ok_outcome.declaration.member_identifier(), KemIdentifier::C12MpCat5);
/// assert_eq!(
///     err_outcome,
///     Err(C12MpCat5DeclarationError::MemberSelectionMismatch {
///         expected: KemIdentifier::C12MpCat5,
///         actual: KemIdentifier::C12MpCat3,
///     })
/// );
/// # Ok::<(), C12MpCat5DeclarationError>(())
/// ```
pub type ResolveC12MpCat5DeclarationFn = fn(
    &ResolveC12MpCat5DeclarationDeps,
    ResolveC12MpCat5DeclarationParams,
    ResolveC12MpCat5DeclarationPayload,
) -> ResolveC12MpCat5DeclarationReturn;
