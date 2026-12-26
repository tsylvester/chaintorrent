//! Static classical confinement constants, closed inner-selection classifier, validated
//! declaration value object, and standalone four-slot declaration signature types for [`super`].

use crate::settings::Blake3KeyedSettings;
use kdf_port::declaration::{KdfDeclarationError, KdfIdentifier, KdfMemberDeclaration};
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::SuiteKdfIdentifier;
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};

/// Fixed `kdf-port` member identifier for classical `BLAKE3` keyed derivation
/// ([`KdfIdentifier::Blake3Keyed`]).
pub const BLAKE3_KEYED_KDF_IDENTIFIER: KdfIdentifier = KdfIdentifier::Blake3Keyed;

/// Fixed compatibility-suite KDF identifier for classical `BLAKE3` keyed derivation
/// ([`SuiteKdfIdentifier::Blake3Keyed`], where `is_option_h1_post_quantum_capable() == false`).
pub const BLAKE3_KEYED_SUITE_KDF: SuiteKdfIdentifier = SuiteKdfIdentifier::Blake3Keyed;

/// Fixed sidecar wrap-suite identifier for classical `BLAKE3` keyed derivation
/// ([`SidecarWrapSuiteIdentifier::Blake3KeyedClassical`]).
pub const BLAKE3_KEYED_SIDECAR_WRAP_SUITE: SidecarWrapSuiteIdentifier =
    SidecarWrapSuiteIdentifier::Blake3KeyedClassical;

/// Admitted classical algebraic capability choices for [`KdfIdentifier::Blake3Keyed`] in strictly
/// ascending `Ord` and `wire_code` order matching [`AlgebraicCapabilityChoice::ALL`], excluding
/// `ModuleLweCat5`, `DualModuleLweBls12_381`, and `ModuleLweCat3`.
pub const BLAKE3_KEYED_ADMITTED_CAPABILITY_CHOICES: [AlgebraicCapabilityChoice; 2] = [
    AlgebraicCapabilityChoice::Bls12_381,
    AlgebraicCapabilityChoice::Bn254,
];

/// Admitted classical credential forms for [`KdfIdentifier::Blake3Keyed`] in strictly ascending
/// `Ord` and `wire_code` order matching [`CredentialForm::ALL`], excluding `C12MpCat5Asset`,
/// `AlternativeDDualEntitlement`, and `C12MpCat3Asset`.
pub const BLAKE3_KEYED_ADMITTED_CREDENTIAL_FORMS: [CredentialForm; 4] = [
    CredentialForm::BonehBoyenBls12_381Asset,
    CredentialForm::BonehBoyenBls12_381Entitlement,
    CredentialForm::BonehBoyenBn254Asset,
    CredentialForm::BonehBoyenBn254Entitlement,
];

const _: () = assert!(!BLAKE3_KEYED_SUITE_KDF.is_option_h1_post_quantum_capable());
const _: () = assert!(!BLAKE3_KEYED_KDF_IDENTIFIER.is_post_quantum_capable());
const _: () = assert!(
    BLAKE3_KEYED_KDF_IDENTIFIER
        .to_suite_kdf_identifier()
        .wire_code()
        == BLAKE3_KEYED_SUITE_KDF.wire_code()
);
const _: () = assert!(
    BLAKE3_KEYED_KDF_IDENTIFIER
        .to_sidecar_wrap_suite()
        .wire_code()
        == BLAKE3_KEYED_SIDECAR_WRAP_SUITE.wire_code()
);

/// Closed single-variant inner-selection classifier making the leaf position of classical
/// `BLAKE3` keyed derivation explicit in the pre-fold declaration graph without optional fields
/// or placeholder vectors.
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v2, CR-11, BRANCH-INNER-SELECTIONS-NONE, BRANCH-CLOSED-SET-ORDER
/// // Contract: Blake3KeyedInnerSelections::ALL holds solely None, maps None to "none" and 0 inner families, and orders deterministically in BTreeSet.
/// // Arrange: Blake3KeyedInnerSelections::ALL.
/// // Act: project name() and inner_family_count(), and collect ALL into a BTreeSet.
/// // Assert: ALL equals [None], name() is "none", inner_family_count() is 0, and BTreeSet iteration matches ALL.
/// use std::collections::BTreeSet;
/// use concrete_kdf_blake3_keyed::declaration::Blake3KeyedInnerSelections;
///
/// // Arrange
/// let all = Blake3KeyedInnerSelections::ALL;
///
/// // Act
/// let names = all.map(Blake3KeyedInnerSelections::name);
/// let counts = all.map(Blake3KeyedInnerSelections::inner_family_count);
/// let ordered: Vec<Blake3KeyedInnerSelections> = BTreeSet::from(all).into_iter().collect();
///
/// // Assert
/// assert_eq!(all, [Blake3KeyedInnerSelections::None]);
/// assert_eq!(names, ["none"]);
/// assert_eq!(counts, [0_usize]);
/// assert_eq!(ordered, all.to_vec());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Blake3KeyedInnerSelections {
    /// Zero inner family selections (`"none"`, `inner_family_count() == 0`).
    None,
}

/// Validated classical `BLAKE3` keyed KDF member declaration pairing an admitted
/// [`Blake3KeyedSettings`] value with the canonical [`KdfMemberDeclaration`] for
/// [`KdfIdentifier::Blake3Keyed`] and [`Blake3KeyedInnerSelections::None`], constructed
/// exclusively by [`super::declare_member`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v2, CR-11, BRANCH-DECLARATION-ACCESSORS, BRANCH-ADMIT-OPERATION-MODE-DOMAIN-SEPARATED, BRANCH-REFUSE-OPERATION-MODE-DUAL-PRF, BRANCH-ADMIT-CLASSICAL-DOMAIN-PROFILE, BRANCH-REFUSE-POST-QUANTUM-OR-DUAL-PRF-DOMAIN-PROFILE, BRANCH-ADMIT-CLASSICAL-CAPABILITY-CHOICE, BRANCH-REFUSE-POST-QUANTUM-OR-HYBRID-CAPABILITY-CHOICE, BRANCH-ADMIT-CLASSICAL-CREDENTIAL-FORM, BRANCH-REFUSE-POST-QUANTUM-OR-HYBRID-CREDENTIAL-FORM, BRANCH-ADMIT-CLASSICAL-CONTEXT-KIND, BRANCH-REFUSE-NON-CLASSICAL-CONTEXT-KIND, BRANCH-ADMIT-SIDECAR-WRAP-SUITE-CLASSICAL, BRANCH-REFUSE-SIDECAR-WRAP-SUITE-KMAC256
/// // Contract: Blake3KeyedKdfDeclaration projects classical BLAKE3 identity, suite/wrap mappings, and zero inner selections while admitting only classical single-key modes, profiles, capabilities, credentials, contexts, and sidecar wrap suite.
/// // Arrange: admit empty settings {} and assemble a Blake3KeyedKdfDeclaration through declare_member.
/// // Act: query all read-only accessors and classical confinement predicates across admitted and refused inputs, then move out the KdfMemberDeclaration via into_port_declaration().
/// // Assert: accessors project Blake3Keyed / Blake3KeyedClassical / None, classical predicates return true, post-quantum / DualPrfCombine / Kmac256OptionH1 predicates return false, and into_port_declaration() equals port_declaration().
/// use concrete_kdf_blake3_keyed::declaration::{
///     BLAKE3_KEYED_KDF_IDENTIFIER, BLAKE3_KEYED_SIDECAR_WRAP_SUITE, BLAKE3_KEYED_SUITE_KDF,
///     Blake3KeyedInnerSelections, DeclareMemberDeps, DeclareMemberParams, DeclareMemberPayload,
///     declare_member,
/// };
/// use concrete_kdf_blake3_keyed::settings::{
///     AdmitSettingsDeps, AdmitSettingsParams, admit_settings,
/// };
/// use kdf_port::declaration::{KdfContextKind, KdfDomainProfile, KdfOperationMode};
/// use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
/// use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
///
/// // Arrange
/// let admitted = admit_settings(
///     &AdmitSettingsDeps {},
///     AdmitSettingsParams {},
///     serde_json::json!({}),
/// )
/// .expect("empty JSON object must admit");
/// let declared = declare_member(
///     &DeclareMemberDeps {},
///     DeclareMemberParams {},
///     DeclareMemberPayload {
///         settings: admitted.settings,
///     },
/// )
/// .expect("admitted settings must produce canonical classical BLAKE3 declaration");
/// let declaration = declared.declaration;
///
/// // Act
/// let cloned_port_decl = declaration.port_declaration().clone();
/// let admits_single = declaration.admits_operation_mode(KdfOperationMode::DomainSeparatedDerivation);
/// let refuses_dual = declaration.admits_operation_mode(KdfOperationMode::DualPrfCombine);
/// let admits_profile = declaration.admits_domain_profile(KdfDomainProfile::PublisherPieceGroupKey);
/// let refuses_pq_profile = declaration.admits_domain_profile(KdfDomainProfile::KemEncapsulatedKey);
/// let admits_cap = declaration.admits_capability_choice(AlgebraicCapabilityChoice::Bls12_381);
/// let refuses_pq_cap = declaration.admits_capability_choice(AlgebraicCapabilityChoice::ModuleLweCat5);
/// let admits_cred = declaration.admits_credential_form(CredentialForm::BonehBoyenBn254Asset);
/// let refuses_pq_cred = declaration.admits_credential_form(CredentialForm::C12MpCat5Asset);
/// let admits_ctx = declaration.admits_context_kind(KdfContextKind::DeploymentPieceGroup);
/// let refuses_dual_ctx = declaration.admits_context_kind(KdfContextKind::DualKemCapsuleTranscript);
/// let admits_wrap = declaration.admits_sidecar_wrap_suite(SidecarWrapSuiteIdentifier::Blake3KeyedClassical);
/// let refuses_kmac_wrap = declaration.admits_sidecar_wrap_suite(SidecarWrapSuiteIdentifier::Kmac256OptionH1);
///
/// // Assert
/// assert_eq!(declaration.settings(), admitted.settings);
/// assert_eq!(declaration.member(), BLAKE3_KEYED_KDF_IDENTIFIER);
/// assert_eq!(declaration.suite_kdf(), BLAKE3_KEYED_SUITE_KDF);
/// assert_eq!(declaration.sidecar_wrap_suite(), BLAKE3_KEYED_SIDECAR_WRAP_SUITE);
/// assert_eq!(declaration.inner_selections(), Blake3KeyedInnerSelections::None);
/// assert!(admits_single);
/// assert!(!refuses_dual);
/// assert!(admits_profile);
/// assert!(!refuses_pq_profile);
/// assert!(admits_cap);
/// assert!(!refuses_pq_cap);
/// assert!(admits_cred);
/// assert!(!refuses_pq_cred);
/// assert!(admits_ctx);
/// assert!(!refuses_dual_ctx);
/// assert!(admits_wrap);
/// assert!(!refuses_kmac_wrap);
/// assert_eq!(declaration.into_port_declaration(), cloned_port_decl);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Blake3KeyedKdfDeclaration {
    pub(super) settings: Blake3KeyedSettings,
    pub(super) port_declaration: KdfMemberDeclaration,
    pub(super) inner_selections: Blake3KeyedInnerSelections,
}

/// Fieldless collaborator slot for [`super::declare_member`], holding zero injected ports because
/// assembling the static classical `BLAKE3` declaration invokes no port and performs no
/// process-boundary read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareMemberDeps {}

/// Fieldless trusted parameter slot for [`super::declare_member`] because
/// [`KdfIdentifier::Blake3Keyed`] carries fixed classical `Base` confinement bounds and zero
/// operational parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareMemberParams {}

/// Trusted payload slot for [`super::declare_member`] binding pre-fold declaration emission to
/// an admitted [`Blake3KeyedSettings`] value from [`crate::settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareMemberPayload {
    /// Admitted zero-setting configuration value pinned to [`KdfIdentifier::Blake3Keyed`].
    pub settings: Blake3KeyedSettings,
}

/// Success arm wrapper returned by [`super::declare_member`] carrying the validated
/// [`Blake3KeyedKdfDeclaration`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareMemberSuccessReturn {
    /// Validated classical `BLAKE3` keyed KDF member declaration.
    pub declaration: Blake3KeyedKdfDeclaration,
}

/// Error arm alias returned by [`super::declare_member`], reusing [`KdfDeclarationError`] from
/// [`kdf_port::declaration`] unchanged.
pub type DeclareMemberErrorReturn = KdfDeclarationError;

/// Two-arm return alias for [`super::declare_member`].
pub type DeclareMemberReturn = Result<DeclareMemberSuccessReturn, DeclareMemberErrorReturn>;

/// Standalone four-slot trusted function-pointer signature for [`super::declare_member`].
pub type DeclareMemberFn =
    fn(&DeclareMemberDeps, DeclareMemberParams, DeclareMemberPayload) -> DeclareMemberReturn;
