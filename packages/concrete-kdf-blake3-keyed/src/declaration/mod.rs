//! Static classical `BLAKE3` KDF member declaration for `KdfIdentifier::Blake3Keyed` (`DomainSeparatedDerivation` only, refusing `DualPrfCombine` and post-quantum profiles) over [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::compatibility_suite`], and [`kdf_port::declaration`].
//!
//! This concrete declaration folder binds an admitted zero-setting `Blake3KeyedSettings` value from [`crate::settings`] to the canonical static `KdfMemberDeclaration` for `KdfIdentifier::Blake3Keyed` from [`kdf_port::declaration`], with zero inner family selections, zero process-boundary dependencies, zero hidden defaults, and zero vendor (`blake3`) or algebraic-capability types on the public surface.
//! Classical `BLAKE3` keyed derivation is confined strictly to classical `Base` pairing suites (`SuiteKdfIdentifier::Blake3Keyed` in [`protocol_products::compatibility_suite`], `SidecarWrapSuiteIdentifier::Blake3KeyedClassical` in [`protocol_products::capsule_and_key_forms`], `AlgebraicCapabilityChoice::{Bls12_381, Bn254}` and `CredentialForm::{BonehBoyenBls12_381Asset, BonehBoyenBls12_381Entitlement, BonehBoyenBn254Asset, BonehBoyenBn254Entitlement}` in [`protocol_products::credential_forms`]) and single-key `KdfOperationMode::DomainSeparatedDerivation` profiles (`BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES`), refusing `KdfOperationMode::DualPrfCombine`, any `SecondaryKey` slot, and every post-quantum or `Alternative D` hybrid profile or form (`ModuleLweCat5`, `ModuleLweCat3`, `DualModuleLweBls12_381`, `C12MpCat5Asset`, `C12MpCat3Asset`, and `AlternativeDDualEntitlement`).
//! Accepted input-key, derivation-context, and output-product slot forms bind secret and move-only single-use custody descriptors from [`boundary_wrappers::secret_wrapper`] (`SecretFormDescriptor`, `SecretMaterialKind`, `SecretCustodyClass`) and [`boundary_wrappers::single_use_wrapper`] (`SingleUseFormDescriptor`, `SingleUsePayloadKind`, `SingleUseScope`) alongside classical deployment, geometric, credential, sidecar, and suite forms from [`protocol_products::deployment_identity`] (`DeploymentIdFormDescriptor`, `ParameterSetDigestFormDescriptor`), [`protocol_products::piece_geometry`] (`GroupIndexForm`, `CounterLayout`), [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`] (`EncapsulatedKeyFormDescriptor`, `PieceGroupKeyFormDescriptor`), and [`protocol_products::compatibility_suite`]; full stage-level acceptance remains solely in `kdf-port`'s acceptance function.
//!
//! Requirements:
//! - `CR-05@v2`
//! - `CR-11`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Static classical confinement constants (reusing canonical capability slices `BLAKE3_KEYED_ACCEPTED_OPERATION_MODES`, `BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES`, `ALL_KEY_INPUT_KINDS`, `BLAKE3_KEYED_ACCEPTED_CONTEXT_KINDS`, `BLAKE3_KEYED_CROSS_SLOT_RELATIONS` and byte bounds `MIN_KDF_KEY_BYTES`..=`MAX_KDF_KEY_BYTES`, `MIN_KDF_CUSTOMIZATION_BYTES`..=`MAX_KDF_CUSTOMIZATION_BYTES`, `MAX_KDF_CONTEXT_BYTES`, `MIN_KDF_OUTPUT_BYTES`..=`MAX_KDF_OUTPUT_BYTES` directly from [`kdf_port::declaration`] without redefining them):
//!   - `BLAKE3_KEYED_KDF_IDENTIFIER: KdfIdentifier` (`KdfIdentifier::Blake3Keyed` from [`kdf_port::declaration`]).
//!   - `BLAKE3_KEYED_SUITE_KDF: SuiteKdfIdentifier` (`SuiteKdfIdentifier::Blake3Keyed` from [`protocol_products::compatibility_suite`], where `is_option_h1_post_quantum_capable() == false`).
//!   - `BLAKE3_KEYED_SIDECAR_WRAP_SUITE: SidecarWrapSuiteIdentifier` (`SidecarWrapSuiteIdentifier::Blake3KeyedClassical` from [`protocol_products::capsule_and_key_forms`]).
//!   - `BLAKE3_KEYED_ADMITTED_CAPABILITY_CHOICES: [AlgebraicCapabilityChoice; 2]` (`[AlgebraicCapabilityChoice::Bls12_381, AlgebraicCapabilityChoice::Bn254]` in strictly ascending `Ord` and `wire_code` order matching `AlgebraicCapabilityChoice::ALL` in [`protocol_products::credential_forms`], excluding `ModuleLweCat5`, `DualModuleLweBls12_381`, and `ModuleLweCat3`).
//!   - `BLAKE3_KEYED_ADMITTED_CREDENTIAL_FORMS: [CredentialForm; 4]` (`[CredentialForm::BonehBoyenBls12_381Asset, CredentialForm::BonehBoyenBls12_381Entitlement, CredentialForm::BonehBoyenBn254Asset, CredentialForm::BonehBoyenBn254Entitlement]` in strictly ascending `Ord` and `wire_code` order matching `CredentialForm::ALL` in [`protocol_products::credential_forms`], excluding `C12MpCat5Asset`, `AlternativeDDualEntitlement`, and `C12MpCat3Asset`).
//! - Closed inner-selection classifier `Blake3KeyedInnerSelections` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; declarative rationale: typing zero inner family selections as a closed single-variant enum makes this concrete's leaf position in the pre-fold declaration graph explicit to composition roots and cycle checks without optional fields or placeholder vectors):
//!   - Variant `None` exposing `pub const ALL: [Self; 1] = [Self::None]`, total lowercase snake-case `pub const fn name(self) -> &'static str` (`"none"`), and `pub const fn inner_family_count(self) -> usize` (`0`).
//! - Validated declaration value object `Blake3KeyedKdfDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Holds private validated fields `settings: Blake3KeyedSettings`, `port_declaration: KdfMemberDeclaration`, and `inner_selections: Blake3KeyedInnerSelections` (constructed exclusively by `declare_member` so unadmitted or non-canonical classical declarations are unrepresentable outside the declaration boundary).
//!   - Exposes read-only accessors `pub const fn settings(&self) -> Blake3KeyedSettings`, `pub const fn member(&self) -> KdfIdentifier`, `pub const fn suite_kdf(&self) -> SuiteKdfIdentifier`, `pub const fn sidecar_wrap_suite(&self) -> SidecarWrapSuiteIdentifier`, `pub const fn inner_selections(&self) -> Blake3KeyedInnerSelections`, `pub fn port_declaration(&self) -> &KdfMemberDeclaration`, and `pub fn into_port_declaration(self) -> KdfMemberDeclaration`.
//!   - Exposes classical confinement predicates `pub fn admits_operation_mode(&self, mode: KdfOperationMode) -> bool`, `pub fn admits_domain_profile(&self, profile: KdfDomainProfile) -> bool`, `pub fn admits_capability_choice(&self, capability_choice: AlgebraicCapabilityChoice) -> bool`, `pub fn admits_credential_form(&self, credential_form: CredentialForm) -> bool`, `pub fn admits_context_kind(&self, context_kind: KdfContextKind) -> bool`, and `pub const fn admits_sidecar_wrap_suite(&self, wrap_suite: SidecarWrapSuiteIdentifier) -> bool`.
//! - Standalone four-slot trusted declaration signature:
//!   - `DeclareMemberDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) — fieldless because assembling the static classical `BLAKE3` declaration invokes no injected port and performs no process-boundary read.
//!   - `DeclareMemberParams {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) — fieldless because `KdfIdentifier::Blake3Keyed` carries fixed classical `Base` confinement bounds and zero operational parameters.
//!   - `DeclareMemberPayload { pub settings: Blake3KeyedSettings }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) — carries the admitted zero-setting value object from [`crate::settings`], binding pre-fold declaration emission to prior settings admission.
//!   - `DeclareMemberSuccessReturn { pub declaration: Blake3KeyedKdfDeclaration }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - `pub type DeclareMemberErrorReturn = KdfDeclarationError;` — reuses `KdfDeclarationError` from [`kdf_port::declaration`] unchanged (uniquely owned, secret-free, `Send + Sync + 'static`, zero `Arc`/`Rc`), distinct from `kdf-port` family errors, configuration refusals, and service-declaration refusals.
//!   - `pub type DeclareMemberReturn = Result<DeclareMemberSuccessReturn, DeclareMemberErrorReturn>;` and `pub type DeclareMemberFn = fn(&DeclareMemberDeps, DeclareMemberParams, DeclareMemberPayload) -> DeclareMemberReturn;`.
//!   - Primary exported function `pub fn declare_member(deps: &DeclareMemberDeps, params: DeclareMemberParams, payload: DeclareMemberPayload) -> DeclareMemberReturn`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object overrides and builders: `DeclareMemberDepsOverrides`, `build_declare_member_deps`, `DeclareMemberParamsOverrides`, `build_declare_member_params`, `DeclareMemberPayloadOverrides`, `build_declare_member_payload`, `Blake3KeyedKdfDeclarationOverrides`, `build_blake3_keyed_kdf_declaration`, `DeclareMemberSuccessReturnOverrides`, and `build_declare_member_success_return`.
//!   - Production-typed function mock: `mock_declare_member` conforming to `DeclareMemberFn`.
//!
//! Branches (`Blake3KeyedInnerSelections::name` and `Blake3KeyedInnerSelections::inner_family_count`):
//! - `BRANCH-INNER-SELECTIONS-NONE`: Condition: `self` is `Blake3KeyedInnerSelections::None`.
//!   Decision: exhaustive `match` maps `Blake3KeyedInnerSelections::None` to its canonical lowercase snake-case spelling `"none"` and zero inner family count `0_usize`.
//!   Dependency: none.
//!   Outcome: returns `"none"` from `name` and `0_usize` from `inner_family_count`.
//!
//! Branches (`declare_member`):
//! - `BRANCH-DECLARE-MEMBER-STATIC-CLASSICAL`: Condition: `payload.settings` is an admitted `Blake3KeyedSettings` value from [`crate::settings`] whose `member()` is pinned by construction to `KdfIdentifier::Blake3Keyed`.
//!   Decision: queries `payload.settings.member()`, invokes `KdfIdentifier::canonical_declaration` from [`kdf_port::declaration`] propagating any `KdfDeclarationError` intact without panicking, and pairs `payload.settings`, the validated `KdfMemberDeclaration`, and `Blake3KeyedInnerSelections::None` inside `Blake3KeyedKdfDeclaration`.
//!   Dependency: `Blake3KeyedSettings::member` from [`crate::settings`] and `KdfIdentifier::canonical_declaration` from [`kdf_port::declaration`].
//!   Outcome: returns `Ok(DeclareMemberSuccessReturn { declaration })` where `declaration.port_declaration()` admits solely `KdfOperationMode::DomainSeparatedDerivation` (`BLAKE3_KEYED_ACCEPTED_OPERATION_MODES`), classical single-key profiles (`BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES`), all primary key kinds (`ALL_KEY_INPUT_KINDS`), empty secondary key kinds, classical context kinds (`BLAKE3_KEYED_ACCEPTED_CONTEXT_KINDS`), classical cross-slot relations (`BLAKE3_KEYED_CROSS_SLOT_RELATIONS`), canonical `kdf-port` byte bounds, `KdfFinalityDeclaration::NoIrreversibleEffect`, `KdfCrashRepetition::StatelessDeterministic`, `can_raise_post_admission_refusal == true`, and `post_effect_refusal_possible == false` (or propagates `Err(KdfDeclarationError)` unchanged).
//!
//! Branches (`Blake3KeyedKdfDeclaration` accessors `settings`, `member`, `suite_kdf`, `sidecar_wrap_suite`, `inner_selections`, `port_declaration`, and `into_port_declaration`):
//! - `BRANCH-DECLARATION-ACCESSORS`: Condition: a validated `Blake3KeyedKdfDeclaration` is queried for its bound settings, member identity, compatibility-suite KDF projection, sidecar wrap-suite projection, inner-selection declaration, or underlying `KdfMemberDeclaration`.
//!   Decision: projects `settings`, `KdfIdentifier::Blake3Keyed`, `KdfIdentifier::Blake3Keyed.to_suite_kdf_identifier()`, `KdfIdentifier::Blake3Keyed.to_sidecar_wrap_suite()`, `Blake3KeyedInnerSelections::None`, and `&KdfMemberDeclaration` or owned `KdfMemberDeclaration` directly from private validated fields with zero hidden defaults and zero vendor types.
//!   Dependency: `KdfIdentifier::{to_suite_kdf_identifier, to_sidecar_wrap_suite}` from [`kdf_port::declaration`].
//!   Outcome: returns `Blake3KeyedSettings`, `KdfIdentifier::Blake3Keyed`, `SuiteKdfIdentifier::Blake3Keyed`, `SidecarWrapSuiteIdentifier::Blake3KeyedClassical`, `Blake3KeyedInnerSelections::None`, `&KdfMemberDeclaration`, or owned `KdfMemberDeclaration`.
//!
//! Branches (`Blake3KeyedKdfDeclaration::admits_operation_mode`):
//! - `BRANCH-ADMIT-OPERATION-MODE-DOMAIN-SEPARATED`: Condition: `mode` is `KdfOperationMode::DomainSeparatedDerivation`.
//!   Decision: checks `self.port_declaration.accepted_operation_modes().contains(&mode)` against the validated classical `BLAKE3` declaration.
//!   Dependency: `KdfMemberDeclaration::accepted_operation_modes` from [`kdf_port::declaration`].
//!   Outcome: returns `true`.
//! - `BRANCH-REFUSE-OPERATION-MODE-DUAL-PRF`: Condition: `mode` is `KdfOperationMode::DualPrfCombine`.
//!   Decision: checks `self.port_declaration.accepted_operation_modes().contains(&mode)`, confining classical `BLAKE3` away from dual-PRF hybrid and post-quantum key combining.
//!   Dependency: `KdfMemberDeclaration::accepted_operation_modes` from [`kdf_port::declaration`].
//!   Outcome: returns `false`.
//!
//! Branches (`Blake3KeyedKdfDeclaration::admits_domain_profile`):
//! - `BRANCH-ADMIT-CLASSICAL-DOMAIN-PROFILE`: Condition: `profile` is one of the nine classical-eligible single-key profiles in `BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES` (`PublisherRoot`, `AssetSeed`, `ParameterSetIssuanceSeed`, `ParameterSetPublicCoins`, `PieceGroupCapsuleCoins`, `PublisherPieceGroupKey`, `SidecarWrappingMask`, `PlaintextRootVerificationKey`, or `CustomDerivationLabel`).
//!   Decision: checks `self.port_declaration.accepted_domain_profiles().contains(&profile)`.
//!   Dependency: `KdfMemberDeclaration::accepted_domain_profiles` from [`kdf_port::declaration`].
//!   Outcome: returns `true`.
//! - `BRANCH-REFUSE-POST-QUANTUM-OR-DUAL-PRF-DOMAIN-PROFILE`: Condition: `profile` is a post-quantum or dual-PRF profile (`KemEncapsulatedKey`, `AlternativeDDualKem`, `HolderCustodySubkey`, `PairingKemHedgeSeed`, `Q17gHybridKem`, `Q17gEnvelopeWrapKey`, `EnvelopeStreamMask`, or `CustomDualPrfLabel`).
//!   Decision: checks `self.port_declaration.accepted_domain_profiles().contains(&profile)`, refusing every post-quantum and dual-PRF derivation profile on classical `BLAKE3`.
//!   Dependency: `KdfMemberDeclaration::accepted_domain_profiles` from [`kdf_port::declaration`].
//!   Outcome: returns `false`.
//!
//! Branches (`Blake3KeyedKdfDeclaration::admits_capability_choice`):
//! - `BRANCH-ADMIT-CLASSICAL-CAPABILITY-CHOICE`: Condition: `capability_choice` is `AlgebraicCapabilityChoice::Bls12_381` or `AlgebraicCapabilityChoice::Bn254` from [`protocol_products::credential_forms`].
//!   Decision: delegates to `self.member().admits_capability_choice(capability_choice)` backed by `SuiteKdfIdentifier::Blake3Keyed.admits_capability_choice` in [`protocol_products::compatibility_suite`].
//!   Dependency: `KdfIdentifier::admits_capability_choice` from [`kdf_port::declaration`].
//!   Outcome: returns `true`.
//! - `BRANCH-REFUSE-POST-QUANTUM-OR-HYBRID-CAPABILITY-CHOICE`: Condition: `capability_choice` is `AlgebraicCapabilityChoice::ModuleLweCat5`, `AlgebraicCapabilityChoice::ModuleLweCat3`, or `AlgebraicCapabilityChoice::DualModuleLweBls12_381` from [`protocol_products::credential_forms`].
//!   Decision: delegates to `self.member().admits_capability_choice(capability_choice)`, refusing post-quantum lattice and `Alternative D` hybrid suites on classical `BLAKE3`.
//!   Dependency: `KdfIdentifier::admits_capability_choice` from [`kdf_port::declaration`].
//!   Outcome: returns `false`.
//!
//! Branches (`Blake3KeyedKdfDeclaration::admits_credential_form`):
//! - `BRANCH-ADMIT-CLASSICAL-CREDENTIAL-FORM`: Condition: `credential_form` is `BonehBoyenBls12_381Asset`, `BonehBoyenBls12_381Entitlement`, `BonehBoyenBn254Asset`, or `BonehBoyenBn254Entitlement` from [`protocol_products::credential_forms`].
//!   Decision: delegates to `self.member().admits_credential_form(credential_form)` backed by `SidecarWrapSuiteIdentifier::Blake3KeyedClassical.admits_credential_form` in [`protocol_products::capsule_and_key_forms`].
//!   Dependency: `KdfIdentifier::admits_credential_form` from [`kdf_port::declaration`].
//!   Outcome: returns `true`.
//! - `BRANCH-REFUSE-POST-QUANTUM-OR-HYBRID-CREDENTIAL-FORM`: Condition: `credential_form` is `C12MpCat5Asset`, `C12MpCat3Asset`, or `AlternativeDDualEntitlement` from [`protocol_products::credential_forms`].
//!   Decision: delegates to `self.member().admits_credential_form(credential_form)`, refusing post-quantum and hybrid credential forms on classical `BLAKE3`.
//!   Dependency: `KdfIdentifier::admits_credential_form` from [`kdf_port::declaration`].
//!   Outcome: returns `false`.
//!
//! Branches (`Blake3KeyedKdfDeclaration::admits_context_kind`):
//! - `BRANCH-ADMIT-CLASSICAL-CONTEXT-KIND`: Condition: `context_kind` belongs to `BLAKE3_KEYED_ACCEPTED_CONTEXT_KINDS` (`BoundedPublicTranscript`, `DeploymentPieceGroup`, or `SidecarParameterSetGroup`).
//!   Decision: checks `self.port_declaration.accepted_context_kinds().contains(&context_kind)`.
//!   Dependency: `KdfMemberDeclaration::accepted_context_kinds` from [`kdf_port::declaration`].
//!   Outcome: returns `true`.
//! - `BRANCH-REFUSE-NON-CLASSICAL-CONTEXT-KIND`: Condition: `context_kind` is excluded from `BLAKE3_KEYED_ACCEPTED_CONTEXT_KINDS` (`DualKemCapsuleTranscript` or `PairwiseSessionTranscript`).
//!   Decision: checks `self.port_declaration.accepted_context_kinds().contains(&context_kind)`, refusing dual-KEM and pairwise session transcripts on classical `BLAKE3`.
//!   Dependency: `KdfMemberDeclaration::accepted_context_kinds` from [`kdf_port::declaration`].
//!   Outcome: returns `false`.
//!
//! Branches (`Blake3KeyedKdfDeclaration::admits_sidecar_wrap_suite`):
//! - `BRANCH-ADMIT-SIDECAR-WRAP-SUITE-CLASSICAL`: Condition: `wrap_suite` is `SidecarWrapSuiteIdentifier::Blake3KeyedClassical` from [`protocol_products::capsule_and_key_forms`].
//!   Decision: exhaustive `match` confirms `wrap_suite` matches `SidecarWrapSuiteIdentifier::Blake3KeyedClassical`.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-REFUSE-SIDECAR-WRAP-SUITE-KMAC256`: Condition: `wrap_suite` is `SidecarWrapSuiteIdentifier::Kmac256OptionH1` from [`protocol_products::capsule_and_key_forms`].
//!   Decision: exhaustive `match` refuses Option H1 `KMAC256` sidecar wrapping under the classical `BLAKE3` concrete declaration.
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (canonical closed-set ordering across `Blake3KeyedInnerSelections`, `DeclareMemberPayload`, `Blake3KeyedKdfDeclaration`, and `DeclareMemberSuccessReturn`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `Blake3KeyedInnerSelections::ALL` is inspected and `Blake3KeyedInnerSelections`, `DeclareMemberPayload`, `Blake3KeyedKdfDeclaration`, and `DeclareMemberSuccessReturn` are compared via `PartialOrd` / `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` ranks `Blake3KeyedInnerSelections::ALL` and declaration value objects deterministically without textual comparison.
//!   Dependency: none.
//!   Outcome: returns deterministic `std::cmp::Ordering` matching `ALL` and `BTreeSet` iteration order.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;

use crate::settings::Blake3KeyedSettings;
use kdf_port::declaration::{
    KdfContextKind, KdfDomainProfile, KdfIdentifier, KdfMemberDeclaration, KdfOperationMode,
};
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::SuiteKdfIdentifier;
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};

pub use interface::{
    BLAKE3_KEYED_ADMITTED_CAPABILITY_CHOICES, BLAKE3_KEYED_ADMITTED_CREDENTIAL_FORMS,
    BLAKE3_KEYED_KDF_IDENTIFIER, BLAKE3_KEYED_SIDECAR_WRAP_SUITE, BLAKE3_KEYED_SUITE_KDF,
    Blake3KeyedInnerSelections, Blake3KeyedKdfDeclaration, DeclareMemberDeps,
    DeclareMemberErrorReturn, DeclareMemberFn, DeclareMemberParams, DeclareMemberPayload,
    DeclareMemberReturn, DeclareMemberSuccessReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    Blake3KeyedKdfDeclarationOverrides, DeclareMemberDepsOverrides, DeclareMemberParamsOverrides,
    DeclareMemberPayloadOverrides, DeclareMemberSuccessReturnOverrides,
    build_blake3_keyed_kdf_declaration, build_declare_member_deps, build_declare_member_params,
    build_declare_member_payload, build_declare_member_success_return, mock_declare_member,
};

impl Blake3KeyedInnerSelections {
    /// Complete ordered array of closed [`Blake3KeyedInnerSelections`] variants.
    pub const ALL: [Self; 1] = [Self::None];

    /// Returns the canonical lowercase snake-case spelling (`"none"`) for this inner-selection
    /// classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
        }
    }

    /// Returns the number of inner family selections declared by this leaf concrete (`0`).
    #[must_use]
    pub const fn inner_family_count(self) -> usize {
        match self {
            Self::None => 0_usize,
        }
    }
}

impl Blake3KeyedKdfDeclaration {
    /// Returns the admitted zero-setting [`Blake3KeyedSettings`] value bound into this
    /// declaration.
    #[must_use]
    pub const fn settings(&self) -> Blake3KeyedSettings {
        self.settings
    }

    /// Returns the fixed `kdf-port` member identifier ([`KdfIdentifier::Blake3Keyed`]).
    #[must_use]
    pub const fn member(&self) -> KdfIdentifier {
        self.port_declaration.member()
    }

    /// Returns the compatibility-suite KDF projection ([`SuiteKdfIdentifier::Blake3Keyed`]).
    #[must_use]
    pub const fn suite_kdf(&self) -> SuiteKdfIdentifier {
        self.member().to_suite_kdf_identifier()
    }

    /// Returns the sidecar wrap-suite projection
    /// ([`SidecarWrapSuiteIdentifier::Blake3KeyedClassical`]).
    #[must_use]
    pub const fn sidecar_wrap_suite(&self) -> SidecarWrapSuiteIdentifier {
        self.member().to_sidecar_wrap_suite()
    }

    /// Returns the closed inner-selection classification ([`Blake3KeyedInnerSelections::None`]).
    #[must_use]
    pub const fn inner_selections(&self) -> Blake3KeyedInnerSelections {
        self.inner_selections
    }

    /// Borrows the validated canonical [`KdfMemberDeclaration`] for
    /// [`KdfIdentifier::Blake3Keyed`].
    #[must_use]
    pub fn port_declaration(&self) -> &KdfMemberDeclaration {
        &self.port_declaration
    }

    /// Consumes this declaration and returns its owned canonical [`KdfMemberDeclaration`].
    #[must_use]
    pub fn into_port_declaration(self) -> KdfMemberDeclaration {
        self.port_declaration
    }

    /// Reports whether this classical `BLAKE3` declaration admits `mode`
    /// (`DomainSeparatedDerivation` only; refuses `DualPrfCombine`).
    #[must_use]
    pub fn admits_operation_mode(&self, mode: KdfOperationMode) -> bool {
        self.port_declaration
            .accepted_operation_modes()
            .contains(&mode)
    }

    /// Reports whether this classical `BLAKE3` declaration admits `profile` (the nine
    /// classical-eligible single-key profiles; refuses all post-quantum and dual-PRF profiles).
    #[must_use]
    pub fn admits_domain_profile(&self, profile: KdfDomainProfile) -> bool {
        self.port_declaration
            .accepted_domain_profiles()
            .contains(&profile)
    }

    /// Reports whether this classical `BLAKE3` declaration admits `capability_choice` (`Bls12_381`
    /// and `Bn254`; refuses post-quantum lattice and `Alternative D` hybrid suites).
    #[must_use]
    pub fn admits_capability_choice(&self, capability_choice: AlgebraicCapabilityChoice) -> bool {
        self.member().admits_capability_choice(capability_choice)
    }

    /// Reports whether this classical `BLAKE3` declaration admits `credential_form` (classical
    /// `BonehBoyen*` forms; refuses `C12-MP` and `Alternative D` forms).
    #[must_use]
    pub fn admits_credential_form(&self, credential_form: CredentialForm) -> bool {
        self.member().admits_credential_form(credential_form)
    }

    /// Reports whether this classical `BLAKE3` declaration admits `context_kind` (classical
    /// single-key transcript kinds; refuses `DualKemCapsuleTranscript` and
    /// `PairwiseSessionTranscript`).
    #[must_use]
    pub fn admits_context_kind(&self, context_kind: KdfContextKind) -> bool {
        self.port_declaration
            .accepted_context_kinds()
            .contains(&context_kind)
    }

    /// Reports whether this classical `BLAKE3` declaration admits `wrap_suite`
    /// (`Blake3KeyedClassical` only; refuses `Kmac256OptionH1`).
    #[must_use]
    pub const fn admits_sidecar_wrap_suite(&self, wrap_suite: SidecarWrapSuiteIdentifier) -> bool {
        match self.sidecar_wrap_suite() {
            SidecarWrapSuiteIdentifier::Blake3KeyedClassical => match wrap_suite {
                SidecarWrapSuiteIdentifier::Blake3KeyedClassical => true,
                SidecarWrapSuiteIdentifier::Kmac256OptionH1 => false,
            },
            SidecarWrapSuiteIdentifier::Kmac256OptionH1 => false,
        }
    }
}

/// Assembles the static classical `BLAKE3` keyed KDF member declaration by pairing an admitted
/// [`Blake3KeyedSettings`] value with [`KdfIdentifier::canonical_declaration`] and
/// [`Blake3KeyedInnerSelections::None`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05, CR-11, BRANCH-DECLARE-MEMBER-STATIC-CLASSICAL
/// // Contract: declare_member pairs admitted Blake3KeyedSettings with the canonical Blake3Keyed KdfMemberDeclaration and Blake3KeyedInnerSelections::None, excluding DualPrfCombine and leaving accepted_secondary_key_kinds empty.
/// // Arrange: admit {} via admit_settings and prepare fieldless DeclareMemberDeps, DeclareMemberParams, and DeclareMemberPayload.
/// // Act: invoke declare_member(&deps, params, payload).
/// // Assert: returns Ok carrying Blake3KeyedKdfDeclaration with Blake3Keyed member, None inner_selections, DomainSeparatedDerivation admitted and DualPrfCombine excluded, empty secondary key kinds, NoIrreversibleEffect, StatelessDeterministic, can_raise_post_admission_refusal == true, and post_effect_refusal_possible == false.
/// use concrete_kdf_blake3_keyed::declaration::{
///     Blake3KeyedInnerSelections, DeclareMemberDeps, DeclareMemberParams, DeclareMemberPayload,
///     declare_member,
/// };
/// use concrete_kdf_blake3_keyed::settings::{
///     AdmitSettingsDeps, AdmitSettingsParams, admit_settings,
/// };
/// use kdf_port::declaration::{
///     KdfCrashRepetition, KdfFinalityDeclaration, KdfIdentifier, KdfOperationMode,
/// };
///
/// // Arrange
/// let admitted = admit_settings(
///     &AdmitSettingsDeps {},
///     AdmitSettingsParams {},
///     serde_json::json!({}),
/// )
/// .expect("empty JSON object must admit");
/// let deps = DeclareMemberDeps {};
/// let params = DeclareMemberParams {};
/// let payload = DeclareMemberPayload {
///     settings: admitted.settings,
/// };
///
/// // Act
/// let declared = declare_member(&deps, params, payload)
///     .expect("canonical Blake3Keyed declaration must assemble");
///
/// // Assert
/// let port_decl = declared.declaration.port_declaration();
/// assert_eq!(declared.declaration.member(), KdfIdentifier::Blake3Keyed);
/// assert_eq!(
///     declared.declaration.inner_selections(),
///     Blake3KeyedInnerSelections::None
/// );
/// assert!(
///     port_decl
///         .accepted_operation_modes()
///         .contains(&KdfOperationMode::DomainSeparatedDerivation)
/// );
/// assert!(
///     !port_decl
///         .accepted_operation_modes()
///         .contains(&KdfOperationMode::DualPrfCombine)
/// );
/// assert!(port_decl.accepted_secondary_key_kinds().is_empty());
/// assert_eq!(port_decl.finality(), KdfFinalityDeclaration::NoIrreversibleEffect);
/// assert_eq!(
///     port_decl.crash_repetition(),
///     KdfCrashRepetition::StatelessDeterministic
/// );
/// assert!(port_decl.can_raise_post_admission_refusal());
/// assert!(!port_decl.post_effect_refusal_possible());
/// ```
pub fn declare_member(
    deps: &DeclareMemberDeps,
    params: DeclareMemberParams,
    payload: DeclareMemberPayload,
) -> DeclareMemberReturn {
    let DeclareMemberDeps {} = *deps;
    let DeclareMemberParams {} = params;
    let member = payload.settings.member();

    let span = tracing::debug_span!(
        "declare_member",
        stage = "member_declaration",
        member = member.name(),
    );
    let _entered = span.enter();

    let port_declaration = member.canonical_declaration()?;
    let inner_selections = Blake3KeyedInnerSelections::None;

    tracing::debug!(
        member = member.name(),
        suite_kdf = member.to_suite_kdf_identifier().name(),
        sidecar_wrap_suite = member.to_sidecar_wrap_suite().name(),
        inner_selections = inner_selections.name(),
        inner_family_count = inner_selections.inner_family_count(),
        outcome = "declared",
        "assembled static classical BLAKE3 keyed KDF member declaration"
    );

    Ok(DeclareMemberSuccessReturn {
        declaration: Blake3KeyedKdfDeclaration {
            settings: payload.settings,
            port_declaration,
            inner_selections,
        },
    })
}
