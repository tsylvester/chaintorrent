//! Static recipient envelope member declaration for `BLS12-381` `arkworks` ElGamal (`EnvelopeIdentifier::ElgamalBls12_381Arkworks`, `RecipientDelivery`, `Keccak256`/`Bls12_381CfrgEip2537`, fixed inner `entropy-port` and `hashing-port` selections, and zero `kdf-port` or `lattice-capability` dependency) over [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::compatibility_suite`], [`entropy_port::declaration`], [`hashing_port::declaration`], and [`envelope_port::declaration`].
//!
//! This concrete declaration folder sits directly above [`crate::settings`] inside `concrete-envelope-elgamal-bls12-381-arkworks` with zero process-boundary collaborators, zero `kdf-port` dependency, and zero `lattice-capability`, `pairing-capability`, `hash-to-scalar-capability`, `pairing-protocol-capability`, or vendor types on its public surface.
//! Ahead of the DAG fold, composition roots bind an admitted zero-setting `ElgamalBls12_381ArkworksSettings` from [`crate::settings`] and the configured `entropy-port` member's `EntropyDrawBounds` from [`entropy_port::declaration`] through `declare_member` into an immutable `ElgamalBls12_381ArkworksDeclaration` pairing the validated `EnvelopeMemberDeclaration` from [`envelope_port::declaration`] with the concrete's static `Keccak256` / `Bls12_381CfrgEip2537` suite bindings and fixed inner `EntropyIdentifier::Os` (least-authority holder scope) and `HashingIdentifier::CtMerkle` selections.
//!
//! Requirements:
//! - `CR-04`
//! - `LC-08`
//!
//! Architectural surface and owned types (zero shared prefix or suffix across every closed enum's variants):
//! - Least-authority `entropy-port` draw-width constants:
//!   - `ELGAMAL_BLS12_381_MIN_ENTROPY_DRAW_BYTES` (`32`, matching `PAIRING_SCALAR_BYTES` from [`protocol_products::credential_forms`] and `MIN_KEY_GENERATION_SEED_BYTES` from [`envelope_port::declaration`] so every `BLS12-381` ElGamal secret and Schnorr proof-of-possession nonce draw carries at least `256` bits of entropy).
//!   - `ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES` (`64`, matching `BYTES64_IDENTIFIER_BYTES` from [`protocol_products::deployment_identity`] and `MAX_KEY_GENERATION_SEED_BYTES` from [`envelope_port::declaration`] and lying strictly within `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]` from [`entropy_port::declaration`] so wide-reduction and dual-scalar draws stay capped at `512` bits without widening the concrete's `IEntropyPort` handle).
//! - Four-slot standalone declaration assembly surface (`declare_member` and `DeclareMemberFn = fn(&DeclareMemberDeps, DeclareMemberParams, DeclareMemberPayload) -> DeclareMemberReturn`, with `DeclareMemberReturn = Result<DeclareMemberSuccessReturn, DeclareMemberErrorReturn>` and `DeclareMemberErrorReturn = ElgamalBls12_381ArkworksDeclarationError`):
//!   - `DeclareMemberDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): fieldless struct holding zero collaborators because static declaration assembly performs zero port or service-declaration reads; retained as a named struct so `declare_member` preserves the four-slot standalone signature.
//!   - `DeclareMemberParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub entropy_member_draw_bounds: EntropyDrawBounds }` from [`entropy_port::declaration`], carrying the admitted draw-width interval of the configured `entropy-port` member against which this concrete narrows its least-authority holder scope without production defaults.
//!   - `DeclareMemberPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub settings: ElgamalBls12_381ArkworksSettings }` from [`crate::settings`], proving at the type level that strict zero-setting configuration admission succeeded before static declaration assembly.
//!   - `DeclareMemberSuccessReturn` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub declaration: ElgamalBls12_381ArkworksDeclaration }`.
//! - Closed inner-family selection types (explicitly omitting any `kdf-port` variant so zero `kdf-port` inner dependency is enforced at the type level):
//!   - `ElgamalBls12_381InnerFamily` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): closed set `{ Entropy, Hashing }` exposing `ALL` in strictly ascending derived `Ord` order and total `const fn name(self) -> &'static str` mapping to `"entropy_port"` and `"hashing_port"`.
//!   - `ElgamalBls12_381EntropySelection` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): private-field validated selection constructed exclusively by `declare_member`, exposing `const fn identifier(&self) -> EntropyIdentifier` (`EntropyIdentifier::Os` from [`entropy_port::declaration`]), `const fn handle_scope(&self) -> EntropyHandleScope` (least-authority holder scope narrowed to `[ELGAMAL_BLS12_381_MIN_ENTROPY_DRAW_BYTES, ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES]`), and `const fn required_draw_bounds(&self) -> EntropyDrawBounds` (`self.handle_scope().allowed_draw_bounds()`).
//!   - `ElgamalBls12_381HashingSelection` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): private-field validated selection constructed exclusively by `declare_member`, exposing `const fn identifier(&self) -> HashingIdentifier` (`HashingIdentifier::CtMerkle` from [`hashing_port::declaration`]), `const fn security_tier(&self) -> HashingSecurityTier` (`HashingSecurityTier::PostQuantumCategory5`), `const fn customization_mode(&self) -> HashingCustomizationMode` (`HashingCustomizationMode::DomainSeparated`), `const fn byte_input_role(&self) -> HashingByteInputRole` (`HashingByteInputRole::DomainMessage`), and `fn operations(&self) -> &BTreeSet<HashingOperationKind>` (`{HashingOperationKind::DigestBytes64, HashingOperationKind::ExpandXof}`).
//!   - `ElgamalBls12_381InnerSelections` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): private-field validated bundle constructed exclusively by `declare_member`, exposing `fn families(&self) -> &BTreeSet<ElgamalBls12_381InnerFamily>` (`{Entropy, Hashing}`), `const fn entropy(&self) -> ElgamalBls12_381EntropySelection`, `fn hashing(&self) -> &ElgamalBls12_381HashingSelection`, and `const fn uses_kdf_port(&self) -> bool` (`false`).
//! - Static member declaration value object and declaration error:
//!   - `ElgamalBls12_381ArkworksDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): private-field validated value object constructed exclusively by `declare_member`, binding admitted `ElgamalBls12_381ArkworksSettings` from [`crate::settings`] alongside the validated `EnvelopeMemberDeclaration` from [`envelope_port::declaration`] and `ElgamalBls12_381InnerSelections`.
//!     - Family-declaration invariants fixed by `EnvelopeIdentifier::ElgamalBls12_381Arkworks`: `EnvelopeChannelRole::RecipientDelivery`, `EnvelopeAlgebraIdentifier::ElGamalBls12_381`, `Some(AlgebraicCapabilityChoice::Bls12_381)`, `Some(SuiteEnvelopeConstructionIdentifier::PairingElGamal)`, `Some(CompatibilityStatementFormDescriptor::ClassicalPairingLaunch)`, `pairwise_hpke_kem_id == None`, `EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient`, `EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient`, `PopStatementFormDescriptor::SchnorrBls12_381Pop`, `SecretMaterialKind::RecipientEnvelopeSecret`, `SecretCustodyClass::CustodyProtected`, `accepted_seed_material_kinds == {DerivedKeyMaterial, EntropyDraw}` excluding `HolderSeed`, `EnvelopeDeclaredEffect::StatelessInProcess`, `EnvelopeCrashRepetitionPolicy::SingleUseWrapCoinsGuarded`, `can_raise_post_admission_refusal == true`, and the four-operation slot table.
//!     - Accepted forms: `accepted_credential_forms == {BonehBoyenBls12_381Asset, BonehBoyenBls12_381Entitlement}`, `accepted_envelope_forms == {BonehBoyenBls12_381AssetElGamal, BonehBoyenBls12_381EntitlementElGamal}`, `accepted_wrap_coins_forms == {BonehBoyenBls12_381AssetElGamal, BonehBoyenBls12_381EntitlementElGamal}`, `accepted_wrap_commit_modes == {OutputEmission, HolderAssistedGrantEmission}`, and `admitted_wrap_commit_scopes == {SingleUseScope::AssetScope, SingleUseScope::EntitlementScope}` from [`boundary_wrappers::single_use_wrapper`].
//!     - Suite and identity bindings: `admitted_chain_forms == {SuiteChainFormsIdentifier::Evm}`, `admitted_hash_to_scalars == {SuiteHashToScalarIdentifier::Keccak256}`, static `SuiteHashToScalarIdentifier::Keccak256` and `SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537` from [`protocol_products::compatibility_suite`], plus `PrincipalIdFormDescriptor::EvmBytes20`, `CompatibilitySuiteIdFormDescriptor::CanonicalBytes64`, and `ParameterSetDigestFormDescriptor::CanonicalBytes64` from [`protocol_products::deployment_identity`].
//!   - `ElgamalBls12_381ArkworksDeclaration` read-only accessors and compatibility predicates:
//!     - Identity, form, custody, and suite accessors: `settings`, `member_declaration`, `identifier`, `channel_role`, `envelope_algebra`, `public_key_form`, `secret_key_form`, `pop_statement_form`, `secret_key_material_kind`, `secret_key_custody_class`, `capability_choice`, `suite_envelope_construction`, `compatibility_statement_form`, `did_key_agreement_suite` (returning `Option<DidKeyAgreementSuiteIdentifier>` from [`protocol_products::key_commitment`]), `hash_to_scalar`, `target_group_encoding`, `compatibility_suite_id_form`, `parameter_set_digest_form`, and `admitted_principal_form`.
//!     - Capability-set, operation-table, inner-selection, effect, and predicate accessors: `admitted_wrap_commit_scopes`, `accepted_credential_forms`, `accepted_envelope_forms`, `accepted_wrap_coins_forms`, `accepted_wrap_commit_modes`, `admitted_chain_forms`, `operation_declaration(&self, operation: EnvelopeOperation) -> &EnvelopeOperationSlotDeclaration`, `inner_selections`, `performs_irreversible_effect`, `finality_mode`, `refusal_can_follow_own_effect`, `can_raise_post_admission_refusal`, `admits_identity_scope(&self, identity_scope: IdentityScope) -> bool`, `admits_credential_form(&self, credential_form: CredentialForm) -> bool`, and `admits_chain_forms(&self, chain_forms: SuiteChainFormsIdentifier) -> bool`.
//!   - `ElgamalBls12_381ArkworksDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc` handles and zero raw secret bytes): distinct pre-fold declaration error separate from `EnvelopeError`, configuration refusals, and runtime value refusals, with variants `EntropyScope(EntropyDeclarationError)` (from [`entropy_port::declaration`]) and `EnvelopeDeclaration(EnvelopeDeclarationError)` (from [`envelope_port::declaration`]), preserving each upstream error intact via `std::error::Error::source`.
//! - Test support:
//!   - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object `*Overrides` (`#[derive(Default)]`) and `build_*` builders for `DeclareMemberDeps`, `DeclareMemberParams`, `DeclareMemberPayload`, `ElgamalBls12_381EntropySelection`, `ElgamalBls12_381HashingSelection`, `ElgamalBls12_381InnerSelections`, `ElgamalBls12_381ArkworksDeclaration`, and `DeclareMemberSuccessReturn`, plus standalone function mock `mock_declare_member` (`DeclareMemberFn`, returning `Ok(build_declare_member_success_return(Default::default()))`).
//!
//! Branches (`declare_member`):
//! - `BRANCH-DECLARE-MEMBER-SUCCESS`: Condition: `params.entropy_member_draw_bounds` encloses `[ELGAMAL_BLS12_381_MIN_ENTROPY_DRAW_BYTES, ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES]` (`32..=64` bytes) and `payload.settings` is an admitted `ElgamalBls12_381ArkworksSettings` from [`crate::settings`].
//!   Decision: constructs the required `[32, 64]` `EntropyDrawBounds` via `EntropyDrawBounds::try_new`, narrows `params.entropy_member_draw_bounds` into a least-authority `EntropyHandleScope` via `EntropyHandleScope::try_new` without widening, constructs the static `EnvelopeMemberDeclaration` via `EnvelopeMemberDeclaration::try_new(EnvelopeIdentifier::ElgamalBls12_381Arkworks.declaration_params())` (propagating any upstream `EnvelopeDeclarationError` fail-closed via `ElgamalBls12_381ArkworksDeclarationError::EnvelopeDeclaration` with zero panics), and binds `payload.settings`, `SuiteHashToScalarIdentifier::Keccak256`, `SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537`, `PrincipalIdFormDescriptor::EvmBytes20`, `admitted_wrap_commit_scopes`, and fixed inner `EntropyIdentifier::Os` and `HashingIdentifier::CtMerkle` selections (zero `kdf-port` selection) into `ElgamalBls12_381ArkworksDeclaration` (`CR-04`, `LC-08`).
//!   Dependency: `EntropyDrawBounds::try_new` and `EntropyHandleScope::try_new` from [`entropy_port::declaration`], `EnvelopeIdentifier::declaration_params` and `EnvelopeMemberDeclaration::try_new` from [`envelope_port::declaration`], `SuiteChainFormsIdentifier::principal_form` from [`protocol_products::compatibility_suite`], and `IdentityScope::to_single_use_scope` from [`protocol_products::credential_forms`].
//!   Outcome: returns `Ok(DeclareMemberSuccessReturn { declaration })`.
//! - `BRANCH-DECLARE-MEMBER-REFUSE-ENTROPY-SCOPE`: Condition: `params.entropy_member_draw_bounds` fails to enclose `[ELGAMAL_BLS12_381_MIN_ENTROPY_DRAW_BYTES, ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES]` (`min_draw_byte_length > 32` or `max_draw_byte_length < 64`).
//!   Decision: `EntropyHandleScope::try_new` refuses a holder scope that widens beyond `params.entropy_member_draw_bounds` and fails closed ahead of declaration assembly (`CR-04`).
//!   Dependency: `EntropyDrawBounds::try_new` and `EntropyHandleScope::try_new` from [`entropy_port::declaration`].
//!   Outcome: returns `Err(ElgamalBls12_381ArkworksDeclarationError::EntropyScope(EntropyDeclarationError::HandleScopeExceedsBounds { allowed_bounds: params.entropy_member_draw_bounds, requested_bounds }))`.
//!
//! Branches (`ElgamalBls12_381InnerFamily::name` and closed-set ordering across `ElgamalBls12_381InnerFamily`, `DeclareMemberDeps`, `DeclareMemberParams`, `DeclareMemberPayload`, `ElgamalBls12_381EntropySelection`, `ElgamalBls12_381HashingSelection`, `ElgamalBls12_381InnerSelections`, `ElgamalBls12_381ArkworksDeclaration`, and `DeclareMemberSuccessReturn`):
//! - `BRANCH-INNER-FAMILY-SPELLING`: Condition: any closed `ElgamalBls12_381InnerFamily` variant (`Entropy` or `Hashing`) is queried via `name(self)`.
//!   Decision: exhaustive `match` maps `Entropy` to `"entropy_port"` and `Hashing` to `"hashing_port"` with zero `kdf-port` variant (`CR-04`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct canonical `&'static str` spelling.
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: values of `ElgamalBls12_381InnerFamily` or owned declaration structs are compared via `PartialOrd` or `Ord` or stored in `BTreeSet`.
//!   Decision: derived `Ord` orders `ElgamalBls12_381InnerFamily` in declaration order matching `ElgamalBls12_381InnerFamily::ALL` (`Entropy < Hashing`) and orders all owned declaration structs deterministically by field order.
//!   Dependency: none.
//!   Outcome: returns `std::cmp::Ordering` with `ElgamalBls12_381InnerFamily::ALL` strictly ascending.
//!
//! Branches (`ElgamalBls12_381EntropySelection`, `ElgamalBls12_381HashingSelection`, and `ElgamalBls12_381InnerSelections` accessors):
//! - `BRANCH-INNER-SELECTIONS-ACCESSORS`: Condition: a validated `ElgamalBls12_381EntropySelection`, `ElgamalBls12_381HashingSelection`, or `ElgamalBls12_381InnerSelections` is queried via `identifier`, `handle_scope`, `required_draw_bounds`, `security_tier`, `customization_mode`, `byte_input_role`, `operations`, `families`, `entropy`, `hashing`, or `uses_kdf_port`.
//!   Decision: reads the validated private inner-selection fields without allocation, reporting `EntropyIdentifier::Os` scoped to `[32, 64]` bytes, `HashingIdentifier::CtMerkle` with `PostQuantumCategory5`, `DomainSeparated`, `DomainMessage`, and `{DigestBytes64, ExpandXof}`, `families == {Entropy, Hashing}`, and `uses_kdf_port() == false` (`CR-04`).
//!   Dependency: `EntropyHandleScope::allowed_draw_bounds` from [`entropy_port::declaration`].
//!   Outcome: returns the exact typed inner identifier, `EntropyHandleScope`, `EntropyDrawBounds`, `&BTreeSet<...>`, or `false` for `uses_kdf_port`.
//!
//! Branches (`ElgamalBls12_381ArkworksDeclaration` accessors and compatibility predicates):
//! - `BRANCH-DECLARATION-STATIC-ACCESSORS`: Condition: a validated `ElgamalBls12_381ArkworksDeclaration` is queried via `settings`, `member_declaration`, `identifier`, `channel_role`, `envelope_algebra`, `public_key_form`, `secret_key_form`, `pop_statement_form`, `secret_key_material_kind`, `secret_key_custody_class`, `capability_choice`, `suite_envelope_construction`, `compatibility_statement_form`, `did_key_agreement_suite`, `hash_to_scalar`, `target_group_encoding`, `compatibility_suite_id_form`, `parameter_set_digest_form`, `admitted_principal_form`, `admitted_wrap_commit_scopes`, `accepted_credential_forms`, `accepted_envelope_forms`, `accepted_wrap_coins_forms`, `accepted_wrap_commit_modes`, `admitted_chain_forms`, `operation_declaration`, `inner_selections`, `performs_irreversible_effect`, `finality_mode`, `refusal_can_follow_own_effect`, or `can_raise_post_admission_refusal`.
//!   Decision: delegates family-level projections and four-operation slot lookup to the embedded `EnvelopeMemberDeclaration` from [`envelope_port::declaration`] and returns bound settings, `Keccak256`, `Bls12_381CfrgEip2537`, `EvmBytes20`, `CanonicalBytes64`, `admitted_wrap_commit_scopes`, and `inner_selections` directly without heap allocation (`CR-04`, `LC-08`).
//!   Dependency: `EnvelopeMemberDeclaration` accessors from [`envelope_port::declaration`].
//!   Outcome: returns the exact typed identifier, form descriptor, `Option`, `bool`, borrowed `&BTreeSet<...>`, `&EnvelopeMemberDeclaration`, `&EnvelopeOperationSlotDeclaration`, or `&ElgamalBls12_381InnerSelections`.
//! - `BRANCH-DECLARATION-ADMITS-IDENTITY-SCOPE`: Condition: `admits_identity_scope(identity_scope)` is evaluated on `IdentityScope::Asset` or `IdentityScope::Entitlement` from [`protocol_products::credential_forms`].
//!   Decision: exhaustive `match` checks membership of the corresponding `BLS12-381` Boneh–Boyen credential form (`BonehBoyenBls12_381Asset` or `BonehBoyenBls12_381Entitlement`) in `member_declaration.accepted_credential_forms()`, admitting both scopes (`CR-04`).
//!   Dependency: `EnvelopeMemberDeclaration::accepted_credential_forms` from [`envelope_port::declaration`].
//!   Outcome: returns `true` for both `IdentityScope::Asset` and `IdentityScope::Entitlement`.
//! - `BRANCH-DECLARATION-CREDENTIAL-FORM-ADMITTED`: Condition: `admits_credential_form(credential_form)` is evaluated on `CredentialForm::BonehBoyenBls12_381Asset` or `CredentialForm::BonehBoyenBls12_381Entitlement` from [`protocol_products::credential_forms`].
//!   Decision: checks membership in `member_declaration.accepted_credential_forms()` (`CR-04`).
//!   Dependency: `EnvelopeMemberDeclaration::accepted_credential_forms` from [`envelope_port::declaration`].
//!   Outcome: returns `true`.
//! - `BRANCH-DECLARATION-CREDENTIAL-FORM-REFUSED`: Condition: `admits_credential_form(credential_form)` is evaluated on any non-`BLS12-381` Boneh–Boyen `CredentialForm` (`C12MpCat5Asset`, `C12MpCat3Asset`, `BonehBoyenBn254Asset`, `BonehBoyenBn254Entitlement`, or `AlternativeDDualEntitlement`).
//!   Decision: checks membership in `member_declaration.accepted_credential_forms()` and refuses cross-curve, lattice, and `Alternative D` dual credential forms (`CR-04`).
//!   Dependency: `EnvelopeMemberDeclaration::accepted_credential_forms` from [`envelope_port::declaration`].
//!   Outcome: returns `false`.
//! - `BRANCH-DECLARATION-CHAIN-FORMS-ADMITTED`: Condition: `admits_chain_forms(SuiteChainFormsIdentifier::Evm)` is evaluated from [`protocol_products::compatibility_suite`].
//!   Decision: checks membership in `member_declaration.admitted_chain_forms()`, admitting classical `BLS12-381` ElGamal on `Base` EVM launch suites (`LC-08`).
//!   Dependency: `EnvelopeMemberDeclaration::admitted_chain_forms` from [`envelope_port::declaration`].
//!   Outcome: returns `true`.
//! - `BRANCH-DECLARATION-CHAIN-FORMS-REFUSED-PQ`: Condition: `admits_chain_forms(SuiteChainFormsIdentifier::ChainPq)` is evaluated from [`protocol_products::compatibility_suite`].
//!   Decision: checks membership in `member_declaration.admitted_chain_forms()`, refusing purely classical `BLS12-381` ElGamal on `Chain_PQ` (`LC-08`).
//!   Dependency: `EnvelopeMemberDeclaration::admitted_chain_forms` from [`envelope_port::declaration`].
//!   Outcome: returns `false`.
//!
//! Branches (`ElgamalBls12_381ArkworksDeclarationError::fmt` for `std::fmt::Display` and `std::error::Error::source` for `ElgamalBls12_381ArkworksDeclarationError`):
//! - `BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE`: Condition: any `ElgamalBls12_381ArkworksDeclarationError` variant (`EntropyScope(error)` or `EnvelopeDeclaration(error)`) is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats a secret-free diagnostic rendering `EnvelopeIdentifier::ElgamalBls12_381Arkworks.name()` (via `EnvelopeIdentifier::name`, never `Debug` text) alongside the wrapped upstream error's `Display` output, and `source()` returns `Some(error)` preserving the underlying `EntropyDeclarationError` or `EnvelopeDeclarationError` intact for typed reference downcasting (`CR-04`).
//!   Dependency: `EnvelopeIdentifier::name` from [`envelope_port::declaration`], `std::fmt::Display` on `EntropyDeclarationError` and `EnvelopeDeclarationError`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: `fmt` writes the secret-free diagnostic message and returns `std::fmt::Result`, and `source` returns `Some(error)`.

use std::collections::BTreeSet;
use std::fmt;

use entropy_port::declaration::{
    EntropyDrawBounds, EntropyDrawBoundsConstructorParams, EntropyHandleScope,
    EntropyHandleScopeConstructorParams, EntropyIdentifier,
};
use envelope_port::declaration::{EnvelopeIdentifier, EnvelopeMemberDeclaration};
use hashing_port::declaration::{
    HashingByteInputRole, HashingCustomizationMode, HashingIdentifier, HashingOperationKind,
    HashingSecurityTier,
};
use protocol_products::compatibility_suite::{
    SuiteChainFormsIdentifier, SuiteHashToScalarIdentifier, SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::IdentityScope;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ParameterSetDigestFormDescriptor,
};

mod interface;
mod member_declaration;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_accessors;

pub use interface::{
    DeclareMemberDeps, DeclareMemberErrorReturn, DeclareMemberFn, DeclareMemberParams,
    DeclareMemberPayload, DeclareMemberReturn, DeclareMemberSuccessReturn,
    ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES, ELGAMAL_BLS12_381_MIN_ENTROPY_DRAW_BYTES,
    ElgamalBls12_381ArkworksDeclaration, ElgamalBls12_381ArkworksDeclarationError,
    ElgamalBls12_381EntropySelection, ElgamalBls12_381HashingSelection,
    ElgamalBls12_381InnerFamily, ElgamalBls12_381InnerSelections,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    DeclareMemberDepsOverrides, DeclareMemberParamsOverrides, DeclareMemberPayloadOverrides,
    DeclareMemberSuccessReturnOverrides, ElgamalBls12_381ArkworksDeclarationOverrides,
    ElgamalBls12_381EntropySelectionOverrides, ElgamalBls12_381HashingSelectionOverrides,
    ElgamalBls12_381InnerSelectionsOverrides, build_declare_member_deps,
    build_declare_member_params, build_declare_member_payload, build_declare_member_success_return,
    build_elgamal_bls12_381_arkworks_declaration, build_elgamal_bls12_381_entropy_selection,
    build_elgamal_bls12_381_hashing_selection, build_elgamal_bls12_381_inner_selections,
    mock_declare_member,
};

impl ElgamalBls12_381InnerFamily {
    /// Complete ordered array of both closed [`ElgamalBls12_381InnerFamily`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 2] = [Self::Entropy, Self::Hashing];

    /// Total canonical lowercase snake-case spelling for this closed inner collaborator family (`CR-04`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Entropy => "entropy_port",
            Self::Hashing => "hashing_port",
        }
    }
}

impl ElgamalBls12_381EntropySelection {
    /// Returns the fixed [`EntropyIdentifier::Os`] inner entropy member (`CR-04`).
    #[must_use]
    pub const fn identifier(&self) -> EntropyIdentifier {
        self.identifier
    }

    /// Returns the narrowed least-authority [`EntropyHandleScope`] bounded to `[32, 64]` bytes (`CR-04`).
    #[must_use]
    pub const fn handle_scope(&self) -> EntropyHandleScope {
        self.handle_scope
    }

    /// Returns the narrowed [`EntropyDrawBounds`] carried by [`Self::handle_scope`] (`CR-04`).
    #[must_use]
    pub const fn required_draw_bounds(&self) -> EntropyDrawBounds {
        self.handle_scope.allowed_draw_bounds()
    }
}

impl ElgamalBls12_381HashingSelection {
    /// Returns the fixed [`HashingIdentifier::CtMerkle`] inner hashing member (`CR-04`).
    #[must_use]
    pub const fn identifier(&self) -> HashingIdentifier {
        self.identifier
    }

    /// Returns the fixed [`HashingSecurityTier::PostQuantumCategory5`] security tier (`CR-04`).
    #[must_use]
    pub const fn security_tier(&self) -> HashingSecurityTier {
        self.security_tier
    }

    /// Returns the fixed [`HashingCustomizationMode::DomainSeparated`] customization mode (`CR-04`).
    #[must_use]
    pub const fn customization_mode(&self) -> HashingCustomizationMode {
        self.customization_mode
    }

    /// Returns the fixed [`HashingByteInputRole::DomainMessage`] byte-input role (`CR-04`).
    #[must_use]
    pub const fn byte_input_role(&self) -> HashingByteInputRole {
        self.byte_input_role
    }

    /// Borrows the fixed inner hashing operation set (`{DigestBytes64, ExpandXof}`) (`CR-04`).
    #[must_use]
    pub const fn operations(&self) -> &BTreeSet<HashingOperationKind> {
        &self.operations
    }
}

impl ElgamalBls12_381InnerSelections {
    /// Borrows the closed inner collaborator family set (`{Entropy, Hashing}`) (`CR-04`).
    #[must_use]
    pub const fn families(&self) -> &BTreeSet<ElgamalBls12_381InnerFamily> {
        &self.families
    }

    /// Returns the validated `entropy-port` inner selection (`CR-04`).
    #[must_use]
    pub const fn entropy(&self) -> ElgamalBls12_381EntropySelection {
        self.entropy
    }

    /// Borrows the validated `hashing-port` inner selection (`CR-04`).
    #[must_use]
    pub const fn hashing(&self) -> &ElgamalBls12_381HashingSelection {
        &self.hashing
    }

    /// Reports whether this concrete depends on `kdf-port` (`false`) (`CR-04`).
    #[must_use]
    pub const fn uses_kdf_port(&self) -> bool {
        false
    }
}

impl fmt::Display for ElgamalBls12_381ArkworksDeclarationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let member_name = EnvelopeIdentifier::ElgamalBls12_381Arkworks.name();
        match self {
            Self::EntropyScope(error) => write!(
                f,
                "envelope member `{member_name}` entropy scope declaration failed: {error}",
            ),
            Self::EnvelopeDeclaration(error) => write!(
                f,
                "envelope member `{member_name}` family declaration failed: {error}",
            ),
        }
    }
}

impl std::error::Error for ElgamalBls12_381ArkworksDeclarationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::EntropyScope(error) => Some(error),
            Self::EnvelopeDeclaration(error) => Some(error),
        }
    }
}

/// Assembles the static [`ElgamalBls12_381ArkworksDeclaration`] ahead of the DAG fold from admitted zero-setting [`crate::settings::ElgamalBls12_381ArkworksSettings`] and configured `entropy-port` member [`EntropyDrawBounds`], narrowing the least-authority entropy holder scope to `[32, 64]` bytes without widening (`CR-04`, `LC-08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04, LC-08, BRANCH-DECLARE-MEMBER-SUCCESS
/// // Contract: declare_member conforms to DeclareMemberFn and assembles ElgamalBls12_381ArkworksDeclaration when member entropy bounds enclose [32, 64] bytes.
/// // Arrange: DeclareMemberDeps, member EntropyDrawBounds [1, 4096], and admitted ElgamalBls12_381ArkworksSettings.
/// // Act: invoke declare_member via DeclareMemberFn.
/// // Assert: returns Ok carrying a declaration bound to EnvelopeIdentifier::ElgamalBls12_381Arkworks with [32, 64] entropy bounds and zero kdf-port dependency.
/// use concrete_envelope_elgamal_bls12_381_arkworks::declaration::{
///     DeclareMemberDeps, DeclareMemberFn, DeclareMemberParams, DeclareMemberPayload,
///     ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES, ELGAMAL_BLS12_381_MIN_ENTROPY_DRAW_BYTES,
///     declare_member,
/// };
/// use concrete_envelope_elgamal_bls12_381_arkworks::settings::{
///     AdmitSettingsDeps, AdmitSettingsParams, admit_settings,
/// };
/// use entropy_port::declaration::{EntropyDrawBounds, EntropyDrawBoundsConstructorParams};
/// use envelope_port::declaration::EnvelopeIdentifier;
///
/// // Arrange
/// let declare_fn: DeclareMemberFn = declare_member;
/// let settings = admit_settings(
///     &AdmitSettingsDeps {},
///     AdmitSettingsParams {},
///     serde_json::Value::Object(serde_json::Map::new()),
/// )?
/// .settings;
/// let entropy_member_draw_bounds = EntropyDrawBounds::try_new(
///     EntropyDrawBoundsConstructorParams {
///         min_draw_byte_length: 1,
///         max_draw_byte_length: 4096,
///     },
/// )?;
///
/// // Act
/// let declared = declare_fn(
///     &DeclareMemberDeps {},
///     DeclareMemberParams {
///         entropy_member_draw_bounds,
///     },
///     DeclareMemberPayload { settings },
/// )?;
///
/// // Assert
/// assert_eq!(
///     declared.declaration.identifier(),
///     EnvelopeIdentifier::ElgamalBls12_381Arkworks
/// );
/// assert_eq!(declared.declaration.settings(), settings);
/// assert_eq!(
///     declared
///         .declaration
///         .inner_selections()
///         .entropy()
///         .required_draw_bounds()
///         .min_draw_byte_length(),
///     ELGAMAL_BLS12_381_MIN_ENTROPY_DRAW_BYTES
/// );
/// assert_eq!(
///     declared
///         .declaration
///         .inner_selections()
///         .entropy()
///         .required_draw_bounds()
///         .max_draw_byte_length(),
///     ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES
/// );
/// assert!(!declared.declaration.inner_selections().uses_kdf_port());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn declare_member(
    deps: &DeclareMemberDeps,
    params: DeclareMemberParams,
    payload: DeclareMemberPayload,
) -> DeclareMemberReturn {
    let DeclareMemberDeps {} = *deps;
    let required_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
        min_draw_byte_length: ELGAMAL_BLS12_381_MIN_ENTROPY_DRAW_BYTES,
        max_draw_byte_length: ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES,
    })
    .map_err(ElgamalBls12_381ArkworksDeclarationError::EntropyScope)?;
    let handle_scope = EntropyHandleScope::try_new(EntropyHandleScopeConstructorParams {
        member_draw_bounds: params.entropy_member_draw_bounds,
        holder_draw_bounds: required_bounds,
    })
    .map_err(ElgamalBls12_381ArkworksDeclarationError::EntropyScope)?;
    let member_declaration = EnvelopeMemberDeclaration::try_new(
        EnvelopeIdentifier::ElgamalBls12_381Arkworks.declaration_params(),
    )
    .map_err(ElgamalBls12_381ArkworksDeclarationError::EnvelopeDeclaration)?;
    let admitted_principal_form = SuiteChainFormsIdentifier::Evm.principal_form();
    let admitted_wrap_commit_scopes = BTreeSet::from([
        IdentityScope::Asset.to_single_use_scope(),
        IdentityScope::Entitlement.to_single_use_scope(),
    ]);
    let entropy = ElgamalBls12_381EntropySelection {
        identifier: EntropyIdentifier::Os,
        handle_scope,
    };
    let hashing = ElgamalBls12_381HashingSelection {
        identifier: HashingIdentifier::CtMerkle,
        security_tier: HashingSecurityTier::PostQuantumCategory5,
        customization_mode: HashingCustomizationMode::DomainSeparated,
        byte_input_role: HashingByteInputRole::DomainMessage,
        operations: BTreeSet::from([
            HashingOperationKind::DigestBytes64,
            HashingOperationKind::ExpandXof,
        ]),
    };
    let inner_selections = ElgamalBls12_381InnerSelections {
        families: BTreeSet::from(ElgamalBls12_381InnerFamily::ALL),
        entropy,
        hashing,
    };
    let declaration = ElgamalBls12_381ArkworksDeclaration {
        settings: payload.settings,
        member_declaration,
        hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
        target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
        compatibility_suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        admitted_principal_form,
        admitted_wrap_commit_scopes,
        inner_selections,
    };
    Ok(DeclareMemberSuccessReturn { declaration })
}
