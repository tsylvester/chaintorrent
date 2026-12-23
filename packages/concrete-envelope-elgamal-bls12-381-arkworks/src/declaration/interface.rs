//! Public draw-width constants, four-slot standalone declaration assembly signature types, closed inner-family selection types, validated [`ElgamalBls12_381ArkworksDeclaration`] value object, and distinct pre-fold [`ElgamalBls12_381ArkworksDeclarationError`] for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUseScope;
use entropy_port::declaration::{
    EntropyDeclarationError, EntropyDrawBounds, EntropyHandleScope, EntropyIdentifier,
};
use envelope_port::declaration::{EnvelopeDeclarationError, EnvelopeMemberDeclaration};
use hashing_port::declaration::{
    HashingByteInputRole, HashingCustomizationMode, HashingIdentifier, HashingOperationKind,
    HashingSecurityTier,
};
use protocol_products::compatibility_suite::{
    SuiteHashToScalarIdentifier, SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::PAIRING_SCALAR_BYTES;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdFormDescriptor, ParameterSetDigestFormDescriptor,
    PrincipalIdFormDescriptor,
};

use crate::settings::ElgamalBls12_381ArkworksSettings;

/// Inclusive minimum `entropy-port` draw width (`32` bytes), matching [`PAIRING_SCALAR_BYTES`] and `MIN_KEY_GENERATION_SEED_BYTES` so every `BLS12-381` ElGamal secret and Schnorr proof-of-possession nonce draw carries at least `256` bits of entropy (`CR-04`).
pub const ELGAMAL_BLS12_381_MIN_ENTROPY_DRAW_BYTES: usize = PAIRING_SCALAR_BYTES;

/// Inclusive maximum `entropy-port` draw width (`64` bytes), matching [`BYTES64_IDENTIFIER_BYTES`] and `MAX_KEY_GENERATION_SEED_BYTES` so wide-reduction and dual-scalar draws stay capped at `512` bits without widening the concrete's `IEntropyPort` handle (`CR-04`).
pub const ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES: usize = BYTES64_IDENTIFIER_BYTES;

/// Fieldless collaborator struct for [`super::declare_member`], holding zero collaborators because static declaration assembly performs zero port or service-declaration reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareMemberDeps {}

/// Trusted control parameters for [`super::declare_member`], carrying the admitted [`EntropyDrawBounds`] of the configured `entropy-port` member without production defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareMemberParams {
    /// Admitted inclusive draw-width bounds of the configured `entropy-port` member against which this concrete narrows its least-authority holder scope.
    pub entropy_member_draw_bounds: EntropyDrawBounds,
}

/// Validated input payload for [`super::declare_member`], proving at the type level that strict zero-setting configuration admission succeeded ahead of static declaration assembly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareMemberPayload {
    /// Admitted zero-setting configuration value bound to `EnvelopeIdentifier::ElgamalBls12_381Arkworks`.
    pub settings: ElgamalBls12_381ArkworksSettings,
}

/// Closed inner-family selection set for `concrete-envelope-elgamal-bls12-381-arkworks`, explicitly omitting any `kdf-port` variant so zero `kdf-port` inner dependency is enforced at the type level (`CR-04`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04, BRANCH-INNER-FAMILY-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: ElgamalBls12_381InnerFamily::ALL enumerates {Entropy, Hashing} in strictly ascending derived Ord order with distinct canonical spellings and zero kdf-port variant.
/// // Arrange: ElgamalBls12_381InnerFamily::ALL and a BTreeSet populated in reverse order.
/// // Act: project canonical spellings across ALL and collect ALL in reverse order into a BTreeSet.
/// // Assert: spellings equal ["entropy_port", "hashing_port"], ALL is strictly ascending, and BTreeSet iteration order matches ALL.
/// use std::collections::BTreeSet;
///
/// use concrete_envelope_elgamal_bls12_381_arkworks::declaration::ElgamalBls12_381InnerFamily;
///
/// // Arrange
/// let all = ElgamalBls12_381InnerFamily::ALL;
///
/// // Act
/// let spellings = all.map(ElgamalBls12_381InnerFamily::name);
/// let ordered: Vec<ElgamalBls12_381InnerFamily> = all
///     .into_iter()
///     .rev()
///     .collect::<BTreeSet<ElgamalBls12_381InnerFamily>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(spellings, ["entropy_port", "hashing_port"]);
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(ordered, all);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ElgamalBls12_381InnerFamily {
    /// Operating-system cryptographic entropy collaborator family (`"entropy_port"`).
    Entropy,
    /// Post-quantum Category 5 hashing collaborator family (`"hashing_port"`).
    Hashing,
}

/// Private-field validated `entropy-port` inner selection constructed exclusively by [`super::declare_member`], fixing [`EntropyIdentifier::Os`] and narrowing the holder's least-authority [`EntropyHandleScope`] to `[32, 64]` bytes (`CR-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ElgamalBls12_381EntropySelection {
    pub(super) identifier: EntropyIdentifier,
    pub(super) handle_scope: EntropyHandleScope,
}

/// Private-field validated `hashing-port` inner selection constructed exclusively by [`super::declare_member`], fixing [`HashingIdentifier::CtMerkle`] under Category 5 domain-separated `DomainMessage` hashing over `{DigestBytes64, ExpandXof}` (`CR-04`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ElgamalBls12_381HashingSelection {
    pub(super) identifier: HashingIdentifier,
    pub(super) security_tier: HashingSecurityTier,
    pub(super) customization_mode: HashingCustomizationMode,
    pub(super) byte_input_role: HashingByteInputRole,
    pub(super) operations: BTreeSet<HashingOperationKind>,
}

/// Private-field validated inner-family selection bundle constructed exclusively by [`super::declare_member`], pairing fixed `entropy-port` and `hashing-port` selections with zero `kdf-port` dependency (`CR-04`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04, BRANCH-INNER-SELECTIONS-ACCESSORS
/// // Contract: ElgamalBls12_381InnerSelections reports EntropyIdentifier::Os scoped to [32, 64] bytes, HashingIdentifier::CtMerkle with Category 5 DomainSeparated DomainMessage {DigestBytes64, ExpandXof}, families {Entropy, Hashing}, and uses_kdf_port() == false.
/// // Arrange: valid DeclareMemberDeps, member EntropyDrawBounds [1, 4096], and admitted ElgamalBls12_381ArkworksSettings.
/// // Act: assemble ElgamalBls12_381ArkworksDeclaration via declare_member and query inner_selections() accessors.
/// // Assert: families, entropy identifier/scope/bounds, hashing identifier/tier/mode/role/operations, and uses_kdf_port() == false match the static contract.
/// use std::collections::BTreeSet;
///
/// use concrete_envelope_elgamal_bls12_381_arkworks::declaration::{
///     DeclareMemberDeps, DeclareMemberParams, DeclareMemberPayload,
///     ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES, ELGAMAL_BLS12_381_MIN_ENTROPY_DRAW_BYTES,
///     ElgamalBls12_381InnerFamily, declare_member,
/// };
/// use concrete_envelope_elgamal_bls12_381_arkworks::settings::{
///     AdmitSettingsDeps, AdmitSettingsParams, admit_settings,
/// };
/// use entropy_port::declaration::{
///     EntropyDrawBounds, EntropyDrawBoundsConstructorParams, EntropyIdentifier,
/// };
/// use hashing_port::declaration::{
///     HashingByteInputRole, HashingCustomizationMode, HashingIdentifier, HashingOperationKind,
///     HashingSecurityTier,
/// };
///
/// // Arrange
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
/// let outcome = declare_member(
///     &DeclareMemberDeps {},
///     DeclareMemberParams {
///         entropy_member_draw_bounds,
///     },
///     DeclareMemberPayload { settings },
/// )?;
/// let inner = outcome.declaration.inner_selections();
/// let entropy = inner.entropy();
/// let hashing = inner.hashing();
///
/// // Assert
/// assert_eq!(
///     inner.families(),
///     &BTreeSet::from([
///         ElgamalBls12_381InnerFamily::Entropy,
///         ElgamalBls12_381InnerFamily::Hashing,
///     ])
/// );
/// assert!(!inner.uses_kdf_port());
/// assert_eq!(entropy.identifier(), EntropyIdentifier::Os);
/// assert_eq!(
///     entropy.required_draw_bounds(),
///     entropy.handle_scope().allowed_draw_bounds()
/// );
/// assert_eq!(
///     entropy.required_draw_bounds().min_draw_byte_length(),
///     ELGAMAL_BLS12_381_MIN_ENTROPY_DRAW_BYTES
/// );
/// assert_eq!(
///     entropy.required_draw_bounds().max_draw_byte_length(),
///     ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES
/// );
/// assert_eq!(hashing.identifier(), HashingIdentifier::CtMerkle);
/// assert_eq!(
///     hashing.security_tier(),
///     HashingSecurityTier::PostQuantumCategory5
/// );
/// assert_eq!(
///     hashing.customization_mode(),
///     HashingCustomizationMode::DomainSeparated
/// );
/// assert_eq!(hashing.byte_input_role(), HashingByteInputRole::DomainMessage);
/// assert_eq!(
///     hashing.operations(),
///     &BTreeSet::from([
///         HashingOperationKind::DigestBytes64,
///         HashingOperationKind::ExpandXof,
///     ])
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ElgamalBls12_381InnerSelections {
    pub(super) families: BTreeSet<ElgamalBls12_381InnerFamily>,
    pub(super) entropy: ElgamalBls12_381EntropySelection,
    pub(super) hashing: ElgamalBls12_381HashingSelection,
}

/// Private-field validated static member declaration for `concrete-envelope-elgamal-bls12-381-arkworks`, constructed exclusively by [`super::declare_member`] (`CR-04`, `LC-08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04, LC-08, BRANCH-DECLARATION-STATIC-ACCESSORS, BRANCH-DECLARATION-ADMITS-IDENTITY-SCOPE, BRANCH-DECLARATION-CREDENTIAL-FORM-ADMITTED, BRANCH-DECLARATION-CREDENTIAL-FORM-REFUSED, BRANCH-DECLARATION-CHAIN-FORMS-ADMITTED, BRANCH-DECLARATION-CHAIN-FORMS-REFUSED-PQ
/// // Contract: ElgamalBls12_381ArkworksDeclaration projects BLS12-381 ElGamal suite/custody/form descriptors, admits Asset and Entitlement BLS12-381 Boneh-Boyen forms on Evm, and refuses non-BLS12-381 credential forms and ChainPq.
/// // Arrange: valid ElgamalBls12_381ArkworksDeclaration assembled via declare_member with member bounds [32, 64].
/// // Act: inspect static accessors and evaluate admits_identity_scope, admits_credential_form, and admits_chain_forms.
/// // Assert: Keccak256/Bls12_381CfrgEip2537/EvmBytes20/CanonicalBytes64 descriptors match, both identity scopes and BLS12-381 Boneh-Boyen forms plus Evm are admitted, and C12MpCat5Asset plus ChainPq are refused.
/// use concrete_envelope_elgamal_bls12_381_arkworks::declaration::{
///     DeclareMemberDeps, DeclareMemberParams, DeclareMemberPayload, declare_member,
/// };
/// use concrete_envelope_elgamal_bls12_381_arkworks::settings::{
///     AdmitSettingsDeps, AdmitSettingsParams, admit_settings,
/// };
/// use entropy_port::declaration::{EntropyDrawBounds, EntropyDrawBoundsConstructorParams};
/// use envelope_port::declaration::{EnvelopeChannelRole, EnvelopeIdentifier, EnvelopeOperation};
/// use protocol_products::compatibility_suite::{
///     SuiteChainFormsIdentifier, SuiteHashToScalarIdentifier, SuiteTargetGroupEncodingIdentifier,
/// };
/// use protocol_products::credential_forms::{CredentialForm, IdentityScope};
/// use protocol_products::deployment_identity::{
///     CompatibilitySuiteIdFormDescriptor, ParameterSetDigestFormDescriptor,
///     PrincipalIdFormDescriptor,
/// };
///
/// // Arrange
/// let settings = admit_settings(
///     &AdmitSettingsDeps {},
///     AdmitSettingsParams {},
///     serde_json::Value::Object(serde_json::Map::new()),
/// )?
/// .settings;
/// let entropy_member_draw_bounds = EntropyDrawBounds::try_new(
///     EntropyDrawBoundsConstructorParams {
///         min_draw_byte_length: 32,
///         max_draw_byte_length: 64,
///     },
/// )?;
/// let decl = declare_member(
///     &DeclareMemberDeps {},
///     DeclareMemberParams {
///         entropy_member_draw_bounds,
///     },
///     DeclareMemberPayload { settings },
/// )?
/// .declaration;
///
/// // Act
/// let wrap_op = decl.operation_declaration(EnvelopeOperation::Wrap);
/// let admits_asset_scope = decl.admits_identity_scope(IdentityScope::Asset);
/// let admits_entitlement_scope = decl.admits_identity_scope(IdentityScope::Entitlement);
/// let admits_bls_asset = decl.admits_credential_form(CredentialForm::BonehBoyenBls12_381Asset);
/// let admits_c12 = decl.admits_credential_form(CredentialForm::C12MpCat5Asset);
/// let admits_evm = decl.admits_chain_forms(SuiteChainFormsIdentifier::Evm);
/// let admits_pq = decl.admits_chain_forms(SuiteChainFormsIdentifier::ChainPq);
///
/// // Assert
/// assert_eq!(decl.identifier(), EnvelopeIdentifier::ElgamalBls12_381Arkworks);
/// assert_eq!(decl.channel_role(), EnvelopeChannelRole::RecipientDelivery);
/// assert_eq!(decl.hash_to_scalar(), SuiteHashToScalarIdentifier::Keccak256);
/// assert_eq!(
///     decl.target_group_encoding(),
///     SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537
/// );
/// assert_eq!(
///     decl.compatibility_suite_id_form(),
///     CompatibilitySuiteIdFormDescriptor::CanonicalBytes64
/// );
/// assert_eq!(
///     decl.parameter_set_digest_form(),
///     ParameterSetDigestFormDescriptor::CanonicalBytes64
/// );
/// assert_eq!(
///     decl.admitted_principal_form(),
///     PrincipalIdFormDescriptor::EvmBytes20
/// );
/// assert_eq!(wrap_op.operation, EnvelopeOperation::Wrap);
/// assert!(!decl.performs_irreversible_effect());
/// assert_eq!(decl.finality_mode(), None);
/// assert!(!decl.refusal_can_follow_own_effect());
/// assert!(decl.can_raise_post_admission_refusal());
/// assert!(admits_asset_scope);
/// assert!(admits_entitlement_scope);
/// assert!(admits_bls_asset);
/// assert!(!admits_c12);
/// assert!(admits_evm);
/// assert!(!admits_pq);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ElgamalBls12_381ArkworksDeclaration {
    pub(super) settings: ElgamalBls12_381ArkworksSettings,
    pub(super) member_declaration: EnvelopeMemberDeclaration,
    pub(super) hash_to_scalar: SuiteHashToScalarIdentifier,
    pub(super) target_group_encoding: SuiteTargetGroupEncodingIdentifier,
    pub(super) compatibility_suite_id_form: CompatibilitySuiteIdFormDescriptor,
    pub(super) parameter_set_digest_form: ParameterSetDigestFormDescriptor,
    pub(super) admitted_principal_form: PrincipalIdFormDescriptor,
    pub(super) admitted_wrap_commit_scopes: BTreeSet<SingleUseScope>,
    pub(super) inner_selections: ElgamalBls12_381InnerSelections,
}

/// Success arm returned by [`super::declare_member`] carrying the validated [`ElgamalBls12_381ArkworksDeclaration`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareMemberSuccessReturn {
    /// Validated static member declaration for `EnvelopeIdentifier::ElgamalBls12_381Arkworks`.
    pub declaration: ElgamalBls12_381ArkworksDeclaration,
}

/// Distinct pre-fold declaration error for `concrete-envelope-elgamal-bls12-381-arkworks`, uniquely owned, thread-safe, secret-free, and preserving upstream [`EntropyDeclarationError`] or [`EnvelopeDeclarationError`] intact via [`std::error::Error::source`] (`CR-04`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04, BRANCH-DECLARE-MEMBER-REFUSE-ENTROPY-SCOPE, BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE
/// // Contract: declare_member refuses member entropy bounds that fail to enclose [32, 64], formatting member.name() alongside the upstream Display text and preserving EntropyDeclarationError via Error::source().
/// // Arrange: member EntropyDrawBounds [1, 32] (too narrow for max 64) and admitted ElgamalBls12_381ArkworksSettings.
/// // Act: invoke declare_member, format Display output, and downcast Error::source() to EntropyDeclarationError.
/// // Assert: returns Err(EntropyScope(HandleScopeExceedsBounds)), Display includes EnvelopeIdentifier::ElgamalBls12_381Arkworks.name() and upstream Display text, and source() downcasts to the exact EntropyDeclarationError.
/// use std::error::Error;
///
/// use concrete_envelope_elgamal_bls12_381_arkworks::declaration::{
///     DeclareMemberDeps, DeclareMemberParams, DeclareMemberPayload,
///     ElgamalBls12_381ArkworksDeclarationError, declare_member,
/// };
/// use concrete_envelope_elgamal_bls12_381_arkworks::settings::{
///     AdmitSettingsDeps, AdmitSettingsParams, admit_settings,
/// };
/// use entropy_port::declaration::{
///     EntropyDeclarationError, EntropyDrawBounds, EntropyDrawBoundsConstructorParams,
/// };
/// use envelope_port::declaration::EnvelopeIdentifier;
///
/// // Arrange
/// let settings = admit_settings(
///     &AdmitSettingsDeps {},
///     AdmitSettingsParams {},
///     serde_json::Value::Object(serde_json::Map::new()),
/// )?
/// .settings;
/// let narrow_member_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: 1,
///     max_draw_byte_length: 32,
/// })?;
/// let required_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: 32,
///     max_draw_byte_length: 64,
/// })?;
/// let expected_upstream = EntropyDeclarationError::HandleScopeExceedsBounds {
///     allowed_bounds: narrow_member_bounds,
///     requested_bounds: required_bounds,
/// };
///
/// // Act
/// let error = declare_member(
///     &DeclareMemberDeps {},
///     DeclareMemberParams {
///         entropy_member_draw_bounds: narrow_member_bounds,
///     },
///     DeclareMemberPayload { settings },
/// )
/// .expect_err("member draw bounds [1, 32] must fail closed when narrowing to [32, 64]");
/// let rendered = error.to_string();
/// let source = error
///     .source()
///     .and_then(|err| err.downcast_ref::<EntropyDeclarationError>());
///
/// // Assert
/// assert_eq!(
///     error,
///     ElgamalBls12_381ArkworksDeclarationError::EntropyScope(expected_upstream)
/// );
/// assert!(rendered.contains(EnvelopeIdentifier::ElgamalBls12_381Arkworks.name()));
/// assert!(rendered.contains(&expected_upstream.to_string()));
/// assert_eq!(source, Some(&expected_upstream));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElgamalBls12_381ArkworksDeclarationError {
    /// Configured `entropy-port` member draw bounds failed to enclose the concrete's `[32, 64]`-byte least-authority scope.
    EntropyScope(EntropyDeclarationError),
    /// Upstream `envelope-port` static member declaration validation failed.
    EnvelopeDeclaration(EnvelopeDeclarationError),
}

/// Error arm returned by [`super::declare_member`].
pub type DeclareMemberErrorReturn = ElgamalBls12_381ArkworksDeclarationError;

/// Two-arm return type for [`super::declare_member`].
pub type DeclareMemberReturn = Result<DeclareMemberSuccessReturn, DeclareMemberErrorReturn>;

/// Four-slot standalone declaration assembly function pointer signature for [`super::declare_member`].
pub type DeclareMemberFn =
    fn(&DeclareMemberDeps, DeclareMemberParams, DeclareMemberPayload) -> DeclareMemberReturn;
