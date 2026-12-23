//! Static member declaration for deterministic `RFC 6979` `secp256k1` (`SignatureCollaboratorSet::None`, Stage-1 `Base` layer scoping without address derivation or subset-only public-key recovery, and zero post-quantum rotation or migration authority) over [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::intent_and_voucher_forms`], and [`signature_port::declaration`].
//!
//! This static concrete-declaration folder sits directly above [`crate::settings`] inside `concrete-signature-secp256k1` with zero `entropy-port`, algebraic-capability, process-boundary, or vendor `k256` dependencies, projecting the fold-admissible `SignatureMemberDeclaration` for `SignatureIdentifier::Secp256k1` (`SignatureSchemeId::Secp256k1`, `u16` `0x0006`) from an admitted `Secp256k1Settings` value (`CR-03`, `IW-07`, `LC-13`, `X33`).
//! Deterministic `RFC 6979` `secp256k1` requires zero injected randomness (`SignatureCollaboratorSet::None`), performs zero irreversible side effects (`SignatureEffectProfile::PureInProcessTransform`), exposes neither address derivation (which belongs strictly to `chain-forms-port` over `PrincipalId` from [`protocol_products::deployment_identity`]) nor subset-only public-key recovery (so every post-quantum, `P-384` hybrid, and classical concrete implements the cohesive `ISignaturePort` surface whole without subset-only operations), owns no signed-intent or claim-voucher message format (`IW-07`), and carries zero `pq_key_commitment` rotation or `Base` to `Chain_PQ` migration authority (`X33`).
//! Accepting the already-admitted `Secp256k1Settings` value from [`crate::settings`] in `Secp256k1Declaration::new` makes pre-fold zero-setting admission and infallible declaration construction hold by type construction with zero runtime checks, zero hidden production defaults, and zero unreachable error arms, while static `pub const` metadata bindings expose `SignatureIdentifier::Secp256k1` and `SignatureCollaboratorSet::None` ahead of settings admission for declaration-graph cycle verification without constructing any runtime concrete.
//!
//! Requirements:
//! - `CR-03`
//! - `IW-07`
//! - `LC-13`
//! - `X33`
//!
//! Architectural surface and owned types:
//! - Static member-declaration metadata and width constants (declared locally over upstream identifiers and bounds so declaration-graph cycle verification inspects identity, zero inner-collaborator selection, chain namespace, and key/signature widths ahead of runtime construction without re-exporting foreign modules):
//!   - Identity, scheme, isolation, collaborator, effect, and chain-scope constants:
//!     `SECP256K1_MEMBER_IDENTIFIER` (`SignatureIdentifier::Secp256k1`), `SECP256K1_SCHEME_ID` (`SignatureSchemeId::Secp256k1`, `u16` `0x0006` from [`protocol_products::key_commitment`]), `SECP256K1_COLLABORATOR_SET` (`SignatureCollaboratorSet::None`, declaring zero `entropy-port` inner selection), `SECP256K1_KEY_USAGE_ISOLATION` (`SignatureKeyUsageIsolation::SingleSchemeIsolated`), `SECP256K1_EFFECT_PROFILE` (`SignatureEffectProfile::PureInProcessTransform`), and `SECP256K1_SCOPED_CHAIN_NAMESPACE` (`Caip2ChainNamespace::Eip155` from [`protocol_products::intent_and_voucher_forms`], scoping chain-layer intent verification strictly to `Base` `eip155:<chain_id>` and refusing `ChainPq` `chainpq:<chain_id>`).
//!   - Accepted and emitted form-descriptor constants from [`signature_port::declaration`]:
//!     `SECP256K1_ACCEPTED_SIGNING_KEY_FORM` (`SigningKeyFormDescriptor::Secp256k1IdentityScalar`), `SECP256K1_ACCEPTED_VERIFYING_KEY_FORM` (`VerifyingKeyFormDescriptor::Secp256k1`), `SECP256K1_ACCEPTED_MESSAGE_FORMS` (`[Secp256k1AcceptedMessageForm; 3]` equal to `Secp256k1AcceptedMessageForm::ALL` in strictly ascending `Ord` order: `[ClaimVoucherNonEmptyContext, BaseChainExplicitContextIntent, BaseChainEip712DigestIntent]`), `SECP256K1_EMITTED_SIGNATURE_FORM` (`DigitalSignatureFormDescriptor::Secp256k1`), and `SECP256K1_EMITTED_VERIFICATION_FORM` (`SignatureVerificationFormDescriptor::Secp256k1`).
//!   - Width constants reused from [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::intent_and_voucher_forms`], and [`signature_port::declaration`]:
//!     `SECP256K1_KEY_COMMITMENT_BYTES` (`BYTES64_IDENTIFIER_BYTES`, `64`, `512`-bit signer `key_commitment` width under `LC-13`), `SECP256K1_SIGNING_KEY_SCALAR_BYTES` (`SECP256K1_SIGNING_KEY_BYTES`, `32`, `SEC1` private scalar width), `SECP256K1_ACCEPTED_PUBLIC_KEY_WIDTHS` (`[usize; 3]` equal to `[SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES, SECP256K1_RAW_PUBLIC_KEY_BYTES, SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES]` = `[33, 64, 65]` in strictly ascending discrete canonical point-width order), `SECP256K1_SIGNATURE_BYTE_MIN` (`MIN_SECP256K1_SIGNATURE_BYTES`, `64`), and `SECP256K1_SIGNATURE_BYTE_MAX` (`MAX_SECP256K1_SIGNATURE_BYTES`, `65`).
//! - Typed constructor parameters `Secp256k1DeclarationParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, with zero production `Default`; `{ pub settings: Secp256k1Settings }`) carrying the admitted zero-setting configuration from [`crate::settings`].
//! - Owned static declaration value `Secp256k1Declaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; omitting `Copy` because the sealed `SignatureMemberDeclaration` owns ordered `BTreeSet` form collections; holding private `settings: Secp256k1Settings` and private `member_declaration: SignatureMemberDeclaration` in declared field order so derived `Ord` is deterministic):
//!   - Constructed infallibly via `pub fn Secp256k1Declaration::new(params: Secp256k1DeclarationParams) -> Self` delegating directly to `SignatureMemberDeclaration::new` over `SignatureMemberDeclarationFromSchemeParams { member_identifier: params.settings.member_identifier(), scheme_forms: SignatureSchemeDeclarationForms::Secp256k1 { primary_message_form: Secp256k1AcceptedMessageForm::ClaimVoucherNonEmptyContext, additional_message_forms: BTreeSet::from([Secp256k1AcceptedMessageForm::BaseChainExplicitContextIntent, Secp256k1AcceptedMessageForm::BaseChainEip712DigestIntent]) } }` with zero runtime checks, zero hidden production defaults, and zero fallible error arm (`CR-03`, `IW-07`, `LC-13`, `X33`).
//!   - Accessors and fold handoff:
//!     `pub const fn settings(&self) -> Secp256k1Settings`, `pub const fn member_declaration(&self) -> &SignatureMemberDeclaration`, and consuming `pub fn into_member_declaration(self) -> SignatureMemberDeclaration`.
//!   - Identity, authority, capability, and chain-scope projections:
//!     `pub fn member_identifier(&self) -> SignatureIdentifier` (`SignatureIdentifier::Secp256k1`), `pub fn scheme_id(&self) -> SignatureSchemeId` (`SignatureSchemeId::Secp256k1`), `pub fn collaborator_set(&self) -> SignatureCollaboratorSet` (`SignatureCollaboratorSet::None`), `pub fn key_usage_isolation(&self) -> SignatureKeyUsageIsolation` (`SignatureKeyUsageIsolation::SingleSchemeIsolated`), `pub fn has_pq_rotation_and_migration_authority(&self) -> bool` (`false`, `X33`), `pub fn exposes_address_derivation(&self) -> bool` (`false`, `CR-03`, `IW-07`, `LC-13`), `pub fn exposes_public_key_recovery(&self) -> bool` (`false`, `CR-03`), `pub fn effect_profile(&self) -> SignatureEffectProfile` (`SignatureEffectProfile::PureInProcessTransform`), and `pub const fn scoped_chain_namespace(&self) -> Caip2ChainNamespace` (`Caip2ChainNamespace::Eip155`, `IW-07`, `LC-13`, `X33`).
//!   - Form, secret/single-use wrapper, and explicit-nonce replay projections over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::key_commitment`], and [`signature_port::declaration`]:
//!     - Signing-key and wrapper descriptors: `pub const fn signing_key_form(&self) -> SigningKeyFormDescriptor` (`SigningKeyFormDescriptor::Secp256k1IdentityScalar`), `pub const fn signing_key_raw_secret_form(&self) -> SecretFormDescriptor` (`SecretFormDescriptor::IdentitySigningKey { declared_byte_length: SECP256K1_SIGNING_KEY_BYTES }`, `SecretCustodyClass::CustodyProtected`, never `SecretMaterialKind::PostQuantumAnchorKey`), `pub const fn signing_key_secret_form(&self) -> SecretFormDescriptor`, and `pub const fn signing_key_single_use_form(&self) -> SingleUseFormDescriptor` (`SingleUseFormDescriptor::Unscoped { secret_form }`).
//!     - Verifying-key, emitted-output, and replay-mode descriptors: `pub const fn verifying_key_form(&self) -> VerifyingKeyFormDescriptor` (`VerifyingKeyFormDescriptor::Secp256k1`), `pub fn emitted_signature_form(&self) -> DigitalSignatureFormDescriptor` (`DigitalSignatureFormDescriptor::Secp256k1`), `pub fn emitted_verification_form(&self) -> SignatureVerificationFormDescriptor` (`SignatureVerificationFormDescriptor::Secp256k1`, omitting raw `signature_bytes` per `X33`), and `pub fn admitted_replay_keying_modes(&self) -> BTreeSet<ReplayKeyingModeIdentifier>` (`{ReplayKeyingModeIdentifier::IntentCounter, ReplayKeyingModeIdentifier::VoucherIdentifier}`, excluding `ReplayKeyingModeIdentifier::RotationCounter` and refusing signature-byte uniqueness/nullifiers per `LC-13`, `X33`).
//!   - Layer-role and message-form admission predicates:
//!     `pub const fn admits_layer_role(&self, layer_role: SignatureLayerRole) -> bool` and `pub const fn admits_message_form(&self, message_form: SignatureMessageFormDescriptor) -> bool`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object overrides and builders:
//!     `Secp256k1DeclarationParamsOverrides` (`#[derive(Default)]`, `{ pub settings: Option<Secp256k1Settings> }`) + `pub fn build_secp256k1_declaration_params(overrides: Secp256k1DeclarationParamsOverrides) -> Secp256k1DeclarationParams` (defaulting `settings` via `build_secp256k1_settings(Default::default())` from [`crate::settings`]), and `Secp256k1DeclarationOverrides` (`#[derive(Default)]`, `{ pub settings: Option<Secp256k1Settings> }`) + `pub fn build_secp256k1_declaration(overrides: Secp256k1DeclarationOverrides) -> Secp256k1Declaration` (constructing via `Secp256k1Declaration::new(build_secp256k1_declaration_params(Secp256k1DeclarationParamsOverrides { settings: overrides.settings }))`).
//!
//! Branches (`Secp256k1Declaration::new`):
//! - `BRANCH-NEW-STATIC-SECP256K1-DECLARATION`: Condition: `Secp256k1Declaration::new(params)` receives `Secp256k1DeclarationParams { settings }` carrying an admitted `Secp256k1Settings` value (`SignatureIdentifier::Secp256k1`, `SignatureCollaboratorSet::None`).
//!   Decision: constructs `SignatureMemberDeclaration` infallibly via `SignatureMemberDeclaration::new` over `params.settings.member_identifier()` and `SignatureSchemeDeclarationForms::Secp256k1` covering all three closed `Secp256k1AcceptedMessageForm` variants (`ClaimVoucherNonEmptyContext`, `BaseChainExplicitContextIntent`, `BaseChainEip712DigestIntent`).
//!   Binds `SignatureSchemeId::Secp256k1`, `SignatureCollaboratorSet::None`, `SignatureKeyUsageIsolation::SingleSchemeIsolated`, `has_pq_rotation_and_migration_authority: false`, `exposes_address_derivation: false`, `exposes_public_key_recovery: false`, `SignatureEffectProfile::PureInProcessTransform`, `BTreeSet::from(SignatureSlotRelation::ALL)`, `SigningKeyFormDescriptor::Secp256k1IdentityScalar`, `VerifyingKeyFormDescriptor::Secp256k1`, `DigitalSignatureFormDescriptor::Secp256k1`, and `SignatureVerificationFormDescriptor::Secp256k1` with zero runtime checks, zero hidden defaults, and zero `entropy-port` dependency (`CR-03`, `IW-07`, `LC-13`, `X33`).
//!   Dependency: `Secp256k1Settings::member_identifier` and `SignatureMemberDeclaration::new`.
//!   Outcome: returns `Secp256k1Declaration` sealing `params.settings` alongside the constructed `SignatureMemberDeclaration`.
//!
//! Branches (`Secp256k1Declaration::settings`, `Secp256k1Declaration::member_declaration`, `Secp256k1Declaration::into_member_declaration`):
//! - `BRANCH-DECLARATION-SETTINGS-AND-MEMBER-ACCESS`: Condition: an existing `Secp256k1Declaration` is queried via `settings(&self)`, `member_declaration(&self)`, or consumed via `into_member_declaration(self)`.
//!   Decision: copies `self.settings`, borrows `&self.member_declaration` for pre-fold declaration inspection and `signature_port::acceptance` checks without cloning, or moves `self.member_declaration` directly for composition-root registration (`CR-03`, `IW-07`, `LC-13`, `X33`).
//!   Dependency: none.
//!   Outcome: returns `Secp256k1Settings`, `&SignatureMemberDeclaration`, or owned `SignatureMemberDeclaration`.
//!
//! Branches (`Secp256k1Declaration::member_identifier`, `Secp256k1Declaration::scheme_id`, `Secp256k1Declaration::collaborator_set`, `Secp256k1Declaration::key_usage_isolation`, `Secp256k1Declaration::has_pq_rotation_and_migration_authority`, `Secp256k1Declaration::exposes_address_derivation`, `Secp256k1Declaration::exposes_public_key_recovery`, `Secp256k1Declaration::effect_profile`, `Secp256k1Declaration::scoped_chain_namespace`):
//! - `BRANCH-DECLARATION-IDENTITY-AUTHORITY-AND-CAPABILITY-PROJECTIONS`: Condition: a `Secp256k1Declaration` is queried for member identity, scheme identity, collaborator set, key-usage isolation, post-quantum rotation/migration authority, address derivation, public-key recovery, effect profile, or chain-layer `CAIP-2` namespace.
//!   Decision: projects the sealed `SignatureMemberDeclaration` getters and returns `SECP256K1_SCOPED_CHAIN_NAMESPACE` (`Caip2ChainNamespace::Eip155`) without runtime re-checking, guaranteeing zero `entropy-port` collaborators, zero address derivation, zero subset-only public-key recovery, zero `pq_key_commitment` rotation or `Chain_PQ` migration authority, pure in-process transform semantics with zero irreversible side effects, and `Base` `eip155:<chain_id>` chain-layer scoping (`CR-03`, `IW-07`, `LC-13`, `X33`).
//!   Dependency: `SignatureMemberDeclaration::{member_identifier, scheme_id, collaborator_set, key_usage_isolation, has_pq_rotation_and_migration_authority, exposes_address_derivation, exposes_public_key_recovery, effect_profile}`.
//!   Outcome: returns `SignatureIdentifier::Secp256k1`, `SignatureSchemeId::Secp256k1`, `SignatureCollaboratorSet::None`, `SignatureKeyUsageIsolation::SingleSchemeIsolated`, `false` for rotation/migration authority, address derivation, and public-key recovery, `SignatureEffectProfile::PureInProcessTransform`, or `Caip2ChainNamespace::Eip155`.
//!
//! Branches (`Secp256k1Declaration::signing_key_form`, `Secp256k1Declaration::signing_key_raw_secret_form`, `Secp256k1Declaration::signing_key_secret_form`, `Secp256k1Declaration::signing_key_single_use_form`, `Secp256k1Declaration::verifying_key_form`, `Secp256k1Declaration::emitted_signature_form`, `Secp256k1Declaration::emitted_verification_form`, `Secp256k1Declaration::admitted_replay_keying_modes`):
//! - `BRANCH-DECLARATION-FORM-WRAPPER-AND-REPLAY-PROJECTIONS`: Condition: a `Secp256k1Declaration` is queried for its accepted signing-key form, raw/encoded `SecretFormDescriptor`, `SingleUseFormDescriptor`, accepted verifying-key form, emitted signature or verification form, or admitted explicit-nonce `ReplayKeyingModeIdentifier` set.
//!   Decision: projects `SECP256K1_ACCEPTED_SIGNING_KEY_FORM` (`SigningKeyFormDescriptor::Secp256k1IdentityScalar`) and its `SecretWrapper`/`SingleUseWrapper` descriptors (confirming `SecretMaterialKind::IdentitySigningKey` under `SecretCustodyClass::CustodyProtected` and `SingleUseFormDescriptor::Unscoped`, never `SecretMaterialKind::PostQuantumAnchorKey`), `SECP256K1_ACCEPTED_VERIFYING_KEY_FORM` (`VerifyingKeyFormDescriptor::Secp256k1`), `self.member_declaration`'s emitted signature and verification descriptors (whose verification receipt omits raw `signature_bytes`), and collects `required_replay_keying_mode()` across `self.member_declaration.accepted_message_forms()` into an ordered `BTreeSet<ReplayKeyingModeIdentifier>` (`CR-03`, `IW-07`, `LC-13`, `X33`).
//!   Dependency: `SigningKeyFormDescriptor::{raw_key_secret_form_descriptor, secret_form_descriptor, single_use_form_descriptor}`, `SignatureMemberDeclaration::{emitted_signature_form, emitted_verification_form, accepted_message_forms}`, and `SignatureMessageFormDescriptor::required_replay_keying_mode`.
//!   Outcome: returns `SigningKeyFormDescriptor::Secp256k1IdentityScalar`, `SecretFormDescriptor`, `SingleUseFormDescriptor`, `VerifyingKeyFormDescriptor::Secp256k1`, `DigitalSignatureFormDescriptor::Secp256k1`, `SignatureVerificationFormDescriptor::Secp256k1`, or `BTreeSet::from([ReplayKeyingModeIdentifier::IntentCounter, ReplayKeyingModeIdentifier::VoucherIdentifier])` (excluding `ReplayKeyingModeIdentifier::RotationCounter`).
//!
//! Branches (`Secp256k1Declaration::admits_layer_role`):
//! - `BRANCH-ADMITS-LAYER-ROLE-BASE-AND-VOUCHER`: Condition: `layer_role` is `SignatureLayerRole::ClaimVoucherAttestation` or `SignatureLayerRole::BaseChainAccountAndIntent`.
//!   Decision: delegates to `layer_role.admits_scheme(SignatureSchemeId::Secp256k1)`, admitting `Base` account/intent signing and `Base` dual-signed `CT-CLAIM-VOUCHER-V1` classical companion verification (`CR-03`, `IW-07`, `LC-13`).
//!   Dependency: `SignatureLayerRole::admits_scheme`.
//!   Outcome: returns `true`.
//! - `BRANCH-REFUSES-LAYER-ROLE-NON-BASE-AND-ROTATION`: Condition: `layer_role` is `SignatureLayerRole::HandshakeAndContent`, `DidRfc9964Profile`, `ChainPqNativeIntent`, `ChainPqContractSigner`, `PqAnchorRotationAndMigration`, or `UpstreamIngestAttestation`.
//!   Decision: delegates to `layer_role.admits_scheme(SignatureSchemeId::Secp256k1)`, failing closed on handshake/content binding, `RFC 9964` DID profiles, `Chain_PQ` native or contract signers, `pq_key_commitment` rotation and `Base` to `Chain_PQ` migration authority, and upstream ingest attestations (`CR-03`, `LC-13`, `X33`).
//!   Dependency: `SignatureLayerRole::admits_scheme`.
//!   Outcome: returns `false`.
//!
//! Branches (`Secp256k1Declaration::admits_message_form`):
//! - `BRANCH-ADMITS-MESSAGE-FORM-BASE-AND-VOUCHER`: Condition: `message_form` is `SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext`, `BaseChainExplicitContextIntent`, or `BaseChainEip712DigestIntent`.
//!   Decision: delegates to `message_form.admits_scheme(SignatureSchemeId::Secp256k1)`, admitting explicit-context `1..=255`-byte `ClaimVoucherNonEmptyContext` (`VoucherIdentifier`) and `BaseChainExplicitContextIntent` (`IntentCounter`) alongside external-standard `0`-byte `BaseChainEip712DigestIntent` (`IntentCounter`) without owning any signed-intent or claim-voucher message format (`CR-03`, `IW-07`, `LC-13`, `X33`).
//!   Dependency: `SignatureMessageFormDescriptor::admits_scheme`.
//!   Outcome: returns `true`.
//! - `BRANCH-REFUSES-MESSAGE-FORM-NON-BASE-AND-ROTATION`: Condition: `message_form` is `SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext`, `DidRfc9964EmptyContext`, `ChainPqNativeIntentNonEmptyContext`, `ChainPqContractIntentNonEmptyContext`, `PqAnchorRotationNonEmptyContext`, `UpstreamIngestEmptyContext`, or `UpstreamIngestNonEmptyContext`.
//!   Decision: delegates to `message_form.admits_scheme(SignatureSchemeId::Secp256k1)`, failing closed on every non-`Base` and post-quantum rotation/migration message form (`CR-03`, `LC-13`, `X33`).
//!   Dependency: `SignatureMessageFormDescriptor::admits_scheme`.
//!   Outcome: returns `false`.
//!
//! Branches (canonical total ordering of `Secp256k1DeclarationParams` and `Secp256k1Declaration`):
//! - `BRANCH-DECLARATION-TOTAL-ORDER`: Condition: `Secp256k1DeclarationParams` or `Secp256k1Declaration` values are compared through `PartialOrd` or `Ord` or stored in a `BTreeSet` or `BTreeMap`.
//!   Decision: derived `Ord` orders `Secp256k1DeclarationParams` by `settings` and `Secp256k1Declaration` deterministically in declared field order `(settings, member_declaration)`.
//!   Dependency: `Ord::cmp` on `Secp256k1Settings` and `SignatureMemberDeclaration`.
//!   Outcome: returns `std::cmp::Ordering` consistent with `Eq` and `Hash` for deterministic ordered-set membership.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};
use signature_port::declaration::{
    DigitalSignatureFormDescriptor, Secp256k1AcceptedMessageForm, SignatureCollaboratorSet,
    SignatureEffectProfile, SignatureIdentifier, SignatureKeyUsageIsolation, SignatureLayerRole,
    SignatureMemberDeclaration, SignatureMemberDeclarationFromSchemeParams,
    SignatureMessageFormDescriptor, SignatureSchemeDeclarationForms,
    SignatureVerificationFormDescriptor, SigningKeyFormDescriptor, VerifyingKeyFormDescriptor,
};

use crate::settings::Secp256k1Settings;

pub use self::interface::{
    SECP256K1_ACCEPTED_MESSAGE_FORMS, SECP256K1_ACCEPTED_PUBLIC_KEY_WIDTHS,
    SECP256K1_ACCEPTED_SIGNING_KEY_FORM, SECP256K1_ACCEPTED_VERIFYING_KEY_FORM,
    SECP256K1_COLLABORATOR_SET, SECP256K1_EFFECT_PROFILE, SECP256K1_EMITTED_SIGNATURE_FORM,
    SECP256K1_EMITTED_VERIFICATION_FORM, SECP256K1_KEY_COMMITMENT_BYTES,
    SECP256K1_KEY_USAGE_ISOLATION, SECP256K1_MEMBER_IDENTIFIER, SECP256K1_SCHEME_ID,
    SECP256K1_SCOPED_CHAIN_NAMESPACE, SECP256K1_SIGNATURE_BYTE_MAX, SECP256K1_SIGNATURE_BYTE_MIN,
    SECP256K1_SIGNING_KEY_SCALAR_BYTES, Secp256k1Declaration, Secp256k1DeclarationParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    Secp256k1DeclarationOverrides, Secp256k1DeclarationParamsOverrides,
    build_secp256k1_declaration, build_secp256k1_declaration_params,
};

impl Secp256k1Declaration {
    /// Constructs the fold-admissible static [`SignatureMemberDeclaration`] for deterministic `RFC 6979` `secp256k1` infallibly from admitted [`Secp256k1Settings`] (`CR-03`, `IW-07`, `LC-13`, `X33`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: CR-03, IW-07, LC-13, X33, BRANCH-NEW-STATIC-SECP256K1-DECLARATION, BRANCH-DECLARATION-SETTINGS-AND-MEMBER-ACCESS
    /// // Contract: Secp256k1Declaration::new infallibly constructs a fold-admissible SignatureMemberDeclaration for secp256k1 covering all three closed Secp256k1AcceptedMessageForm variants without runtime checks or hidden defaults.
    /// // Arrange: admitted Secp256k1Settings obtained from empty JSON object {}.
    /// // Act: construct Secp256k1Declaration::new(Secp256k1DeclarationParams { settings }) and inspect member_declaration() and into_member_declaration().
    /// // Assert: member_identifier is Secp256k1, collaborator_set is None, accepted_message_forms has all three Base/voucher forms, and into_member_declaration returns the sealed member declaration.
    /// use std::collections::BTreeSet;
    ///
    /// use concrete_signature_secp256k1::declaration::{
    ///     Secp256k1Declaration, Secp256k1DeclarationParams,
    /// };
    /// use concrete_signature_secp256k1::settings::{
    ///     AdmitSecp256k1SettingsDeps, AdmitSecp256k1SettingsParams, Secp256k1SettingsError,
    ///     admit_secp256k1_settings,
    /// };
    /// use signature_port::declaration::{
    ///     SignatureCollaboratorSet, SignatureIdentifier, SignatureMessageFormDescriptor,
    /// };
    ///
    /// // Arrange
    /// let admitted = admit_secp256k1_settings(
    ///     &AdmitSecp256k1SettingsDeps {},
    ///     AdmitSecp256k1SettingsParams {},
    ///     serde_json::json!({}),
    /// )?;
    ///
    /// // Act
    /// let declaration = Secp256k1Declaration::new(Secp256k1DeclarationParams {
    ///     settings: admitted.settings,
    /// });
    /// let borrowed = declaration.member_declaration().clone();
    /// let owned = declaration.into_member_declaration();
    ///
    /// // Assert
    /// assert_eq!(owned, borrowed);
    /// assert_eq!(owned.member_identifier(), SignatureIdentifier::Secp256k1);
    /// assert_eq!(owned.collaborator_set(), SignatureCollaboratorSet::None);
    /// assert_eq!(
    ///     owned.accepted_message_forms(),
    ///     &BTreeSet::from([
    ///         SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext,
    ///         SignatureMessageFormDescriptor::BaseChainExplicitContextIntent,
    ///         SignatureMessageFormDescriptor::BaseChainEip712DigestIntent,
    ///     ]),
    /// );
    /// # Ok::<(), Secp256k1SettingsError>(())
    /// ```
    #[must_use]
    pub fn new(params: Secp256k1DeclarationParams) -> Self {
        let member_declaration =
            SignatureMemberDeclaration::new(SignatureMemberDeclarationFromSchemeParams {
                member_identifier: params.settings.member_identifier(),
                scheme_forms: SignatureSchemeDeclarationForms::Secp256k1 {
                    primary_message_form: Secp256k1AcceptedMessageForm::ClaimVoucherNonEmptyContext,
                    additional_message_forms: BTreeSet::from([
                        Secp256k1AcceptedMessageForm::BaseChainExplicitContextIntent,
                        Secp256k1AcceptedMessageForm::BaseChainEip712DigestIntent,
                    ]),
                },
            });
        Self {
            settings: params.settings,
            member_declaration,
        }
    }

    /// Copies the admitted [`Secp256k1Settings`] sealed inside `self` (`CR-03`, `IW-07`, `LC-13`, `X33`).
    #[must_use]
    pub const fn settings(&self) -> Secp256k1Settings {
        self.settings
    }

    /// Borrows the sealed [`SignatureMemberDeclaration`] for pre-fold inspection without cloning (`CR-03`, `IW-07`, `LC-13`, `X33`).
    #[must_use]
    pub const fn member_declaration(&self) -> &SignatureMemberDeclaration {
        &self.member_declaration
    }

    /// Moves out the owned [`SignatureMemberDeclaration`] for composition-root registration (`CR-03`, `IW-07`, `LC-13`, `X33`).
    #[must_use]
    pub fn into_member_declaration(self) -> SignatureMemberDeclaration {
        self.member_declaration
    }

    /// Projects [`SignatureIdentifier::Secp256k1`] from the sealed member declaration (`CR-03`, `X33`).
    #[must_use]
    pub fn member_identifier(&self) -> SignatureIdentifier {
        self.member_declaration.member_identifier()
    }

    /// Projects [`SignatureSchemeId::Secp256k1`] from the sealed member declaration (`CR-03`, `LC-13`, `X33`).
    #[must_use]
    pub fn scheme_id(&self) -> SignatureSchemeId {
        self.member_declaration.scheme_id()
    }

    /// Projects [`SignatureCollaboratorSet::None`] declaring zero `entropy-port` inner selection (`CR-03`, `X33`).
    #[must_use]
    pub fn collaborator_set(&self) -> SignatureCollaboratorSet {
        self.member_declaration.collaborator_set()
    }

    /// Projects [`SignatureKeyUsageIsolation::SingleSchemeIsolated`] from the sealed member declaration (`CR-03`, `X33`).
    #[must_use]
    pub fn key_usage_isolation(&self) -> SignatureKeyUsageIsolation {
        self.member_declaration.key_usage_isolation()
    }

    /// Always `false`: deterministic `secp256k1` holds zero `pq_key_commitment` rotation or `Base` to `Chain_PQ` migration authority (`X33`).
    #[must_use]
    pub fn has_pq_rotation_and_migration_authority(&self) -> bool {
        self.member_declaration
            .has_pq_rotation_and_migration_authority()
    }

    /// Always `false`: address derivation belongs strictly to `chain-forms-port` over `PrincipalId` (`CR-03`, `IW-07`, `LC-13`).
    #[must_use]
    pub fn exposes_address_derivation(&self) -> bool {
        self.member_declaration.exposes_address_derivation()
    }

    /// Always `false`: subset-only public-key recovery is excluded so every member implements `ISignaturePort` whole (`CR-03`).
    #[must_use]
    pub fn exposes_public_key_recovery(&self) -> bool {
        self.member_declaration.exposes_public_key_recovery()
    }

    /// Projects [`SignatureEffectProfile::PureInProcessTransform`] confirming zero irreversible side effects (`CR-03`, `X33`).
    #[must_use]
    pub fn effect_profile(&self) -> SignatureEffectProfile {
        self.member_declaration.effect_profile()
    }

    /// Projects [`Caip2ChainNamespace::Eip155`], scoping chain-layer intent verification strictly to `Base` (`IW-07`, `LC-13`, `X33`).
    #[must_use]
    pub const fn scoped_chain_namespace(&self) -> Caip2ChainNamespace {
        SECP256K1_SCOPED_CHAIN_NAMESPACE
    }

    /// Projects [`SigningKeyFormDescriptor::Secp256k1IdentityScalar`] (`CR-03`, `X33`).
    #[must_use]
    pub const fn signing_key_form(&self) -> SigningKeyFormDescriptor {
        SECP256K1_ACCEPTED_SIGNING_KEY_FORM
    }

    /// Projects the raw scalar [`SecretFormDescriptor`] (`IdentitySigningKey`, `32` bytes, `CustodyProtected`, never `PostQuantumAnchorKey`, `CR-03`, `X33`).
    #[must_use]
    pub const fn signing_key_raw_secret_form(&self) -> SecretFormDescriptor {
        SECP256K1_ACCEPTED_SIGNING_KEY_FORM.raw_key_secret_form_descriptor()
    }

    /// Projects the encoded signing-key [`SecretFormDescriptor`] (`IdentitySigningKey`, `CustodyProtected`, `CR-03`, `X33`).
    #[must_use]
    pub const fn signing_key_secret_form(&self) -> SecretFormDescriptor {
        SECP256K1_ACCEPTED_SIGNING_KEY_FORM.secret_form_descriptor()
    }

    /// Projects [`SingleUseFormDescriptor::Unscoped`] wrapping [`Self::signing_key_secret_form`] (`CR-03`, `X33`).
    #[must_use]
    pub const fn signing_key_single_use_form(&self) -> SingleUseFormDescriptor {
        SECP256K1_ACCEPTED_SIGNING_KEY_FORM.single_use_form_descriptor()
    }

    /// Projects [`VerifyingKeyFormDescriptor::Secp256k1`] (`CR-03`, `LC-13`).
    #[must_use]
    pub const fn verifying_key_form(&self) -> VerifyingKeyFormDescriptor {
        SECP256K1_ACCEPTED_VERIFYING_KEY_FORM
    }

    /// Projects [`DigitalSignatureFormDescriptor::Secp256k1`] from the sealed member declaration (`CR-03`, `LC-13`).
    #[must_use]
    pub fn emitted_signature_form(&self) -> DigitalSignatureFormDescriptor {
        self.member_declaration.emitted_signature_form()
    }

    /// Projects [`SignatureVerificationFormDescriptor::Secp256k1`] (omitting raw `signature_bytes`) from the sealed member declaration (`CR-03`, `X33`).
    #[must_use]
    pub fn emitted_verification_form(&self) -> SignatureVerificationFormDescriptor {
        self.member_declaration.emitted_verification_form()
    }

    /// Collects the ordered set of mandatory explicit-nonce [`ReplayKeyingModeIdentifier`] modes across accepted message forms (`{IntentCounter, VoucherIdentifier}`, excluding `RotationCounter`, `LC-13`, `X33`).
    #[must_use]
    pub fn admitted_replay_keying_modes(&self) -> BTreeSet<ReplayKeyingModeIdentifier> {
        self.member_declaration
            .accepted_message_forms()
            .iter()
            .filter_map(|message_form| message_form.required_replay_keying_mode())
            .collect()
    }

    /// Returns `true` solely for `Base` account/intent and claim-voucher companion roles, failing closed on all non-`Base` and post-quantum rotation/migration roles (`CR-03`, `IW-07`, `LC-13`, `X33`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: CR-03, IW-07, LC-13, X33, BRANCH-ADMITS-LAYER-ROLE-BASE-AND-VOUCHER, BRANCH-REFUSES-LAYER-ROLE-NON-BASE-AND-ROTATION
    /// // Contract: admits_layer_role returns true for ClaimVoucherAttestation and BaseChainAccountAndIntent and false for all non-Base and rotation/migration layer roles.
    /// // Arrange: Secp256k1Declaration constructed from admitted Secp256k1Settings.
    /// // Act: evaluate admits_layer_role across Base, voucher, Chain_PQ, and rotation layer roles.
    /// // Assert: ClaimVoucherAttestation and BaseChainAccountAndIntent return true while ChainPqNativeIntent and PqAnchorRotationAndMigration return false.
    /// use concrete_signature_secp256k1::declaration::{
    ///     Secp256k1Declaration, Secp256k1DeclarationParams,
    /// };
    /// use concrete_signature_secp256k1::settings::{
    ///     AdmitSecp256k1SettingsDeps, AdmitSecp256k1SettingsParams, Secp256k1SettingsError,
    ///     admit_secp256k1_settings,
    /// };
    /// use signature_port::declaration::SignatureLayerRole;
    ///
    /// // Arrange
    /// let admitted = admit_secp256k1_settings(
    ///     &AdmitSecp256k1SettingsDeps {},
    ///     AdmitSecp256k1SettingsParams {},
    ///     serde_json::json!({}),
    /// )?;
    /// let declaration = Secp256k1Declaration::new(Secp256k1DeclarationParams {
    ///     settings: admitted.settings,
    /// });
    ///
    /// // Act
    /// let admits_voucher = declaration.admits_layer_role(SignatureLayerRole::ClaimVoucherAttestation);
    /// let admits_base = declaration.admits_layer_role(SignatureLayerRole::BaseChainAccountAndIntent);
    /// let admits_chain_pq = declaration.admits_layer_role(SignatureLayerRole::ChainPqNativeIntent);
    /// let admits_rotation =
    ///     declaration.admits_layer_role(SignatureLayerRole::PqAnchorRotationAndMigration);
    ///
    /// // Assert
    /// assert!(admits_voucher);
    /// assert!(admits_base);
    /// assert!(!admits_chain_pq);
    /// assert!(!admits_rotation);
    /// # Ok::<(), Secp256k1SettingsError>(())
    /// ```
    #[must_use]
    pub const fn admits_layer_role(&self, layer_role: SignatureLayerRole) -> bool {
        layer_role.admits_scheme(self.member_declaration.scheme_id())
    }

    /// Returns `true` solely for the three `Base` and claim-voucher message-transcript forms, failing closed on all non-`Base` and rotation/migration message forms (`CR-03`, `IW-07`, `LC-13`, `X33`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: CR-03, IW-07, LC-13, X33, BRANCH-ADMITS-MESSAGE-FORM-BASE-AND-VOUCHER, BRANCH-REFUSES-MESSAGE-FORM-NON-BASE-AND-ROTATION
    /// // Contract: admits_message_form returns true for ClaimVoucherNonEmptyContext, BaseChainExplicitContextIntent, and BaseChainEip712DigestIntent and false for all non-Base and rotation/migration message forms.
    /// // Arrange: Secp256k1Declaration constructed from admitted Secp256k1Settings.
    /// // Act: evaluate admits_message_form across admitted Base/voucher forms and refused handshake/rotation forms.
    /// // Assert: the three Base/voucher forms return true while HandshakeAndContentNonEmptyContext and PqAnchorRotationNonEmptyContext return false.
    /// use concrete_signature_secp256k1::declaration::{
    ///     Secp256k1Declaration, Secp256k1DeclarationParams,
    /// };
    /// use concrete_signature_secp256k1::settings::{
    ///     AdmitSecp256k1SettingsDeps, AdmitSecp256k1SettingsParams, Secp256k1SettingsError,
    ///     admit_secp256k1_settings,
    /// };
    /// use signature_port::declaration::SignatureMessageFormDescriptor;
    ///
    /// // Arrange
    /// let admitted = admit_secp256k1_settings(
    ///     &AdmitSecp256k1SettingsDeps {},
    ///     AdmitSecp256k1SettingsParams {},
    ///     serde_json::json!({}),
    /// )?;
    /// let declaration = Secp256k1Declaration::new(Secp256k1DeclarationParams {
    ///     settings: admitted.settings,
    /// });
    ///
    /// // Act
    /// let admits_voucher =
    ///     declaration.admits_message_form(SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext);
    /// let admits_explicit = declaration
    ///     .admits_message_form(SignatureMessageFormDescriptor::BaseChainExplicitContextIntent);
    /// let admits_eip712 =
    ///     declaration.admits_message_form(SignatureMessageFormDescriptor::BaseChainEip712DigestIntent);
    /// let admits_handshake = declaration
    ///     .admits_message_form(SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext);
    /// let admits_rotation = declaration
    ///     .admits_message_form(SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext);
    ///
    /// // Assert
    /// assert!(admits_voucher);
    /// assert!(admits_explicit);
    /// assert!(admits_eip712);
    /// assert!(!admits_handshake);
    /// assert!(!admits_rotation);
    /// # Ok::<(), Secp256k1SettingsError>(())
    /// ```
    #[must_use]
    pub const fn admits_message_form(&self, message_form: SignatureMessageFormDescriptor) -> bool {
        message_form.admits_scheme(self.member_declaration.scheme_id())
    }
}
