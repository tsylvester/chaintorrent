//! Static concrete member declaration for deterministic `RFC 6979` `ECDSA P-256` (`SignatureIdentifier::P256`, `SignatureCollaboratorSet::None`, zero `entropy-port` dependency, `LC08` upstream ingest attestation and `Base`/claim-voucher scoping without address derivation, subset-only public-key recovery, or post-quantum rotation authority) over [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::intent_and_voucher_forms`], and [`signature_port::declaration`].
//!
//! Deterministic `RFC 6979` `ECDSA P-256` is a pure in-process cryptographic concrete implementing `ISignaturePort` for `SignatureIdentifier::P256` (`SignatureSchemeId::EcdsaP256`, `u16` wire code `0x0007_u16`) with zero `entropy-port` dependency (`SignatureCollaboratorSet::None`), zero inner family selections, and zero irreversible side effects (`SignatureEffectProfile::PureInProcessTransform`; `CR-03`, `LC08`).
//! This folder binds admitted `P256Settings` from [`crate::settings`] to the family port's static `SignatureMemberDeclaration` from [`signature_port::declaration`] without leaking RustCrypto `p256` vendor types, private key encodings, or algebraic-capability types onto the public surface.
//! Scoping `ECDSA P-256` exclusively to `LC08` upstream ingest attestations (including npm `name@version:integrity` verified on chain via `Base` `RIP-7212` and `Chain_PQ` `0x0B`), Stage-1 `Base` accounts and explicit-`IntentNonce` intents (`LC-13`, `IW-07`), and explicit-`VoucherNonce` claim-voucher attestations (`CR-03`) keeps classical `P-256` isolated from protocol handshakes, `RFC 9964` DID profiles, `Secp256k1`-only `Base` EIP-712 digest intents, `Chain_PQ` native or contract signers, and `ML-DSA-87`-only post-quantum anchor rotation and migration authority.
//! Address derivation belongs strictly to `chain-forms-port` over `PrincipalId` from [`protocol_products::deployment_identity`] (`IW-07`, `CR-03`), and subset-only public-key recovery is excluded so every concrete implements the cohesive `ISignaturePort` surface whole (`CR-03`).
//!
//! Requirements:
//! - `CR-03`
//! - `IW-07`
//! - `LC-13`
//! - `LC08`
//!
//! Architectural surface and owned types:
//! - Static member, scheme, collaborator, isolation, effect-profile, and slot-form constants (providing the single concrete-package source of truth consumed by downstream `error`, `concrete`, and composition-root callers without repeating descriptor literals):
//!   - `pub const P256_MEMBER_IDENTIFIER: SignatureIdentifier = SignatureIdentifier::P256;` (`"p256"`, wire code `7_u8` from [`signature_port::declaration`]).
//!   - `pub const P256_SCHEME_ID: SignatureSchemeId = SignatureSchemeId::EcdsaP256;` (`"ecdsa_p256"`, `u16` wire code `0x0007_u16` from [`protocol_products::key_commitment`], keyed on chain alongside `BYTES64_IDENTIFIER_BYTES`-wide `64`-byte `key_commitment` values from [`protocol_products::deployment_identity`], `LC-13`).
//!   - `pub const P256_COLLABORATOR_SET: SignatureCollaboratorSet = SignatureCollaboratorSet::None;` (deterministic `RFC 6979` signing declaring zero `entropy-port` dependency and zero inner family selections, `CR-03`).
//!   - `pub const P256_KEY_USAGE_ISOLATION: SignatureKeyUsageIsolation = SignatureKeyUsageIsolation::SingleSchemeIsolated;` (non-composite scheme carrying zero `CompositeComponentKeyCommitments`, `CR-03`).
//!   - `pub const P256_EFFECT_PROFILE: SignatureEffectProfile = SignatureEffectProfile::PureInProcessTransform;` (zero irreversible side effects, `None` finality mode, stateless crash-safe repetition, post-admission value/pre-effect refusal capability, and zero post-effect refusal capability).
//!   - `pub const P256_SIGNING_KEY_FORM: SigningKeyFormDescriptor = SigningKeyFormDescriptor::EcdsaP256IdentityScalar;` (`32`-byte `ECDSA_P256_SIGNING_KEY_BYTES` `SEC1` scalar bound to `SecretMaterialKind::IdentitySigningKey` and `SecretCustodyClass::CustodyProtected` from [`boundary_wrappers::secret_wrapper`] and `SingleUseFormDescriptor::Unscoped` from [`boundary_wrappers::single_use_wrapper`]).
//!   - `pub const P256_VERIFYING_KEY_FORM: VerifyingKeyFormDescriptor = VerifyingKeyFormDescriptor::EcdsaP256;` (accepting discrete `33`-byte `ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES` or `65`-byte `ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES` `SEC1` points from [`protocol_products::key_commitment`]).
//!   - `pub const P256_SIGNATURE_FORM: DigitalSignatureFormDescriptor = DigitalSignatureFormDescriptor::EcdsaP256;` (`64..=72`-byte `MIN_ECDSA_P256_SIGNATURE_BYTES..=MAX_ECDSA_P256_SIGNATURE_BYTES` bounds from [`protocol_products::intent_and_voucher_forms`]).
//!   - `pub const P256_VERIFICATION_FORM: SignatureVerificationFormDescriptor = SignatureVerificationFormDescriptor::EcdsaP256;` (omitting raw signature bytes so replay keying remains strictly explicit-nonce over `IntentNonce` and `VoucherNonce` from [`protocol_products::intent_and_voucher_forms`], `LC-13`).
//!   - `pub const P256_ADMITTED_LAYER_ROLES: [SignatureLayerRole; 3] = [SignatureLayerRole::ClaimVoucherAttestation, SignatureLayerRole::BaseChainAccountAndIntent, SignatureLayerRole::UpstreamIngestAttestation];` (in strictly ascending `Ord` and `wire_code` order `3_u8`, `4_u8`, `8_u8`, matching every `SignatureLayerRole` admitting `SignatureSchemeId::EcdsaP256`, `LC-13`, `IW-07`, `LC08`).
//!   - `pub const P256_ACCEPTED_MESSAGE_FORMS: [SignatureMessageFormDescriptor; 4] = [SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext, SignatureMessageFormDescriptor::BaseChainExplicitContextIntent, SignatureMessageFormDescriptor::UpstreamIngestEmptyContext, SignatureMessageFormDescriptor::UpstreamIngestNonEmptyContext];` (in strictly ascending `Ord` and `wire_code` order `3_u8`, `4_u8`, `9_u8`, `10_u8`, matching `EcdsaNistAcceptedMessageForm::ALL` widened via `EcdsaNistAcceptedMessageForm::into_form_descriptor`).
//! - Owned constructor-params struct and static member declaration value object (omitting production `Default` so downstream `concrete` and composition-root callers cannot forge a declaration without first admitting `P256Settings` through [`crate::settings`]):
//!   - `P256DeclarationParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub settings: P256Settings }`), carrying already-admitted `P256Settings` from [`crate::settings`].
//!   - `P256Declaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private fields `settings: P256Settings` and `member_declaration: SignatureMemberDeclaration` from [`signature_port::declaration`] ordered so derived `Ord` is deterministic):
//!     - Infallible constructor `pub fn new(params: P256DeclarationParams) -> Self` — projects `params.settings.member_identifier()` (`SignatureIdentifier::P256`), builds `SignatureSchemeDeclarationForms::EcdsaP256` with `primary_message_form: EcdsaNistAcceptedMessageForm::ClaimVoucherNonEmptyContext` and `additional_message_forms` containing `BaseChainExplicitContextIntent`, `UpstreamIngestEmptyContext`, and `UpstreamIngestNonEmptyContext`, and delegates to `SignatureMemberDeclaration::new(SignatureMemberDeclarationFromSchemeParams { member_identifier, scheme_forms })` with zero runtime checks, `unwrap`, `expect`, or `panic!`.
//!       Because `P256Settings` is admitted at the configuration boundary before entering `declaration` and `SignatureMemberDeclaration::new` is infallible over narrowed `SignatureSchemeDeclarationForms::EcdsaP256`, construction carries no unreachable failure arm (`CR-03`, `LC08`).
//!     - Bound settings and family-declaration accessors:
//!       `pub const fn settings(&self) -> P256Settings`, `pub const fn member_declaration(&self) -> &SignatureMemberDeclaration`, and `pub fn into_member_declaration(self) -> SignatureMemberDeclaration`.
//!     - Static identity, collaborator, isolation, effect-profile, and capability-flag projections:
//!       `pub const fn member_identifier(&self) -> SignatureIdentifier`, `pub const fn scheme_id(&self) -> SignatureSchemeId`, `pub const fn collaborator_set(&self) -> SignatureCollaboratorSet`, `pub const fn key_usage_isolation(&self) -> SignatureKeyUsageIsolation`, `pub const fn effect_profile(&self) -> SignatureEffectProfile`, `pub const fn has_pq_rotation_and_migration_authority(&self) -> bool`, `pub const fn exposes_address_derivation(&self) -> bool`, and `pub const fn exposes_public_key_recovery(&self) -> bool`.
//!     - Static accepted input-slot and emitted output-slot form projections:
//!       `pub const fn accepted_signing_key_form(&self) -> SigningKeyFormDescriptor`, `pub const fn accepted_signing_key_secret_form(&self) -> SecretFormDescriptor`, `pub const fn accepted_signing_key_single_use_form(&self) -> SingleUseFormDescriptor`, `pub const fn accepted_verifying_key_form(&self) -> VerifyingKeyFormDescriptor`, `pub const fn emitted_signature_form(&self) -> DigitalSignatureFormDescriptor`, and `pub const fn emitted_verification_form(&self) -> SignatureVerificationFormDescriptor`.
//!     - Closed-set layer, message-form, and context-policy admission predicates:
//!       `pub const fn admits_layer_role(&self, layer_role: SignatureLayerRole) -> bool`, `pub const fn admits_message_form(&self, message_form: SignatureMessageFormDescriptor) -> bool`, and `pub const fn admits_context_policy(&self, layer_role: SignatureLayerRole, context_policy: SignatureContextPolicy) -> bool`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned constructor-params overrides `P256DeclarationParamsOverrides` (`#[derive(Default)]`, `{ pub settings: Option<P256Settings> }`), builder `pub fn build_p256_declaration_params(overrides: P256DeclarationParamsOverrides) -> P256DeclarationParams` (defaulting `settings` via `build_p256_settings(Default::default())` from [`crate::settings`]), and real-instance builder `pub fn build_p256_declaration(overrides: P256DeclarationParamsOverrides) -> P256Declaration` (calling `P256Declaration::new(build_p256_declaration_params(overrides))`), omitting invalidators and class mocks because `P256DeclarationParams` holds only already-admitted `P256Settings`.
//!
//! Branches (`P256Declaration::new`):
//! - `BRANCH-NEW-P256-DECLARATION`: Condition: `P256Declaration::new(params)` is called with `P256DeclarationParams { settings }` holding admitted `P256Settings` from [`crate::settings`].
//!   Decision: projects `params.settings.member_identifier()` (`SignatureIdentifier::P256`), builds `SignatureSchemeDeclarationForms::EcdsaP256` with `primary_message_form: EcdsaNistAcceptedMessageForm::ClaimVoucherNonEmptyContext` and `additional_message_forms` holding `{ BaseChainExplicitContextIntent, UpstreamIngestEmptyContext, UpstreamIngestNonEmptyContext }` (covering all four `EcdsaNistAcceptedMessageForm::ALL` variants while keeping disallowed layers unrepresentable), and invokes `SignatureMemberDeclaration::new` with zero runtime checks, zero `entropy-port` inner selection (`SignatureCollaboratorSet::None`), zero address derivation, zero subset-only public-key recovery, and zero post-quantum rotation or `Chain_PQ` migration authority (`CR-03`, `IW-07`, `LC-13`, `LC08`).
//!   Dependency: `P256Settings::member_identifier` and `SignatureMemberDeclaration::new`.
//!   Outcome: returns `P256Declaration` sealing `params.settings` and the constructed `SignatureMemberDeclaration`.
//!
//! Branches (`P256Declaration::settings`, `P256Declaration::member_declaration`, `P256Declaration::into_member_declaration`):
//! - `BRANCH-ACCESS-SETTINGS-AND-MEMBER-DECLARATION`: Condition: `settings(&self)`, `member_declaration(&self)`, or `into_member_declaration(self)` is called on a constructed `P256Declaration`.
//!   Decision: copies `self.settings`, borrows `&self.member_declaration`, or moves `self.member_declaration` out of `self` without cloning or re-validating.
//!   Dependency: none.
//!   Outcome: returns `P256Settings`, `&SignatureMemberDeclaration`, or `SignatureMemberDeclaration`.
//!
//! Branches (`P256Declaration::member_identifier`, `P256Declaration::scheme_id`, `P256Declaration::collaborator_set`, `P256Declaration::key_usage_isolation`, `P256Declaration::effect_profile`, `P256Declaration::has_pq_rotation_and_migration_authority`, `P256Declaration::exposes_address_derivation`, `P256Declaration::exposes_public_key_recovery`):
//! - `BRANCH-PROJECT-STATIC-CAPABILITY-FLAGS`: Condition: any static identity, collaborator, isolation, effect-profile, or capability-flag accessor is called on `P256Declaration`.
//!   Decision: projects deterministic `ECDSA P-256` member constants (`P256_MEMBER_IDENTIFIER`, `P256_SCHEME_ID`, `P256_COLLABORATOR_SET`, `P256_KEY_USAGE_ISOLATION`, `P256_EFFECT_PROFILE`, `P256_SCHEME_ID.has_pq_rotation_and_migration_authority()` yielding `false`, `exposes_address_derivation` yielding `false`, and `exposes_public_key_recovery` yielding `false`), matching the sealed `SignatureMemberDeclaration` identically (`CR-03`, `IW-07`, `LC-13`, `LC08`).
//!   Dependency: `SignatureSchemeId::has_pq_rotation_and_migration_authority`.
//!   Outcome: returns the exact static `SignatureIdentifier`, `SignatureSchemeId`, `SignatureCollaboratorSet`, `SignatureKeyUsageIsolation`, `SignatureEffectProfile`, or `bool` capability flag.
//!
//! Branches (`P256Declaration::accepted_signing_key_form`, `P256Declaration::accepted_signing_key_secret_form`, `P256Declaration::accepted_signing_key_single_use_form`, `P256Declaration::accepted_verifying_key_form`, `P256Declaration::emitted_signature_form`, `P256Declaration::emitted_verification_form`):
//! - `BRANCH-PROJECT-STATIC-SLOT-FORMS`: Condition: any accepted input-slot or emitted output-slot form accessor is called on `P256Declaration`.
//!   Decision: projects `P256_SIGNING_KEY_FORM`, its `SecretFormDescriptor` (`SecretMaterialKind::IdentitySigningKey`, `SecretCustodyClass::CustodyProtected`) via `SigningKeyFormDescriptor::secret_form_descriptor`, its `SingleUseFormDescriptor` (`SingleUseFormDescriptor::Unscoped`) via `SigningKeyFormDescriptor::single_use_form_descriptor`, `P256_VERIFYING_KEY_FORM` (`33`-byte compressed or `65`-byte uncompressed `SEC1` point bounds), `P256_SIGNATURE_FORM` (`64..=72`-byte signature bounds), or `P256_VERIFICATION_FORM` (omitting raw signature bytes for explicit-nonce replay keying).
//!   Dependency: `SigningKeyFormDescriptor::secret_form_descriptor` and `SigningKeyFormDescriptor::single_use_form_descriptor`.
//!   Outcome: returns the exact closed form descriptor for the queried slot.
//!
//! Branches (`P256Declaration::admits_layer_role`):
//! - `BRANCH-ADMIT-P256-LAYER-ROLE`: Condition: `layer_role` is `SignatureLayerRole::ClaimVoucherAttestation`, `SignatureLayerRole::BaseChainAccountAndIntent`, or `SignatureLayerRole::UpstreamIngestAttestation` (`P256_ADMITTED_LAYER_ROLES`).
//!   Decision: delegates to `layer_role.admits_scheme(P256_SCHEME_ID)` admitting `ECDSA P-256` on `LC08` upstream ingest attestations, Stage-1 `Base` accounts and explicit-`IntentNonce` intents (`LC-13`, `IW-07`), and explicit-`VoucherNonce` claim-voucher attestations.
//!   Dependency: `SignatureLayerRole::admits_scheme`.
//!   Outcome: returns `true`.
//! - `BRANCH-REFUSE-DISALLOWED-LAYER-ROLE`: Condition: `layer_role` is `SignatureLayerRole::HandshakeAndContent`, `SignatureLayerRole::DidRfc9964Profile`, `SignatureLayerRole::ChainPqNativeIntent`, `SignatureLayerRole::ChainPqContractSigner`, or `SignatureLayerRole::PqAnchorRotationAndMigration`.
//!   Decision: delegates to `layer_role.admits_scheme(P256_SCHEME_ID)` isolating `ECDSA P-256` away from protocol handshakes, `RFC 9964` DID profiles, `Chain_PQ` native or contract signers, and `ML-DSA-87`-only post-quantum anchor rotation and migration authority (`CR-03`, `LC-13`, `LC08`).
//!   Dependency: `SignatureLayerRole::admits_scheme`.
//!   Outcome: returns `false`.
//!
//! Branches (`P256Declaration::admits_message_form`):
//! - `BRANCH-ADMIT-P256-MESSAGE-FORM`: Condition: `message_form` is `SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext`, `SignatureMessageFormDescriptor::BaseChainExplicitContextIntent`, `SignatureMessageFormDescriptor::UpstreamIngestEmptyContext`, or `SignatureMessageFormDescriptor::UpstreamIngestNonEmptyContext` (`P256_ACCEPTED_MESSAGE_FORMS`).
//!   Decision: delegates to `message_form.admits_scheme(P256_SCHEME_ID)` matching the exact four forms declared in `self.member_declaration.accepted_message_forms()`.
//!   Dependency: `SignatureMessageFormDescriptor::admits_scheme`.
//!   Outcome: returns `true`.
//! - `BRANCH-REFUSE-DISALLOWED-MESSAGE-FORM`: Condition: `message_form` is `SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext`, `SignatureMessageFormDescriptor::DidRfc9964EmptyContext`, `SignatureMessageFormDescriptor::BaseChainEip712DigestIntent`, `SignatureMessageFormDescriptor::ChainPqNativeIntentNonEmptyContext`, `SignatureMessageFormDescriptor::ChainPqContractIntentNonEmptyContext`, or `SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext`.
//!   Decision: delegates to `message_form.admits_scheme(P256_SCHEME_ID)` refusing every disallowed layer form and `Secp256k1`-only `BaseChainEip712DigestIntent` (`CR-03`, `IW-07`, `LC-13`, `LC08`).
//!   Dependency: `SignatureMessageFormDescriptor::admits_scheme`.
//!   Outcome: returns `false`.
//!
//! Branches (`P256Declaration::admits_context_policy`):
//! - `BRANCH-ADMIT-P256-CONTEXT-POLICY`: Condition: `(layer_role, context_policy)` is `(ClaimVoucherAttestation, RequiredNonEmpty)`, `(BaseChainAccountAndIntent, RequiredNonEmpty)`, `(UpstreamIngestAttestation, EmptyExternalStandard)`, or `(UpstreamIngestAttestation, RequiredNonEmpty)`.
//!   Decision: delegates to `layer_role.admits_context_policy(P256_SCHEME_ID, context_policy)` enforcing non-empty `1..=255`-byte `ctx` on claim vouchers and `Base` intents while permitting `EmptyExternalStandard` (`0`-byte external standard `ctx`, such as npm `name@version:integrity`) and `RequiredNonEmpty` (`1..=255`-byte `ctx`) on `LC08` upstream ingest attestations (`CR-03`, `LC08`).
//!   Dependency: `SignatureLayerRole::admits_context_policy`.
//!   Outcome: returns `true`.
//! - `BRANCH-REFUSE-DISALLOWED-CONTEXT-POLICY`: Condition: `(layer_role, context_policy)` is any disallowed layer role under either policy, `(ClaimVoucherAttestation, EmptyExternalStandard)`, or `(BaseChainAccountAndIntent, EmptyExternalStandard)`.
//!   Decision: delegates to `layer_role.admits_context_policy(P256_SCHEME_ID, context_policy)` refusing empty-context signing on context-mandatory layers and every disallowed layer role (`CR-03`, `LC08`).
//!   Dependency: `SignatureLayerRole::admits_context_policy`.
//!   Outcome: returns `false`.
//!
//! Branches (`P256DeclarationParams` and `P256Declaration` canonical `Ord` ordering):
//! - `BRANCH-DECLARATION-CANONICAL-ORDER`: Condition: `P256DeclarationParams` or `P256Declaration` values are compared via `PartialOrd` or `Ord` or collected into `BTreeSet` or `BTreeMap`, or `P256_ADMITTED_LAYER_ROLES` and `P256_ACCEPTED_MESSAGE_FORMS` are inspected across adjacent pairs.
//!   Decision: derived `Ord` orders `P256DeclarationParams` by `settings` and `P256Declaration` by `(settings, member_declaration)`, and both static constant arrays preserve strictly ascending `Ord` and `wire_code` order matching `BTreeSet` iteration (`CR-03`, `LC08`).
//!   Dependency: `Ord::cmp`.
//!   Outcome: returns deterministic `std::cmp::Ordering` with strictly ascending static layer and message-form arrays.
