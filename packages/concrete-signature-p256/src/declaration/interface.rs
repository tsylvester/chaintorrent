//! Public static constants, constructor parameters, and static concrete member declaration type
//! for deterministic `RFC 6979` `ECDSA P-256` (`CR-03`, `IW-07`, `LC-13`, `LC08`).

#[cfg(doc)]
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
#[cfg(doc)]
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
#[cfg(doc)]
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalId};
#[cfg(doc)]
use protocol_products::intent_and_voucher_forms::{
    IntentNonce, MAX_ECDSA_P256_SIGNATURE_BYTES, MIN_ECDSA_P256_SIGNATURE_BYTES, VoucherNonce,
};
use protocol_products::key_commitment::SignatureSchemeId;
#[cfg(doc)]
use protocol_products::key_commitment::{
    ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES,
};
use signature_port::declaration::{
    DigitalSignatureFormDescriptor, SignatureCollaboratorSet, SignatureEffectProfile,
    SignatureIdentifier, SignatureKeyUsageIsolation, SignatureLayerRole,
    SignatureMemberDeclaration, SignatureMessageFormDescriptor,
    SignatureVerificationFormDescriptor, SigningKeyFormDescriptor, VerifyingKeyFormDescriptor,
};
#[cfg(doc)]
use signature_port::declaration::{ECDSA_P256_SIGNING_KEY_BYTES, EcdsaNistAcceptedMessageForm};

use crate::settings::P256Settings;

/// Fixed concrete member identifier for deterministic `RFC 6979` `ECDSA P-256` (`"p256"`, wire
/// code `7_u8`, `CR-03`, `LC08`).
pub const P256_MEMBER_IDENTIFIER: SignatureIdentifier = SignatureIdentifier::P256;

/// Fixed cryptographic signature scheme identifier for `ECDSA P-256` (`"ecdsa_p256"`, `u16` wire
/// code `0x0007_u16`, keyed on chain alongside [`BYTES64_IDENTIFIER_BYTES`]-wide `64`-byte
/// `key_commitment` values, `LC-13`, `LC08`).
pub const P256_SCHEME_ID: SignatureSchemeId = SignatureSchemeId::EcdsaP256;

/// Fixed collaborator set for deterministic `RFC 6979` `ECDSA P-256`, declaring zero
/// `entropy-port` dependency and zero inner family selections (`CR-03`).
pub const P256_COLLABORATOR_SET: SignatureCollaboratorSet = SignatureCollaboratorSet::None;

/// Fixed key-usage isolation mode for standalone `ECDSA P-256`, carrying zero
/// `CompositeComponentKeyCommitments` (`CR-03`).
pub const P256_KEY_USAGE_ISOLATION: SignatureKeyUsageIsolation =
    SignatureKeyUsageIsolation::SingleSchemeIsolated;

/// Fixed effect profile for deterministic `ECDSA P-256`: pure in-process transform with zero
/// irreversible side effects, `None` finality mode, stateless crash-safe repetition,
/// post-admission value/pre-effect refusal capability, and zero post-effect refusal capability
/// (`CR-03`, `LC08`).
pub const P256_EFFECT_PROFILE: SignatureEffectProfile =
    SignatureEffectProfile::PureInProcessTransform;

/// Fixed signing-key form descriptor for `ECDSA P-256`: `32`-byte
/// [`ECDSA_P256_SIGNING_KEY_BYTES`] `SEC1` scalar bound to
/// [`SecretMaterialKind::IdentitySigningKey`], [`SecretCustodyClass::CustodyProtected`], and
/// [`SingleUseFormDescriptor::Unscoped`] (`CR-03`).
pub const P256_SIGNING_KEY_FORM: SigningKeyFormDescriptor =
    SigningKeyFormDescriptor::EcdsaP256IdentityScalar;

/// Fixed verifying-key form descriptor for `ECDSA P-256`, accepting discrete `33`-byte
/// [`ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES`] or `65`-byte
/// [`ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES`] `SEC1` points (`CR-03`, `LC08`).
pub const P256_VERIFYING_KEY_FORM: VerifyingKeyFormDescriptor =
    VerifyingKeyFormDescriptor::EcdsaP256;

/// Fixed digital-signature form descriptor for `ECDSA P-256` enforcing
/// `64..=72`-byte [`MIN_ECDSA_P256_SIGNATURE_BYTES`]..=[`MAX_ECDSA_P256_SIGNATURE_BYTES`] bounds
/// (`CR-03`, `LC08`).
pub const P256_SIGNATURE_FORM: DigitalSignatureFormDescriptor =
    DigitalSignatureFormDescriptor::EcdsaP256;

/// Fixed verification-receipt form descriptor for `ECDSA P-256`, omitting raw signature bytes so
/// replay keying remains strictly explicit-nonce over [`IntentNonce`] and [`VoucherNonce`]
/// (`LC-13`).
pub const P256_VERIFICATION_FORM: SignatureVerificationFormDescriptor =
    SignatureVerificationFormDescriptor::EcdsaP256;

/// Complete ordered array of all three [`SignatureLayerRole`] variants admitting
/// [`SignatureSchemeId::EcdsaP256`] in strictly ascending `Ord` and `wire_code` order (`3_u8`,
/// `4_u8`, `8_u8`, `LC-13`, `IW-07`, `LC08`).
pub const P256_ADMITTED_LAYER_ROLES: [SignatureLayerRole; 3] = [
    SignatureLayerRole::ClaimVoucherAttestation,
    SignatureLayerRole::BaseChainAccountAndIntent,
    SignatureLayerRole::UpstreamIngestAttestation,
];

/// Complete ordered array of all four [`SignatureMessageFormDescriptor`] variants admitted for
/// [`SignatureSchemeId::EcdsaP256`] in strictly ascending `Ord` and `wire_code` order (`3_u8`,
/// `4_u8`, `9_u8`, `10_u8`), matching [`EcdsaNistAcceptedMessageForm::ALL`] widened via
/// [`EcdsaNistAcceptedMessageForm::into_form_descriptor`] (`CR-03`, `IW-07`, `LC-13`, `LC08`).
pub const P256_ACCEPTED_MESSAGE_FORMS: [SignatureMessageFormDescriptor; 4] = [
    SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext,
    SignatureMessageFormDescriptor::BaseChainExplicitContextIntent,
    SignatureMessageFormDescriptor::UpstreamIngestEmptyContext,
    SignatureMessageFormDescriptor::UpstreamIngestNonEmptyContext,
];

/// Constructor parameters for [`P256Declaration::new`] carrying already-admitted [`P256Settings`]
/// from [`crate::settings`], intentionally omitting production [`Default`] so callers cannot forge
/// a declaration without first passing zero-setting boundary admission (`CR-03`, `LC08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct P256DeclarationParams {
    /// Admitted zero-setting configuration token from [`crate::settings`].
    pub settings: P256Settings,
}

/// Static concrete member declaration for deterministic `RFC 6979` `ECDSA P-256` binding admitted
/// [`P256Settings`] to [`SignatureMemberDeclaration`] without exposing RustCrypto `p256` vendor
/// types, address derivation over [`PrincipalId`], subset-only public-key recovery, or
/// post-quantum anchor rotation authority (`CR-03`, `IW-07`, `LC-13`, `LC08`).
///
/// Intentionally omits production [`Default`] so downstream `concrete` and composition-root
/// callers must first admit [`P256Settings`] through [`crate::settings`].
///
/// # Examples
///
/// ```
/// // Covers: CR-03, IW-07, LC-13, LC08, BRANCH-NEW-P256-DECLARATION, BRANCH-ACCESS-SETTINGS-AND-MEMBER-DECLARATION, BRANCH-PROJECT-STATIC-CAPABILITY-FLAGS, BRANCH-PROJECT-STATIC-SLOT-FORMS
/// // Contract: P256Declaration::new infallibly seals admitted P256Settings and SignatureMemberDeclaration, projecting deterministic ECDSA P-256 static capability flags and slot forms identically to the sealed family declaration.
/// // Arrange: admitted P256Settings from admit_p256_settings over {} wrapped in P256DeclarationParams.
/// // Act: construct P256Declaration::new(params), read settings(), member_declaration(), capability projections, slot-form projections, and into_member_declaration().
/// // Assert: settings() matches admitted settings, capability and slot projections match P256_* constants and the sealed member declaration, pq rotation / address derivation / public-key recovery are false, signing-key secret/single-use custody is IdentitySigningKey/CustodyProtected/Unscoped, and into_member_declaration() matches member_declaration().
/// use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind};
/// use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
/// use concrete_signature_p256::declaration::{
///     P256_COLLABORATOR_SET, P256_EFFECT_PROFILE, P256_KEY_USAGE_ISOLATION,
///     P256_MEMBER_IDENTIFIER, P256_SCHEME_ID, P256_SIGNATURE_FORM, P256_SIGNING_KEY_FORM,
///     P256_VERIFICATION_FORM, P256_VERIFYING_KEY_FORM, P256Declaration, P256DeclarationParams,
/// };
/// use concrete_signature_p256::settings::{
///     AdmitP256SettingsDeps, AdmitP256SettingsParams, P256SettingsError, admit_p256_settings,
/// };
///
/// // Arrange
/// let settings = admit_p256_settings(
///     &AdmitP256SettingsDeps {},
///     AdmitP256SettingsParams {},
///     serde_json::json!({}),
/// )?;
///
/// // Act
/// let declaration = P256Declaration::new(P256DeclarationParams { settings });
/// let borrowed_member = declaration.member_declaration().clone();
///
/// // Assert
/// assert_eq!(declaration.settings(), settings);
/// assert_eq!(declaration.member_identifier(), P256_MEMBER_IDENTIFIER);
/// assert_eq!(declaration.member_identifier(), borrowed_member.member_identifier());
/// assert_eq!(declaration.scheme_id(), P256_SCHEME_ID);
/// assert_eq!(declaration.scheme_id(), borrowed_member.scheme_id());
/// assert_eq!(declaration.collaborator_set(), P256_COLLABORATOR_SET);
/// assert_eq!(declaration.collaborator_set(), borrowed_member.collaborator_set());
/// assert_eq!(declaration.key_usage_isolation(), P256_KEY_USAGE_ISOLATION);
/// assert_eq!(declaration.key_usage_isolation(), borrowed_member.key_usage_isolation());
/// assert_eq!(declaration.effect_profile(), P256_EFFECT_PROFILE);
/// assert_eq!(declaration.effect_profile(), borrowed_member.effect_profile());
/// assert!(!declaration.has_pq_rotation_and_migration_authority());
/// assert!(!declaration.exposes_address_derivation());
/// assert!(!declaration.exposes_public_key_recovery());
/// assert_eq!(declaration.accepted_signing_key_form(), P256_SIGNING_KEY_FORM);
/// assert!(borrowed_member.accepted_signing_key_forms().contains(&P256_SIGNING_KEY_FORM));
/// let secret_form: SecretFormDescriptor = declaration.accepted_signing_key_secret_form();
/// assert_eq!(secret_form, P256_SIGNING_KEY_FORM.secret_form_descriptor());
/// assert_eq!(secret_form.material_kind(), SecretMaterialKind::IdentitySigningKey);
/// assert_eq!(secret_form.custody_class(), SecretCustodyClass::CustodyProtected);
/// assert_eq!(
///     declaration.accepted_signing_key_single_use_form(),
///     SingleUseFormDescriptor::Unscoped { secret_form },
/// );
/// assert_eq!(declaration.accepted_verifying_key_form(), P256_VERIFYING_KEY_FORM);
/// assert!(borrowed_member.accepted_verifying_key_forms().contains(&P256_VERIFYING_KEY_FORM));
/// assert_eq!(declaration.emitted_signature_form(), P256_SIGNATURE_FORM);
/// assert_eq!(declaration.emitted_signature_form(), borrowed_member.emitted_signature_form());
/// assert_eq!(declaration.emitted_verification_form(), P256_VERIFICATION_FORM);
/// assert_eq!(
///     declaration.emitted_verification_form(),
///     borrowed_member.emitted_verification_form(),
/// );
/// assert_eq!(declaration.into_member_declaration(), borrowed_member);
/// # Ok::<(), P256SettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct P256Declaration {
    pub(super) settings: P256Settings,
    pub(super) member_declaration: SignatureMemberDeclaration,
}
