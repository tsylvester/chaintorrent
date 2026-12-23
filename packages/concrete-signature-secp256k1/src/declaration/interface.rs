//! Public static member-declaration metadata constants, width constants, typed constructor parameters, and owned static declaration value for deterministic `RFC 6979` `secp256k1` (`CR-03`, `IW-07`, `LC-13`, `X33`).

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, MAX_SECP256K1_SIGNATURE_BYTES, MIN_SECP256K1_SIGNATURE_BYTES,
};
use protocol_products::key_commitment::{
    SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES, SECP256K1_RAW_PUBLIC_KEY_BYTES,
    SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES, SignatureSchemeId,
};
use signature_port::declaration::{
    DigitalSignatureFormDescriptor, SECP256K1_SIGNING_KEY_BYTES, Secp256k1AcceptedMessageForm,
    SignatureCollaboratorSet, SignatureEffectProfile, SignatureIdentifier,
    SignatureKeyUsageIsolation, SignatureMemberDeclaration, SignatureVerificationFormDescriptor,
    SigningKeyFormDescriptor, VerifyingKeyFormDescriptor,
};

use crate::settings::Secp256k1Settings;

/// Closed member identifier for deterministic `RFC 6979` `secp256k1` (`SignatureIdentifier::Secp256k1`, `CR-03`, `X33`).
pub const SECP256K1_MEMBER_IDENTIFIER: SignatureIdentifier = SignatureIdentifier::Secp256k1;

/// Cryptographic signature scheme identifier for deterministic `RFC 6979` `secp256k1` (`SignatureSchemeId::Secp256k1`, `u16` `0x0006`, `CR-03`, `LC-13`, `X33`).
pub const SECP256K1_SCHEME_ID: SignatureSchemeId = SignatureSchemeId::Secp256k1;

/// Collaborator dependency set declaring zero `entropy-port` inner selection (`SignatureCollaboratorSet::None`, `CR-03`, `X33`).
pub const SECP256K1_COLLABORATOR_SET: SignatureCollaboratorSet = SignatureCollaboratorSet::None;

/// Key-usage isolation policy for standalone `secp256k1` (`SignatureKeyUsageIsolation::SingleSchemeIsolated`, `CR-03`, `X33`).
pub const SECP256K1_KEY_USAGE_ISOLATION: SignatureKeyUsageIsolation =
    SignatureKeyUsageIsolation::SingleSchemeIsolated;

/// Effect profile confirming pure in-process cryptographic transformation with zero irreversible side effects (`SignatureEffectProfile::PureInProcessTransform`, `CR-03`, `X33`).
pub const SECP256K1_EFFECT_PROFILE: SignatureEffectProfile =
    SignatureEffectProfile::PureInProcessTransform;

/// Chain-layer `CAIP-2` namespace scoping `secp256k1` intent verification strictly to `Base` `eip155:<chain_id>` and refusing `ChainPq` `chainpq:<chain_id>` (`IW-07`, `LC-13`, `X33`).
pub const SECP256K1_SCOPED_CHAIN_NAMESPACE: Caip2ChainNamespace = Caip2ChainNamespace::Eip155;

/// Accepted signing-key form descriptor for `secp256k1` (`SigningKeyFormDescriptor::Secp256k1IdentityScalar`, `CR-03`, `X33`).
pub const SECP256K1_ACCEPTED_SIGNING_KEY_FORM: SigningKeyFormDescriptor =
    SigningKeyFormDescriptor::Secp256k1IdentityScalar;

/// Accepted verifying-key form descriptor for `secp256k1` (`VerifyingKeyFormDescriptor::Secp256k1`, `CR-03`, `LC-13`).
pub const SECP256K1_ACCEPTED_VERIFYING_KEY_FORM: VerifyingKeyFormDescriptor =
    VerifyingKeyFormDescriptor::Secp256k1;

/// Accepted closed `secp256k1` message-transcript forms in strictly ascending [`Ord`] order (`CR-03`, `IW-07`, `LC-13`, `X33`).
pub const SECP256K1_ACCEPTED_MESSAGE_FORMS: [Secp256k1AcceptedMessageForm; 3] =
    Secp256k1AcceptedMessageForm::ALL;

/// Emitted digital-signature form descriptor for `secp256k1` (`DigitalSignatureFormDescriptor::Secp256k1`, `CR-03`, `LC-13`).
pub const SECP256K1_EMITTED_SIGNATURE_FORM: DigitalSignatureFormDescriptor =
    DigitalSignatureFormDescriptor::Secp256k1;

/// Emitted verification-receipt form descriptor for `secp256k1`, omitting raw `signature_bytes` (`SignatureVerificationFormDescriptor::Secp256k1`, `CR-03`, `X33`).
pub const SECP256K1_EMITTED_VERIFICATION_FORM: SignatureVerificationFormDescriptor =
    SignatureVerificationFormDescriptor::Secp256k1;

/// Fixed `512`-bit signer `key_commitment` width in bytes (`64`, `LC-13`).
pub const SECP256K1_KEY_COMMITMENT_BYTES: usize = BYTES64_IDENTIFIER_BYTES;

/// Fixed `SEC1` private signing-key scalar width in bytes (`32`, `CR-03`).
pub const SECP256K1_SIGNING_KEY_SCALAR_BYTES: usize = SECP256K1_SIGNING_KEY_BYTES;

/// Discrete canonical `secp256k1` public-key point byte widths in strictly ascending order (`[33, 64, 65]`, `CR-03`, `LC-13`).
pub const SECP256K1_ACCEPTED_PUBLIC_KEY_WIDTHS: [usize; 3] = [
    SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES,
    SECP256K1_RAW_PUBLIC_KEY_BYTES,
    SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES,
];

/// Minimum canonical `secp256k1` signature byte length (`64`, `CR-03`, `LC-13`).
pub const SECP256K1_SIGNATURE_BYTE_MIN: usize = MIN_SECP256K1_SIGNATURE_BYTES;

/// Maximum canonical `secp256k1` signature byte length (`65`, `CR-03`, `LC-13`).
pub const SECP256K1_SIGNATURE_BYTE_MAX: usize = MAX_SECP256K1_SIGNATURE_BYTES;

/// Typed constructor parameters for [`Secp256k1Declaration::new`] carrying the admitted zero-setting [`Secp256k1Settings`] value (`CR-03`, `IW-07`, `LC-13`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03, IW-07, LC-13, X33, BRANCH-NEW-STATIC-SECP256K1-DECLARATION, BRANCH-DECLARATION-TOTAL-ORDER
/// // Contract: Secp256k1DeclarationParams carries admitted Secp256k1Settings into Secp256k1Declaration::new and orders deterministically under Ord consistent with Eq and BTreeSet membership.
/// // Arrange: two Secp256k1DeclarationParams values wrapping admitted Secp256k1Settings from empty JSON object {}.
/// // Act: compare both params under Ord/Eq, store them in a BTreeSet, and construct Secp256k1Declaration::new.
/// // Assert: both params compare Equal, collapse to one BTreeSet entry, and produce a declaration whose settings() equals the admitted Secp256k1Settings.
/// use std::cmp::Ordering;
/// use std::collections::BTreeSet;
///
/// use concrete_signature_secp256k1::declaration::{
///     Secp256k1Declaration, Secp256k1DeclarationParams,
/// };
/// use concrete_signature_secp256k1::settings::{
///     AdmitSecp256k1SettingsDeps, AdmitSecp256k1SettingsParams, Secp256k1SettingsError,
///     admit_secp256k1_settings,
/// };
///
/// // Arrange
/// let deps = AdmitSecp256k1SettingsDeps {};
/// let admitted = admit_secp256k1_settings(&deps, AdmitSecp256k1SettingsParams {}, serde_json::json!({}))?;
/// let first = Secp256k1DeclarationParams { settings: admitted.settings };
/// let second = Secp256k1DeclarationParams { settings: admitted.settings };
///
/// // Act
/// let ordering = first.cmp(&second);
/// let unique_params = BTreeSet::from([first, second]);
/// let declaration = Secp256k1Declaration::new(first);
///
/// // Assert
/// assert_eq!(ordering, Ordering::Equal);
/// assert_eq!(first, second);
/// assert_eq!(unique_params.len(), 1);
/// assert_eq!(declaration.settings(), admitted.settings);
/// # Ok::<(), Secp256k1SettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Secp256k1DeclarationParams {
    /// Admitted zero-setting configuration value from [`crate::settings`].
    pub settings: Secp256k1Settings,
}

/// Owned static fold-admissible member declaration for deterministic `RFC 6979` `secp256k1` (`CR-03`, `IW-07`, `LC-13`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03, IW-07, LC-13, X33, BRANCH-NEW-STATIC-SECP256K1-DECLARATION, BRANCH-DECLARATION-SETTINGS-AND-MEMBER-ACCESS, BRANCH-DECLARATION-IDENTITY-AUTHORITY-AND-CAPABILITY-PROJECTIONS, BRANCH-DECLARATION-FORM-WRAPPER-AND-REPLAY-PROJECTIONS, BRANCH-ADMITS-LAYER-ROLE-BASE-AND-VOUCHER, BRANCH-REFUSES-LAYER-ROLE-NON-BASE-AND-ROTATION, BRANCH-ADMITS-MESSAGE-FORM-BASE-AND-VOUCHER, BRANCH-REFUSES-MESSAGE-FORM-NON-BASE-AND-ROTATION, BRANCH-DECLARATION-TOTAL-ORDER
/// // Contract: Secp256k1Declaration::new projects the fold-admissible SignatureMemberDeclaration for deterministic RFC 6979 secp256k1 with zero entropy collaborators, zero address derivation, zero public-key recovery, zero PQ rotation or migration authority, Base eip155 chain scoping, explicit-nonce replay keying, and deterministic Ord ordering.
/// // Arrange: admitted Secp256k1Settings from empty JSON object {}.
/// // Act: construct Secp256k1Declaration::new, query projections, wrappers, replay modes, layer-role and message-form admission predicates, ordering, and move out SignatureMemberDeclaration via into_member_declaration.
/// // Assert: every projection matches its closed secp256k1 invariant, Base and ClaimVoucher roles/forms return true while non-Base and rotation roles/forms return false, replay modes equal {IntentCounter, VoucherIdentifier}, equal declarations collapse to one BTreeSet entry, and into_member_declaration matches member_declaration().
/// use std::collections::BTreeSet;
///
/// use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
/// use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
/// use concrete_signature_secp256k1::declaration::{
///     SECP256K1_SIGNING_KEY_SCALAR_BYTES, Secp256k1Declaration, Secp256k1DeclarationParams,
/// };
/// use concrete_signature_secp256k1::settings::{
///     AdmitSecp256k1SettingsDeps, AdmitSecp256k1SettingsParams, Secp256k1SettingsError,
///     admit_secp256k1_settings,
/// };
/// use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
/// use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};
/// use signature_port::declaration::{
///     DigitalSignatureFormDescriptor, SignatureCollaboratorSet, SignatureEffectProfile,
///     SignatureIdentifier, SignatureKeyUsageIsolation, SignatureLayerRole,
///     SignatureMessageFormDescriptor, SignatureVerificationFormDescriptor,
///     SigningKeyFormDescriptor, VerifyingKeyFormDescriptor,
/// };
///
/// // Arrange
/// let deps = AdmitSecp256k1SettingsDeps {};
/// let admitted = admit_secp256k1_settings(&deps, AdmitSecp256k1SettingsParams {}, serde_json::json!({}))?;
/// let params = Secp256k1DeclarationParams { settings: admitted.settings };
///
/// // Act
/// let declaration = Secp256k1Declaration::new(params);
/// let ordered_set = BTreeSet::from([declaration.clone(), Secp256k1Declaration::new(params)]);
/// let borrowed_member = declaration.member_declaration().clone();
///
/// // Assert
/// assert_eq!(declaration.settings(), admitted.settings);
/// assert_eq!(declaration.member_identifier(), SignatureIdentifier::Secp256k1);
/// assert_eq!(declaration.scheme_id(), SignatureSchemeId::Secp256k1);
/// assert_eq!(declaration.collaborator_set(), SignatureCollaboratorSet::None);
/// assert_eq!(
///     declaration.key_usage_isolation(),
///     SignatureKeyUsageIsolation::SingleSchemeIsolated,
/// );
/// assert!(!declaration.has_pq_rotation_and_migration_authority());
/// assert!(!declaration.exposes_address_derivation());
/// assert!(!declaration.exposes_public_key_recovery());
/// assert_eq!(declaration.effect_profile(), SignatureEffectProfile::PureInProcessTransform);
/// assert_eq!(declaration.scoped_chain_namespace(), Caip2ChainNamespace::Eip155);
/// assert_eq!(declaration.signing_key_form(), SigningKeyFormDescriptor::Secp256k1IdentityScalar);
/// assert_eq!(
///     declaration.signing_key_raw_secret_form(),
///     SecretFormDescriptor::IdentitySigningKey {
///         declared_byte_length: SECP256K1_SIGNING_KEY_SCALAR_BYTES,
///     },
/// );
/// assert_eq!(
///     declaration.signing_key_raw_secret_form().custody_class(),
///     SecretCustodyClass::CustodyProtected,
/// );
/// assert_eq!(
///     declaration.signing_key_single_use_form(),
///     SingleUseFormDescriptor::Unscoped {
///         secret_form: declaration.signing_key_secret_form(),
///     },
/// );
/// assert_eq!(declaration.verifying_key_form(), VerifyingKeyFormDescriptor::Secp256k1);
/// assert_eq!(declaration.emitted_signature_form(), DigitalSignatureFormDescriptor::Secp256k1);
/// assert_eq!(
///     declaration.emitted_verification_form(),
///     SignatureVerificationFormDescriptor::Secp256k1,
/// );
/// assert_eq!(
///     declaration.admitted_replay_keying_modes(),
///     BTreeSet::from([
///         ReplayKeyingModeIdentifier::IntentCounter,
///         ReplayKeyingModeIdentifier::VoucherIdentifier,
///     ]),
/// );
/// assert!(declaration.admits_layer_role(SignatureLayerRole::BaseChainAccountAndIntent));
/// assert!(declaration.admits_layer_role(SignatureLayerRole::ClaimVoucherAttestation));
/// assert!(!declaration.admits_layer_role(SignatureLayerRole::PqAnchorRotationAndMigration));
/// assert!(declaration.admits_message_form(SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext));
/// assert!(declaration.admits_message_form(SignatureMessageFormDescriptor::BaseChainEip712DigestIntent));
/// assert!(!declaration.admits_message_form(SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext));
/// assert_eq!(ordered_set.len(), 1);
/// assert_eq!(declaration.into_member_declaration(), borrowed_member);
/// # Ok::<(), Secp256k1SettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Secp256k1Declaration {
    pub(super) settings: Secp256k1Settings,
    pub(super) member_declaration: SignatureMemberDeclaration,
}
