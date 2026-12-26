//! Public constructor parameter object [`P256SignatureConcreteParams`] and cohesive
//! `ISignaturePort` concrete implementation type [`P256SignatureConcrete`] for deterministic
//! `RFC 6979` `ECDSA P-256` (`CR-03`, `IW-07`, `LC-13`, `LC08`).

use signature_port::declaration::{DigitalSignatureProduct, SignatureVerificationProduct};

use crate::declaration::P256Declaration;
use crate::error::P256Error;
use crate::settings::P256Settings;

/// Constructor parameters for [`P256SignatureConcrete::new`] carrying already-admitted
/// [`P256Settings`] from [`crate::settings`] and zero collaborator handles
/// (`SignatureCollaboratorSet::None`, `CR-03`, `LC08`).
///
/// Intentionally omits production [`Default`] so callers cannot construct the concrete without
/// first passing zero-setting configuration admission in [`crate::settings`].
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v2, LC08, BRANCH-CONCRETE-PARAMS-CANONICAL-ORDER
/// // Contract: P256SignatureConcreteParams orders deterministically by admitted P256Settings and deduplicates identically inside BTreeSet.
/// // Arrange: two P256SignatureConcreteParams values constructed from admitted P256Settings over {}.
/// // Act: compare with Ord::cmp and collect both into a BTreeSet.
/// // Assert: Ord::cmp returns Ordering::Equal and BTreeSet deduplicates to length 1.
/// use std::cmp::Ordering;
/// use std::collections::BTreeSet;
///
/// use concrete_signature_p256::concrete::P256SignatureConcreteParams;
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
/// let first = P256SignatureConcreteParams { settings };
/// let second = P256SignatureConcreteParams { settings };
///
/// // Act
/// let ordering = first.cmp(&second);
/// let set = BTreeSet::from([first, second]);
///
/// // Assert
/// assert_eq!(ordering, Ordering::Equal);
/// assert_eq!(set.len(), 1);
/// # Ok::<(), P256SettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct P256SignatureConcreteParams {
    /// Admitted zero-setting configuration token from [`crate::settings`].
    pub settings: P256Settings,
}

/// Cohesive deterministic `RFC 6979` `ECDSA P-256` concrete implementing
/// [`signature_port::port::ISignaturePort`] over private RustCrypto `p256` with zero
/// `entropy-port` dependency, zero vendor types on the public surface, and secret-free
/// [`std::fmt::Debug`] (`CR-03`, `IW-07`, `LC-13`, `LC08`).
///
/// Intentionally omits production [`Default`] so callers must pass admitted [`P256Settings`]
/// through [`P256SignatureConcreteParams`].
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v2, IW-07, LC-13, LC08, BRANCH-NEW-P256-SIGNATURE-CONCRETE, BRANCH-ACCESS-SETTINGS-AND-DECLARATION, BRANCH-CONCRETE-DEBUG-SECRET-FREE
/// // Contract: P256SignatureConcrete::new infallibly seals admitted P256Settings into P256Declaration, exposes settings(), declaration(), and member_declaration(), and formats secret-free Debug without vendor names.
/// // Arrange: admitted P256Settings from admit_p256_settings over {} wrapped in P256SignatureConcreteParams.
/// // Act: construct P256SignatureConcrete::new(params), read settings(), declaration(), member_declaration(), and format via Debug.
/// // Assert: settings() equals admitted settings, declaration() matches P256Declaration::new, member_declaration() carries SignatureIdentifier::P256 with SignatureCollaboratorSet::None, and Debug names P256SignatureConcrete while omitting vendor internals.
/// use concrete_signature_p256::concrete::{P256SignatureConcrete, P256SignatureConcreteParams};
/// use concrete_signature_p256::declaration::{
///     P256_COLLABORATOR_SET, P256_MEMBER_IDENTIFIER, P256Declaration, P256DeclarationParams,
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
/// let expected_declaration = P256Declaration::new(P256DeclarationParams { settings });
///
/// // Act
/// let concrete = P256SignatureConcrete::new(P256SignatureConcreteParams { settings });
/// let debug_text = format!("{concrete:?}");
///
/// // Assert
/// assert_eq!(concrete.settings(), settings);
/// assert_eq!(concrete.declaration(), &expected_declaration);
/// assert_eq!(
///     concrete.member_declaration().member_identifier(),
///     P256_MEMBER_IDENTIFIER,
/// );
/// assert_eq!(
///     concrete.member_declaration().collaborator_set(),
///     P256_COLLABORATOR_SET,
/// );
/// assert!(debug_text.contains("P256SignatureConcrete"));
/// assert!(!debug_text.contains("p256::"));
/// assert!(!debug_text.contains("SecretKey"));
/// # Ok::<(), P256SettingsError>(())
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct P256SignatureConcrete {
    pub(super) declaration: P256Declaration,
}

pub(super) type InternalP256SignOutcome = Result<DigitalSignatureProduct, Box<P256Error>>;

pub(super) type InternalP256CommitOutcome = Result<(), Box<P256Error>>;

pub(super) type InternalP256VerifyOutcome = Result<SignatureVerificationProduct, Box<P256Error>>;
