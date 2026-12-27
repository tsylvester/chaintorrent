//! Public inner-selection bindings, four-slot declaration builder parameter/return types, function alias, and secret-free error surface for [`super`].

use std::collections::BTreeSet;

use hashing_port::declaration::HashingIdentifier;
use ingest_port::declaration::{IngestDeclarationError, IngestMemberDeclaration};
use signature_port::declaration::{SignatureIdentifier, SignatureLayerRole};

use crate::settings::NpmIngestSettings;

/// Inner-family member-binding descriptor confining `adapter-ingest-npm` cryptographic work strictly to Option C1 `CT-MERKLE-512-4K-V1` hashing and external upstream `ECDSA P-256`/`P-384` attestation verification (`FF-01`, `LC08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, LC08, S30, BRANCH-INNER-BINDINGS-PROJECTIONS, BRANCH-INNER-BINDINGS-ADMITS-SCHEME, BRANCH-INNER-BINDINGS-REFUSES-DISALLOWED-SCHEME
/// // Contract: NpmIngestInnerSelectionBindings projects CtMerkle, configured ECDSA signature members, and UpstreamIngestAttestation, admitting configured ECDSA schemes and refusing non-ingest protocol schemes.
/// // Arrange: default NpmIngestSettings built into NpmIngestDeclarationSuccessReturn.
/// // Act: project hashing_member, signature_members, signature_layer_role, and query admits_signature_scheme for EcdsaP256, EcdsaP384, and MlDsa87.
/// // Assert: projections match CtMerkle, {P256, P384}, and UpstreamIngestAttestation; EcdsaP256 and EcdsaP384 are admitted and MlDsa87 is refused.
/// use std::collections::BTreeSet;
/// use adapter_ingest_npm::declaration::{
///     NpmIngestDeclarationDeps, NpmIngestDeclarationError, NpmIngestDeclarationParams,
///     NpmIngestDeclarationPayload, build_npm_ingest_member_declaration,
/// };
/// use adapter_ingest_npm::settings::NpmIngestSettings;
/// use hashing_port::declaration::HashingIdentifier;
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use signature_port::declaration::{SignatureIdentifier, SignatureLayerRole};
///
/// // Arrange
/// let output = build_npm_ingest_member_declaration(
///     &NpmIngestDeclarationDeps {},
///     NpmIngestDeclarationParams {
///         settings: NpmIngestSettings::defaults(),
///     },
///     NpmIngestDeclarationPayload {},
/// )?;
/// let bindings = &output.inner_selections;
///
/// // Act
/// let admits_p256 = bindings.admits_signature_scheme(SignatureSchemeId::EcdsaP256);
/// let admits_p384 = bindings.admits_signature_scheme(SignatureSchemeId::EcdsaP384);
/// let admits_mldsa87 = bindings.admits_signature_scheme(SignatureSchemeId::MlDsa87);
///
/// // Assert
/// assert_eq!(bindings.hashing_member(), HashingIdentifier::CtMerkle);
/// assert_eq!(
///     bindings.signature_members(),
///     &BTreeSet::from([SignatureIdentifier::P256, SignatureIdentifier::P384])
/// );
/// assert_eq!(
///     bindings.signature_layer_role(),
///     SignatureLayerRole::UpstreamIngestAttestation
/// );
/// assert!(admits_p256);
/// assert!(admits_p384);
/// assert!(!admits_mldsa87);
/// # Ok::<(), NpmIngestDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NpmIngestInnerSelectionBindings {
    pub(super) hashing_member: HashingIdentifier,
    pub(super) signature_members: BTreeSet<SignatureIdentifier>,
    pub(super) signature_layer_role: SignatureLayerRole,
}

/// Pure dependency bundle for [`super::build_npm_ingest_member_declaration`] holding zero external IO or process handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NpmIngestDeclarationDeps {}

/// Pre-fold validated settings parameter bundle for [`super::build_npm_ingest_member_declaration`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NpmIngestDeclarationParams {
    /// Pre-fold validated operational settings for `adapter-ingest-npm`.
    pub settings: NpmIngestSettings,
}

/// Fieldless payload bundle for [`super::build_npm_ingest_member_declaration`] because static declaration assembly consumes no per-run payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NpmIngestDeclarationPayload {}

/// Validated static `IngestMemberDeclaration` paired with its sealed inner-family member bindings (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NpmIngestDeclarationSuccessReturn {
    /// Sealed `ingest-port` member declaration for `IngestIdentifier::Npm`.
    pub member_declaration: IngestMemberDeclaration,
    /// Sealed inner `hashing-port` and `signature-port` member bindings.
    pub inner_selections: NpmIngestInnerSelectionBindings,
}

/// Secret-free uniquely owned thread-safe error surfaced by [`super::build_npm_ingest_member_declaration`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NpmIngestDeclarationError {
    /// Underlying [`IngestDeclarationError`] from [`ingest_port::declaration`] surfaced unchanged via `std::error::Error::source`.
    IngestDeclaration(IngestDeclarationError),
}

/// Two-arm return type for [`super::build_npm_ingest_member_declaration`].
pub type NpmIngestDeclarationReturn =
    Result<NpmIngestDeclarationSuccessReturn, NpmIngestDeclarationError>;

/// Standalone four-slot function signature for [`super::build_npm_ingest_member_declaration`].
pub type NpmIngestDeclarationFn = fn(
    &NpmIngestDeclarationDeps,
    NpmIngestDeclarationParams,
    NpmIngestDeclarationPayload,
) -> NpmIngestDeclarationReturn;
