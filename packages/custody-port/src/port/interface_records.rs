//! Nested boundary sub-records, 1-to-1 [`CustodyReadQuery`] sum, and move-only [`CustodiedMaterialView`] sum for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretProduct};
use protocol_products::deployment_identity::{
    DeploymentId, EntitlementId, IntervalIndex, ParameterSetDigest,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopePublicKeyProduct, EnvelopeSecretKeyProduct,
};
use protocol_products::key_commitment::{HandshakeKeyCommitment, PqKeyCommitment};

use crate::declaration::{CustodyBlobHeader, IssuanceCustodyOrigin, RecipientEnvelopeAlgebra};

/// Provisioned recipient credential-delivery envelope public key paired with its custodied secret [`CustodyBlobHeader`] (`IW-02`, `IW-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvisionedRecipientEnvelopeKey {
    /// Additive version-headed custody blob header for the stored recipient envelope secret key.
    pub blob_header: CustodyBlobHeader,
    /// Derived recipient delivery [`EnvelopePublicKeyProduct`] (excluding `Q17g` pairwise pairing algebras).
    pub public_key: EnvelopePublicKeyProduct,
}

/// Held entitlement envelope target verified via transient memory-only decryption during `IW-04` in-place upgrades before retiring old blobs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldEnvelopeUpgradeTarget {
    /// Held entitlement identifier bound to `envelope`.
    pub entitlement_id: EntitlementId,
    /// Interval index bound to `envelope`.
    pub interval_index: IntervalIndex,
    /// Credential suite targeted by the transient decryption verification check.
    pub credential_form: CredentialForm,
    /// Parameter-set digest bound to `envelope`.
    pub parameter_set_digest: ParameterSetDigest,
    /// Persisted credential-delivery [`EnvelopeProduct`] verified transiently in memory without persisting decrypted credentials.
    pub envelope: EnvelopeProduct,
}

/// Entitlement envelope recovered from archive chain history during `IW-05` fresh-profile `Root` recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredEntitlementEnvelope {
    /// Entitlement identifier restored from chain history.
    pub entitlement_id: EntitlementId,
    /// Interval index restored from chain history.
    pub interval_index: IntervalIndex,
    /// Parameter-set digest bound to `envelope`.
    pub parameter_set_digest: ParameterSetDigest,
    /// Archived credential-delivery [`EnvelopeProduct`] re-persisted onto the recovered `Root` profile.
    pub envelope: EnvelopeProduct,
}

/// Move-only (`!Clone`, `!Copy`) custodied `R_Z`-erased issuance-secret material returned on `Root`-only reads (`IW-04`, `CR-07`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CustodiedIssuanceSecretMaterial {
    /// Additive version-headed custody blob header for the stored issuance secret.
    pub blob_header: CustodyBlobHeader,
    /// Deployment identifier governed by this issuance secret.
    pub deployment_id: DeploymentId,
    /// Credential-KEM suite governed by this issuance secret.
    pub credential_form: CredentialForm,
    /// Parameter-set digest bound to this issuance secret.
    pub parameter_set_digest: ParameterSetDigest,
    /// Custody provenance (`PublisherSeedDerived` vs `RandomEscrowCustodian`).
    pub issuance_origin: IssuanceCustodyOrigin,
    /// Move-only `R_Z`-erased single-use [`IssuanceSecretProduct`].
    pub erased_rz_issuance_secret: IssuanceSecretProduct,
}

/// Closed 1-to-1 [`crate::declaration::CustodyRecordKind`] read query sum excluding `DecryptedCredential`, `PieceGroupKey`, un-erased `R_Z`, and `Q17g` pairwise pairing material (`IW-04`, `IW-05`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, BRANCH-READ-QUERY-AND-VIEW-RECORD-PROJECTION
/// // Contract: CustodyReadQuery::record_kind maps every variant 1-to-1 onto its owning CustodyRecordKind.
/// // Arrange: Root-confined HolderSeed query and Reader-shared DeviceMlDsa87SignerKey and RecipientEnvelopeSecret queries.
/// // Act: project record_kind() on each CustodyReadQuery variant.
/// // Assert: each query returns its exact 1-to-1 CustodyRecordKind.
/// use custody_port::declaration::{CustodyRecordKind, RecipientEnvelopeAlgebra};
/// use custody_port::port::CustodyReadQuery;
///
/// // Arrange
/// let seed_query = CustodyReadQuery::HolderSeed;
/// let signer_query = CustodyReadQuery::DeviceMlDsa87SignerKey;
/// let envelope_query = CustodyReadQuery::RecipientEnvelopeSecret {
///     recipient_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
/// };
///
/// // Act
/// let seed_kind = seed_query.record_kind();
/// let signer_kind = signer_query.record_kind();
/// let envelope_kind = envelope_query.record_kind();
///
/// // Assert
/// assert_eq!(seed_kind, CustodyRecordKind::HolderSeed);
/// assert_eq!(signer_kind, CustodyRecordKind::DeviceMlDsa87SignerKey);
/// assert_eq!(envelope_kind, CustodyRecordKind::RecipientEnvelopeSecret);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CustodyReadQuery {
    /// Read `Root`-confined `holder_seed`.
    HolderSeed,
    /// Read `Root`-confined identity signing key and commitment.
    RootIdentitySigningKey,
    /// Read `Root`-confined Day-1 `ML-DSA-87` PQ anchor key and commitment.
    RootPqAnchorKey,
    /// Read `Root`-confined deterministic publisher derivation seed.
    PublisherDerivationSeed,
    /// Read `Root`-confined `R_Z`-erased issuance secret for `(deployment_id, credential_form)`.
    ErasedRzIssuanceSecret {
        /// Deployment identifier scoping the issuance secret.
        deployment_id: DeploymentId,
        /// Credential-KEM suite scoping the issuance secret.
        credential_form: CredentialForm,
    },
    /// Read per-device `ML-DSA-87` signer key and commitment (`Root` or `Reader`).
    DeviceMlDsa87SignerKey,
    /// Read recipient credential-delivery envelope decryption secret and public key (`Root` or `Reader`).
    RecipientEnvelopeSecret {
        /// Narrowed recipient delivery envelope algebra.
        recipient_algebra: RecipientEnvelopeAlgebra,
    },
    /// Read persisted entitlement-envelope record (`Root` or `Reader`).
    EntitlementEnvelopeRecord {
        /// Target entitlement identifier.
        entitlement_id: EntitlementId,
        /// Optional expected interval index filter.
        expected_interval: Option<IntervalIndex>,
    },
}

/// Move-only (`!Clone`, `!Copy`) closed 1-to-1 [`crate::declaration::CustodyRecordKind`] read-view sum excluding `DecryptedCredential`, `PieceGroupKey`, un-erased `R_Z`, and `Q17g` pairwise pairing material (`IW-04`, `IW-05`, `CR-07`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum CustodiedMaterialView {
    /// `Root`-confined `holder_seed` secret view.
    HolderSeed {
        /// Additive custody blob header for the `holder_seed` record.
        blob_header: CustodyBlobHeader,
        /// Custodied `holder_seed` [`SecretWrapper`].
        holder_seed: SecretWrapper,
    },
    /// `Root`-confined identity signing key and handshake commitment view.
    RootIdentitySigningKey {
        /// Additive custody blob header for the root identity signing key record.
        blob_header: CustodyBlobHeader,
        /// Custodied root identity signing [`SecretWrapper`].
        signing_secret: SecretWrapper,
        /// Derived public [`HandshakeKeyCommitment`].
        handshake_commitment: HandshakeKeyCommitment,
    },
    /// `Root`-confined Day-1 `ML-DSA-87` PQ anchor key and commitment view.
    RootPqAnchorKey {
        /// Additive custody blob header for the root PQ anchor key record.
        blob_header: CustodyBlobHeader,
        /// Custodied `ML-DSA-87` PQ anchor [`SecretWrapper`].
        pq_anchor_secret: SecretWrapper,
        /// Derived public [`PqKeyCommitment`].
        pq_anchor_commitment: PqKeyCommitment,
    },
    /// `Root`-confined deterministic publisher derivation seed view.
    PublisherDerivationSeed {
        /// Additive custody blob header for the publisher derivation seed record.
        blob_header: CustodyBlobHeader,
        /// Custodied publisher derivation seed [`SecretWrapper`].
        publisher_seed: SecretWrapper,
    },
    /// `Root`-confined boxed single-use `R_Z`-erased issuance-secret material view.
    ErasedRzIssuanceSecret(Box<CustodiedIssuanceSecretMaterial>),
    /// Shared `Root`/`Reader` per-device `ML-DSA-87` signer key and commitment view.
    DeviceMlDsa87SignerKey {
        /// Additive custody blob header for the per-device signer key record.
        blob_header: CustodyBlobHeader,
        /// Custodied per-device `ML-DSA-87` signing [`SecretWrapper`].
        device_signing_secret: SecretWrapper,
        /// Derived public per-device [`HandshakeKeyCommitment`].
        device_signer_commitment: HandshakeKeyCommitment,
    },
    /// Shared `Root`/`Reader` recipient credential-delivery envelope secret and public key view.
    RecipientEnvelopeSecret {
        /// Additive custody blob header for the recipient envelope secret record.
        blob_header: CustodyBlobHeader,
        /// Narrowed [`RecipientEnvelopeAlgebra`].
        recipient_algebra: RecipientEnvelopeAlgebra,
        /// Custodied recipient [`EnvelopeSecretKeyProduct`].
        secret_key: EnvelopeSecretKeyProduct,
        /// Derived recipient [`EnvelopePublicKeyProduct`].
        public_key: EnvelopePublicKeyProduct,
    },
    /// Shared `Root`/`Reader` non-secret persisted entitlement-envelope record view.
    EntitlementEnvelopeRecord {
        /// Additive custody blob header for the entitlement-envelope record.
        blob_header: CustodyBlobHeader,
        /// Bound [`EntitlementId`].
        entitlement_id: EntitlementId,
        /// Bound [`IntervalIndex`].
        interval_index: IntervalIndex,
        /// Bound [`ParameterSetDigest`].
        parameter_set_digest: ParameterSetDigest,
        /// Bound [`CredentialForm`] suite.
        credential_form: CredentialForm,
        /// Persisted credential-delivery [`EnvelopeProduct`].
        envelope: EnvelopeProduct,
    },
}
