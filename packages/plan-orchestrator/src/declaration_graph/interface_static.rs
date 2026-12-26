//! Closed `45`-family static member declaration union and validated deduplicated static-declaration collection types for [`super`].

use artifact_verifier_port::declaration::ArtifactVerifierDeclaration;
use at_rest_cipher_port::declaration::AtRestCipherDeclaration;
use cas_port::declaration::CasMemberDeclaration;
use chain_forms_port::declaration::ChainFormsDeclaration;
use cipher_port::declaration::CipherMemberDeclaration;
use claim_stage_port::declaration::ClaimStageMemberDeclaration;
use claim_verifier_port::declaration::ClaimVerifierMemberDeclaration;
use clock_port::declaration::ClockDeclaration;
use consumption_stage_port::declaration::ConsumptionStageMemberDeclaration;
use credential_store_port::declaration::CredentialStoreDeclaration;
use custody_port::declaration::CustodyMemberDeclaration;
use delivery_stage_port::declaration::DeliveryStageMemberDeclaration;
use discovery_port::declaration::DiscoveryDeclaration;
use entropy_port::declaration::EntropyDeclaration;
use envelope_port::declaration::EnvelopeMemberDeclaration;
use filesystem_port::declaration::FilesystemDeclaration;
use firewall_port::declaration::FirewallMemberDeclaration;
use first_finder_stage_port::declaration::FirstFinderStageMemberDeclaration;
use hashing_port::declaration::HashingMemberDeclaration;
use idempotency_store_port::declaration::IdempotencyStoreDeclaration;
use identity_port::declaration::IdentityMemberDeclaration;
use identity_stage_port::declaration::IdentityStageMemberDeclaration;
use ingest_port::declaration::IngestMemberDeclaration;
use install_stage_port::declaration::InstallStageMemberDeclaration;
use ipc_port::declaration::IpcMemberDeclaration;
use kdf_port::declaration::KdfMemberDeclaration;
use kem_port::declaration::KemMemberDeclaration;
use lifecycle_port::declaration::LifecycleMemberDeclaration;
use operator_escalation_port::declaration::OperatorEscalationMemberDeclaration;
use package_host_port::declaration::PackageHostMemberDeclaration;
use pairing_stage_port::declaration::PairingStageDeclaration;
use payment_port::declaration::PaymentMemberDeclaration;
use platform_paths_port::declaration::PlatformPathsMemberDeclaration;
use proof_port::declaration::DeliveryProofMemberDeclaration;
use publish_stage_port::declaration::PublishStageMemberDeclaration;
use publisher_proof_port::declaration::PublisherProofMemberDeclaration;
use redirect_port::declaration::RedirectMemberDeclaration;
use resolution_stage_port::declaration::ResolutionStageMemberDeclaration;
use seed_host_port::declaration::SeedHostDeclaration;
use sidecar_stage_port::declaration::SidecarStageMemberDeclaration;
use signature_port::declaration::SignatureMemberDeclaration;
use storage_port::declaration::StorageDeclaration;
use submission_port::declaration::SubmissionMemberDeclaration;
use transport_port::declaration::TransportDeclaration;
use wallet_port::declaration::WalletMemberDeclaration;

use super::interface::{DeclarationGraphPrimitiveError, StaticMemberDeclarationMap};

/// Closed `45`-family static member declaration union structurally excluding [`crate::error::OrchestratorFamilyIdentifier::Chain`] (`IC-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StaticMemberDeclaration {
    /// Static member declaration for `artifact-verifier-port`.
    ArtifactVerifier(Box<ArtifactVerifierDeclaration>),
    /// Static member declaration for `at-rest-cipher-port`.
    AtRestCipher(Box<AtRestCipherDeclaration>),
    /// Static member declaration for `cas-port`.
    Cas(Box<CasMemberDeclaration>),
    /// Static member declaration for `chain-forms-port`.
    ChainForms(Box<ChainFormsDeclaration>),
    /// Static member declaration for `cipher-port`.
    Cipher(Box<CipherMemberDeclaration>),
    /// Static member declaration for `claim-stage-port`.
    ClaimStage(Box<ClaimStageMemberDeclaration>),
    /// Static member declaration for `claim-verifier-port`.
    ClaimVerifier(Box<ClaimVerifierMemberDeclaration>),
    /// Static member declaration for `clock-port`.
    Clock(Box<ClockDeclaration>),
    /// Static member declaration for `consumption-stage-port`.
    ConsumptionStage(Box<ConsumptionStageMemberDeclaration>),
    /// Static member declaration for `credential-store-port`.
    CredentialStore(Box<CredentialStoreDeclaration>),
    /// Static member declaration for `custody-port`.
    Custody(Box<CustodyMemberDeclaration>),
    /// Static member declaration for `delivery-stage-port`.
    DeliveryStage(Box<DeliveryStageMemberDeclaration>),
    /// Static member declaration for `discovery-port`.
    Discovery(Box<DiscoveryDeclaration>),
    /// Static member declaration for `entropy-port`.
    Entropy(Box<EntropyDeclaration>),
    /// Static member declaration for `envelope-port`.
    Envelope(Box<EnvelopeMemberDeclaration>),
    /// Static member declaration for `filesystem-port`.
    Filesystem(Box<FilesystemDeclaration>),
    /// Static member declaration for `firewall-port`.
    Firewall(Box<FirewallMemberDeclaration>),
    /// Static member declaration for `first-finder-stage-port`.
    FirstFinderStage(Box<FirstFinderStageMemberDeclaration>),
    /// Static member declaration for `hashing-port`.
    Hashing(Box<HashingMemberDeclaration>),
    /// Static member declaration for `idempotency-store-port`.
    IdempotencyStore(Box<IdempotencyStoreDeclaration>),
    /// Static member declaration for `identity-port`.
    Identity(Box<IdentityMemberDeclaration>),
    /// Static member declaration for `identity-stage-port`.
    IdentityStage(Box<IdentityStageMemberDeclaration>),
    /// Static member declaration for `ingest-port`.
    Ingest(Box<IngestMemberDeclaration>),
    /// Static member declaration for `install-stage-port`.
    InstallStage(Box<InstallStageMemberDeclaration>),
    /// Static member declaration for `ipc-port`.
    Ipc(Box<IpcMemberDeclaration>),
    /// Static member declaration for `kdf-port`.
    Kdf(Box<KdfMemberDeclaration>),
    /// Static member declaration for `kem-port`.
    Kem(Box<KemMemberDeclaration>),
    /// Static member declaration for `lifecycle-port`.
    Lifecycle(Box<LifecycleMemberDeclaration>),
    /// Static member declaration for `operator-escalation-port`.
    OperatorEscalation(Box<OperatorEscalationMemberDeclaration>),
    /// Static member declaration for `package-host-port`.
    PackageHost(Box<PackageHostMemberDeclaration>),
    /// Static member declaration for `pairing-stage-port`.
    PairingStage(Box<PairingStageDeclaration>),
    /// Static member declaration for `payment-port`.
    Payment(Box<PaymentMemberDeclaration>),
    /// Static member declaration for `platform-paths-port`.
    PlatformPaths(Box<PlatformPathsMemberDeclaration>),
    /// Static member declaration for `proof-port`.
    Proof(Box<DeliveryProofMemberDeclaration>),
    /// Static member declaration for `publish-stage-port`.
    PublishStage(Box<PublishStageMemberDeclaration>),
    /// Static member declaration for `publisher-proof-port`.
    PublisherProof(Box<PublisherProofMemberDeclaration>),
    /// Static member declaration for `redirect-port`.
    Redirect(Box<RedirectMemberDeclaration>),
    /// Static member declaration for `resolution-stage-port`.
    ResolutionStage(Box<ResolutionStageMemberDeclaration>),
    /// Static member declaration for `seed-host-port`.
    SeedHost(Box<SeedHostDeclaration>),
    /// Static member declaration for `sidecar-stage-port`.
    SidecarStage(Box<SidecarStageMemberDeclaration>),
    /// Static member declaration for `signature-port`.
    Signature(Box<SignatureMemberDeclaration>),
    /// Static member declaration for `storage-port`.
    Storage(Box<StorageDeclaration>),
    /// Static member declaration for `submission-port`.
    Submission(Box<SubmissionMemberDeclaration>),
    /// Static member declaration for `transport-port`.
    Transport(Box<TransportDeclaration>),
    /// Static member declaration for `wallet-port`.
    Wallet(Box<WalletMemberDeclaration>),
}

/// Boundary constructor parameters for [`StaticMemberDeclarationSet::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticMemberDeclarationSetConstructorParams {
    /// Candidate static member declarations validated and deduplicated by `StaticMemberDeclaration::selection`.
    pub declarations: Vec<StaticMemberDeclaration>,
}

/// Parameter struct for infallible [`StaticMemberDeclarationSet::empty`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyStaticMemberDeclarationSetParams {}

/// Validated, deduplicated static member declaration collection indexed strictly by each entry's own selection.
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v2, BRANCH-STATIC-SET-VALID-AND-ACCESSORS
/// // Contract: StaticMemberDeclarationSet::empty constructs an empty validated static declaration map infallibly and exposes declarations() and get().
/// // Arrange: EmptyStaticMemberDeclarationSetParams and a Clock member selection.
/// // Act: construct an empty StaticMemberDeclarationSet and query declarations() and get().
/// // Assert: declarations() is empty and get() returns None.
/// use clock_port::declaration::ClockIdentifier;
/// use plan_orchestrator::declaration_graph::{
///     EmptyStaticMemberDeclarationSetParams, StaticMemberDeclarationSet,
/// };
/// use plan_orchestrator::plan_intake::AdmittedMemberSelection;
///
/// // Arrange
/// let clock = AdmittedMemberSelection::Clock(ClockIdentifier::OsClock);
///
/// // Act
/// let set = StaticMemberDeclarationSet::empty(EmptyStaticMemberDeclarationSetParams {});
///
/// // Assert
/// assert!(set.declarations().is_empty());
/// assert_eq!(set.get(clock), None);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticMemberDeclarationSet {
    pub(super) declarations: StaticMemberDeclarationMap,
}

/// Two-arm constructor return type for [`StaticMemberDeclarationSet::try_new`].
pub type StaticMemberDeclarationSetReturn =
    Result<StaticMemberDeclarationSet, DeclarationGraphPrimitiveError>;
