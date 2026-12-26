//! Total closed `46`-family member-selection union and boundary spelling admission parameters for [`super`].

use artifact_verifier_port::declaration::ArtifactVerifierIdentifier;
use at_rest_cipher_port::declaration::AtRestCipherIdentifier;
use cas_port::declaration::CasIdentifier;
use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_port::ledger_views::ChainIdentifier;
use cipher_port::declaration::CipherIdentifier;
use claim_stage_port::declaration::ClaimStageIdentifier;
use claim_verifier_port::declaration::ClaimVerifierIdentifier;
use clock_port::declaration::ClockIdentifier;
use consumption_stage_port::declaration::ConsumptionStageIdentifier;
use credential_store_port::declaration::CredentialStoreIdentifier;
use custody_port::declaration::CustodyIdentifier;
use delivery_stage_port::declaration::DeliveryStageIdentifier;
use discovery_port::declaration::DiscoveryIdentifier;
use entropy_port::declaration::EntropyIdentifier;
use envelope_port::declaration::EnvelopeIdentifier;
use filesystem_port::declaration::FilesystemIdentifier;
use firewall_port::declaration::FirewallIdentifier;
use first_finder_stage_port::declaration::FirstFinderStageIdentifier;
use hashing_port::declaration::HashingIdentifier;
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use identity_port::declaration::IdentityIdentifier;
use identity_stage_port::declaration::IdentityStageIdentifier;
use ingest_port::declaration::IngestIdentifier;
use install_stage_port::declaration::InstallStageIdentifier;
use ipc_port::declaration::IpcIdentifier;
use kdf_port::declaration::KdfIdentifier;
use kem_port::declaration::KemIdentifier;
use lifecycle_port::declaration::LifecycleIdentifier;
use operator_escalation_port::declaration::OperatorEscalationIdentifier;
use package_host_port::declaration::PackageHostIdentifier;
use pairing_stage_port::declaration::PairingStageIdentifier;
use payment_port::declaration::PaymentIdentifier;
use platform_paths_port::declaration::PlatformPathsIdentifier;
use proof_port::declaration::DeliveryProofIdentifier;
use publish_stage_port::declaration::PublishStageIdentifier;
use publisher_proof_port::declaration::PublisherProofIdentifier;
use redirect_port::declaration::RedirectIdentifier;
use resolution_stage_port::declaration::ResolutionStageIdentifier;
use seed_host_port::declaration::SeedHostIdentifier;
use sidecar_stage_port::declaration::SidecarStageIdentifier;
use signature_port::declaration::SignatureIdentifier;
use storage_port::declaration::StorageIdentifier;
use submission_port::declaration::SubmissionIdentifier;
use transport_port::declaration::TransportIdentifier;
use wallet_port::declaration::WalletIdentifier;

use crate::error::{ConfigurationRefusal, OrchestratorFamilyIdentifier, StageId};

/// Total closed `46`-family member-selection union declared in strictly ascending [`OrchestratorFamilyIdentifier::ALL`] order (`IC-05`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v2, BRANCH-MEMBER-SELECTION-FAMILY-AND-NAME, BRANCH-MEMBER-SPELLING-ADMITTED, BRANCH-MEMBER-SPELLING-UNKNOWN
/// // Contract: AdmittedMemberSelection admits canonical upstream member spellings per family, projects family() and member_name(), and refuses unrecognized spellings via ConfigurationRefusal carrying spelling_byte_length.
/// // Arrange: a StageId ("stage_chain"), OrchestratorFamilyIdentifier::Chain, canonical member "base", and unknown member "missing".
/// // Act: call try_from_family_and_name for both spellings and inspect family() and member_name() on the admitted selection.
/// // Assert: "base" returns Ok(Chain(Base)) with family() == Chain and member_name() == "base"; "missing" equals Err(ConfigurationRefusal) for UnknownMember with spelling_byte_length == 7.
/// use chain_port::ledger_views::ChainIdentifier;
/// use plan_orchestrator::error::{
///     ConfigurationRefusal, OrchestratorFamilyIdentifier, StageId, StageIdConstructorParams,
///     ValidatedIntakeConfigurationRefusalDetail, ValidatedIntakeConfigurationRefusalParams,
/// };
/// use plan_orchestrator::plan_intake::{AdmittedMemberSelection, MemberSpellingAdmissionParams};
///
/// // Arrange
/// let stage_id = StageId::try_new(StageIdConstructorParams {
///     raw: "stage_chain".to_owned(),
/// })?;
/// let expected_refusal = ConfigurationRefusal::from_intake(
///     ValidatedIntakeConfigurationRefusalParams {
///         detail: ValidatedIntakeConfigurationRefusalDetail::UnknownMember {
///             stage_id: stage_id.clone(),
///             family: OrchestratorFamilyIdentifier::Chain,
///             spelling_byte_length: 7,
///         },
///     },
/// );
///
/// // Act
/// let admitted = AdmittedMemberSelection::try_from_family_and_name(
///     MemberSpellingAdmissionParams {
///         stage_id: stage_id.clone(),
///         family: OrchestratorFamilyIdentifier::Chain,
///         member_spelling: "base",
///     },
/// )?;
/// let refused = AdmittedMemberSelection::try_from_family_and_name(
///     MemberSpellingAdmissionParams {
///         stage_id,
///         family: OrchestratorFamilyIdentifier::Chain,
///         member_spelling: "missing",
///     },
/// );
///
/// // Assert
/// assert_eq!(admitted, AdmittedMemberSelection::Chain(ChainIdentifier::Base));
/// assert_eq!(admitted.family(), OrchestratorFamilyIdentifier::Chain);
/// assert_eq!(admitted.member_name(), "base");
/// assert_eq!(refused, Err(expected_refusal));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AdmittedMemberSelection {
    /// Selected member of `artifact-verifier-port`.
    ArtifactVerifier(ArtifactVerifierIdentifier),
    /// Selected member of `at-rest-cipher-port`.
    AtRestCipher(AtRestCipherIdentifier),
    /// Selected member of `cas-port`.
    Cas(CasIdentifier),
    /// Selected member of `chain-port`.
    Chain(ChainIdentifier),
    /// Selected member of `chain-forms-port`.
    ChainForms(ChainFormsIdentifier),
    /// Selected member of `cipher-port`.
    Cipher(CipherIdentifier),
    /// Selected member of `claim-stage-port`.
    ClaimStage(ClaimStageIdentifier),
    /// Selected member of `claim-verifier-port`.
    ClaimVerifier(ClaimVerifierIdentifier),
    /// Selected member of `clock-port`.
    Clock(ClockIdentifier),
    /// Selected member of `consumption-stage-port`.
    ConsumptionStage(ConsumptionStageIdentifier),
    /// Selected member of `credential-store-port`.
    CredentialStore(CredentialStoreIdentifier),
    /// Selected member of `custody-port`.
    Custody(CustodyIdentifier),
    /// Selected member of `delivery-stage-port`.
    DeliveryStage(DeliveryStageIdentifier),
    /// Selected member of `discovery-port`.
    Discovery(DiscoveryIdentifier),
    /// Selected member of `entropy-port`.
    Entropy(EntropyIdentifier),
    /// Selected member of `envelope-port`.
    Envelope(EnvelopeIdentifier),
    /// Selected member of `filesystem-port`.
    Filesystem(FilesystemIdentifier),
    /// Selected member of `firewall-port`.
    Firewall(FirewallIdentifier),
    /// Selected member of `first-finder-stage-port`.
    FirstFinderStage(FirstFinderStageIdentifier),
    /// Selected member of `hashing-port`.
    Hashing(HashingIdentifier),
    /// Selected member of `idempotency-store-port`.
    IdempotencyStore(IdempotencyStoreIdentifier),
    /// Selected member of `identity-port`.
    Identity(IdentityIdentifier),
    /// Selected member of `identity-stage-port`.
    IdentityStage(IdentityStageIdentifier),
    /// Selected member of `ingest-port`.
    Ingest(IngestIdentifier),
    /// Selected member of `install-stage-port`.
    InstallStage(InstallStageIdentifier),
    /// Selected member of `ipc-port`.
    Ipc(IpcIdentifier),
    /// Selected member of `kdf-port`.
    Kdf(KdfIdentifier),
    /// Selected member of `kem-port`.
    Kem(KemIdentifier),
    /// Selected member of `lifecycle-port`.
    Lifecycle(LifecycleIdentifier),
    /// Selected member of `operator-escalation-port`.
    OperatorEscalation(OperatorEscalationIdentifier),
    /// Selected member of `package-host-port`.
    PackageHost(PackageHostIdentifier),
    /// Selected member of `pairing-stage-port`.
    PairingStage(PairingStageIdentifier),
    /// Selected member of `payment-port`.
    Payment(PaymentIdentifier),
    /// Selected member of `platform-paths-port`.
    PlatformPaths(PlatformPathsIdentifier),
    /// Selected member of `proof-port`.
    Proof(DeliveryProofIdentifier),
    /// Selected member of `publish-stage-port`.
    PublishStage(PublishStageIdentifier),
    /// Selected member of `publisher-proof-port`.
    PublisherProof(PublisherProofIdentifier),
    /// Selected member of `redirect-port`.
    Redirect(RedirectIdentifier),
    /// Selected member of `resolution-stage-port`.
    ResolutionStage(ResolutionStageIdentifier),
    /// Selected member of `seed-host-port`.
    SeedHost(SeedHostIdentifier),
    /// Selected member of `sidecar-stage-port`.
    SidecarStage(SidecarStageIdentifier),
    /// Selected member of `signature-port`.
    Signature(SignatureIdentifier),
    /// Selected member of `storage-port`.
    Storage(StorageIdentifier),
    /// Selected member of `submission-port`.
    Submission(SubmissionIdentifier),
    /// Selected member of `transport-port`.
    Transport(TransportIdentifier),
    /// Selected member of `wallet-port`.
    Wallet(WalletIdentifier),
}

/// Boundary admission parameters for [`AdmittedMemberSelection::try_from_family_and_name`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MemberSpellingAdmissionParams<'a> {
    /// Attributed workflow stage identifier for refusal reporting.
    pub stage_id: StageId,
    /// Admitted upstream family identifier whose member domain is queried.
    pub family: OrchestratorFamilyIdentifier,
    /// Untrusted candidate member spelling read from the plan document.
    pub member_spelling: &'a str,
}

/// Two-arm boundary admission return type for [`AdmittedMemberSelection::try_from_family_and_name`].
pub type MemberSpellingAdmissionReturn = Result<AdmittedMemberSelection, ConfigurationRefusal>;
