//! Closed `46`-family stage acceptance input union ([`StageAcceptanceInput`]) for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use artifact_verifier_port::acceptance::ArtifactVerifierAcceptancePayload;
use artifact_verifier_port::declaration::ArtifactVerifierPlanParams;
use at_rest_cipher_port::acceptance::AtRestCipherAcceptancePayload;
use at_rest_cipher_port::declaration::AtRestCipherPlanParams;
use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyScopeKind, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use cas_port::acceptance::CasAcceptancePayload;
use cas_port::declaration::CasStagePlanParams;
use chain_forms_port::acceptance::ChainFormsAcceptancePayload;
use chain_forms_port::declaration::ChainFormsPlanParams;
use chain_port::acceptance::ChainAcceptancePayload;
use chain_port::declaration::ChainStagePlanParams;
use cipher_port::acceptance::{AcceptCipherFormsPayload, CipherSuiteExpectations};
use cipher_port::declaration::CipherPlanParams;
use claim_stage_port::acceptance::{ClaimStageAcceptancePlanParams, ClaimStageInputForms};
use claim_verifier_port::acceptance::ClaimVerifierAcceptancePayload;
use claim_verifier_port::declaration::ClaimVerifierPlanParams;
use clock_port::acceptance::AcceptClockFormsPayload;
use clock_port::declaration::ClockStagePlanParams;
use consumption_stage_port::acceptance::ConsumptionStageInputForms;
use consumption_stage_port::declaration::ConsumptionStagePlanParams;
use credential_store_port::acceptance::CredentialStoreAcceptancePayload;
use credential_store_port::declaration::CredentialStoreStagePlanParams;
use custody_port::acceptance::CustodyAcceptancePayload;
use custody_port::declaration::CustodyStagePlanParams;
use delivery_stage_port::acceptance::{DeliveryStageInputForms, DeliveryStagePlanParams};
use discovery_port::acceptance::{AcceptDiscoveryPayload, SeederMapChainServiceForms};
use discovery_port::declaration::DiscoveryStagePlanParams;
use entropy_port::acceptance::EntropyAcceptancePayload;
use entropy_port::declaration::EntropyPlanParams;
use envelope_port::acceptance::EnvelopeAcceptancePayload;
use envelope_port::declaration::EnvelopeStagePlanParams;
use filesystem_port::acceptance::AcceptFilesystemStagePayload;
use filesystem_port::declaration::FilesystemStagePlanParams;
use firewall_port::acceptance::{FirewallAcceptanceMode, FirewallAcceptancePayload};
use firewall_port::declaration::FirewallStagePlanParams;
use first_finder_stage_port::acceptance::{
    FirstFinderStageCollaboratorSet, FirstFinderStageFinalityWiring,
    FirstFinderStageInputFormBundle,
};
use first_finder_stage_port::declaration::FirstFinderStagePlanParameters;
use hashing_port::acceptance::HashingAcceptancePayload;
use hashing_port::declaration::HashingStagePlanParams;
use idempotency_store_port::acceptance::IdempotencyStoreAcceptancePayload;
use idempotency_store_port::declaration::IdempotencyStorePlanParams;
use identity_port::acceptance::IdentityAcceptancePayload;
use identity_port::declaration::IdentityPlanParams;
use identity_stage_port::declaration::{IdentityStageInputFormBundle, IdentityStagePlanParameters};
use ingest_port::acceptance::IngestAcceptancePayload;
use ingest_port::declaration::IngestStagePlanParams;
use install_stage_port::acceptance::{InstallStageAcceptancePlanParams, InstallStageInputForms};
use ipc_port::acceptance::IpcAcceptancePayload;
use ipc_port::declaration::IpcPlanParameters;
use kdf_port::acceptance::{KdfAcceptancePayload, KdfSuitePosture};
use kdf_port::declaration::KdfPlanParams;
use kem_port::acceptance::{KemAcceptancePayload, KemSuiteExpectations};
use kem_port::declaration::KemStagePlanParams;
use lifecycle_port::acceptance::LifecycleAcceptancePayload;
use lifecycle_port::declaration::LifecycleStagePlanParams;
use operator_escalation_port::acceptance::{
    EscalationFinalityOrderContext, EscalationStageRepetitionPolicy,
    OperatorEscalationAcceptancePayload,
};
use operator_escalation_port::declaration::{
    OperatorEscalationFinalityMode, OperatorEscalationPlanParams,
};
use package_host_port::acceptance::PackageHostAcceptanceParams;
use package_host_port::declaration::{PackageHostInputFormBundle, PackageHostInputSlot};
use pairing_stage_port::acceptance::PairingStageAcceptancePayload;
use pairing_stage_port::declaration::{PairingInnerCollaborator, PairingStagePlanParams};
use payment_port::acceptance::{PaymentAcceptancePayload, PaymentStageFinalityWiring};
use payment_port::declaration::{CheckedPaymentAmount, PaymentPlanParams};
use platform_paths_port::acceptance::PlatformPathsAcceptancePayload;
use platform_paths_port::declaration::PlatformPathsPlanParameters;
use proof_port::acceptance::DeliveryProofAcceptancePayload;
use proof_port::declaration::DeliveryProofStagePlanParams;
use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};
use protocol_products::swarm_locators::PeerIpReachability;
use publish_stage_port::declaration::{PublishStageInputForms, PublishStagePlanParams};
use publisher_proof_port::acceptance::PublisherProofAcceptancePayload;
use publisher_proof_port::declaration::PublisherProofPlanParams;
use redirect_port::declaration::{RedirectInputSlotForms, RedirectStagePlanParams};
use resolution_stage_port::declaration::{ResolutionStageInputForm, ResolutionStagePlanParameters};
use seed_host_port::acceptance::SeedHostAcceptancePayload;
use seed_host_port::declaration::SeedHostPlanParams;
use sidecar_stage_port::acceptance::SidecarStageAcceptanceParams;
use sidecar_stage_port::declaration::SidecarStageInputForm;
use signature_port::acceptance::SignatureAcceptancePayload;
use signature_port::declaration::{SignatureCollaboratorSet, SignatureStagePlanParams};
use storage_port::acceptance::StorageInputForms;
use storage_port::declaration::StoragePlanParams;
use submission_port::acceptance::SubmissionInputFormDescriptors;
use submission_port::declaration::SubmissionPlanParameters;
use transport_port::acceptance::AcceptTransportCompositionPayload;
use transport_port::declaration::{TransportHolderScope, TransportStagePlanParams};
use wallet_port::acceptance::AcceptWalletFormsPayload;
use wallet_port::declaration::WalletStagePlanParams;

/// Closed `46`-family stage acceptance input union declared in strictly ascending [`crate::error::OrchestratorFamilyIdentifier::ALL`] order (`IC-05`).
///
/// Member declarations are omitted because [`super::fold_plan`] supplies every declaration authoritatively from [`crate::declaration_graph::DeclarationCollectionEnvelope`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StageAcceptanceInput {
    /// Stage acceptance inputs for `artifact-verifier-port`.
    ArtifactVerifier {
        /// Stage plan parameters for `admit_artifact_verifier_composition`.
        plan_params: Box<ArtifactVerifierPlanParams>,
        /// Acceptance payload for `admit_artifact_verifier_composition`.
        payload: Box<ArtifactVerifierAcceptancePayload>,
    },
    /// Stage acceptance inputs for `at-rest-cipher-port`.
    AtRestCipher {
        /// Stage plan parameters for `accept_at_rest_cipher_forms`.
        plan_params: Box<AtRestCipherPlanParams>,
        /// Acceptance payload for `accept_at_rest_cipher_forms`.
        payload: Box<AtRestCipherAcceptancePayload>,
    },
    /// Stage acceptance inputs for `cas-port`.
    Cas {
        /// Stage plan parameters for `accept_cas_forms`.
        plan_params: Box<CasStagePlanParams>,
        /// Acceptance payload for `accept_cas_forms`.
        payload: Box<CasAcceptancePayload>,
    },
    /// Stage acceptance inputs for `chain-port`.
    Chain {
        /// Stage plan parameters for `accept_chain`.
        plan_params: Box<ChainStagePlanParams>,
        /// Acceptance payload for `accept_chain`.
        payload: Box<ChainAcceptancePayload>,
    },
    /// Stage acceptance inputs for `chain-forms-port`.
    ChainForms {
        /// Stage plan parameters for `accept_chain_forms`.
        plan_params: Box<ChainFormsPlanParams>,
        /// Acceptance payload for `accept_chain_forms`.
        payload: Box<ChainFormsAcceptancePayload>,
    },
    /// Stage acceptance inputs for `cipher-port`.
    Cipher {
        /// Stage plan parameters for `accept_cipher_forms`.
        plan_params: Box<CipherPlanParams>,
        /// Optional compatibility-suite expectations for `accept_cipher_forms`.
        suite_expectations: Option<CipherSuiteExpectations>,
        /// Acceptance payload for `accept_cipher_forms`.
        payload: Box<AcceptCipherFormsPayload>,
    },
    /// Stage acceptance inputs for `claim-stage-port`.
    ClaimStage {
        /// Acceptance plan parameters for `admit_claim_stage_composition`.
        plan_params: Box<ClaimStageAcceptancePlanParams>,
        /// Input forms for `admit_claim_stage_composition`.
        input_forms: Box<ClaimStageInputForms>,
    },
    /// Stage acceptance inputs for `claim-verifier-port`.
    ClaimVerifier {
        /// Stage plan parameters for `admit_claim_verifier_composition`.
        plan_params: Box<ClaimVerifierPlanParams>,
        /// Bound signature schemes for `admit_claim_verifier_composition`.
        bound_signature_schemes: Box<BTreeSet<SignatureSchemeId>>,
        /// Acceptance payload for `admit_claim_verifier_composition`.
        payload: Box<ClaimVerifierAcceptancePayload>,
    },
    /// Stage acceptance inputs for `clock-port`.
    Clock {
        /// Stage plan parameters for `accept_clock_forms`.
        plan_params: Box<ClockStagePlanParams>,
        /// Acceptance payload for `accept_clock_forms`.
        payload: Box<AcceptClockFormsPayload>,
    },
    /// Stage acceptance inputs for `consumption-stage-port`.
    ConsumptionStage {
        /// Stage plan parameters for `admit_consumption_stage_composition`.
        plan_params: Box<ConsumptionStagePlanParams>,
        /// Input forms for `admit_consumption_stage_composition`.
        input_forms: Box<ConsumptionStageInputForms>,
    },
    /// Stage acceptance inputs for `credential-store-port`.
    CredentialStore {
        /// Stage plan parameters for `accept_credential_store`.
        plan_params: Box<CredentialStoreStagePlanParams>,
        /// Acceptance payload for `accept_credential_store`.
        payload: Box<CredentialStoreAcceptancePayload>,
    },
    /// Stage acceptance inputs for `custody-port`.
    Custody {
        /// Stage plan parameters for `accept_custody`.
        plan_params: Box<CustodyStagePlanParams>,
        /// Acceptance payload for `accept_custody`.
        payload: Box<CustodyAcceptancePayload>,
    },
    /// Stage acceptance inputs for `delivery-stage-port`.
    DeliveryStage {
        /// Stage plan parameters for `admit_delivery_stage_composition`.
        plan_params: Box<DeliveryStagePlanParams>,
        /// Input forms for `admit_delivery_stage_composition`.
        input_forms: Box<DeliveryStageInputForms>,
    },
    /// Stage acceptance inputs for `discovery-port`.
    Discovery {
        /// Stage plan parameters for `accept_discovery`.
        stage_plan_params: Box<DiscoveryStagePlanParams>,
        /// Optional pre-fold seeder-map chain-service form summary.
        seeder_map_chain_service: Option<Box<SeederMapChainServiceForms>>,
        /// Acceptance payload for `accept_discovery`.
        payload: Box<AcceptDiscoveryPayload>,
    },
    /// Stage acceptance inputs for `entropy-port`.
    Entropy {
        /// Stage plan parameters for `accept_entropy`.
        plan_params: Box<EntropyPlanParams>,
        /// Acceptance payload for `accept_entropy`.
        payload: Box<EntropyAcceptancePayload>,
    },
    /// Stage acceptance inputs for `envelope-port`.
    Envelope {
        /// Stage plan parameters for `accept_envelope`.
        plan_params: Box<EnvelopeStagePlanParams>,
        /// Acceptance payload for `accept_envelope`.
        payload: Box<EnvelopeAcceptancePayload>,
    },
    /// Stage acceptance inputs for `filesystem-port`.
    Filesystem {
        /// Stage plan parameters for `accept_filesystem_stage`.
        plan_params: Box<FilesystemStagePlanParams>,
        /// Acceptance payload for `accept_filesystem_stage`.
        payload: Box<AcceptFilesystemStagePayload>,
    },
    /// Stage acceptance inputs for `firewall-port`.
    Firewall {
        /// Stage plan parameters for `admit_firewall_composition`.
        plan_params: Box<FirewallStagePlanParams>,
        /// Receipt-check or plan-fold evaluation mode.
        check_mode: FirewallAcceptanceMode,
        /// Optional required peer IP reachability constraint.
        required_reachability: Option<PeerIpReachability>,
        /// Acceptance payload for `admit_firewall_composition`.
        payload: Box<FirewallAcceptancePayload>,
    },
    /// Stage acceptance inputs for `first-finder-stage-port`.
    FirstFinderStage {
        /// Stage plan parameters for `admit_first_finder_stage_composition`.
        plan_parameters: Box<FirstFinderStagePlanParameters>,
        /// Input form bundle for `admit_first_finder_stage_composition`.
        input_forms: Box<FirstFinderStageInputFormBundle>,
        /// Wired collaborator set for `admit_first_finder_stage_composition`.
        collaborators: Box<FirstFinderStageCollaboratorSet>,
        /// Finality wiring assertions for `admit_first_finder_stage_composition`.
        finality_wiring: FirstFinderStageFinalityWiring,
    },
    /// Stage acceptance inputs for `hashing-port`.
    Hashing {
        /// Stage plan parameters for `accept_hashing_forms`.
        stage_params: Box<HashingStagePlanParams>,
        /// Acceptance payload for `accept_hashing_forms`.
        payload: Box<HashingAcceptancePayload>,
    },
    /// Stage acceptance inputs for `idempotency-store-port`.
    IdempotencyStore {
        /// Stage plan parameters for `accept_idempotency_store_forms`.
        plan_params: Box<IdempotencyStorePlanParams>,
        /// Acceptance payload for `accept_idempotency_store_forms`.
        payload: Box<IdempotencyStoreAcceptancePayload>,
    },
    /// Stage acceptance inputs for `identity-port`.
    Identity {
        /// Stage plan parameters for `admit_identity_composition`.
        plan_params: Box<IdentityPlanParams>,
        /// Acceptance payload for `admit_identity_composition`.
        payload: Box<IdentityAcceptancePayload>,
    },
    /// Stage acceptance inputs for `identity-stage-port`.
    IdentityStage {
        /// Stage plan parameters for `admit_identity_stage_composition`.
        plan_params: Box<IdentityStagePlanParameters>,
        /// Input form bundle for `admit_identity_stage_composition`.
        input_forms: Box<IdentityStageInputFormBundle>,
    },
    /// Stage acceptance inputs for `ingest-port`.
    Ingest {
        /// Stage plan parameters for `admit_ingest_composition`.
        plan_params: Box<IngestStagePlanParams>,
        /// Acceptance payload for `admit_ingest_composition`.
        payload: Box<IngestAcceptancePayload>,
    },
    /// Stage acceptance inputs for `install-stage-port`.
    InstallStage {
        /// Acceptance plan parameters for `admit_install_stage_composition`.
        plan_params: Box<InstallStageAcceptancePlanParams>,
        /// Input forms for `admit_install_stage_composition`.
        input_forms: Box<InstallStageInputForms>,
    },
    /// Stage acceptance inputs for `ipc-port`.
    Ipc {
        /// Stage plan parameters for `accept_ipc_forms`.
        plan_parameters: Box<IpcPlanParameters>,
        /// Acceptance payload for `accept_ipc_forms`.
        payload: Box<IpcAcceptancePayload>,
    },
    /// Stage acceptance inputs for `kdf-port`.
    Kdf {
        /// Stage plan parameters for `accept_kdf`.
        plan_params: Box<KdfPlanParams>,
        /// Optional compatibility-suite posture for `accept_kdf`.
        suite_posture: Option<KdfSuitePosture>,
        /// Acceptance payload for `accept_kdf`.
        payload: Box<KdfAcceptancePayload>,
    },
    /// Stage acceptance inputs for `kem-port`.
    Kem {
        /// Stage plan parameters for `accept_kem_forms`.
        plan_params: Box<KemStagePlanParams>,
        /// Optional compatibility-suite expectations for `accept_kem_forms`.
        suite_expectations: Option<KemSuiteExpectations>,
        /// Acceptance payload for `accept_kem_forms`.
        payload: Box<KemAcceptancePayload>,
    },
    /// Stage acceptance inputs for `lifecycle-port`.
    Lifecycle {
        /// Stage plan parameters for `accept_lifecycle`.
        plan_params: Box<LifecycleStagePlanParams>,
        /// Acceptance payload for `accept_lifecycle`.
        payload: Box<LifecycleAcceptancePayload>,
    },
    /// Stage acceptance inputs for `operator-escalation-port`.
    OperatorEscalation {
        /// Stage plan parameters for `accept_operator_escalation`.
        plan_params: OperatorEscalationPlanParams,
        /// Expected finality mode for `accept_operator_escalation`.
        stage_expected_finality: OperatorEscalationFinalityMode,
        /// Finality-order context for `accept_operator_escalation`.
        finality_order_context: EscalationFinalityOrderContext,
        /// Crash-repetition policy for `accept_operator_escalation`.
        repetition_policy: EscalationStageRepetitionPolicy,
        /// Acceptance payload for `accept_operator_escalation`.
        payload: Box<OperatorEscalationAcceptancePayload>,
    },
    /// Stage acceptance inputs for `package-host-port`.
    PackageHost {
        /// Acceptance parameters for `accept_package_host`.
        params: Box<PackageHostAcceptanceParams>,
        /// Input form bundle for `accept_package_host`.
        input_forms: Box<PackageHostInputFormBundle>,
        /// Offered single-use forms for `accept_package_host`.
        offered_single_use_forms: Box<BTreeMap<PackageHostInputSlot, SingleUseFormDescriptor>>,
        /// Optional stage idempotency key for `accept_package_host`.
        stage_idempotency_key: Option<Box<StageIdempotencyKey>>,
    },
    /// Stage acceptance inputs for `pairing-stage-port`.
    PairingStage {
        /// Stage plan parameters for `admit_pairing_stage_composition`.
        plan_params: Box<PairingStagePlanParams>,
        /// Release compatibility-set form descriptor.
        release_compatibility_form: ReleaseCompatibilitySetFormDescriptor,
        /// Wired inner collaborators for `admit_pairing_stage_composition`.
        wired_collaborators: Box<BTreeSet<PairingInnerCollaborator>>,
        /// Device authentication signature scheme.
        device_signer_scheme: SignatureSchemeId,
        /// Explicit replay-keying mode.
        replay_keying_mode: ReplayKeyingModeIdentifier,
        /// Session KDF identifier.
        session_kdf: SuiteKdfIdentifier,
        /// Required deployment credential forms.
        required_credential_forms: Box<BTreeSet<CredentialForm>>,
        /// Acceptance payload for `admit_pairing_stage_composition`.
        payload: Box<PairingStageAcceptancePayload>,
    },
    /// Stage acceptance inputs for `payment-port`.
    Payment {
        /// Stage plan parameters for `admit_payment_composition`.
        plan_params: Box<PaymentPlanParams>,
        /// Inclusive minimum payment amount bound.
        min_payment_amount: CheckedPaymentAmount,
        /// Inclusive maximum payment amount bound.
        max_payment_amount: CheckedPaymentAmount,
        /// Saga finality wiring and downstream refusal posture.
        finality_wiring: PaymentStageFinalityWiring,
        /// Acceptance payload for `admit_payment_composition`.
        payload: Box<PaymentAcceptancePayload>,
    },
    /// Stage acceptance inputs for `platform-paths-port`.
    PlatformPaths {
        /// Stage plan parameters for `accept_platform_paths`.
        plan_parameters: Box<PlatformPathsPlanParameters>,
        /// Acceptance payload for `accept_platform_paths`.
        payload: Box<PlatformPathsAcceptancePayload>,
    },
    /// Stage acceptance inputs for `proof-port`.
    Proof {
        /// Stage plan parameters for `accept_delivery_proof_forms`.
        plan_params: Box<DeliveryProofStagePlanParams>,
        /// Acceptance payload for `accept_delivery_proof_forms`.
        payload: Box<DeliveryProofAcceptancePayload>,
    },
    /// Stage acceptance inputs for `publish-stage-port`.
    PublishStage {
        /// Stage plan parameters for `admit_publish_stage_composition`.
        plan_params: Box<PublishStagePlanParams>,
        /// Input forms for `admit_publish_stage_composition`.
        input_forms: Box<PublishStageInputForms>,
    },
    /// Stage acceptance inputs for `publisher-proof-port`.
    PublisherProof {
        /// Stage plan parameters for `admit_publisher_proof_composition`.
        plan_params: Box<PublisherProofPlanParams>,
        /// Acceptance payload for `admit_publisher_proof_composition`.
        payload: Box<PublisherProofAcceptancePayload>,
    },
    /// Stage acceptance inputs for `redirect-port`.
    Redirect {
        /// Stage plan parameters for `accept_redirect`.
        plan_params: Box<RedirectStagePlanParams>,
        /// Optional execution idempotency scope for `accept_redirect`.
        execution_scope: Option<ExecutionIdempotencyScopeKind>,
        /// Input slot forms for `accept_redirect`.
        input_forms: Box<RedirectInputSlotForms>,
    },
    /// Stage acceptance inputs for `resolution-stage-port`.
    ResolutionStage {
        /// Stage plan parameters for `admit_resolution_stage_composition`.
        plan_parameters: Box<ResolutionStagePlanParameters>,
        /// Input form for `admit_resolution_stage_composition`.
        input_form: Box<ResolutionStageInputForm>,
    },
    /// Stage acceptance inputs for `seed-host-port`.
    SeedHost {
        /// Stage plan parameters for `accept_seed_host`.
        plan_params: Box<SeedHostPlanParams>,
        /// Acceptance payload for `accept_seed_host`.
        payload: Box<SeedHostAcceptancePayload>,
    },
    /// Stage acceptance inputs for `sidecar-stage-port`.
    SidecarStage {
        /// Acceptance parameters for `accept_sidecar_stage_forms`.
        params: Box<SidecarStageAcceptanceParams>,
        /// Input form for `accept_sidecar_stage_forms`.
        input_form: Box<SidecarStageInputForm>,
    },
    /// Stage acceptance inputs for `signature-port`.
    Signature {
        /// Stage plan parameters for `accept_signature_forms`.
        plan_params: Box<SignatureStagePlanParams>,
        /// Wired collaborator set for `accept_signature_forms`.
        collaborator_set: SignatureCollaboratorSet,
        /// Acceptance payload for `accept_signature_forms`.
        payload: Box<SignatureAcceptancePayload>,
    },
    /// Stage acceptance inputs for `storage-port`.
    Storage {
        /// Stage plan parameters for `accept_storage_forms`.
        params: Box<StoragePlanParams>,
        /// Input forms for `accept_storage_forms`.
        input_forms: Box<StorageInputForms>,
    },
    /// Stage acceptance inputs for `submission-port`.
    Submission {
        /// Stage plan parameters for `admit_submission_composition`.
        plan_params: Box<SubmissionPlanParameters>,
        /// Input form descriptors for `admit_submission_composition`.
        input_forms: Box<SubmissionInputFormDescriptors>,
    },
    /// Stage acceptance inputs for `transport-port`.
    Transport {
        /// Optional holder scope for `accept_transport_composition`.
        holder_scope: Option<Box<TransportHolderScope>>,
        /// Stage plan parameters for `accept_transport_composition`.
        stage_plan_params: Box<TransportStagePlanParams>,
        /// Execution idempotency scope for `accept_transport_composition`.
        execution_scope: IdempotencyScopeKind,
        /// Acceptance payload for `accept_transport_composition`.
        payload: Box<AcceptTransportCompositionPayload>,
    },
    /// Stage acceptance inputs for `wallet-port`.
    Wallet {
        /// Stage plan parameters for `accept_wallet_forms`.
        plan_params: Box<WalletStagePlanParams>,
        /// Execution idempotency scope for `accept_wallet_forms`.
        execution_scope: IdempotencyScopeKind,
        /// Acceptance payload for `accept_wallet_forms`.
        payload: Box<AcceptWalletFormsPayload>,
    },
}
