//! Secret-free [`std::fmt::Display`] and [`std::error::Error`] implementations for [`InstallStageDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::InstallStageDeclarationError;

impl Display for InstallStageDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier name '{unrecognized_name}' for domain '{}'",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized wire code {wire_code} for domain '{}'",
                domain.name()
            ),
            Self::IncompatibleServiceFacility {
                operating_system,
                service_facility,
            } => write!(
                f,
                "service facility '{}' does not match operating system '{}'",
                service_facility.name(),
                operating_system.name()
            ),
            Self::IncompatibleArtifactVerifier {
                operating_system,
                artifact_verifier,
            } => write!(
                f,
                "artifact verifier '{}' does not admit operating system '{}'",
                artifact_verifier.name(),
                operating_system.name()
            ),
            Self::MissingStoreRoot { missing_root } => write!(
                f,
                "store-root layout omits required root '{}'",
                missing_root.name()
            ),
            Self::CacheOnlyForbidsConsentItem { item } => {
                write!(f, "cache_only mode forbids consent item '{}'", item.name())
            }
            Self::CacheOnlyRequiresNotApplicableDisclosure => write!(
                f,
                "cache_only mode requires not_applicable_cache_only closure disclosure"
            ),
            Self::FullNetworkedRequiresClosureDisclosure => write!(
                f,
                "full_networked mode requires disclosed_disk_and_bandwidth_doubling closure disclosure"
            ),
            Self::FullNetworkedMissingRequiredConsentItem { item } => write!(
                f,
                "full_networked mode omits required consent item '{}'",
                item.name()
            ),
            Self::CacheOnlyForbidsIdentityOnboarding {
                identity_onboarding,
            } => write!(
                f,
                "cache_only mode forbids identity onboarding '{}'",
                identity_onboarding.name()
            ),
            Self::FullNetworkedRequiresIdentityOnboarding => write!(
                f,
                "full_networked mode requires identity creation or import"
            ),
            Self::OperationRequiresCompensableFinality {
                operation,
                finality_mode,
            } => write!(
                f,
                "operation '{}' requires compensable finality, got '{}'",
                operation.name(),
                finality_mode.name()
            ),
            Self::ActiveProbeTimeoutOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "active probe timeout {actual_millis} ms lies outside [{min_millis}, {max_millis}] ms"
            ),
            Self::CheckpointLeaseTtlOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "checkpoint lease TTL {actual_millis} ms lies outside [{min_millis}, {max_millis}] ms"
            ),
            Self::MissingRequiredComposedFamily { missing_family } => write!(
                f,
                "composition plan omits required family '{}'",
                missing_family.name()
            ),
            Self::MissingRequiredEndpointRole { missing_endpoint } => write!(
                f,
                "composition plan omits required endpoint '{}'",
                missing_endpoint.name()
            ),
            Self::IncompatibleReleaseCompatibilitySet {
                release_set_form,
                statement_form,
            } => write!(
                f,
                "release compatibility set '{}' refuses statement form '{}'",
                release_set_form.name(),
                statement_form.name()
            ),
            Self::SubsetCollaboratorMismatch {
                statement_form,
                required_collaborators,
            } => write!(
                f,
                "subset collaborator set (count {}) disagrees with statement form '{}'",
                required_collaborators.len(),
                statement_form.name()
            ),
            Self::CredentialFormStatementMismatch => write!(
                f,
                "credential form disagrees with declared compatibility statement form"
            ),
            Self::CredentialFormDerivativeMismatch => write!(
                f,
                "parameter set, issuance secret, or sidecar entry form disagrees with credential form"
            ),
            Self::EnvelopeAlgebraCompositionMismatch => write!(
                f,
                "envelope algebra or envelope form descriptors disagree with credential form"
            ),
            Self::DeliveryVerifierCompositionMismatch => write!(
                f,
                "delivery verifier, statement, or proof form descriptors disagree"
            ),
            Self::CounterLayoutCompositionMismatch => write!(
                f,
                "piece geometry counter layout disagrees with piece-group key counter layout"
            ),
            Self::CommitmentSchemeCompositionMismatch => write!(
                f,
                "swarm locator, candidate peer, or Merkle root commitment scheme disagrees with composition commitment scheme"
            ),
            Self::PrincipalFormCompositionMismatch => write!(
                f,
                "signed intent, claim voucher, principal, or entitlement form violates chain-form or lattice parity"
            ),
            Self::HashCardCompositionMismatch => write!(
                f,
                "deployment hash card refuses declared content terms or plaintext disclosure mode"
            ),
            Self::ZeroConfigSchemaVersion => {
                write!(f, "configuration schema version must be at least 1")
            }
            Self::InvalidUpdateVersionTransition {
                transition,
                from_version,
                to_version,
            } => write!(
                f,
                "update transition '{}' is invalid from schema version {from_version} to {to_version}",
                transition.name()
            ),
            Self::EmptyRepairComponentSet => write!(
                f,
                "repair form descriptor requires at least one target component"
            ),
            Self::InvalidOnboardingSecretForm {
                single_use_form,
                commit_mode,
            } => write!(
                f,
                "onboarding secret form '{single_use_form}' with commit mode '{}' must be custody_protected secret under durable_store_custody",
                commit_mode.name()
            ),
            Self::NonIrreversibleStageDeclarationRefused => write!(
                f,
                "install-stage-port member declaration must perform an irreversible effect"
            ),
            Self::PostEffectRefusalWithoutRefusalCapability => write!(
                f,
                "refusal_can_follow_own_effect requires can_refuse_after_admission to be true"
            ),
            Self::PostEffectRefusalRequiresCompensableDeclaration { finality_mode } => write!(
                f,
                "post-effect refusal requires compensable finality, got '{}'",
                finality_mode.name()
            ),
            Self::CompensableMissingCompensationOrFinalizer {
                declares_compensation,
                declares_finalizer,
            } => write!(
                f,
                "compensable finality requires both compensation ({declares_compensation}) and finalizer ({declares_finalizer})"
            ),
            Self::EmptyAcceptedInputSlots => write!(
                f,
                "member declaration requires at least one accepted input slot"
            ),
            Self::EmptyEmittedOutputSlots => write!(
                f,
                "member declaration requires at least one emitted output slot"
            ),
            Self::EmptyInnerFamilySet => write!(
                f,
                "member declaration requires at least one inner family dependency"
            ),
            Self::EmptySlotRelationSet => write!(
                f,
                "member declaration requires at least one cross-slot relation"
            ),
            Self::EmptyOperationSet => write!(
                f,
                "member declaration requires at least one admitted operation"
            ),
            Self::EmptyCheckpointSet => write!(
                f,
                "member declaration requires at least one admitted recovery checkpoint"
            ),
            Self::MissingRequiredInnerFamily { missing_family } => write!(
                f,
                "member declaration omits mandatory custody inner family '{}'",
                missing_family.name()
            ),
            Self::UndeclaredOutputInheritanceSlot {
                output_slot,
                input_slot,
            } => write!(
                f,
                "output inheritance references undeclared slot pair ('{}' <- '{}')",
                output_slot.name(),
                input_slot.name()
            ),
        }
    }
}

impl Error for InstallStageDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
