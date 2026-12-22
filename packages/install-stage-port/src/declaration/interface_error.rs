//! Uniquely owned secret-free thread-safe error surface for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseFormDescriptor};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};

use super::interface_identifiers_core::{
    ArtifactSignatureScheme, InstallConsentItem, InstallOperationKind,
    InstallStageDeclarationDomain, InstallStoreRootKind, ServiceFacilityKind,
    TargetOperatingSystem,
};
use super::interface_identifiers_stage::{
    ConfigurableEndpointRole, IdentityOnboardingMode, InstallComposedFamilyRole,
    InstallStageFinalityMode, InstallStageInnerFamilyKind, InstallStageInputSlot,
    InstallStageOutputSlot, SubsetCollaboratorFamilyRole, UpdateSchemaTransitionKind,
};

/// Uniquely owned secret-free thread-safe error surfaced by identifier boundary admissions, form descriptors, plan parameters, and static member declaration constructors in [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallStageDeclarationError {
    /// Boundary text matched no declared canonical spelling in `domain`.
    UnknownIdentifierName {
        /// Identifier domain that refused the spelling.
        domain: InstallStageDeclarationDomain,
        /// Unrecognized boundary spelling text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code was `0_u8` or outside `domain`'s declared range.
    UnknownWireCode {
        /// Identifier domain that refused the wire code.
        domain: InstallStageDeclarationDomain,
        /// Unrecognized boundary wire code.
        wire_code: u8,
    },
    /// Declared service facility targets a different operating system than `operating_system` (`SI-03`, `SI-06`, `IC-03`).
    IncompatibleServiceFacility {
        /// Target operating system declared for the platform.
        operating_system: TargetOperatingSystem,
        /// Disallowed service facility targeting another operating system.
        service_facility: ServiceFacilityKind,
    },
    /// Declared artifact signature scheme does not admit `operating_system` (`SI-04`, `IC-02`).
    IncompatibleArtifactVerifier {
        /// Target operating system declared for the platform.
        operating_system: TargetOperatingSystem,
        /// Disallowed native artifact signature scheme.
        artifact_verifier: ArtifactSignatureScheme,
    },
    /// Six-store-root permission layout omitted a required store root (`SI-05`).
    MissingStoreRoot {
        /// First missing store root in canonical [`InstallStoreRootKind::ALL`] order.
        missing_root: InstallStoreRootKind,
    },
    /// `CacheOnly` onboarding included a network, identity, custody, recovery, or funding consent item (`SI-19`, `SI-20`).
    CacheOnlyForbidsConsentItem {
        /// Disallowed consent item present in `CacheOnly` mode.
        item: InstallConsentItem,
    },
    /// `CacheOnly` onboarding carried a non-cache-only closure disclosure (`SI-20`).
    CacheOnlyRequiresNotApplicableDisclosure,
    /// `FullNetworked` onboarding omitted the first-run disk-and-bandwidth doubling disclosure (`SI-20`).
    FullNetworkedRequiresClosureDisclosure,
    /// `FullNetworked` onboarding omitted an explicit user disposition for a required consent item (`SI-19`, `SI-20`).
    FullNetworkedMissingRequiredConsentItem {
        /// Required consent item missing an explicit disposition.
        item: InstallConsentItem,
    },
    /// `CacheOnly` plan parameters requested identity creation or import instead of `DisabledCacheOnly` (`SI-11`, `SI-20`).
    CacheOnlyForbidsIdentityOnboarding {
        /// Disallowed identity onboarding mode under `CacheOnly`.
        identity_onboarding: IdentityOnboardingMode,
    },
    /// `FullNetworked` plan parameters specified `DisabledCacheOnly` instead of creating or importing an identity (`SI-11`, `SI-20`).
    FullNetworkedRequiresIdentityOnboarding,
    /// Operation requiring pre-change backup and rollback was paired with non-compensable finality (`SI-08`, `SI-17`, `SI-18`, `IC-07`).
    OperationRequiresCompensableFinality {
        /// Operation that mandates [`InstallStageFinalityMode::Compensable`].
        operation: InstallOperationKind,
        /// Disallowed finality mode paired with `operation`.
        finality_mode: InstallStageFinalityMode,
    },
    /// Active end-to-end readiness probe timeout lies outside `[MIN_ACTIVE_PROBE_TIMEOUT_MILLIS, MAX_ACTIVE_PROBE_TIMEOUT_MILLIS]` (`SI-13`).
    ActiveProbeTimeoutOutOfBounds {
        /// Caller-supplied probe timeout in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum allowed timeout in milliseconds.
        min_millis: u64,
        /// Inclusive maximum allowed timeout in milliseconds.
        max_millis: u64,
    },
    /// Durable checkpoint lease TTL lies outside `[MIN_CHECKPOINT_LEASE_TTL_MILLIS, MAX_CHECKPOINT_LEASE_TTL_MILLIS]` (`SI-15`, `IC-07`).
    CheckpointLeaseTtlOutOfBounds {
        /// Caller-supplied lease TTL in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum allowed lease TTL in milliseconds.
        min_millis: u64,
        /// Inclusive maximum allowed lease TTL in milliseconds.
        max_millis: u64,
    },
    /// Composition plan omitted a required composed family role (`SI-10`, `IC-05`).
    MissingRequiredComposedFamily {
        /// First missing composed family role in canonical [`InstallComposedFamilyRole::ALL`] order.
        missing_family: InstallComposedFamilyRole,
    },
    /// Composition plan omitted a required configurable endpoint role (`SI-12`, `IC-04`).
    MissingRequiredEndpointRole {
        /// First missing endpoint role in canonical [`ConfigurableEndpointRole::ALL`] order.
        missing_endpoint: ConfigurableEndpointRole,
    },
    /// Release compatibility set refuses the declared compatibility statement form (`IC-05`).
    IncompatibleReleaseCompatibilitySet {
        /// Declared release compatibility set form descriptor.
        release_set_form: ReleaseCompatibilitySetFormDescriptor,
        /// Disallowed compatibility statement form descriptor.
        statement_form: CompatibilityStatementFormDescriptor,
    },
    /// Declared subset-collaborator set disagrees with `statement_form.uses_pairing_collaborators()` (`SI-10`, `IC-05`).
    SubsetCollaboratorMismatch {
        /// Compatibility statement form descriptor governing pairing collaborator parity.
        statement_form: CompatibilityStatementFormDescriptor,
        /// Mismatched subset-collaborator role set supplied by the caller.
        required_collaborators: BTreeSet<SubsetCollaboratorFamilyRole>,
    },
    /// Declared `credential_form` projects a different compatibility statement form than `compatibility_statement_form` (`SI-10`, `IC-05`).
    CredentialFormStatementMismatch,
    /// Declared `parameter_set_form`, `issuance_secret_form`, or `sidecar_entry_form` disagrees with `credential_form` (`SI-10`, `IC-05`).
    CredentialFormDerivativeMismatch,
    /// Declared envelope algebra or envelope form descriptors disagree with `credential_form` or `envelope_algebra` (`SI-10`, `IC-05`).
    EnvelopeAlgebraCompositionMismatch,
    /// Declared verifier, delivery statement, or delivery proof form descriptors disagree (`SI-10`, `IC-05`).
    DeliveryVerifierCompositionMismatch,
    /// Declared `piece_geometry_form` and `piece_group_key_form` disagree on `CounterLayout` (`SI-10`, `IC-05`).
    CounterLayoutCompositionMismatch,
    /// Declared swarm locator, candidate peer, or Merkle root form disagrees with `commitment_scheme_id` (`SI-10`, `IC-05`).
    CommitmentSchemeCompositionMismatch,
    /// Declared signed intent, claim voucher, principal, or entitlement form violates chain-form or lattice parity (`SI-10`, `IC-05`).
    PrincipalFormCompositionMismatch,
    /// Declared deployment hash card refuses `content_terms_form` or `merkle_root_form`'s disclosure mode (`SI-10`, `IC-05`).
    HashCardCompositionMismatch,
    /// Configuration schema version was below `MIN_CONFIG_SCHEMA_VERSION` (`SI-17`, `IC-04`).
    ZeroConfigSchemaVersion,
    /// Update schema versions disagree with `transition` direction (`SI-17`, `IC-07`).
    InvalidUpdateVersionTransition {
        /// Declared schema transition kind.
        transition: UpdateSchemaTransitionKind,
        /// Previous configuration schema version.
        from_version: u32,
        /// Target configuration schema version.
        to_version: u32,
    },
    /// Repair request declared zero target components (`SI-16`).
    EmptyRepairComponentSet,
    /// Onboarding secret form was non-secret, memory-only, or committed outside `DurableStoreCustody` (`SI-11`, `IC-04`).
    InvalidOnboardingSecretForm {
        /// Rejected single-use form descriptor.
        single_use_form: SingleUseFormDescriptor,
        /// Rejected single-use commit mode.
        commit_mode: SingleUseCommitMode,
    },
    /// Static member declaration on write-path `install-stage-port` claimed `performs_irreversible_effect == false`.
    NonIrreversibleStageDeclarationRefused,
    /// Static member declaration claimed `refusal_can_follow_own_effect == true` while `can_refuse_after_admission == false`.
    PostEffectRefusalWithoutRefusalCapability,
    /// Static member declaration claimed `refusal_can_follow_own_effect == true` under a non-compensable finality mode (`SI-08`, `SI-15`, `IC-07`).
    PostEffectRefusalRequiresCompensableDeclaration {
        /// Disallowed non-compensable finality mode.
        finality_mode: InstallStageFinalityMode,
    },
    /// Compensable static member declaration omitted idempotent compensation or idempotent finalizer (`SI-08`, `IC-07`).
    CompensableMissingCompensationOrFinalizer {
        /// Whether idempotent compensation was declared.
        declares_compensation: bool,
        /// Whether idempotent finalizer was declared.
        declares_finalizer: bool,
    },
    /// Static member declaration omitted all accepted input slots.
    EmptyAcceptedInputSlots,
    /// Static member declaration omitted all emitted output slots.
    EmptyEmittedOutputSlots,
    /// Static member declaration omitted all inner family dependencies.
    EmptyInnerFamilySet,
    /// Static member declaration omitted all cross-slot invariants.
    EmptySlotRelationSet,
    /// Static member declaration omitted all admitted operations.
    EmptyOperationSet,
    /// Static member declaration omitted all admitted recovery checkpoints.
    EmptyCheckpointSet,
    /// Static member declaration omitted mandatory custody inner family `IdempotencyStore` or `AtRestCipher` (`SI-11`, `SI-15`, `IC-04`, `IC-07`).
    MissingRequiredInnerFamily {
        /// Required inner family absent from `inner_families`.
        missing_family: InstallStageInnerFamilyKind,
    },
    /// Output inheritance entry named an output or input slot absent from the declaration's declared slots.
    UndeclaredOutputInheritanceSlot {
        /// Output slot referenced by the invalid inheritance entry.
        output_slot: InstallStageOutputSlot,
        /// Input slot referenced by the invalid inheritance entry.
        input_slot: InstallStageInputSlot,
    },
}
