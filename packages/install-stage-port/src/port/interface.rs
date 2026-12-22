//! Unified interface exports for [`super`] consolidating bound constants, invocation-envelope classification, port parameters, move-only input payloads, public multi-use receipt outputs, signature aliases, and [`IInstallStagePort`].

pub use super::interface_inputs::{
    ArtifactBundleInput, CompositionPlanInput, ConsentRecordInput, InstallStageInput,
    InstallStageInvocationEnvelope, InstallStageInvocationKind, InstallStagePortParams,
    InstallStagePortPayload, MAX_COMPLETED_CHECKPOINTS_PER_RUN, MAX_CONSENT_INTERACTION_TRACE_LEN,
    MAX_INSTALL_ARTIFACT_BYTES, MAX_SERVICE_ACTIONS_PER_RUN, MIN_RELEASE_SEQUENCE,
    OnboardingSecretInput, PlatformContextInput, RedirectConfigInput, RepairRequestInput,
    StoreRootLayoutInput, UninstallRequestInput, UpdateManifestInput,
};
pub use super::interface_outputs::{
    CheckpointLedgerReceiptOutput, CompositionStatementReceiptOutput, HealthReportOutput,
    IInstallStagePort, InstallReceiptOutput, InstallStageCallFuture, InstallStageOutput,
    InstallStagePortResult, RedirectBackupReceiptOutput, StoreMigrationReceiptOutput,
};
