//! Closed-set identifier methods and [`InstallCoordinatorRefusal`] projections, default dispositions, nested sources, and redacted [`std::fmt::Display`] for [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use install_stage_port::error::InstallStageDisposition;

use super::interface::{
    InstallCoordinatorFailureDomain, InstallCoordinatorRefusal, InstallCoordinatorRefusalKind,
};

impl InstallCoordinatorFailureDomain {
    /// Complete strictly ascending array of all four closed [`InstallCoordinatorFailureDomain`] variants.
    pub const ALL: [Self; 4] = [
        Self::DeclarationAndAdmission,
        Self::HostProvisioning,
        Self::CheckpointCustody,
        Self::InnerFamilyCall,
    ];

    /// Total canonical lowercase snake-case spelling for secret-free `XA-04` diagnostics.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeclarationAndAdmission => "declaration_and_admission",
            Self::HostProvisioning => "host_provisioning",
            Self::CheckpointCustody => "checkpoint_custody",
            Self::InnerFamilyCall => "inner_family_call",
        }
    }
}

impl InstallCoordinatorRefusalKind {
    /// Complete strictly ascending array of all ten closed [`InstallCoordinatorRefusalKind`] variants.
    pub const ALL: [Self; 10] = [
        Self::Declaration,
        Self::Composition,
        Self::InstallTimeScriptForbidden,
        Self::ArtifactCeilingExceeded,
        Self::StoreRootNonCoincidenceViolated,
        Self::RedirectBackupMissing,
        Self::HealthNotReady,
        Self::CheckpointSequenceViolation,
        Self::CacheOnlyIsolationBreach,
        Self::UninstallRemovalUnconfirmed,
    ];

    /// Total canonical lowercase snake-case spelling for secret-free `XA-04` diagnostics.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Declaration => "declaration",
            Self::Composition => "composition",
            Self::InstallTimeScriptForbidden => "install_time_script_forbidden",
            Self::ArtifactCeilingExceeded => "artifact_ceiling_exceeded",
            Self::StoreRootNonCoincidenceViolated => "store_root_non_coincidence_violated",
            Self::RedirectBackupMissing => "redirect_backup_missing",
            Self::HealthNotReady => "health_not_ready",
            Self::CheckpointSequenceViolation => "checkpoint_sequence_violation",
            Self::CacheOnlyIsolationBreach => "cache_only_isolation_breach",
            Self::UninstallRemovalUnconfirmed => "uninstall_removal_unconfirmed",
        }
    }

    /// Maps this refusal kind onto its owning [`InstallCoordinatorFailureDomain`] (reserving `InnerFamilyCall` exclusively for confined inner family errors).
    #[must_use]
    pub const fn failure_domain(self) -> InstallCoordinatorFailureDomain {
        match self {
            Self::Declaration | Self::Composition | Self::InstallTimeScriptForbidden => {
                InstallCoordinatorFailureDomain::DeclarationAndAdmission
            }
            Self::ArtifactCeilingExceeded
            | Self::StoreRootNonCoincidenceViolated
            | Self::RedirectBackupMissing
            | Self::HealthNotReady
            | Self::UninstallRemovalUnconfirmed => {
                InstallCoordinatorFailureDomain::HostProvisioning
            }
            Self::CheckpointSequenceViolation | Self::CacheOnlyIsolationBreach => {
                InstallCoordinatorFailureDomain::CheckpointCustody
            }
        }
    }
}

impl InstallCoordinatorRefusal {
    /// Projects the 1-to-1 [`InstallCoordinatorRefusalKind`] discriminant for this refusal payload.
    #[must_use]
    pub const fn kind(&self) -> InstallCoordinatorRefusalKind {
        match self {
            Self::Declaration(_) => InstallCoordinatorRefusalKind::Declaration,
            Self::Composition(_) => InstallCoordinatorRefusalKind::Composition,
            Self::InstallTimeScriptForbidden { .. } => {
                InstallCoordinatorRefusalKind::InstallTimeScriptForbidden
            }
            Self::ArtifactCeilingExceeded { .. } => {
                InstallCoordinatorRefusalKind::ArtifactCeilingExceeded
            }
            Self::StoreRootNonCoincidenceViolated { .. } => {
                InstallCoordinatorRefusalKind::StoreRootNonCoincidenceViolated
            }
            Self::RedirectBackupMissing { .. } => {
                InstallCoordinatorRefusalKind::RedirectBackupMissing
            }
            Self::HealthNotReady { .. } => InstallCoordinatorRefusalKind::HealthNotReady,
            Self::CheckpointSequenceViolation { .. } => {
                InstallCoordinatorRefusalKind::CheckpointSequenceViolation
            }
            Self::CacheOnlyIsolationBreach { .. } => {
                InstallCoordinatorRefusalKind::CacheOnlyIsolationBreach
            }
            Self::UninstallRemovalUnconfirmed { .. } => {
                InstallCoordinatorRefusalKind::UninstallRemovalUnconfirmed
            }
        }
    }

    /// Projects the owning [`InstallCoordinatorFailureDomain`] via [`InstallCoordinatorRefusalKind::failure_domain`].
    #[must_use]
    pub const fn failure_domain(&self) -> InstallCoordinatorFailureDomain {
        self.kind().failure_domain()
    }

    /// Classifies this refusal's default concrete-independent [`InstallStageDisposition`].
    #[must_use]
    pub const fn default_disposition(&self) -> InstallStageDisposition {
        match self {
            Self::HealthNotReady { .. } | Self::CheckpointSequenceViolation { .. } => {
                InstallStageDisposition::PreEffectFailure
            }
            Self::Declaration(_)
            | Self::Composition(_)
            | Self::InstallTimeScriptForbidden { .. }
            | Self::ArtifactCeilingExceeded { .. }
            | Self::StoreRootNonCoincidenceViolated { .. }
            | Self::RedirectBackupMissing { .. }
            | Self::CacheOnlyIsolationBreach { .. }
            | Self::UninstallRemovalUnconfirmed { .. } => InstallStageDisposition::ValueRefusal,
        }
    }

    /// Surfaces the underlying nested [`std::error::Error`] for `Declaration` and `Composition` refusals, or `None` on direct refusals.
    #[must_use]
    pub fn inner_source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err.as_ref()),
            Self::Composition(err) => Some(err.as_ref()),
            Self::InstallTimeScriptForbidden { .. }
            | Self::ArtifactCeilingExceeded { .. }
            | Self::StoreRootNonCoincidenceViolated { .. }
            | Self::RedirectBackupMissing { .. }
            | Self::HealthNotReady { .. }
            | Self::CheckpointSequenceViolation { .. }
            | Self::CacheOnlyIsolationBreach { .. }
            | Self::UninstallRemovalUnconfirmed { .. } => None,
        }
    }
}

impl Display for InstallCoordinatorRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Declaration(err) => {
                write!(f, "{}: {err}", self.kind().name())
            }
            Self::Composition(err) => {
                write!(f, "{}: {err}", self.kind().name())
            }
            Self::InstallTimeScriptForbidden { entry_surface } => write!(
                f,
                "{}(entry_surface={})",
                self.kind().name(),
                entry_surface.name()
            ),
            Self::ArtifactCeilingExceeded {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "{}(actual_bytes={actual_bytes}, max_bytes={max_bytes})",
                self.kind().name()
            ),
            Self::StoreRootNonCoincidenceViolated {
                first_root,
                second_root,
            } => match second_root {
                Some(second) => write!(
                    f,
                    "{}(first_root={}, second_root={})",
                    self.kind().name(),
                    first_root.name(),
                    second.name()
                ),
                None => write!(
                    f,
                    "{}(first_root={}, second_root=ipc_endpoint)",
                    self.kind().name(),
                    first_root.name()
                ),
            },
            Self::RedirectBackupMissing { scope } => {
                write!(f, "{}(scope={})", self.kind().name(), scope.name())
            }
            Self::HealthNotReady {
                observed_state,
                control_surface,
            } => write!(
                f,
                "{}(observed_state={}, control_surface={})",
                self.kind().name(),
                observed_state.name(),
                control_surface.name()
            ),
            Self::CheckpointSequenceViolation {
                expected_checkpoint,
                observed_checkpoint,
            } => {
                let observed = observed_checkpoint.map_or("none", |cp| cp.name());
                write!(
                    f,
                    "{}(expected_checkpoint={}, observed_checkpoint={observed})",
                    self.kind().name(),
                    expected_checkpoint.name()
                )
            }
            Self::CacheOnlyIsolationBreach { attempted_family } => write!(
                f,
                "{}(attempted_family={})",
                self.kind().name(),
                attempted_family.name()
            ),
            Self::UninstallRemovalUnconfirmed { policy } => {
                write!(f, "{}(policy={})", self.kind().name(), policy.name())
            }
        }
    }
}
