//! Validated constructors and read-only accessors for platform, store-root, redirect, consent, update, repair, and onboarding-secret form descriptors in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseFormDescriptor, SingleUsePayloadKind,
};

use super::interface::{
    ArtifactSignatureScheme, FirstRunClosureDisclosure, InstallConsentFormDescriptor,
    InstallConsentFormDescriptorConstructorParams, InstallConsentFormDescriptorReturn,
    InstallConsentItem, InstallControlSurface, InstallOperatingMode, InstallStageDeclarationError,
    InstallStoreRootKind, MIN_CONFIG_SCHEMA_VERSION, OnboardingSecretFormDescriptor,
    OnboardingSecretFormDescriptorConstructorParams, OnboardingSecretFormDescriptorReturn,
    PlatformTargetFormDescriptor, PlatformTargetFormDescriptorConstructorParams,
    PlatformTargetFormDescriptorReturn, RedirectConsentDecision, RedirectFormDescriptor,
    RepairComponentKind, RepairFormDescriptor, RepairFormDescriptorConstructorParams,
    RepairFormDescriptorReturn, ServiceFacilityKind, StorePermissionScope,
    StoreRootLayoutFormDescriptor, StoreRootLayoutFormDescriptorConstructorParams,
    StoreRootLayoutFormDescriptorReturn, TargetCpuArchitecture, TargetOperatingSystem,
    UpdateFormDescriptor, UpdateFormDescriptorConstructorParams, UpdateFormDescriptorReturn,
    UpdateSchemaTransitionKind,
};

impl PlatformTargetFormDescriptor {
    /// Validates OS alignment of `service_facility` and `artifact_verifier` to construct a [`PlatformTargetFormDescriptor`].
    pub fn try_new(
        params: PlatformTargetFormDescriptorConstructorParams,
    ) -> PlatformTargetFormDescriptorReturn {
        if params.service_facility.operating_system() != params.operating_system {
            return Err(InstallStageDeclarationError::IncompatibleServiceFacility {
                operating_system: params.operating_system,
                service_facility: params.service_facility,
            });
        }
        if !params
            .artifact_verifier
            .admits_operating_system(params.operating_system)
        {
            return Err(InstallStageDeclarationError::IncompatibleArtifactVerifier {
                operating_system: params.operating_system,
                artifact_verifier: params.artifact_verifier,
            });
        }
        Ok(Self {
            operating_system: params.operating_system,
            architecture: params.architecture,
            service_facility: params.service_facility,
            artifact_verifier: params.artifact_verifier,
        })
    }

    /// Returns the validated target operating system.
    #[must_use]
    pub const fn operating_system(&self) -> TargetOperatingSystem {
        self.operating_system
    }

    /// Returns the validated target CPU architecture.
    #[must_use]
    pub const fn architecture(&self) -> TargetCpuArchitecture {
        self.architecture
    }

    /// Returns the validated host daemon service facility.
    #[must_use]
    pub const fn service_facility(&self) -> ServiceFacilityKind {
        self.service_facility
    }

    /// Returns the validated artifact signature verification scheme.
    #[must_use]
    pub const fn artifact_verifier(&self) -> ArtifactSignatureScheme {
        self.artifact_verifier
    }
}

impl StoreRootLayoutFormDescriptor {
    /// Validates complete six-store-root coverage in canonical [`InstallStoreRootKind::ALL`] order.
    pub fn try_new(
        params: StoreRootLayoutFormDescriptorConstructorParams,
    ) -> StoreRootLayoutFormDescriptorReturn {
        for root in InstallStoreRootKind::ALL {
            if !params.root_scopes.contains_key(&root) {
                return Err(InstallStageDeclarationError::MissingStoreRoot { missing_root: root });
            }
        }
        Ok(Self {
            root_scopes: params.root_scopes,
            ipc_endpoint_scope: params.ipc_endpoint_scope,
        })
    }

    /// Borrows the validated six-store-root permission scope map.
    #[must_use]
    pub const fn root_scopes(&self) -> &BTreeMap<InstallStoreRootKind, StorePermissionScope> {
        &self.root_scopes
    }

    /// Returns the validated local daemon IPC endpoint permission scope.
    #[must_use]
    pub const fn ipc_endpoint_scope(&self) -> StorePermissionScope {
        self.ipc_endpoint_scope
    }
}

impl RedirectFormDescriptor {
    /// Projects the explicit user consent decision for this redirect form (`SI-07`, `IC-06`).
    #[must_use]
    pub const fn consent_decision(self) -> RedirectConsentDecision {
        match self {
            Self::DeclinedNoMutation => RedirectConsentDecision::Declined,
            Self::AcceptedWithBackup { .. } => RedirectConsentDecision::Accepted,
        }
    }

    /// Returns `true` when a pre-change backup snapshot is mandatory (`SI-07`, `SI-08`, `IC-06`).
    #[must_use]
    pub const fn requires_backup_snapshot(self) -> bool {
        match self {
            Self::DeclinedNoMutation => false,
            Self::AcceptedWithBackup { .. } => true,
        }
    }
}

impl InstallConsentFormDescriptor {
    /// Validates operating-mode consent item admission and first-run closure disclosure coherence (`SI-19`, `SI-20`).
    pub fn try_new(
        params: InstallConsentFormDescriptorConstructorParams,
    ) -> InstallConsentFormDescriptorReturn {
        match params.operating_mode {
            InstallOperatingMode::CacheOnly => {
                for &item in params.item_decisions.keys() {
                    if !item.admitted_in_cache_only() {
                        return Err(InstallStageDeclarationError::CacheOnlyForbidsConsentItem {
                            item,
                        });
                    }
                }
                if params.closure_disclosure != FirstRunClosureDisclosure::NotApplicableCacheOnly {
                    return Err(
                        InstallStageDeclarationError::CacheOnlyRequiresNotApplicableDisclosure,
                    );
                }
            }
            InstallOperatingMode::FullNetworked => {
                if params.closure_disclosure
                    != FirstRunClosureDisclosure::DisclosedDiskAndBandwidthDoubling
                {
                    return Err(
                        InstallStageDeclarationError::FullNetworkedRequiresClosureDisclosure,
                    );
                }
                for required_item in [
                    InstallConsentItem::AutomaticGrantRequests,
                    InstallConsentItem::CiphertextPrefetch,
                ] {
                    if !params.item_decisions.contains_key(&required_item) {
                        return Err(
                            InstallStageDeclarationError::FullNetworkedMissingRequiredConsentItem {
                                item: required_item,
                            },
                        );
                    }
                }
            }
        }
        Ok(Self {
            operating_mode: params.operating_mode,
            item_decisions: params.item_decisions,
            closure_disclosure: params.closure_disclosure,
        })
    }

    /// Returns the validated operating mode.
    #[must_use]
    pub const fn operating_mode(&self) -> InstallOperatingMode {
        self.operating_mode
    }

    /// Borrows the validated consent item decision map.
    #[must_use]
    pub const fn item_decisions(&self) -> &BTreeMap<InstallConsentItem, RedirectConsentDecision> {
        &self.item_decisions
    }

    /// Returns the validated first-run closure disclosure state.
    #[must_use]
    pub const fn closure_disclosure(&self) -> FirstRunClosureDisclosure {
        self.closure_disclosure
    }
}

impl UpdateFormDescriptor {
    /// Validates nonzero configuration schema versions and strict version-direction agreement (`SI-04`, `SI-17`, `IC-04`, `IC-07`).
    pub fn try_new(params: UpdateFormDescriptorConstructorParams) -> UpdateFormDescriptorReturn {
        if params.from_config_version < MIN_CONFIG_SCHEMA_VERSION
            || params.to_config_version < MIN_CONFIG_SCHEMA_VERSION
        {
            return Err(InstallStageDeclarationError::ZeroConfigSchemaVersion);
        }
        let direction_valid = match params.schema_transition {
            UpdateSchemaTransitionKind::NoSchemaChange => {
                params.to_config_version == params.from_config_version
            }
            UpdateSchemaTransitionKind::ForwardAdditiveMigration => {
                params.to_config_version > params.from_config_version
            }
            UpdateSchemaTransitionKind::RollbackPreviousVersion => {
                params.to_config_version < params.from_config_version
            }
        };
        if !direction_valid {
            return Err(
                InstallStageDeclarationError::InvalidUpdateVersionTransition {
                    transition: params.schema_transition,
                    from_version: params.from_config_version,
                    to_version: params.to_config_version,
                },
            );
        }
        Ok(Self {
            artifact_verifier: params.artifact_verifier,
            schema_transition: params.schema_transition,
            from_config_version: params.from_config_version,
            to_config_version: params.to_config_version,
        })
    }

    /// Returns the validated artifact signature verification scheme.
    #[must_use]
    pub const fn artifact_verifier(&self) -> ArtifactSignatureScheme {
        self.artifact_verifier
    }

    /// Returns the validated configuration schema transition kind.
    #[must_use]
    pub const fn schema_transition(&self) -> UpdateSchemaTransitionKind {
        self.schema_transition
    }

    /// Returns the validated source configuration schema version.
    #[must_use]
    pub const fn from_config_version(&self) -> u32 {
        self.from_config_version
    }

    /// Returns the validated target configuration schema version.
    #[must_use]
    pub const fn to_config_version(&self) -> u32 {
        self.to_config_version
    }
}

impl RepairFormDescriptor {
    /// Validates a non-empty repair component set for state-preserving repair (`SI-16`, `IC-07`).
    pub fn try_new(params: RepairFormDescriptorConstructorParams) -> RepairFormDescriptorReturn {
        if params.target_components.is_empty() {
            return Err(InstallStageDeclarationError::EmptyRepairComponentSet);
        }
        Ok(Self {
            target_components: params.target_components,
            invoking_surface: params.invoking_surface,
        })
    }

    /// Borrows the validated non-empty target component set.
    #[must_use]
    pub const fn target_components(&self) -> &BTreeSet<RepairComponentKind> {
        &self.target_components
    }

    /// Returns the validated control surface invoking repair.
    #[must_use]
    pub const fn invoking_surface(&self) -> InstallControlSurface {
        self.invoking_surface
    }
}

impl OnboardingSecretFormDescriptor {
    /// Validates that onboarding accepts solely `CustodyProtected` single-use secrets committed under `DurableStoreCustody` (`SI-11`, `IC-04`).
    pub fn try_new(
        params: OnboardingSecretFormDescriptorConstructorParams,
    ) -> OnboardingSecretFormDescriptorReturn {
        if params.single_use_form.payload_kind() != SingleUsePayloadKind::Secret
            || params.single_use_form.custody_class() != Some(SecretCustodyClass::CustodyProtected)
            || params.commit_mode != SingleUseCommitMode::DurableStoreCustody
        {
            return Err(InstallStageDeclarationError::InvalidOnboardingSecretForm {
                single_use_form: params.single_use_form,
                commit_mode: params.commit_mode,
            });
        }
        Ok(Self {
            single_use_form: params.single_use_form,
            commit_mode: params.commit_mode,
        })
    }

    /// Returns the validated custody-protected single-use form descriptor.
    #[must_use]
    pub const fn single_use_form(&self) -> SingleUseFormDescriptor {
        self.single_use_form
    }

    /// Returns the validated single-use commit mode (`DurableStoreCustody`).
    #[must_use]
    pub const fn commit_mode(&self) -> SingleUseCommitMode {
        self.commit_mode
    }
}
