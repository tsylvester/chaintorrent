//! Closed `InstallStageIdentifier` member identifier (`coordinator`), clean-machine onboarding, six-store-root, consent, repair, signed atomic update, reversible redirect, and state-preserving uninstall form descriptors, plan parameters, and `compensable`/`resumable` static member finality declarations over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This root folder of `install-stage-port` carries zero process-boundary dependencies, zero concrete or adapter dependencies, zero mock or substitute member variants, and zero `port_substitute` surface. It owns the family's closed-set identifiers, bounded form descriptors computable solely from declarations and plan parameters without reading runtime payloads, cross-slot invariants, and static member finality declarations consumed by `install-stage-port/error`, `install-stage-port/port`, `install-stage-port/acceptance`, `install-stage-port/call`, `install-stage-port/reconcile`, `concrete-install-stage`, and `plan-orchestrator`.
//!
//! Requirements:
//! - `SI-01`
//! - `SI-02`
//! - `SI-03`
//! - `SI-04`
//! - `SI-05`
//! - `SI-06`
//! - `SI-07`
//! - `SI-08`
//! - `SI-09`
//! - `SI-10`
//! - `SI-11`
//! - `SI-12`
//! - `SI-13`
//! - `SI-14`
//! - `SI-15`
//! - `SI-16`
//! - `SI-17`
//! - `SI-18`
//! - `SI-19`
//! - `SI-20`
//! - `IC-01`
//! - `IC-02`
//! - `IC-03`
//! - `IC-04`
//! - `IC-05`
//! - `IC-06`
//! - `IC-07`
//! - `IC-08`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants and zero production `Default` implementations):
//! - Bound constants:
//!   - `MIN_ACTIVE_PROBE_TIMEOUT_MILLIS` (`1_000_u64`, one-second floor preventing degenerate zero or sub-second active-probe deadlines that false-fail healthy local services under `SI-13`) and `MAX_ACTIVE_PROBE_TIMEOUT_MILLIS` (`300_000_u64`, five-minute ceiling bounding active end-to-end readiness probes so hung endpoints cannot stall onboarding indefinitely).
//!   - `MIN_CHECKPOINT_LEASE_TTL_MILLIS` (`5_000_u64`, five-second floor preventing premature lease expiry mid-checkpoint under `SI-15` and `IC-07`) and `MAX_CHECKPOINT_LEASE_TTL_MILLIS` (`3_600_000_u64`, one-hour ceiling bounding stale-lease recovery latency during interrupted install, migration, repair, update, or uninstall reconciliation).
//!   - `MIN_CONFIG_SCHEMA_VERSION` (`1_u32`, refusing `0` so zero-initialized version slots never pass as live configuration registry schema versions under `IC-04` and `SI-17`).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (starting at `1_u8` with `0_u8` reserved and refused so zero-initialized or cleared buffers never alias a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<u8>`), each returning `Result<Self, InstallStageDeclarationError>`:
//!   - `InstallStageDeclarationDomain` (`InstallStageDeclarationDomainAdmissionReturn`; `Domain`, `EncodingVersion`, `MemberIdentifier`, `EntrySurface`, `ControlSurface`, `Operation`, `Checkpoint`, `OperatingSystem`, `CpuArchitecture`, `ArtifactSignature`, `ServiceFacility`, `ServiceAction`, `StoreRoot`, `StorePermission`, `PackageManager`, `RedirectScope`, `ConsentDecision`, `OperatingMode`, `ConsentItem`, `ClosureDisclosure`, `SwarmProvisioning`, `IdentityOnboarding`, `EndpointRole`, `ComposedFamily`, `SubsetCollaborator`, `HealthState`, `HealthProbe`, `UpdateTransition`, `UninstallPolicy`, `RepairComponent`, `InputSlot`, `OutputSlot`, `FinalityMode`, `CrashRepetition`, `InnerFamily`, `SlotRelation`; wire codes `1_u8..=36_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set names as text.
//!   - `InstallStageDeclarationEncodingVersion` (`InstallStageDeclarationEncodingVersionAdmissionReturn`; `V1`, `"v1"`, wire code `1_u8`) identifying the additive declaration record version (`IC-04`, `SI-17`).
//!   - `InstallStageIdentifier` (`InstallStageIdentifierAdmissionReturn`; `Coordinator`, `"coordinator"`, wire code `1_u8`) naming the sole production member implementing the Rust bootstrap coordinator (`IC-01`) with zero mock or substitute variant.
//!   - `OnboardingEntrySurface` (`OnboardingEntrySurfaceAdmissionReturn`; `VsCodeExtension`, `NpmBootstrap`, spellings `"vscode_extension"`, `"npm_bootstrap"`, wire codes `1_u8`, `2_u8`), exposing `const fn forbids_install_time_scripts(self) -> bool` (`true` for `NpmBootstrap` per `SI-02`, `false` for `VsCodeExtension` per `SI-01`) so both onboarding entry surfaces converge on `InstallStageIdentifier::Coordinator` (`IC-01`).
//!   - `InstallControlSurface` (`InstallControlSurfaceAdmissionReturn`; `Cli`, `DesktopTauri`, `VsCodeExtension`, `DaemonIpc`, spellings `"cli"`, `"desktop_tauri"`, `"vscode_extension"`, `"daemon_ipc"`, wire codes `1_u8..=4_u8`) unifying repair (`SI-16`), configuration registry (`IC-04`), and health reporting (`IC-08`) across every control surface.
//!   - `InstallOperationKind` (`InstallOperationKindAdmissionReturn`; `CleanInstall`, `IdempotentReinstall`, `ResumeInterrupted`, `StoreRootMigration`, `Repair`, `SignedAtomicUpdate`, `StatePreservingUninstall`, spellings `"clean_install"`, `"idempotent_reinstall"`, `"resume_interrupted"`, `"store_root_migration"`, `"repair"`, `"signed_atomic_update"`, `"state_preserving_uninstall"`, wire codes `1_u8..=7_u8`):
//!     - Exposes `const fn requires_compensable_finality(self) -> bool` (`true` for `CleanInstall`, `StoreRootMigration`, `SignedAtomicUpdate`, and `StatePreservingUninstall` per `SI-08`, `SI-17`, `SI-18`, and `IC-07`; `false` for `IdempotentReinstall`, `ResumeInterrupted`, and `Repair`, which admit `Compensable` or `Resumable` finality per `SI-14`, `SI-15`, `SI-16`, and `IC-07`).
//!     - Exposes `const fn preserves_existing_user_state(self) -> bool` (`true` for `IdempotentReinstall`, `ResumeInterrupted`, `StoreRootMigration`, `Repair`, and `SignedAtomicUpdate`; `false` for `CleanInstall` and `StatePreservingUninstall`, where uninstall preservation is governed by `UninstallPreservationPolicy`).
//!   - `InstallCheckpointKind` (`InstallCheckpointKindAdmissionReturn`; `PlatformDetected`, `ArtifactsAuthenticated`, `StoresProvisioned`, `ConfigBackedUp`, `ServiceRegistered`, `RedirectApplied`, `CompositionAdmitted`, `IdentityAndCustodyInitialized`, `HealthVerified`, spellings snake-case, wire codes `1_u8..=9_u8`) naming the ordered durable recovery checkpoints (`SI-08`, `SI-15`, `IC-07`).
//!   - `TargetOperatingSystem` (`TargetOperatingSystemAdmissionReturn`; `Linux`, `MacOs`, `Windows`, spellings `"linux"`, `"macos"`, `"windows"`, wire codes `1_u8..=3_u8`) and `TargetCpuArchitecture` (`TargetCpuArchitectureAdmissionReturn`; `X86_64`, `Aarch64`, spellings `"x86_64"`, `"aarch64"`, wire codes `1_u8`, `2_u8`) typing the supported platform matrix (`SI-03`, `IC-02`).
//!   - `ArtifactSignatureScheme` (`ArtifactSignatureSchemeAdmissionReturn`; `Sigstore`, `Authenticode`, `AppleNotarization`, spellings `"sigstore"`, `"authenticode"`, `"apple_notarization"`, wire codes `1_u8..=3_u8`), exposing `const fn admits_operating_system(self, operating_system: TargetOperatingSystem) -> bool` admitting `Sigstore` on `Linux`, `MacOs`, and `Windows`, `Authenticode` solely on `Windows`, and `AppleNotarization` solely on `MacOs` (`SI-04`, `IC-02`).
//!   - `ServiceFacilityKind` (`ServiceFacilityKindAdmissionReturn`; `SystemdUser`, `SystemdSystem`, `LaunchdUserAgent`, `LaunchdSystemDaemon`, `WindowsService`, `WindowsScheduledTask`, spellings `"systemd_user"`, `"systemd_system"`, `"launchd_user_agent"`, `"launchd_system_daemon"`, `"windows_service"`, `"windows_scheduled_task"`, wire codes `1_u8..=6_u8`), exposing `const fn operating_system(self) -> TargetOperatingSystem` and `const fn requires_elevation(self) -> bool` (`false` for `SystemdUser`, `LaunchdUserAgent`, and `WindowsScheduledTask`; `true` for `SystemdSystem`, `LaunchdSystemDaemon`, and `WindowsService` per `SI-06` and `IC-03`).
//!   - `ServiceLifecycleAction` (`ServiceLifecycleActionAdmissionReturn`; `Install`, `Start`, `Stop`, `Restart`, `Enable`, `Inspect`, `Remove`, spellings `"install"`, `"start"`, `"stop"`, `"restart"`, `"enable"`, `"inspect"`, `"remove"`, wire codes `1_u8..=7_u8`) covering all daemon lifecycle operations (`SI-06`, `IC-03`).
//!   - `InstallStoreRootKind` (`InstallStoreRootKindAdmissionReturn`; `Configuration`, `PlaintextCas`, `OwnedCiphertext`, `DurableJob`, `LogsAndMetrics`, `Temporary`, spellings `"configuration"`, `"plaintext_cas"`, `"owned_ciphertext"`, `"durable_job"`, `"logs_and_metrics"`, `"temporary"`, wire codes `1_u8..=6_u8`), exposing `const fn preserves_on_reinstall(self) -> bool` (`true` for `Configuration`, `PlaintextCas`, `OwnedCiphertext`, `DurableJob`, and `LogsAndMetrics`; `false` for scratch `Temporary` per `SI-14`) and `const fn preserves_on_default_uninstall(self) -> bool` (`true` for `Configuration` identity/recovery references and `PlaintextCas`; `false` for `OwnedCiphertext`, `DurableJob`, `LogsAndMetrics`, and `Temporary` per `SI-18`), paired with `StorePermissionScope` (`StorePermissionScopeAdmissionReturn`; `CurrentPrincipalOnly`, `ServicePrincipalScoped`, spellings `"current_principal_only"`, `"service_principal_scoped"`, wire codes `1_u8`, `2_u8`; `SI-05`).
//!   - `SupportedPackageManager` (`SupportedPackageManagerAdmissionReturn`; `Npm`, `"npm"`, wire code `1_u8`), `RedirectScopeKind` (`RedirectScopeKindAdmissionReturn`; `User`, `Project`, `Workspace`, `Proxy`, `CustomRegistry`, spellings `"user"`, `"project"`, `"workspace"`, `"proxy"`, `"custom_registry"`, wire codes `1_u8..=5_u8`), and `RedirectConsentDecision` (`RedirectConsentDecisionAdmissionReturn`; `Accepted`, `Declined`, spellings `"accepted"`, `"declined"`, wire codes `1_u8`, `2_u8`) modeling explicit reversible package-manager redirect configuration (`SI-07`, `SI-08`, `IC-06`).
//!   - `InstallOperatingMode` (`InstallOperatingModeAdmissionReturn`; `FullNetworked`, `CacheOnly`, spellings `"full_networked"`, `"cache_only"`, wire codes `1_u8`, `2_u8`) and `FirstRunClosureDisclosure` (`FirstRunClosureDisclosureAdmissionReturn`; `NotApplicableCacheOnly`, `DisclosedDiskAndBandwidthDoubling`, spellings `"not_applicable_cache_only"`, `"disclosed_disk_and_bandwidth_doubling"`, wire codes `1_u8`, `2_u8`).
//!   - `InstallConsentItem` (`InstallConsentItemAdmissionReturn`; `OsPermissionOrFirewall`, `PackageManagerRedirect`, `AutomaticGrantRequests`, `CiphertextPrefetch`, `CustodyUserPresence`, `RecoveryConfirmation`, `PaidDogfoodFunding`, spellings `"os_permission_or_firewall"`, `"package_manager_redirect"`, `"automatic_grant_requests"`, `"ciphertext_prefetch"`, `"custody_user_presence"`, `"recovery_confirmation"`, `"paid_dogfood_funding"`, wire codes `1_u8..=7_u8`), exposing `const fn admitted_in_cache_only(self) -> bool` admitting solely `OsPermissionOrFirewall` and `PackageManagerRedirect` while refusing network, identity, custody, recovery, and funding prompts in `CacheOnly` (`SI-19`, `SI-20`).
//!   - `SwarmClientProvisioningMode` (`SwarmClientProvisioningModeAdmissionReturn`; `OwnedDefault`, `OptionalThirdPartyDelegated`, spellings `"owned_default"`, `"optional_third_party_delegated"`, wire codes `1_u8`, `2_u8`; `SI-09`), `IdentityOnboardingMode` (`IdentityOnboardingModeAdmissionReturn`; `DisabledCacheOnly`, `CreateNewIdentity`, `ImportExistingIdentity`, spellings `"disabled_cache_only"`, `"create_new_identity"`, `"import_existing_identity"`, wire codes `1_u8..=3_u8`; `SI-11`, `SI-20`), and `ConfigurableEndpointRole` (`ConfigurableEndpointRoleAdmissionReturn`; `Chain`, `Discovery`, `Relay`, `Ingest`, spellings `"chain"`, `"discovery"`, `"relay"`, `"ingest"`, wire codes `1_u8..=4_u8`; `SI-12`, `IC-04`).
//!   - `InstallComposedFamilyRole` (`InstallComposedFamilyRoleAdmissionReturn`; `PackageHost`, `Ingest`, `Chain`, `CredentialKem`, `KeyAgreement`, `DeliveryProof`, `PayloadCipher`, `Hashing`, `Kdf`, `Signature`, `PaymentAsset`, `Wallet`, `Identity`, `Custody`, `Settlement`, `Entitlement`, `Transport`, `Discovery`, `SeedHost`, spellings snake-case, wire codes `1_u8..=19_u8`) and `SubsetCollaboratorFamilyRole` (`SubsetCollaboratorFamilyRoleAdmissionReturn`; `HashToScalar`, `TargetGroupEncoding`, spellings `"hash_to_scalar"`, `"target_group_encoding"`, wire codes `1_u8`, `2_u8`) enumerating the full `SI-10` and `IC-05` composed family set and `<Family>CollaboratorSet` subset-only families.
//!   - `InstallHealthState` (`InstallHealthStateAdmissionReturn`; `Installed`, `Configured`, `Degraded`, `Incompatible`, `Ready`, spellings `"installed"`, `"configured"`, `"degraded"`, `"incompatible"`, `"ready"`, wire codes `1_u8..=5_u8`, exposing `const fn admits_protected_operations(self) -> bool` returning `true` solely for `Ready`) and `HealthProbeBasis` (`HealthProbeBasisAdmissionReturn`; `ActiveEndToEndProbe`, `"active_end_to_end_probe"`, wire code `1_u8`, making passive file-or-process readiness unrepresentable per `SI-13` and `IC-08`).
//!   - `UpdateSchemaTransitionKind` (`UpdateSchemaTransitionKindAdmissionReturn`; `NoSchemaChange`, `ForwardAdditiveMigration`, `RollbackPreviousVersion`, spellings `"no_schema_change"`, `"forward_additive_migration"`, `"rollback_previous_version"`, wire codes `1_u8..=3_u8`; `SI-17`) and `RepairComponentKind` (`RepairComponentKindAdmissionReturn`; `Binaries`, `ServiceRegistration`, `StorePermissions`, `ConfigurationRegistry`, `AdapterComposition`, spellings `"binaries"`, `"service_registration"`, `"store_permissions"`, `"configuration_registry"`, `"adapter_composition"`, wire codes `1_u8..=5_u8`; `SI-16`).
//!   - `UninstallPreservationPolicy` (`UninstallPreservationPolicyAdmissionReturn`; `PreserveUserStateDefault`, `ExplicitRemoveIdentityAndRecovery`, `ExplicitRemovePlaintextCas`, `ExplicitRemoveAllUserState`, spellings `"preserve_user_state_default"`, `"explicit_remove_identity_and_recovery"`, `"explicit_remove_plaintext_cas"`, `"explicit_remove_all_user_state"`, wire codes `1_u8..=4_u8`), exposing `const fn preserves_identity_and_recovery(self) -> bool`, `const fn preserves_plaintext_cas(self) -> bool`, and `const fn requires_explicit_removal_confirmation(self) -> bool` (`SI-18`).
//!   - `InstallStageInputSlot` (`InstallStageInputSlotAdmissionReturn`; `PlatformContext`, `ArtifactBundle`, `StoreRootLayout`, `ConsentRecord`, `RedirectConfig`, `CompositionPlan`, `OnboardingSecret`, `UpdateManifest`, `RepairRequest`, `UninstallRequest`, spellings snake-case, wire codes `1_u8..=10_u8`) and `InstallStageOutputSlot` (`InstallStageOutputSlotAdmissionReturn`; `InstallReceipt`, `StoreMigrationReceipt`, `RedirectBackupReceipt`, `CompositionStatementReceipt`, `HealthReport`, `CheckpointLedgerReceipt`, spellings snake-case, wire codes `1_u8..=6_u8`).
//!   - `InstallStageFinalityMode` (`InstallStageFinalityModeAdmissionReturn`; `Compensable`, `Resumable`, spellings `"compensable"`, `"resumable"`, wire codes `1_u8`, `2_u8` — omitting `Terminal` because installation, migration, repair, update, and uninstall stages remain compensable or resumable with rollback or checkpoint continuation — exposing `const fn requires_compensation_and_finalizer(self) -> bool`) and `InstallStageCrashRepetitionBehavior` (`InstallStageCrashRepetitionBehaviorAdmissionReturn`; `IdempotentLeaseFencedReplay`, `"idempotent_lease_fenced_replay"`, wire code `1_u8`).
//!   - `InstallStageInnerFamilyKind` (`InstallStageInnerFamilyKindAdmissionReturn`; `PlatformPaths`, `Ipc`, `ArtifactVerifier`, `Lifecycle`, `CredentialStore`, `Firewall`, `Redirect`, `Cas`, `PackageHost`, `Ingest`, `Custody`, `PairingStage`, `Wallet`, `Identity`, `Payment`, `Submission`, `PublisherProof`, `ClaimVerifier`, `Chain`, `Storage`, `Transport`, `Discovery`, `SeedHost`, `Hashing`, `Kdf`, `Signature`, `ChainForms`, `Envelope`, `Entropy`, `Filesystem`, `IdempotencyStore`, `AtRestCipher`, spellings snake-case, wire codes `1_u8..=32_u8`).
//!   - `InstallStageSlotRelation` (`InstallStageSlotRelationAdmissionReturn`; `PlatformMatchesArtifactVerifierAndService`, `StoreRootsDistinctAndComplete`, `CacheOnlyForbidsIdentityAndNetworkConsent`, `AcceptedRedirectRequiresBackupSnapshot`, `CompositionMatchesReleaseCompatibilitySet`, `ReadyHealthRequiresActiveProbe`, `UpdateTransitionMatchesSchemaVersions`, `UninstallPreservesUserStateUnlessExplicitlyConfirmed`, `PostEffectRefusalRequiresCompensableFinality`, spellings snake-case, wire codes `1_u8..=9_u8`).
//! - Bounded form descriptors, validated records, and output-inheritance mappings (each keeping validated fields private with read-only accessors and constructed exclusively through `try_new` over a named `*ConstructorParams` struct returning a named `*Return = Result<Self, InstallStageDeclarationError>` alias, except parameterless/data-complete closed enums and invariant-free `pub`-field value structs `HealthReportFormDescriptor` and `InstallStageOutputInheritance`):
//!   - `PlatformTargetFormDescriptor` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `PlatformTargetFormDescriptorConstructorParams`, `PlatformTargetFormDescriptorReturn`) pairing `operating_system: TargetOperatingSystem`, `architecture: TargetCpuArchitecture`, `service_facility: ServiceFacilityKind`, and `artifact_verifier: ArtifactSignatureScheme`, enforcing `service_facility.operating_system() == operating_system` and `artifact_verifier.admits_operating_system(operating_system)` while making unsigned or downgrade activation unrepresentable (`SI-03`, `SI-04`, `SI-06`, `IC-02`, `IC-03`).
//!   - `StoreRootLayoutFormDescriptor` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `StoreRootLayoutFormDescriptorConstructorParams`, `StoreRootLayoutFormDescriptorReturn`) pairing `root_scopes: BTreeMap<InstallStoreRootKind, StorePermissionScope>` and `ipc_endpoint_scope: StorePermissionScope`, enforcing presence of every variant of `InstallStoreRootKind::ALL` with distinct non-coinciding root slots and principal-scoped IPC permissioning (`SI-05`, `SI-14`, `IC-07`).
//!   - `RedirectFormDescriptor` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) closed enum with arms `DeclinedNoMutation` and `AcceptedWithBackup { package_manager: SupportedPackageManager, scope: RedirectScopeKind }` making accepted package-manager mutation without pre-change backup unrepresentable (`SI-07`, `SI-08`, `IC-06`), exposing `const fn consent_decision(self) -> RedirectConsentDecision` and `const fn requires_backup_snapshot(self) -> bool`.
//!   - `InstallConsentFormDescriptor` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `InstallConsentFormDescriptorConstructorParams`, `InstallConsentFormDescriptorReturn`) pairing `operating_mode: InstallOperatingMode`, `item_decisions: BTreeMap<InstallConsentItem, RedirectConsentDecision>`, and `closure_disclosure: FirstRunClosureDisclosure`, enforcing in `CacheOnly` that only `InstallConsentItem::admitted_in_cache_only` items appear and `closure_disclosure == FirstRunClosureDisclosure::NotApplicableCacheOnly`, and in `FullNetworked` that both `AutomaticGrantRequests` and `CiphertextPrefetch` carry explicit dispositions alongside `FirstRunClosureDisclosure::DisclosedDiskAndBandwidthDoubling` (`SI-19`, `SI-20`).
//!   - `InstallCompositionFormDescriptor` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `InstallCompositionFormDescriptorConstructorParams`, `InstallCompositionFormDescriptorReturn`):
//!     - Binds compatibility, identity, geometry, Merkle, key, and swarm descriptors from upstream `protocol_products` (`CompatibilityStatementFormDescriptor`, `ReleaseCompatibilitySetFormDescriptor`, `DeploymentHashCardFormDescriptor`, `DeploymentIdFormDescriptor`, `CompatibilitySuiteIdFormDescriptor`, `ParameterSetDigestFormDescriptor`, `PrincipalIdFormDescriptor`, `EntitlementIdFormDescriptor`, `IntervalIndexFormDescriptor`, `PaymentAssetIdFormDescriptor`, `ContentTermsFormDescriptor`, `SettlementTierIdentifier`, `PieceGeometryForm`, `CommitmentSchemeId`, `MerkleRootForm`, `HandshakeKeyCommitmentFormDescriptor`, `PqKeyCommitmentFormDescriptor`, `DidDocumentAnchorFormDescriptor`, `TlsProfileDescriptorFormDescriptor`, `SwarmLocatorForm`, `CandidatePeerForm`).
//!     - Binds credential, capsule/key, envelope, delivery, and intent/voucher descriptors (`CredentialForm`, `ParameterSetFormDescriptor`, `IssuanceSecretFormDescriptor`, `PieceGroupKeyFormDescriptor`, `SidecarEntryFormDescriptor`, `EnvelopeAlgebraIdentifier`, `EnvelopePublicKeyFormDescriptor`, `EnvelopeSecretKeyFormDescriptor`, `PopStatementFormDescriptor`, `EnvelopeProductFormDescriptor`, `VerifierForm`, `DeliveryStatementFormDescriptor`, `DeliveryProofFormDescriptor`, `SignedIntentFormDescriptor`, `ClaimVoucherFormDescriptor`).
//!     - Pairs those descriptors with `required_families: BTreeSet<InstallComposedFamilyRole>`, `required_subset_collaborators: BTreeSet<SubsetCollaboratorFamilyRole>`, and `required_endpoints: BTreeSet<ConfigurableEndpointRole>`, enforcing full `InstallComposedFamilyRole::ALL` and `ConfigurableEndpointRole::ALL` coverage, release-set statement admission, `<Family>CollaboratorSet` parity against `CompatibilityStatementFormDescriptor::uses_pairing_collaborators`, and cross-product form alignment (`SI-09`, `SI-10`, `SI-12`, `IC-04`, `IC-05`).
//!   - `HealthReportFormDescriptor` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub health_state: InstallHealthState`, `pub probe_basis: HealthProbeBasis`, and `pub control_surface: InstallControlSurface` so readiness always rests on `HealthProbeBasis::ActiveEndToEndProbe` and reports identically across control surfaces (`SI-13`, `IC-08`).
//!   - `UpdateFormDescriptor` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `UpdateFormDescriptorConstructorParams`, `UpdateFormDescriptorReturn`) pairing `artifact_verifier: ArtifactSignatureScheme`, `schema_transition: UpdateSchemaTransitionKind`, `from_config_version: u32`, and `to_config_version: u32`, enforcing both versions `>= MIN_CONFIG_SCHEMA_VERSION` and strict version-direction agreement (`to == from` on `NoSchemaChange`, `to > from` on `ForwardAdditiveMigration`, `to < from` on `RollbackPreviousVersion`) with reversible atomic backup unconditional by construction (`SI-04`, `SI-17`, `IC-02`, `IC-04`, `IC-07`).
//!   - `RepairFormDescriptor` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `RepairFormDescriptorConstructorParams`, `RepairFormDescriptorReturn`) pairing non-empty `target_components: BTreeSet<RepairComponentKind>` and `invoking_surface: InstallControlSurface` with unconditional user-state preservation (`SI-16`, `IC-07`).
//!   - `OnboardingSecretFormDescriptor` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `OnboardingSecretFormDescriptorConstructorParams`, `OnboardingSecretFormDescriptorReturn`) pairing `single_use_form: SingleUseFormDescriptor` and `commit_mode: SingleUseCommitMode` from [`boundary_wrappers::single_use_wrapper`] over `SecretFormDescriptor` and `SecretCustodyClass` from [`boundary_wrappers::secret_wrapper`], enforcing `SingleUsePayloadKind::Secret` and `Some(SecretCustodyClass::CustodyProtected)` so memory-only credentials and public non-secret artifacts cannot enter custody onboarding and raw custody secrets stay outside the configuration registry (`SI-11`, `IC-04`).
//!   - `InstallStageOutputInheritance` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub output_slot: InstallStageOutputSlot` and `pub inherited_from_input_slot: InstallStageInputSlot`.
//! - Stage plan parameters and static member declaration:
//!   - `InstallStagePlanParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `InstallStagePlanParamsConstructorParams`, `InstallStagePlanParamsReturn`):
//!     - Holds `entry_surface: OnboardingEntrySurface`, `control_surface: InstallControlSurface`, `operation: InstallOperationKind`, `operating_mode: InstallOperatingMode`, `swarm_provisioning: SwarmClientProvisioningMode`, `identity_onboarding: IdentityOnboardingMode`, `finality_mode: InstallStageFinalityMode`, `outcome_record_version: SettlementOutcomeRecordVersion`, `idempotency_scope: ExecutionIdempotencyScopeKind` (both from [`boundary_wrappers::idempotency_primitives`]), `active_probe_timeout_millis: u64`, and `checkpoint_lease_ttl_millis: u64`.
//!     - Enforces mode/identity coherence (`CacheOnly` iff `DisabledCacheOnly`), operation finality requirements (`operation.requires_compensable_finality()` implies `InstallStageFinalityMode::Compensable`), and bounded probe-timeout and checkpoint-lease ceilings (`SI-01`–`SI-20`, `IC-01`–`IC-08`).
//!   - `InstallStageMemberDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `InstallStageMemberDeclarationConstructorParams`, `InstallStageMemberDeclarationReturn`):
//!     - Holds `member_id: InstallStageIdentifier`, `encoding_version: InstallStageDeclarationEncodingVersion`, `accepted_input_slots: BTreeSet<InstallStageInputSlot>`, `emitted_output_slots: BTreeSet<InstallStageOutputSlot>`, `output_inheritance: BTreeSet<InstallStageOutputInheritance>`, `cross_slot_relations: BTreeSet<InstallStageSlotRelation>`, `inner_families: BTreeSet<InstallStageInnerFamilyKind>`, `admitted_operations: BTreeSet<InstallOperationKind>`, `admitted_checkpoints: BTreeSet<InstallCheckpointKind>`, `performs_irreversible_effect: bool`, `finality_mode: InstallStageFinalityMode`, `declares_idempotent_compensation: bool`, `declares_idempotent_finalizer: bool`, `crash_repetition: InstallStageCrashRepetitionBehavior`, `can_refuse_after_admission: bool`, and `refusal_can_follow_own_effect: bool`.
//!     - Enforces irreversible write-path status (`performs_irreversible_effect == true`), refusal-capability coherence (`refusal_can_follow_own_effect` requires `can_refuse_after_admission == true`), compensable finality with both compensation and finalizer whenever `finality_mode == InstallStageFinalityMode::Compensable`, `refusal_can_follow_own_effect == true`, or any admitted operation requires compensable finality, non-empty slot/relation/inner-family/operation/checkpoint sets, mandatory `IdempotencyStore` custody (plus `AtRestCipher` whenever `OnboardingSecret` is accepted), and output-inheritance closure over declared slots.
//! - Secret-free, uniquely owned thread-safe error `InstallStageDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc` handles, zero raw secrets):
//!   - Boundary admission, platform, store, consent, and plan-parameter variants: `UnknownIdentifierName`, `UnknownWireCode`, `IncompatibleServiceFacility`, `IncompatibleArtifactVerifier`, `MissingStoreRoot`, `CacheOnlyForbidsConsentItem`, `CacheOnlyRequiresNotApplicableDisclosure`, `FullNetworkedRequiresClosureDisclosure`, `FullNetworkedMissingRequiredConsentItem`, `CacheOnlyForbidsIdentityOnboarding`, `FullNetworkedRequiresIdentityOnboarding`, `OperationRequiresCompensableFinality`, `ActiveProbeTimeoutOutOfBounds`, and `CheckpointLeaseTtlOutOfBounds`.
//!   - Composition, update, repair, and onboarding-secret variants: `MissingRequiredComposedFamily`, `MissingRequiredEndpointRole`, `IncompatibleReleaseCompatibilitySet`, `SubsetCollaboratorMismatch`, `CredentialFormStatementMismatch`, `CredentialFormDerivativeMismatch`, `EnvelopeAlgebraCompositionMismatch`, `DeliveryVerifierCompositionMismatch`, `CounterLayoutCompositionMismatch`, `CommitmentSchemeCompositionMismatch`, `PrincipalFormCompositionMismatch`, `HashCardCompositionMismatch`, `ZeroConfigSchemaVersion`, `InvalidUpdateVersionTransition`, `EmptyRepairComponentSet`, and `InvalidOnboardingSecretForm`.
//!   - Static member declaration variants: `NonIrreversibleStageDeclarationRefused`, `PostEffectRefusalWithoutRefusalCapability`, `PostEffectRefusalRequiresCompensableDeclaration`, `CompensableMissingCompensationOrFinalizer`, `EmptyAcceptedInputSlots`, `EmptyEmittedOutputSlots`, `EmptyInnerFamilySet`, `EmptySlotRelationSet`, `EmptyOperationSet`, `EmptyCheckpointSet`, `MissingRequiredInnerFamily`, and `UndeclaredOutputInheritanceSlot`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object `<Type>Overrides` structs and `build_<type>` builders for every owned struct and validated form descriptor (`PlatformTargetFormDescriptor`, `StoreRootLayoutFormDescriptor`, `InstallConsentFormDescriptor`, `InstallCompositionFormDescriptor`, `HealthReportFormDescriptor`, `UpdateFormDescriptor`, `RepairFormDescriptor`, `OnboardingSecretFormDescriptor`, `InstallStageOutputInheritance`, `InstallStagePlanParams`, `InstallStageMemberDeclaration`, and their `*ConstructorParams` structs), with zero `Default` bounds on generic parameters and zero `port_substitute`.
//!
//! Branches (closed-set `Ord` and `ALL` canonical ordering across all closed identifiers and `RedirectFormDescriptor`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on every parameterless closed identifier (`InstallStageDeclarationDomain` through `InstallStageSlotRelation`) is inspected across adjacent pairs and `BTreeSet` insertion, and `RedirectFormDescriptor` arms are compared across variants and carried fields.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending `ALL` and `wire_code` (`1_u8..=N_u8`) order, and ranks `RedirectFormDescriptor::DeclinedNoMutation` ahead of `RedirectFormDescriptor::AcceptedWithBackup` ordered by `(package_manager, scope)`.
//!   Dependency: `Ord::cmp` and each identifier's `wire_code`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending `wire_code` order, and parameterized descriptors order deterministically.
//!
//! Branches (closed-set identifier `name` and `wire_code` total metadata projections):
//! - `BRANCH-IDENTIFIER-METADATA`: Condition: any variant of the folder's closed identifiers is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code in `1_u8..=N_u8` (`0_u8` reserved and never emitted).
//!   Dependency: none.
//!   Outcome: returns the variant's unique canonical `&'static str` spelling or nonzero `u8` wire code.
//!
//! Branches (closed-set identifier `try_from_name` and `TryFrom<&str>` boundary admission):
//! - `BRANCH-ADMIT-NAME-KNOWN`: Condition: boundary text `name` matches the canonical spelling of a variant in the identifier's `ALL` array.
//!   Decision: total scan over `ALL` comparing `variant.name() == name` locates the unique matching identifier variant.
//!   Dependency: each identifier's `name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-ADMIT-NAME-UNKNOWN`: Condition: boundary text `name` matches no spelling in the identifier's `ALL` array.
//!   Decision: scan exhausts `ALL` without match and refuses the unrecognized text with the identifier's `InstallStageDeclarationDomain`.
//!   Dependency: each identifier's `name`.
//!   Outcome: returns `Err(InstallStageDeclarationError::UnknownIdentifierName { domain, unrecognized_name })`.
//!
//! Branches (closed-set identifier `try_from_wire_code` and `TryFrom<u8>` boundary admission):
//! - `BRANCH-ADMIT-WIRE-CODE-KNOWN`: Condition: boundary `wire_code` matches a nonzero `variant.wire_code()` in the identifier's `ALL` array.
//!   Decision: total scan over `ALL` locates the unique variant matching `wire_code`.
//!   Dependency: each identifier's `wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-ADMIT-WIRE-CODE-UNKNOWN`: Condition: boundary `wire_code` equals `0_u8` or exceeds the identifier's declared range.
//!   Decision: scan exhausts `ALL` without match and refuses zero-initialized or unknown codes fail-closed.
//!   Dependency: each identifier's `wire_code`.
//!   Outcome: returns `Err(InstallStageDeclarationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`OnboardingEntrySurface::forbids_install_time_scripts`):
//! - `BRANCH-ENTRY-SURFACE-NPM-NO-SCRIPTS`: Condition: `self` equals `OnboardingEntrySurface::NpmBootstrap`.
//!   Decision: exhaustive `match` enforces zero install-time script execution on `npx chaintorrent` (`SI-02`).
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-ENTRY-SURFACE-VSCODE-HOST`: Condition: `self` equals `OnboardingEntrySurface::VsCodeExtension`.
//!   Decision: exhaustive `match` identifies extension-hosted onboarding (`SI-01`).
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`InstallOperationKind::requires_compensable_finality` and `preserves_existing_user_state`):
//! - `BRANCH-OPERATION-COMPENSABLE-REQUIRED`: Condition: `self` is `CleanInstall`, `StoreRootMigration`, `SignedAtomicUpdate`, or `StatePreservingUninstall`.
//!   Decision: exhaustive `match` mandates `InstallStageFinalityMode::Compensable` so pre-change backups and rollback compensations are always wired (`SI-08`, `SI-17`, `SI-18`, `IC-07`).
//!   Dependency: none.
//!   Outcome: returns `true` from `requires_compensable_finality`.
//! - `BRANCH-OPERATION-RESUMABLE-ADMITTED`: Condition: `self` is `IdempotentReinstall`, `ResumeInterrupted`, or `Repair`.
//!   Decision: exhaustive `match` admits either `Compensable` or `Resumable` finality for idempotent checkpointed continuation (`SI-14`, `SI-15`, `SI-16`, `IC-07`).
//!   Dependency: none.
//!   Outcome: returns `false` from `requires_compensable_finality`.
//! - `BRANCH-OPERATION-STATE-PRESERVATION`: Condition: `self` is any `InstallOperationKind` variant queried via `preserves_existing_user_state`.
//!   Decision: exhaustive `match` returns `true` for `IdempotentReinstall`, `ResumeInterrupted`, `StoreRootMigration`, `Repair`, and `SignedAtomicUpdate`, and `false` for `CleanInstall` and `StatePreservingUninstall`.
//!   Dependency: none.
//!   Outcome: returns the boolean state-preservation flag for the operation.
//!
//! Branches (`ArtifactSignatureScheme::admits_operating_system`):
//! - `BRANCH-VERIFIER-ADMITS-OS`: Condition: `(self, operating_system)` is `(Sigstore, Linux | MacOs | Windows)`, `(Authenticode, Windows)`, or `(AppleNotarization, MacOs)`.
//!   Decision: exhaustive `match` admits native or cross-platform signature schemes supported on `operating_system` (`SI-04`, `IC-02`).
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-VERIFIER-REFUSES-OS`: Condition: `(self, operating_system)` is `(Authenticode, Linux | MacOs)` or `(AppleNotarization, Linux | Windows)`.
//!   Decision: exhaustive `match` refuses OS-incompatible native signature schemes (`IC-02`).
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`ServiceFacilityKind::operating_system` and `requires_elevation`):
//! - `BRANCH-SERVICE-FACILITY-PROJECTION`: Condition: `self` is any `ServiceFacilityKind` variant.
//!   Decision: exhaustive `match` maps `SystemdUser`/`SystemdSystem` to `Linux`, `LaunchdUserAgent`/`LaunchdSystemDaemon` to `MacOs`, and `WindowsService`/`WindowsScheduledTask` to `Windows`, while classifying `SystemdUser`, `LaunchdUserAgent`, and `WindowsScheduledTask` as unprivileged (`false`) and system daemons/services as elevated (`true`) (`SI-06`, `IC-03`).
//!   Dependency: none.
//!   Outcome: returns the owning `TargetOperatingSystem` or elevation boolean.
//!
//! Branches (`InstallStoreRootKind::preserves_on_reinstall` and `preserves_on_default_uninstall`):
//! - `BRANCH-STORE-ROOT-PRESERVATION`: Condition: `self` is any `InstallStoreRootKind` variant.
//!   Decision: exhaustive `match` preserves `Configuration`, `PlaintextCas`, `OwnedCiphertext`, `DurableJob`, and `LogsAndMetrics` on reinstall (excluding scratch `Temporary`, `SI-14`), and preserves `Configuration` and `PlaintextCas` on default uninstall (`SI-18`).
//!   Dependency: none.
//!   Outcome: returns the boolean preservation policy for the store root.
//!
//! Branches (`RedirectFormDescriptor::consent_decision` and `requires_backup_snapshot`):
//! - `BRANCH-REDIRECT-DECLINED`: Condition: `self` equals `RedirectFormDescriptor::DeclinedNoMutation`.
//!   Decision: exhaustive `match` reports `RedirectConsentDecision::Declined` and zero required backup snapshot (`SI-07`).
//!   Dependency: none.
//!   Outcome: returns `RedirectConsentDecision::Declined` or `false`.
//! - `BRANCH-REDIRECT-ACCEPTED-WITH-BACKUP`: Condition: `self` equals `RedirectFormDescriptor::AcceptedWithBackup { .. }`.
//!   Decision: exhaustive `match` reports `RedirectConsentDecision::Accepted` and mandatory pre-change backup snapshot (`SI-07`, `SI-08`, `IC-06`).
//!   Dependency: none.
//!   Outcome: returns `RedirectConsentDecision::Accepted` or `true`.
//!
//! Branches (`InstallConsentItem::admitted_in_cache_only`):
//! - `BRANCH-CONSENT-ITEM-CACHE-ONLY-ADMITTED`: Condition: `self` is `OsPermissionOrFirewall` or `PackageManagerRedirect`.
//!   Decision: exhaustive `match` admits host-local permission and optional package-manager redirect prompts under `CacheOnly` (`SI-19`, `SI-20`).
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-CONSENT-ITEM-CACHE-ONLY-REFUSED`: Condition: `self` is `AutomaticGrantRequests`, `CiphertextPrefetch`, `CustodyUserPresence`, `RecoveryConfirmation`, or `PaidDogfoodFunding`.
//!   Decision: exhaustive `match` refuses chain, identity, custody, request, prefetch, and funding prompts under `CacheOnly` (`SI-20`).
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`InstallHealthState::admits_protected_operations`, `UninstallPreservationPolicy` predicates, and `InstallStageFinalityMode::requires_compensation_and_finalizer`):
//! - `BRANCH-HEALTH-STATE-READY-ONLY`: Condition: `self` is any `InstallHealthState` variant.
//!   Decision: exhaustive `match` returns `true` solely for `InstallHealthState::Ready` and `false` for `Installed`, `Configured`, `Degraded`, and `Incompatible` (`SI-13`, `IC-08`).
//!   Dependency: none.
//!   Outcome: returns the boolean protected-operation admission flag.
//! - `BRANCH-UNINSTALL-POLICY-PREDICATES`: Condition: `self` is any `UninstallPreservationPolicy` variant queried via `preserves_identity_and_recovery`, `preserves_plaintext_cas`, or `requires_explicit_removal_confirmation`.
//!   Decision: exhaustive `match` preserves both identity/recovery and plaintext CAS on `PreserveUserStateDefault` with confirmation `false`, and removes only the explicitly requested category(ies) with confirmation `true` on `ExplicitRemoveIdentityAndRecovery`, `ExplicitRemovePlaintextCas`, and `ExplicitRemoveAllUserState` (`SI-18`).
//!   Dependency: none.
//!   Outcome: returns the corresponding boolean preservation or confirmation flag.
//! - `BRANCH-FINALITY-COMPENSATION-REQUIREMENT`: Condition: `self` is `InstallStageFinalityMode::Compensable` or `InstallStageFinalityMode::Resumable`.
//!   Decision: exhaustive `match` maps `Compensable` to `true` and `Resumable` to `false`.
//!   Dependency: none.
//!   Outcome: returns whether both idempotent compensation and idempotent finalizer are required.
//!
//! Branches (`PlatformTargetFormDescriptor::try_new`):
//! - `BRANCH-PLATFORM-INCOMPATIBLE-SERVICE-FACILITY`: Condition: `params.service_facility.operating_system() != params.operating_system`.
//!   Decision: refuses OS/service-facility mismatch fail-closed (`SI-03`, `SI-06`, `IC-03`).
//!   Dependency: `ServiceFacilityKind::operating_system`.
//!   Outcome: returns `Err(InstallStageDeclarationError::IncompatibleServiceFacility { operating_system, service_facility })`.
//! - `BRANCH-PLATFORM-INCOMPATIBLE-ARTIFACT-VERIFIER`: Condition: `params.service_facility` matches `params.operating_system` and `!params.artifact_verifier.admits_operating_system(params.operating_system)`.
//!   Decision: refuses OS-incompatible native artifact signature scheme (`SI-04`, `IC-02`).
//!   Dependency: `ArtifactSignatureScheme::admits_operating_system`.
//!   Outcome: returns `Err(InstallStageDeclarationError::IncompatibleArtifactVerifier { operating_system, artifact_verifier })`.
//! - `BRANCH-PLATFORM-VALID`: Condition: `service_facility` and `artifact_verifier` both match `operating_system`.
//!   Decision: admits the platform/architecture/service/verifier tuple.
//!   Dependency: `ServiceFacilityKind::operating_system` and `ArtifactSignatureScheme::admits_operating_system`.
//!   Outcome: returns `Ok(PlatformTargetFormDescriptor)`.
//!
//! Branches (`StoreRootLayoutFormDescriptor::try_new`):
//! - `BRANCH-STORE-ROOT-MISSING`: Condition: any root in `InstallStoreRootKind::ALL` is absent from `params.root_scopes`.
//!   Decision: scans `InstallStoreRootKind::ALL` in canonical order and refuses the first missing store root (`SI-05`).
//!   Dependency: `BTreeMap::contains_key`.
//!   Outcome: returns `Err(InstallStageDeclarationError::MissingStoreRoot { missing_root })`.
//! - `BRANCH-STORE-ROOT-LAYOUT-VALID`: Condition: all six `InstallStoreRootKind::ALL` roots carry explicit `StorePermissionScope` entries alongside `params.ipc_endpoint_scope`.
//!   Decision: admits the complete six-root and IPC permission layout (`SI-05`, `SI-14`, `IC-07`).
//!   Dependency: `BTreeMap::contains_key`.
//!   Outcome: returns `Ok(StoreRootLayoutFormDescriptor)`.
//!
//! Branches (`InstallConsentFormDescriptor::try_new`):
//! - `BRANCH-CONSENT-CACHE-ONLY-FORBIDDEN-ITEM`: Condition: `params.operating_mode == InstallOperatingMode::CacheOnly` and `params.item_decisions` contains any `item` where `!item.admitted_in_cache_only()`.
//!   Decision: refuses chain, identity, request, prefetch, custody, recovery, or funding consent items under `CacheOnly` (`SI-19`, `SI-20`).
//!   Dependency: `InstallConsentItem::admitted_in_cache_only`.
//!   Outcome: returns `Err(InstallStageDeclarationError::CacheOnlyForbidsConsentItem { item })`.
//! - `BRANCH-CONSENT-CACHE-ONLY-DISCLOSURE-MISMATCH`: Condition: `params.operating_mode == InstallOperatingMode::CacheOnly`, all items are admitted, and `params.closure_disclosure != FirstRunClosureDisclosure::NotApplicableCacheOnly`.
//!   Decision: refuses non-cache-only closure disclosure under `CacheOnly` (`SI-20`).
//!   Dependency: none.
//!   Outcome: returns `Err(InstallStageDeclarationError::CacheOnlyRequiresNotApplicableDisclosure)`.
//! - `BRANCH-CONSENT-FULL-NETWORKED-MISSING-DISCLOSURE`: Condition: `params.operating_mode == InstallOperatingMode::FullNetworked` and `params.closure_disclosure != FirstRunClosureDisclosure::DisclosedDiskAndBandwidthDoubling`.
//!   Decision: refuses default networked onboarding that omits the `SI-20` first-run disk-and-bandwidth doubling disclosure.
//!   Dependency: none.
//!   Outcome: returns `Err(InstallStageDeclarationError::FullNetworkedRequiresClosureDisclosure)`.
//! - `BRANCH-CONSENT-FULL-NETWORKED-MISSING-ITEM`: Condition: `params.operating_mode == InstallOperatingMode::FullNetworked`, disclosure is present, and `params.item_decisions` omits `InstallConsentItem::AutomaticGrantRequests` or `InstallConsentItem::CiphertextPrefetch`.
//!   Decision: refuses networked onboarding lacking an explicit user disposition for grant requests or ciphertext prefetch (`SI-19`, `SI-20`).
//!   Dependency: `BTreeMap::contains_key`.
//!   Outcome: returns `Err(InstallStageDeclarationError::FullNetworkedMissingRequiredConsentItem { item })`.
//! - `BRANCH-CONSENT-FORM-VALID`: Condition: operating mode, consent item dispositions, and closure disclosure satisfy every mode rule.
//!   Decision: admits the consent form descriptor.
//!   Dependency: `InstallConsentItem::admitted_in_cache_only` and `BTreeMap::contains_key`.
//!   Outcome: returns `Ok(InstallConsentFormDescriptor)`.
//!
//! Branches (`InstallCompositionFormDescriptor::try_new`):
//! - `BRANCH-COMPOSITION-MISSING-FAMILY`: Condition: any family role in `InstallComposedFamilyRole::ALL` is absent from `params.required_families`.
//!   Decision: refuses incomplete composition ahead of activation (`SI-10`, `IC-05`).
//!   Dependency: `BTreeSet::contains`.
//!   Outcome: returns `Err(InstallStageDeclarationError::MissingRequiredComposedFamily { missing_family })`.
//! - `BRANCH-COMPOSITION-MISSING-ENDPOINT`: Condition: all composed families are present and any role in `ConfigurableEndpointRole::ALL` is absent from `params.required_endpoints`.
//!   Decision: refuses incomplete default endpoint configuration (`SI-12`, `IC-04`).
//!   Dependency: `BTreeSet::contains`.
//!   Outcome: returns `Err(InstallStageDeclarationError::MissingRequiredEndpointRole { missing_endpoint })`.
//! - `BRANCH-COMPOSITION-INCOMPATIBLE-RELEASE-SET`: Condition: `!params.release_set_form.admits_statement_form(params.compatibility_statement_form)`.
//!   Decision: refuses compatibility statement form outside the release compatibility set (`IC-05`).
//!   Dependency: `ReleaseCompatibilitySetFormDescriptor::admits_statement_form`.
//!   Outcome: returns `Err(InstallStageDeclarationError::IncompatibleReleaseCompatibilitySet { release_set_form, statement_form })`.
//! - `BRANCH-COMPOSITION-COLLABORATOR-MISMATCH`: Condition: `params.compatibility_statement_form.uses_pairing_collaborators()` disagrees with `params.required_subset_collaborators` (non-empty for `PurePostQuantumLattice`, or not equal to `{HashToScalar, TargetGroupEncoding}` for `HybridDualCombiner` / `ClassicalPairingLaunch`).
//!   Decision: enforces `<Family>CollaboratorSet` subset-collaborator parity before activation (`SI-10`, `IC-05`).
//!   Dependency: `CompatibilityStatementFormDescriptor::uses_pairing_collaborators`.
//!   Outcome: returns `Err(InstallStageDeclarationError::SubsetCollaboratorMismatch { statement_form, required_collaborators })`.
//! - `BRANCH-COMPOSITION-CREDENTIAL-MISMATCH`: Condition: `CompatibilityStatementFormDescriptor::from_capability_choice(params.credential_form.capability_choice()) != params.compatibility_statement_form`, or any of `parameter_set_form`, `issuance_secret_form`, or `sidecar_entry_form` disagrees with `params.credential_form`.
//!   Decision: refuses misaligned credential capability or derivative product forms (`SI-10`, `IC-05`).
//!   Dependency: `CredentialForm::capability_choice`, `CompatibilityStatementFormDescriptor::from_capability_choice`, `ParameterSetFormDescriptor::credential_form`, `IssuanceSecretFormDescriptor::credential_form`, and `SidecarEntryFormDescriptor::credential_form`.
//!   Outcome: returns `Err(InstallStageDeclarationError::CredentialFormStatementMismatch)` or `Err(InstallStageDeclarationError::CredentialFormDerivativeMismatch)`.
//! - `BRANCH-COMPOSITION-ENVELOPE-OR-DELIVERY-MISMATCH`: Condition: `!params.envelope_algebra.admits_credential_form(params.credential_form)`, any envelope descriptor's `envelope_algebra()` disagrees with `params.envelope_algebra`, `params.envelope_product_form.credential_form() != Some(params.credential_form)`, `!params.verifier_form.admits_credential_form(params.credential_form)`, `delivery_statement_form` disagrees with `(verifier_form, credential_form)`, or `delivery_proof_form != params.delivery_statement_form.expected_proof_form()`.
//!   Decision: refuses incompatible envelope, identity-scope, or delivery-proof form pairings (`SI-10`, `IC-05`).
//!   Dependency: `EnvelopeAlgebraIdentifier::admits_credential_form`, `EnvelopePublicKeyFormDescriptor::envelope_algebra`, `EnvelopeSecretKeyFormDescriptor::envelope_algebra`, `PopStatementFormDescriptor::envelope_algebra`, `EnvelopeProductFormDescriptor::envelope_algebra`, `EnvelopeProductFormDescriptor::credential_form`, `VerifierForm::admits_credential_form`, `DeliveryStatementFormDescriptor::verifier_form`, `DeliveryStatementFormDescriptor::credential_form`, and `DeliveryStatementFormDescriptor::expected_proof_form`.
//!   Outcome: returns `Err(InstallStageDeclarationError::EnvelopeAlgebraCompositionMismatch)` or `Err(InstallStageDeclarationError::DeliveryVerifierCompositionMismatch)`.
//! - `BRANCH-COMPOSITION-GEOMETRY-SWARM-OR-PRINCIPAL-MISMATCH`: Condition: `piece_geometry_form.counter_layout() != piece_group_key_form.counter_layout()`, `swarm_locator_form.scheme_id() != commitment_scheme_id`, `candidate_peer_form.scheme_id() != commitment_scheme_id`, `merkle_root_form` (`PlaintextKeyed`/`Ciphertext`/`Sidecar`) disagrees with `commitment_scheme_id`, `signed_intent_form.principal_form() != principal_form`, `claim_voucher_form.principal_form() != principal_form`, `(principal_form, entitlement_id_form)` violates chain-form parity (`(EvmBytes20, EvmUint256)` vs `(ProtocolBytes64, ProtocolBytes64)` with `ProtocolBytes64` requiring `credential_form.capability_choice().uses_lattice_algebra()`), `!deployment_hash_card_form.admits_content_terms_form(content_terms_form)`, or `merkle_root_form.disclosure_mode()` is `Some(mode)` rejected by `deployment_hash_card_form.admits_disclosure_mode(mode)`.
//!   Decision: refuses misaligned cipher counter-layout, commitment-scheme, chain principal/entitlement, or hash-card terms/disclosure forms across composed families (`SI-10`, `IC-05`).
//!   Dependency: `PieceGeometryForm::counter_layout`, `PieceGroupKeyFormDescriptor::counter_layout`, `SwarmLocatorForm::scheme_id`, `CandidatePeerForm::scheme_id`, `MerkleRootForm::scheme_id`, `MerkleRootForm::disclosure_mode`, `SignedIntentFormDescriptor::principal_form`, `ClaimVoucherFormDescriptor::principal_form`, `CredentialForm::capability_choice`, `AlgebraicCapabilityChoice::uses_lattice_algebra`, `DeploymentHashCardFormDescriptor::admits_content_terms_form`, and `DeploymentHashCardFormDescriptor::admits_disclosure_mode`.
//!   Outcome: returns `Err(InstallStageDeclarationError::CounterLayoutCompositionMismatch)`, `Err(InstallStageDeclarationError::CommitmentSchemeCompositionMismatch)`, `Err(InstallStageDeclarationError::PrincipalFormCompositionMismatch)`, or `Err(InstallStageDeclarationError::HashCardCompositionMismatch)`.
//! - `BRANCH-COMPOSITION-FORM-VALID`: Condition: all nineteen composed families, four endpoint roles, subset collaborators, release-set admission, and cross-product form alignments hold.
//!   Decision: admits the composed installation form descriptor (`SI-09`, `SI-10`, `SI-12`, `IC-05`).
//!   Dependency: upstream form-descriptor projections across [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Ok(InstallCompositionFormDescriptor)`.
//!
//! Branches (`UpdateFormDescriptor::try_new`):
//! - `BRANCH-UPDATE-ZERO-SCHEMA-VERSION`: Condition: `params.from_config_version < MIN_CONFIG_SCHEMA_VERSION` or `params.to_config_version < MIN_CONFIG_SCHEMA_VERSION`.
//!   Decision: refuses zero-initialized schema version fields (`SI-17`, `IC-04`).
//!   Dependency: none.
//!   Outcome: returns `Err(InstallStageDeclarationError::ZeroConfigSchemaVersion)`.
//! - `BRANCH-UPDATE-INVALID-VERSION-TRANSITION`: Condition: versions are nonzero and violate `params.schema_transition` direction (`NoSchemaChange` with `to != from`, `ForwardAdditiveMigration` with `to <= from`, or `RollbackPreviousVersion` with `to >= from`).
//!   Decision: refuses mismatched schema migration direction fail-closed (`SI-17`, `IC-07`).
//!   Dependency: none.
//!   Outcome: returns `Err(InstallStageDeclarationError::InvalidUpdateVersionTransition { transition, from_version, to_version })`.
//! - `BRANCH-UPDATE-FORM-VALID`: Condition: both versions are `>= MIN_CONFIG_SCHEMA_VERSION` and satisfy `params.schema_transition`.
//!   Decision: admits the signed, atomic, reversible update form descriptor (`SI-04`, `SI-17`, `IC-02`, `IC-07`).
//!   Dependency: none.
//!   Outcome: returns `Ok(UpdateFormDescriptor)`.
//!
//! Branches (`RepairFormDescriptor::try_new`):
//! - `BRANCH-REPAIR-EMPTY-COMPONENTS`: Condition: `params.target_components.is_empty()`.
//!   Decision: refuses an empty repair target set (`SI-16`).
//!   Dependency: `BTreeSet::is_empty`.
//!   Outcome: returns `Err(InstallStageDeclarationError::EmptyRepairComponentSet)`.
//! - `BRANCH-REPAIR-FORM-VALID`: Condition: `params.target_components` contains at least one `RepairComponentKind`.
//!   Decision: admits the state-preserving repair form descriptor for `params.invoking_surface` (`SI-16`, `IC-07`).
//!   Dependency: `BTreeSet::is_empty`.
//!   Outcome: returns `Ok(RepairFormDescriptor)`.
//!
//! Branches (`OnboardingSecretFormDescriptor::try_new`):
//! - `BRANCH-ONBOARDING-SECRET-REFUSED`: Condition: `params.single_use_form.payload_kind() != SingleUsePayloadKind::Secret` or `params.single_use_form.custody_class() != Some(SecretCustodyClass::CustodyProtected)` or `params.commit_mode != SingleUseCommitMode::DurableStoreCustody`.
//!   Decision: refuses non-secret payloads, memory-only secret kinds, and non-custody commit modes so custody onboarding accepts only custody-protected single-use secrets (`SI-11`, `IC-04`).
//!   Dependency: `SingleUseFormDescriptor::payload_kind` and `SingleUseFormDescriptor::custody_class`.
//!   Outcome: returns `Err(InstallStageDeclarationError::InvalidOnboardingSecretForm { single_use_form, commit_mode })`.
//! - `BRANCH-ONBOARDING-SECRET-VALID`: Condition: `params.single_use_form` is a `SecretCustodyClass::CustodyProtected` secret form committed under `SingleUseCommitMode::DurableStoreCustody`.
//!   Decision: admits the onboarding secret form descriptor (`SI-11`, `IC-04`).
//!   Dependency: `SingleUseFormDescriptor::payload_kind` and `SingleUseFormDescriptor::custody_class`.
//!   Outcome: returns `Ok(OnboardingSecretFormDescriptor)`.
//!
//! Branches (`InstallStagePlanParams::try_new`):
//! - `BRANCH-PLAN-PARAMS-MODE-IDENTITY-MISMATCH`: Condition: `(params.operating_mode == InstallOperatingMode::CacheOnly && params.identity_onboarding != IdentityOnboardingMode::DisabledCacheOnly)` or `(params.operating_mode == InstallOperatingMode::FullNetworked && params.identity_onboarding == IdentityOnboardingMode::DisabledCacheOnly)`.
//!   Decision: enforces exact `SI-11`/`SI-20` separation between cache-only zero-identity mode and networked identity onboarding.
//!   Dependency: none.
//!   Outcome: returns `Err(InstallStageDeclarationError::CacheOnlyForbidsIdentityOnboarding { identity_onboarding })` or `Err(InstallStageDeclarationError::FullNetworkedRequiresIdentityOnboarding)`.
//! - `BRANCH-PLAN-PARAMS-FINALITY-MISMATCH`: Condition: `params.operation.requires_compensable_finality()` and `params.finality_mode != InstallStageFinalityMode::Compensable`.
//!   Decision: refuses non-compensable finality on operations requiring pre-change backup and rollback (`SI-08`, `SI-17`, `SI-18`, `IC-07`).
//!   Dependency: `InstallOperationKind::requires_compensable_finality`.
//!   Outcome: returns `Err(InstallStageDeclarationError::OperationRequiresCompensableFinality { operation, finality_mode })`.
//! - `BRANCH-PLAN-PARAMS-BOUNDS-VIOLATION`: Condition: `params.active_probe_timeout_millis` lies outside `[MIN_ACTIVE_PROBE_TIMEOUT_MILLIS, MAX_ACTIVE_PROBE_TIMEOUT_MILLIS]` or `params.checkpoint_lease_ttl_millis` lies outside `[MIN_CHECKPOINT_LEASE_TTL_MILLIS, MAX_CHECKPOINT_LEASE_TTL_MILLIS]`.
//!   Decision: refuses zero or unbounded probe-timeout or checkpoint-lease durations (`SI-13`, `SI-15`, `IC-07`).
//!   Dependency: none.
//!   Outcome: returns `Err(InstallStageDeclarationError::ActiveProbeTimeoutOutOfBounds { .. })` or `Err(InstallStageDeclarationError::CheckpointLeaseTtlOutOfBounds { .. })`.
//! - `BRANCH-PLAN-PARAMS-VALID`: Condition: operating mode, identity onboarding, operation finality, probe timeout, and checkpoint lease TTL all satisfy bounds and invariants.
//!   Decision: admits the validated `InstallStagePlanParams`.
//!   Dependency: `InstallOperationKind::requires_compensable_finality`.
//!   Outcome: returns `Ok(InstallStagePlanParams)`.
//!
//! Branches (`InstallStageMemberDeclaration::try_new`):
//! - `BRANCH-DECLARATION-NON-IRREVERSIBLE`: Condition: `!params.performs_irreversible_effect`.
//!   Decision: refuses non-irreversible declaration on write-path `install-stage-port`.
//!   Dependency: none.
//!   Outcome: returns `Err(InstallStageDeclarationError::NonIrreversibleStageDeclarationRefused)`.
//! - `BRANCH-DECLARATION-POST-EFFECT-REFUSAL-FINALITY`: Condition: `params.performs_irreversible_effect` and either (`params.refusal_can_follow_own_effect && !params.can_refuse_after_admission`) or (`params.refusal_can_follow_own_effect && params.finality_mode != InstallStageFinalityMode::Compensable`).
//!   Decision: refuses contradictory post-effect refusal without post-admission refusal capability and enforces that any irreversible member whose refusal can follow its own effect declares `InstallStageFinalityMode::Compensable` (`SI-08`, `SI-15`, `IC-07`).
//!   Dependency: none.
//!   Outcome: returns `Err(InstallStageDeclarationError::PostEffectRefusalWithoutRefusalCapability)` or `Err(InstallStageDeclarationError::PostEffectRefusalRequiresCompensableDeclaration { finality_mode })`.
//! - `BRANCH-DECLARATION-COMPENSABLE-MISSING-HANDLERS`: Condition: `params.finality_mode == InstallStageFinalityMode::Compensable` and (`!params.declares_idempotent_compensation` or `!params.declares_idempotent_finalizer`).
//!   Decision: refuses compensable declarations lacking either idempotent compensation or idempotent finalizer (`SI-08`, `IC-07`).
//!   Dependency: none.
//!   Outcome: returns `Err(InstallStageDeclarationError::CompensableMissingCompensationOrFinalizer { declares_compensation, declares_finalizer })`.
//! - `BRANCH-DECLARATION-EMPTY-COLLECTION`: Condition: any of `accepted_input_slots`, `emitted_output_slots`, `inner_families`, `cross_slot_relations`, `admitted_operations`, or `admitted_checkpoints` is empty.
//!   Decision: refuses incomplete static member declarations lacking declared slots, inner families, cross-slot relations, operations, or durable checkpoints.
//!   Dependency: `BTreeSet::is_empty`.
//!   Outcome: returns the corresponding empty-set `InstallStageDeclarationError` variant (`EmptyAcceptedInputSlots`, `EmptyEmittedOutputSlots`, `EmptyInnerFamilySet`, `EmptySlotRelationSet`, `EmptyOperationSet`, or `EmptyCheckpointSet`).
//! - `BRANCH-DECLARATION-OPERATION-FINALITY-MISMATCH`: Condition: any `operation` in `params.admitted_operations` satisfies `operation.requires_compensable_finality()` while `params.finality_mode != InstallStageFinalityMode::Compensable`.
//!   Decision: refuses non-compensable member declarations that admit operations requiring pre-change backup and rollback (`SI-08`, `SI-17`, `SI-18`, `IC-07`).
//!   Dependency: `InstallOperationKind::requires_compensable_finality`.
//!   Outcome: returns `Err(InstallStageDeclarationError::OperationRequiresCompensableFinality { operation, finality_mode })`.
//! - `BRANCH-DECLARATION-MISSING-CUSTODY-INNER-FAMILY`: Condition: `!params.inner_families.contains(&InstallStageInnerFamilyKind::IdempotencyStore)`, or (`params.accepted_input_slots.contains(&InstallStageInputSlot::OnboardingSecret)` and `!params.inner_families.contains(&InstallStageInnerFamilyKind::AtRestCipher)`).
//!   Decision: enforces injected durable idempotency store custody on every irreversible installation member and injected at-rest cipher custody whenever secret onboarding inputs are accepted (`SI-11`, `SI-15`, `IC-04`, `IC-07`).
//!   Dependency: `BTreeSet::contains`.
//!   Outcome: returns `Err(InstallStageDeclarationError::MissingRequiredInnerFamily { missing_family })`.
//! - `BRANCH-DECLARATION-UNDECLARED-INHERITANCE`: Condition: any `entry` in `params.output_inheritance` names an `output_slot` absent from `params.emitted_output_slots` or an `inherited_from_input_slot` absent from `params.accepted_input_slots`.
//!   Decision: enforces closed output-form inheritance strictly over declared input and output slots.
//!   Dependency: `BTreeSet::contains`.
//!   Outcome: returns `Err(InstallStageDeclarationError::UndeclaredOutputInheritanceSlot { output_slot, input_slot })`.
//! - `BRANCH-DECLARATION-VALID`: Condition: irreversibility, refusal-capability coherence, finality, compensation/finalizer parity, non-empty slot/family/relation/operation/checkpoint sets, operation-finality coherence, required custody inner families, and closed output inheritance all hold.
//!   Decision: admits the static `InstallStageMemberDeclaration`.
//!   Dependency: `InstallOperationKind::requires_compensable_finality`, `BTreeSet::is_empty`, and `BTreeSet::contains`.
//!   Outcome: returns `Ok(InstallStageMemberDeclaration)`.

mod error_fmt;
mod forms_basic;
mod forms_composition;
mod identifiers_core;
mod identifiers_stage;
mod interface;
mod interface_error;
mod interface_forms;
mod interface_identifiers_core;
mod interface_identifiers_stage;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_composition_and_decl;
mod plan_and_declaration;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_forms_basic;
#[cfg(test)]
mod test_forms_composition;
#[cfg(test)]
mod test_plan_and_declaration;
#[cfg(test)]
mod test_predicates;

pub use self::interface::{
    ArtifactSignatureScheme, ArtifactSignatureSchemeAdmissionReturn, ConfigurableEndpointRole,
    ConfigurableEndpointRoleAdmissionReturn, FirstRunClosureDisclosure,
    FirstRunClosureDisclosureAdmissionReturn, HealthProbeBasis, HealthProbeBasisAdmissionReturn,
    HealthReportFormDescriptor, IdentityOnboardingMode, IdentityOnboardingModeAdmissionReturn,
    InstallCheckpointKind, InstallCheckpointKindAdmissionReturn, InstallComposedFamilyRole,
    InstallComposedFamilyRoleAdmissionReturn, InstallCompositionFormDescriptor,
    InstallCompositionFormDescriptorConstructorParams, InstallCompositionFormDescriptorReturn,
    InstallConsentFormDescriptor, InstallConsentFormDescriptorConstructorParams,
    InstallConsentFormDescriptorReturn, InstallConsentItem, InstallConsentItemAdmissionReturn,
    InstallControlSurface, InstallControlSurfaceAdmissionReturn, InstallHealthState,
    InstallHealthStateAdmissionReturn, InstallOperatingMode, InstallOperatingModeAdmissionReturn,
    InstallOperationKind, InstallOperationKindAdmissionReturn, InstallStageCrashRepetitionBehavior,
    InstallStageCrashRepetitionBehaviorAdmissionReturn, InstallStageDeclarationDomain,
    InstallStageDeclarationDomainAdmissionReturn, InstallStageDeclarationEncodingVersion,
    InstallStageDeclarationEncodingVersionAdmissionReturn, InstallStageDeclarationError,
    InstallStageFinalityMode, InstallStageFinalityModeAdmissionReturn, InstallStageIdentifier,
    InstallStageIdentifierAdmissionReturn, InstallStageInnerFamilyKind,
    InstallStageInnerFamilyKindAdmissionReturn, InstallStageInputSlot,
    InstallStageInputSlotAdmissionReturn, InstallStageMemberDeclaration,
    InstallStageMemberDeclarationConstructorParams, InstallStageMemberDeclarationReturn,
    InstallStageOutputInheritance, InstallStageOutputSlot, InstallStageOutputSlotAdmissionReturn,
    InstallStagePlanParams, InstallStagePlanParamsConstructorParams, InstallStagePlanParamsReturn,
    InstallStageSlotRelation, InstallStageSlotRelationAdmissionReturn, InstallStoreRootKind,
    InstallStoreRootKindAdmissionReturn, MAX_ACTIVE_PROBE_TIMEOUT_MILLIS,
    MAX_CHECKPOINT_LEASE_TTL_MILLIS, MIN_ACTIVE_PROBE_TIMEOUT_MILLIS,
    MIN_CHECKPOINT_LEASE_TTL_MILLIS, MIN_CONFIG_SCHEMA_VERSION, OnboardingEntrySurface,
    OnboardingEntrySurfaceAdmissionReturn, OnboardingSecretFormDescriptor,
    OnboardingSecretFormDescriptorConstructorParams, OnboardingSecretFormDescriptorReturn,
    PlatformTargetFormDescriptor, PlatformTargetFormDescriptorConstructorParams,
    PlatformTargetFormDescriptorReturn, RedirectConsentDecision,
    RedirectConsentDecisionAdmissionReturn, RedirectFormDescriptor, RedirectScopeKind,
    RedirectScopeKindAdmissionReturn, RepairComponentKind, RepairComponentKindAdmissionReturn,
    RepairFormDescriptor, RepairFormDescriptorConstructorParams, RepairFormDescriptorReturn,
    ServiceFacilityKind, ServiceFacilityKindAdmissionReturn, ServiceLifecycleAction,
    ServiceLifecycleActionAdmissionReturn, StorePermissionScope,
    StorePermissionScopeAdmissionReturn, StoreRootLayoutFormDescriptor,
    StoreRootLayoutFormDescriptorConstructorParams, StoreRootLayoutFormDescriptorReturn,
    SubsetCollaboratorFamilyRole, SubsetCollaboratorFamilyRoleAdmissionReturn,
    SupportedPackageManager, SupportedPackageManagerAdmissionReturn, SwarmClientProvisioningMode,
    SwarmClientProvisioningModeAdmissionReturn, TargetCpuArchitecture,
    TargetCpuArchitectureAdmissionReturn, TargetOperatingSystem,
    TargetOperatingSystemAdmissionReturn, UninstallPreservationPolicy,
    UninstallPreservationPolicyAdmissionReturn, UpdateFormDescriptor,
    UpdateFormDescriptorConstructorParams, UpdateFormDescriptorReturn, UpdateSchemaTransitionKind,
    UpdateSchemaTransitionKindAdmissionReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    HealthReportFormDescriptorOverrides,
    InstallCompositionFormDescriptorConstructorParamsOverrides,
    InstallCompositionFormDescriptorOverrides,
    InstallConsentFormDescriptorConstructorParamsOverrides, InstallConsentFormDescriptorOverrides,
    InstallStageMemberDeclarationConstructorParamsOverrides,
    InstallStageMemberDeclarationOverrides, InstallStageOutputInheritanceOverrides,
    InstallStagePlanParamsConstructorParamsOverrides, InstallStagePlanParamsOverrides,
    OnboardingSecretFormDescriptorConstructorParamsOverrides,
    OnboardingSecretFormDescriptorOverrides,
    PlatformTargetFormDescriptorConstructorParamsOverrides, PlatformTargetFormDescriptorOverrides,
    RepairFormDescriptorConstructorParamsOverrides, RepairFormDescriptorOverrides,
    StoreRootLayoutFormDescriptorConstructorParamsOverrides,
    StoreRootLayoutFormDescriptorOverrides, UpdateFormDescriptorConstructorParamsOverrides,
    UpdateFormDescriptorOverrides, build_health_report_form_descriptor,
    build_install_composition_form_descriptor,
    build_install_composition_form_descriptor_constructor_params,
    build_install_consent_form_descriptor,
    build_install_consent_form_descriptor_constructor_params,
    build_install_stage_member_declaration,
    build_install_stage_member_declaration_constructor_params,
    build_install_stage_output_inheritance, build_install_stage_plan_params,
    build_install_stage_plan_params_constructor_params, build_onboarding_secret_form_descriptor,
    build_onboarding_secret_form_descriptor_constructor_params,
    build_platform_target_form_descriptor,
    build_platform_target_form_descriptor_constructor_params, build_repair_form_descriptor,
    build_repair_form_descriptor_constructor_params, build_store_root_layout_form_descriptor,
    build_store_root_layout_form_descriptor_constructor_params, build_update_form_descriptor,
    build_update_form_descriptor_constructor_params,
};
