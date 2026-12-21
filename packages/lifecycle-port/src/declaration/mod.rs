//! Operating-system lifecycle member identifier (`systemd`, `launchd`, `windows_service`, `scheduled_task`), single-instance lock and service persistence form descriptors, stage plan parameters, compensable or resumable finality declarations, and additive-versioned lifecycle command, single-use authorization, and outcome boundary product forms over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
//!
//! This leaf family-declaration and boundary-product folder sits at the root of `lifecycle-port` with zero process-boundary dependencies and owns the closed platform, privilege-scope, single-instance lock, service-operation, and `compensable`/`resumable` finality vocabulary exchanged across `lifecycle-port` sibling folders, the four OS service-lifecycle adapter packages (`adapter-lifecycle-systemd`, `adapter-lifecycle-launchd`, `adapter-lifecycle-windows-service`, `adapter-lifecycle-scheduled-task`), `install-stage-port`, `settings-catalogue`, `plan-orchestrator`, `apps/installer`, and `apps/daemon`.
//! Every boundary product crossing `lifecycle-port` pairs a closed bounded form descriptor with a private additive-versioned fixed-width canonical byte encoding (`1`-byte `LifecycleEncodingVersion` wire tag ahead of deterministic big-endian and zero-right-padded fixed-width fields), is constructed in production exclusively through its form encoder (`try_new`), and is read exclusively through its receipt-decoder conformance check (`decode_receipt`).
//! Single-use presence-confirmed mutation and lock-release authorizations wrap move-only `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`], lock leases and service transitions carry `FencingToken` and `ExecutionIdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`], holder principals and compatibility suites bind `PrincipalId` and `CompatibilitySuiteId` from [`protocol_products::deployment_identity`], authenticated daemon binaries bind `MerkleRootProduct` (`CtMerkle512Root`) from [`protocol_products::merkle_commitment`], and product fingerprints delegate to `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`].
//!
//! Requirements:
//! - `SI-06@v2`
//! - `IC-03@v2`
//!
//! Architectural surface and owned types:
//! - Width, duration, frame-ceiling, and digest-customization constants:
//!   - Framing and identifier widths: `LIFECYCLE_ENCODING_VERSION_TAG_BYTES` (`1`, single leading nonzero `u8` `LifecycleEncodingVersion` wire tag ahead of every product frame without multi-byte endian ambiguity), `MIN_LIFECYCLE_UNIT_NAME_BYTES` (`1`) and `MAX_LIFECYCLE_UNIT_NAME_BYTES` (`64`, refusing empty unit or lock names while fitting `systemd` units, `launchd` reverse-DNS labels, Windows SCM service names, and Task Scheduler task names in a fixed `64`-byte zero-right-padded slot), and `LIFECYCLE_CONFIRMATION_NONCE_BYTES` (`32`, `256`-bit single-use presence-confirmation and lock-release nonce width).
//!   - Lease and deadline bounds: `MIN_LIFECYCLE_LEASE_TTL_MILLIS` (`1_000`, `1` second minimum so single-instance lock leases cannot lapse before custody handoff) and `MAX_LIFECYCLE_LEASE_TTL_MILLIS` (`86_400_000`, `24` hours ceiling so crashed unrenewed locks cannot block reconciliation unboundedly), plus `MIN_LIFECYCLE_DEADLINE_MILLIS` (`500`, `500` milliseconds floor for local OS supervisor IPC) and `MAX_LIFECYCLE_DEADLINE_MILLIS` (`300_000`, `5` minutes ceiling bounding process-boundary OS service-manager calls).
//!   - Fixed `V1` product frame widths and pre-parse ceilings: `VERSIONED_EVM_LOCK_COMMAND_ENCODED_BYTES` (`107`), `VERSIONED_PROTOCOL_BYTES64_LOCK_COMMAND_ENCODED_BYTES` (`151`), `VERSIONED_EVM_SERVICE_COMMAND_ENCODED_BYTES` (`239`), `VERSIONED_PROTOCOL_BYTES64_SERVICE_COMMAND_ENCODED_BYTES` (`283`), `VERSIONED_EVM_AUTHORIZATION_ENCODED_BYTES` (`138`), `VERSIONED_PROTOCOL_BYTES64_AUTHORIZATION_ENCODED_BYTES` (`182`), `VERSIONED_EVM_LOCK_OUTCOME_ENCODED_BYTES` (`109`), `VERSIONED_PROTOCOL_BYTES64_LOCK_OUTCOME_ENCODED_BYTES` (`153`), `VERSIONED_EVM_SERVICE_OUTCOME_ENCODED_BYTES` (`241`), and `VERSIONED_PROTOCOL_BYTES64_SERVICE_OUTCOME_ENCODED_BYTES` (`285`).
//!   - Outer pre-parse allocation ceilings: `MAX_LIFECYCLE_COMMAND_ENCODED_BYTES` (`512`) and `MAX_LIFECYCLE_OUTCOME_ENCODED_BYTES` (`512`, bounding untrusted command and outcome buffers prior to field decoding while reserving headroom for additive encoding versions).
//!   - Transcript framing constants: `LIFECYCLE_DIGEST_HEADER_BYTES` (`2`, `[product_kind_tag, discriminant_wire_code]`), `LIFECYCLE_DIGEST_LENGTH_PREFIX_BYTES` (`4`, target-width-independent `u32` little-endian length prefix), `MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES` (`32_768`, bounding caller context to `32 KiB` so the worst-case `33_290`-byte transcript `2 + 4 + 32_768 + 4 + 512` fits strictly inside `MAX_DIGEST_CONTEXT_BYTE_LENGTH` (`65_536`) from [`boundary_wrappers::secret_wrapper`] and `u32::MAX`), and `LIFECYCLE_KEYED_DIGEST_CUSTOMIZATION` (`b"chaintorrent.lifecycle-port.digest.v1"`, non-empty `37`-byte `NIST SP 800-185` customization tag).
//! - Closed domain, encoding-version, member, platform, scope, operation, finality, and state identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<<Identifier>, LifecycleDeclarationError>`, delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved so zeroed memory never aliases a valid variant), and `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (`TryFrom<u8>`):
//!   - `LifecycleDeclarationDomain` (`LifecycleDeclarationDomainAdmissionReturn`; `Domain`, `EncodingVersion`, `Identifier`, `HostPlatform`, `PrivilegeScope`, `LockScope`, `TargetKind`, `OperationKind`, `FinalityMode`, `RefusalPosture`, `CrashRepetitionBehavior`, `RestartPolicy`, `AuthorizationKind`, `LockStatus`, `ServiceRegistrationState`, `ServiceRuntimeState`, `InputSlot`, `InheritedProperty`, `SlotRelation`, wire codes `1_u8..=19_u8`) typing unknown-spelling and unknown-wire-code refusals without holding domain names as text.
//!   - `LifecycleEncodingVersion` (`LifecycleEncodingVersionAdmissionReturn`; `V1`, spelling `"v1"`, wire code `1_u8`) identifying the additive private canonical encoding version prepended ahead of every lifecycle boundary product frame.
//!   - `LifecycleIdentifier` (`LifecycleIdentifierAdmissionReturn`; `Systemd`, `Launchd`, `WindowsService`, `ScheduledTask`, spellings `"systemd"`, `"launchd"`, `"windows_service"`, `"scheduled_task"`, wire codes `1_u8..=4_u8`), keeping host-platform and privilege-scope declarations inside each adapter's own `LifecycleMemberDeclaration` so adding a further member touches only `LifecycleIdentifier` in `lifecycle-port` and its selecting match at the composition root.
//!   - `LifecycleHostPlatform` (`LifecycleHostPlatformAdmissionReturn`; `Linux`, `MacOs`, `Windows`, spellings `"linux"`, `"macos"`, `"windows"`, wire codes `1_u8..=3_u8`), `LifecyclePrivilegeScope` (`LifecyclePrivilegeScopeAdmissionReturn`; `SystemElevated`, `UserPersistent`, spellings `"system_elevated"`, `"user_persistent"`, wire codes `1_u8`, `2_u8`), `LifecycleLockScope` (`LifecycleLockScopeAdmissionReturn`; `MachineSingleInstance`, `UserPrincipalSingleInstance`, spellings `"machine_single_instance"`, `"user_principal_single_instance"`, wire codes `1_u8`, `2_u8`), and `LifecycleTargetKind` (`LifecycleTargetKindAdmissionReturn`; `SingleInstanceLock`, `DaemonService`, spellings `"single_instance_lock"`, `"daemon_service"`, wire codes `1_u8`, `2_u8`).
//!   - `LifecycleOperationKind` (`LifecycleOperationKindAdmissionReturn`; `AcquireLock`, `ReleaseLock`, `InspectLock`, `InstallService`, `StartService`, `StopService`, `RestartService`, `EnableService`, `InspectService`, `RemoveService`, `FinalizeService`, `CompensateService`, snake-case spellings, wire codes `1_u8..=12_u8`), exposing `const fn target_kind(self) -> LifecycleTargetKind`, `const fn is_irreversible_mutation(self) -> bool`, and consuming narrowing `const fn into_narrowing(self) -> LifecycleOperationNarrowing`:
//!     - Narrowed closed subsets (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL`, `name`, `target_kind`, and infallible widening `const fn into_operation_kind(self) -> LifecycleOperationKind`): `LifecycleInspectionOperation` (`InspectLock`, `InspectService`), `LifecyclePrimaryMutationOperation` (`AcquireLock`, `ReleaseLock`, `InstallService`, `StartService`, `StopService`, `RestartService`, `EnableService`, `RemoveService`), and `LifecycleSagaCompletionOperation` (`FinalizeService`, `CompensateService`, with `const fn required_execution_scope(self) -> ExecutionIdempotencyScopeKind` mapping `FinalizeService` to `SagaFinalizer` and `CompensateService` to `SagaCompensation` from [`boundary_wrappers::idempotency_primitives`]).
//!     - Closed consuming narrowing sum `LifecycleOperationNarrowing` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating `Inspection(LifecycleInspectionOperation)`, `PrimaryMutation(LifecyclePrimaryMutationOperation)`, and `SagaCompletion(LifecycleSagaCompletionOperation)`.
//!   - `LifecycleFinalityMode` (`LifecycleFinalityModeAdmissionReturn`; `Compensable`, `Resumable`, spellings `"compensable"`, `"resumable"`, wire codes `1_u8`, `2_u8`, omitting `Terminal` because every OS lock and service persistence mutation is either provisional/reversible during install and update sagas or idempotently retried to completion once committed, with `const fn requires_compensation_and_finalizer(self) -> bool`), `LifecycleRefusalPosture` (`LifecycleRefusalPostureAdmissionReturn`; `PreEffectOnly`, `MayFollowOwnEffect`, spellings `"pre_effect_only"`, `"may_follow_own_effect"`, wire codes `1_u8`, `2_u8`), and `LifecycleCrashRepetitionBehavior` (`LifecycleCrashRepetitionBehaviorAdmissionReturn`; `DeduplicatedByServiceState`, `MayRepeatAfterCrash`, spellings `"deduplicated_by_service_state"`, `"may_repeat_after_crash"`, wire codes `1_u8`, `2_u8`).
//!   - Service policy, authorization, and lock status identifiers: `LifecycleRestartPolicy` (`LifecycleRestartPolicyAdmissionReturn`; `OnFailure`, `Always`, `Never`, spellings `"on_failure"`, `"always"`, `"never"`, wire codes `1_u8..=3_u8`), `LifecycleAuthorizationKind` (`LifecycleAuthorizationKindAdmissionReturn`; `PresenceConfirmedMutation`, `LockLeaseRelease`, spellings `"presence_confirmed_mutation"`, `"lock_lease_release"`, wire codes `1_u8`, `2_u8`), and `LifecycleLockStatus` (`LifecycleLockStatusAdmissionReturn`; `HeldByCaller`, `Unlocked`, `HeldByOtherInstance`, spellings `"held_by_caller"`, `"unlocked"`, `"held_by_other_instance"`, wire codes `1_u8..=3_u8`).
//!   - Service registration and runtime state identifiers: `LifecycleServiceRegistrationState` (`LifecycleServiceRegistrationStateAdmissionReturn`; `NotInstalled`, `InstalledDisabled`, `InstalledEnabled`, `ProvisionalPendingFinalize`, snake-case spellings, wire codes `1_u8..=4_u8`) and `LifecycleServiceRuntimeState` (`LifecycleServiceRuntimeStateAdmissionReturn`; `Stopped`, `Starting`, `Running`, `Stopping`, `Failed`, snake-case spellings, wire codes `1_u8..=5_u8`).
//!   - Provenance and cross-slot relation identifiers: `LifecycleInputSlot` (`LifecycleInputSlotAdmissionReturn`; `Command`, `Authorization`, spellings `"command"`, `"authorization"`, wire codes `1_u8`, `2_u8`), `LifecycleInheritedProperty` (`LifecycleInheritedPropertyAdmissionReturn`; `HostPlatform`, `PrivilegeScope`, `LockScope`, `PrincipalIdForm`, `SuiteIdForm`, `BinaryRootCodec`, snake-case spellings, wire codes `1_u8..=6_u8`) paired in `LifecycleInheritedFieldBinding { pub source_slot: LifecycleInputSlot, pub property: LifecycleInheritedProperty }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), and `LifecycleSlotRelation` (`LifecycleSlotRelationAdmissionReturn`; `MatchingPrincipalUnitAndFencingFloor`, spelling `"matching_principal_unit_and_fencing_floor"`, wire code `1_u8`).
//!   - Closed non-empty scope, principal, and declared-set field identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL`, `name`): `LifecyclePrivilegeScopeAdmission` (`SystemElevatedOnly`, `UserPersistentOnly`, `SystemElevatedAndUserPersistent`), `LifecycleLockScopeAdmission` (`MachineSingleInstanceOnly`, `UserPrincipalSingleInstanceOnly`, `MachineAndUserPrincipalSingleInstance`), `LifecyclePrincipalWidthAdmission` (`EvmBytes20Only`, `ProtocolBytes64Only`, `EvmBytes20AndProtocolBytes64`), and `LifecycleDeclaredSetField` (`AcceptedPrivilegeScopes`, `AcceptedLockScopes`, `AcceptedPrincipalIdForms`, `AcceptedSuiteIdForms`, `AcceptedBinaryRootCodecs`, `AcceptedOperations`, `AcceptedCommandForms`, `AcceptedAuthorizationSlots`, `EmittedOutcomeForms`, `AcceptedFinalityModes`, snake-case spellings).
//!   - Closed invariant-preserving finality sums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `LifecycleCompensableRefusalSpec` (`NeverAfterAdmission`, `PreEffectOnlyAfterAdmission`, `MayFollowOwnEffectAfterAdmission`, `ALL`, `name`), `LifecycleFinalitySpec` (`Compensable { refusal_spec: LifecycleCompensableRefusalSpec, default_crash_repetition: LifecycleCrashRepetitionBehavior }`, `Resumable { admits_pre_effect_refusal_after_admission: bool, default_crash_repetition: LifecycleCrashRepetitionBehavior }`), and `LifecycleMemberFinalityProfile` (`CompensableOnly { refusal_spec, default_crash_repetition }`, `ResumableOnly { admits_pre_effect_refusal_after_admission, default_crash_repetition }`, `CompensableAndResumable { primary_finality: LifecycleFinalitySpec }`).
//! - Closed bounded form descriptors and per-slot form bundle (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `LifecycleCommandFormDescriptor`:
//!     - `SingleInstanceLock { host_platform: LifecycleHostPlatform, privilege_scope: LifecyclePrivilegeScope, lock_scope: LifecycleLockScope, principal_id_form: PrincipalIdFormDescriptor }` (`107` or `151` versioned bytes).
//!     - `DaemonService { host_platform: LifecycleHostPlatform, privilege_scope: LifecyclePrivilegeScope, lock_scope: LifecycleLockScope, principal_id_form: PrincipalIdFormDescriptor, suite_id_form: CompatibilitySuiteIdFormDescriptor, binary_root_codec: MerkleCodecKind }` (`239` or `283` versioned bytes).
//!     - Exposes `const fn target_kind(self) -> LifecycleTargetKind`, `host_platform`, `privilege_scope`, `lock_scope`, `principal_id_form`, `suite_id_form`, `binary_root_form` (`Some(MerkleRootForm::PlaintextPublic { codec_kind })` on `DaemonService`, `None` on `SingleInstanceLock`), and `const fn encoded_byte_length(self) -> usize`.
//!   - `LifecycleAuthorizationFormDescriptor { pub authorization_kind: LifecycleAuthorizationKind, pub privilege_scope: LifecyclePrivilegeScope, pub lock_scope: LifecycleLockScope, pub principal_id_form: PrincipalIdFormDescriptor }`, exposing `const fn encoded_byte_length(self) -> usize` (`138` or `182`) and `const fn single_use_form_descriptor(self) -> SingleUseFormDescriptor` mapping onto `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, declared_byte_length: self.encoded_byte_length() }` from [`boundary_wrappers::single_use_wrapper`] (using `PublicUnscoped` so single-use authorizations enter `SingleUseCommitMode::DurableStoreCustody` without triggering memory-only secret persistence refusal).
//!   - `LifecycleAuthorizationSlotForm` (`Absent`, `Required(LifecycleAuthorizationFormDescriptor)`) and `LifecycleInputFormBundle { pub command_form: LifecycleCommandFormDescriptor, pub authorization_slot: LifecycleAuthorizationSlotForm }`.
//!   - `LifecycleOutcomeFormDescriptor`:
//!     - `LockOutcome { host_platform: LifecycleHostPlatform, privilege_scope: LifecyclePrivilegeScope, lock_scope: LifecycleLockScope, principal_id_form: PrincipalIdFormDescriptor, provisional: bool }` (`109` or `153` versioned bytes).
//!     - `ServiceOutcome { host_platform: LifecycleHostPlatform, privilege_scope: LifecyclePrivilegeScope, lock_scope: LifecycleLockScope, principal_id_form: PrincipalIdFormDescriptor, suite_id_form: CompatibilitySuiteIdFormDescriptor, binary_root_codec: MerkleCodecKind, provisional: bool }` (`241` or `285` versioned bytes).
//!     - Exposes `target_kind`, `host_platform`, `privilege_scope`, `lock_scope`, `principal_id_form`, `suite_id_form`, `binary_root_form`, `is_provisional`, `encoded_byte_length`, and `const fn inherited_fields(self) -> &'static [LifecycleInheritedFieldBinding]` binding every input-dependent property to `LifecycleInputSlot::Command`.
//! - Validated unit-name, finality-declaration, stage-plan-parameter, and member-declaration value objects (each keeping private fields and pairing an infallible `new` constructor over closed invariant-preserving sums with a fallible `try_new` boundary constructor):
//!   - `LifecycleUnitName` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`): private `String` bounded to `MIN_LIFECYCLE_UNIT_NAME_BYTES..=MAX_LIFECYCLE_UNIT_NAME_BYTES` (`1..=64`), admitting lowercase ASCII `[a-z0-9._-]` beginning with `[a-z0-9]` and containing zero `..` sequences (preventing path traversal and unit-syntax injection across `systemd`, `launchd`, Windows SCM, and Task Scheduler), constructed via `LifecycleUnitName::try_new(params: LifecycleUnitNameConstructorParams) -> LifecycleUnitNameTryNewReturn` and exposing `as_str(&self) -> &str` and `as_bytes(&self) -> &[u8]`.
//!   - `LifecycleFinalityDeclaration` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): constructed infallibly via `LifecycleFinalityDeclaration::new(params: LifecycleFinalityVerifiedParams) -> Self` (`LifecycleFinalityVerifiedParams { pub spec: LifecycleFinalitySpec }`) or at a boundary via `LifecycleFinalityDeclaration::try_new(params: LifecycleFinalityBoundaryParams) -> LifecycleFinalityDeclarationTryNewReturn`, exposing `finality_mode`, `refusal_posture`, `default_crash_repetition`, `can_refuse_after_admission`, and `refusal_can_follow_own_effect`.
//!   - `LifecycleStagePlanParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     - Constructed infallibly via `LifecycleStagePlanParams::new(params: LifecycleStagePlanVerifiedParams) -> Self` over `LifecycleStageEffectSpec` (`Inspection { operation: LifecycleInspectionOperation }`, `CompensableMutation { operation: LifecyclePrimaryMutationOperation, authorization: LifecycleStageAuthorizationSpec, crash_repetition_admitted: bool }`, `ResumableMutation { operation: LifecyclePrimaryMutationOperation, authorization: LifecycleStageAuthorizationSpec, crash_repetition_admitted: bool }`, `SagaCompletion { operation: LifecycleSagaCompletionOperation, authorization: LifecycleStageAuthorizationSpec, crash_repetition_admitted: bool }`, where `LifecycleStageAuthorizationSpec` is `Absent` or `Required { authorization_kind: LifecycleAuthorizationKind, slot_relation: Option<LifecycleSlotRelation> }`).
//!     - Constructed at an unvalidated boundary via `LifecycleStagePlanParams::try_new(params: LifecycleStagePlanBoundaryParams) -> LifecycleStagePlanParamsTryNewReturn`.
//!     - Exposes `operation`, `host_platform`, `privilege_scope`, `lock_scope`, `principal_id_form`, `suite_id_form`, `binary_root_codec`, `binary_root_form`, `authorization_slot`, `slot_relation`, `finality_mode`, `is_irreversible_effect`, `crash_repetition_admitted`, `expected_command_form`, `expected_input_forms`, and `computed_outcome_form`.
//!   - `LifecycleMemberDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     - Constructed infallibly via `LifecycleMemberDeclaration::new(params: LifecycleMemberDeclarationParams) -> Self` over `identifier: LifecycleIdentifier`, `host_platform: LifecycleHostPlatform`, `privilege_admission: LifecyclePrivilegeScopeAdmission`, `lock_admission: LifecycleLockScopeAdmission`, `principal_admission: LifecyclePrincipalWidthAdmission`, `finality_profile: LifecycleMemberFinalityProfile`, and `crash_repeating_primary_mutations: BTreeSet<LifecyclePrimaryMutationOperation>`, or at a boundary via `LifecycleMemberDeclaration::try_new(params: LifecycleMemberDeclarationBoundaryParams) -> LifecycleMemberDeclarationTryNewReturn`.
//!     - Exposes `identifier`, `host_platform`, `accepted_privilege_scopes`, `accepted_lock_scopes`, `accepted_principal_id_forms`, `accepted_suite_id_forms`, `accepted_binary_root_codecs`, `accepted_operations`, `accepted_command_forms`, `accepted_authorization_slots`, `emitted_outcome_forms`, `accepted_finality_modes`, `finality_declaration`, `crash_repeating_operations`, `crash_repetition_for_operation`, and `const fn has_inner_family_selections(&self) -> bool` (`false`, because OS lifecycle adapters receive holder-scoped collaborators directly from the composition root rather than selecting inner stage families).
//! - Typed views, owned boundary product wrappers, and family invocation envelopes:
//!   - `LifecycleCommandProduct` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) over `LifecycleLockCommandView`, `LifecycleServiceCommandView`, and `LifecycleCommandView` (`LifecycleCommandView::form_descriptor`), keeping private `form_descriptor: LifecycleCommandFormDescriptor` and `LifecycleEncodingVersion::V1`-prefixed `encoding: Vec<u8>`, exposing `try_new`, `form_descriptor`, `decode_receipt`, `keyed_digest`, `input_fingerprint`, and `#[cfg(any(test, feature = "test-support"))]` borrow-only `encoded_bytes(&self) -> &[u8]`.
//!   - Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`) `SingleUseLifecycleAuthorizationProduct` over `LifecycleAuthorizationView` (`LifecycleAuthorizationView::form_descriptor`) and `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`]:
//!     Exposes `try_new`, `form_descriptor`, `single_use_form_descriptor`, borrow-only standalone and relational `decode_receipt` (over `LifecycleAuthorizationReceiptParams<'a> { pub accepted_form: LifecycleAuthorizationFormDescriptor, pub expected_command: Option<LifecycleExpectedCommandRelation<'a>> }`), borrow-only `keyed_digest` and `input_fingerprint`, consuming `commit(self, params: SingleUseCommitParams) -> SingleUseLifecycleAuthorizationCommitReturn` returning `SingleUseLifecycleAuthorizationCommitOutcome { pub commit_receipt: SingleUseCommitReceipt, pub authorization_view: LifecycleAuthorizationView }` or move-only `SingleUseLifecycleAuthorizationCommitError` (`reason`, `into_unconsumed`), descriptor-only `Debug` and `Display`, and `#[cfg(any(test, feature = "test-support"))]` borrow-only `encoded_bytes(&self) -> &[u8]`, `subtle::ConstantTimeEq`, `PartialEq`, and `Eq`.
//!   - `LifecycleOutcomeProduct` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) over `LifecycleLockOutcomeView`, `LifecycleServiceOutcomeView`, and `LifecycleOutcomeView` (`LifecycleOutcomeView::form_descriptor`), keeping private `form_descriptor: LifecycleOutcomeFormDescriptor` and `LifecycleEncodingVersion::V1`-prefixed `encoding: Vec<u8>`, exposing `try_new`, `form_descriptor`, `decode_receipt`, `to_settled_output_slot` (producing a `OutputSlotCustodyMode::PublicMultiUse` `SettledOutputSlot` from [`boundary_wrappers::idempotency_primitives`]), `decode_from_outcome_slot` (validating `OutputSlotCustodyMode::PublicMultiUse` and full `V1` receipt conformance on durable replay), `keyed_digest`, and `input_fingerprint`.
//!   - Family call and port envelopes: move-only `LifecycleFamilyInput { pub command: LifecycleCommandProduct, pub authorization: Option<SingleUseLifecycleAuthorizationProduct> }` (with non-consuming `input_forms(&self) -> LifecycleInputFormBundle`, descriptor-only `Debug`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`), `LifecycleInvocationEnvelope` (`Fresh(LifecycleFamilyInput)`, `ResumeByKey`), and `LifecycleFamilyOutput { pub outcome: LifecycleOutcomeProduct }` (`Clone`, `Debug`, `PartialEq`, `Eq`).
//! - Secret-free uniquely owned thread-safe error `LifecycleDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - Callee-error, version, framing, and identifier variants: `SecretWrapper(SecretWrapperError)`, `SingleUseWrapper(SingleUseWrapperError)`, `IdempotencyPrimitive(IdempotencyPrimitiveError)`, `DeploymentIdentity(DeploymentIdentityError)`, `MerkleCommitment(MerkleCommitmentError)`, `EmptyProductEncoding`, `EncodedFrameExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `UnsupportedEncodingVersion { wire_code: u8 }`, `InvalidEncodedFrameLength { expected_bytes: usize, actual_bytes: usize }`, `NonCanonicalBooleanByte { byte: u8 }`, `NonCanonicalUnitNamePadding`, `UnknownIdentifierName { domain: LifecycleDeclarationDomain, unrecognized_name: String }`, `UnknownWireCode { domain: LifecycleDeclarationDomain, wire_code: u8 }`, `DigestContextExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, and `DigestTranscriptLengthOverflow { context_bytes: usize, encoding_bytes: usize }`.
//!   - Domain, value, form, and relational variants: `InvalidUnitName { byte_length: usize }`, `LeaseTtlOutOfBounds { lease_ttl_millis: u64 }`, `OperationDeadlineOutOfBounds { operation_deadline_millis: u64 }`, `ZeroConfirmationNonce`, `ZeroTimestamp`, `CommandFormMismatch { expected_form: LifecycleCommandFormDescriptor, actual_form: LifecycleCommandFormDescriptor }`, `AuthorizationFormMismatch { expected_form: LifecycleAuthorizationFormDescriptor, actual_form: LifecycleAuthorizationFormDescriptor }`, `OutcomeFormMismatch { expected_form: LifecycleOutcomeFormDescriptor, actual_form: LifecycleOutcomeFormDescriptor }`, `UnsupportedBinaryMerkleRootForm { actual_form: MerkleRootForm }`, `InstalledServiceMissingBinaryCommitment { registration_state: LifecycleServiceRegistrationState }`, `NotInstalledServiceCarriesBinaryCommitment`, `UnexpectedOutcomeSlotCustodyMode { actual_mode: OutputSlotCustodyMode }`, and `AuthorizationCommandRelationMismatch`.
//!   - Finality and plan-parameter variants: `ResumableFinalityForbidsPostEffectRefusal`, `InconsistentPostAdmissionRefusalDeclaration`, `InspectionOperationForbidsFinalityMode { operation: LifecycleOperationKind }`, `InspectionOperationForbidsAuthorizationSlot { operation: LifecycleOperationKind }`, `MutatingOperationRequiresFinalityMode { operation: LifecycleOperationKind }`, `SagaCompletionRequiresResumableFinality { operation: LifecycleOperationKind }`, `SlotRelationWithoutAuthorizationSlot`, and `AuthorizationScopeDisagreesWithStagePlan`.
//!   - Member-declaration variants: `EmptyDeclaredSet { field: LifecycleDeclaredSetField }`, `CompensableMemberMissingSagaOperations`, `PrimaryFinalityNotAdmitted { finality_mode: LifecycleFinalityMode }`, `NonMutatingCrashRepetitionOperation { operation: LifecycleOperationKind }`, `UnadmittedCrashRepetitionOperation { operation: LifecycleOperationKind }`, and `InconsistentDeclaredFormSets`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Borrow-only raw-byte projections `LifecycleCommandProduct::encoded_bytes(&self) -> &[u8]` (borrowing `self.encoding.as_slice()`) and `SingleUseLifecycleAuthorizationProduct::encoded_bytes(&self) -> &[u8]` (delegating to `SingleUseWrapper::expose_secret_bytes` without copying, decoding, or consuming move-only `self`).
//!   - Owned-object `Overrides` and `build_*` builders for every struct, view, constructor/boundary/receipt/digest parameter object (handing borrows ahead of `Overrides`), `LifecycleFamilyInput`, `LifecycleFamilyOutput`, named relational input pair `RelatedLifecycleInputPair { pub command: LifecycleCommandProduct, pub authorization: SingleUseLifecycleAuthorizationProduct }` (`RelatedLifecycleInputPairOverrides`, `build_related_lifecycle_input_pair`), and real validated instances (`build_lifecycle_unit_name`, `build_lifecycle_finality_declaration`, `build_lifecycle_stage_plan_params`, `build_lifecycle_member_declaration`, `build_lifecycle_command_product`, `build_single_use_lifecycle_authorization_product`, `build_lifecycle_outcome_product`), plus untrusted byte-wrapping helpers (`wrap_untrusted_lifecycle_command_bytes`, `wrap_untrusted_single_use_lifecycle_authorization_bytes`, `wrap_untrusted_lifecycle_outcome_bytes`) for fuzz and malformed-encoding receipt tests.
//!   - Custom `SingleUseFormDescriptor` byte wrapper `try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form(form_descriptor: LifecycleAuthorizationFormDescriptor, single_use_form_descriptor: SingleUseFormDescriptor, raw_bytes: &[u8]) -> SingleUseLifecycleAuthorizationTryNewReturn`, deterministic `SecretCustodyClass::MemoryOnly` authorization builder `build_memory_only_single_use_lifecycle_authorization_product(base_view: &LifecycleAuthorizationView) -> SingleUseLifecycleAuthorizationProduct`, and deterministic just-out-of-bounds `LifecycleEncodingVersion::V1` wire-frame fixture builders `build_out_of_bounds_lifecycle_command_products(base_view: &LifecycleCommandView) -> Vec<LifecycleCommandProduct>` and `build_out_of_bounds_single_use_lifecycle_authorizations(base_view: &LifecycleAuthorizationView) -> Vec<SingleUseLifecycleAuthorizationProduct>` (reusing the field-offset computation of the malformed-frame corruption helpers).
//!   - Multi-sample seeded `proptest` form builders (`arb_lifecycle_command_product_for_form`, `arb_lifecycle_command_product`, `arb_single_use_lifecycle_authorization_for_form`, `arb_single_use_lifecycle_authorization`, `arb_related_lifecycle_input_pair`, `arb_lifecycle_outcome_product_for_form`, `arb_lifecycle_outcome_product`) covering every closed form-descriptor variant, boundary extreme (`1`- and `64`-byte unit names, `MIN`/`MAX` lease TTL and deadline bounds, `EvmBytes20` and `ProtocolBytes64` principals, installed vs. uninstalled outcomes, provisional vs. committed forms), seeded interior ranges, and matching `RelatedLifecycleInputPair` values.
//!   - Shrinking malformed-encoding `proptest` generators (`arb_malformed_lifecycle_command_product`, `arb_malformed_single_use_lifecycle_authorization`, `arb_mismatched_lifecycle_input_pair`, `arb_malformed_lifecycle_outcome_product`) composing empty buffers, unsupported `LifecycleEncodingVersion` wire codes, wrong frame lengths, non-canonical boolean or zero-padding bytes, all-zero principals/suites/roots/nonces/tokens/timestamps, out-of-range lease TTLs and deadlines, installed/uninstalled binary-commitment contradictions, and cross-slot principal/unit/fencing-floor mismatches wrapped under valid form descriptors.
//!   - Reusable four-slot form conformance runner `run_lifecycle_declaration_form_conformance(deps: &LifecycleFormConformanceDeps, params: LifecycleFormConformanceParams, payload: LifecycleFormConformancePayload) -> LifecycleFormConformanceReturn` (`Result<LifecycleFormConformanceSuccessReturn, LifecycleFormConformanceError>`) replaying persisted `LifecycleDeclarationRegressionCase` fixtures (`LifecycleProductSample`, `LifecycleFormConformanceCheck` with `ALL` and `name`, reconstructing `!Clone` `SingleUseLifecycleAuthorizationProduct` on each pass) ahead of seeded `proptest` runs.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/declaration.rs` in `packages/lifecycle-port/fuzz` exercising only the public and `test-support` surface across `LifecycleCommandProduct::decode_receipt`, standalone and relational `SingleUseLifecycleAuthorizationProduct::decode_receipt`, `LifecycleOutcomeProduct::decode_receipt`, `LifecycleOutcomeProduct::decode_from_outcome_slot`, `LifecycleUnitName::try_new`, `LifecycleFinalityDeclaration::try_new`, `LifecycleStagePlanParams::try_new`, `LifecycleMemberDeclaration::try_new`, and every closed identifier's `try_from_name` and `try_from_wire_code` admissions, seeded from the folder's `arb_malformed_*` generators with reduced failing inputs persisted as `LifecycleDeclarationRegressionCase` fixtures replayed by the unit tests.
//!
//! Branches (canonical closed-set ordering across all lifecycle identifiers, narrowed subsets, admission sets, form descriptors, and conformance checks):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set members of every parameterless identifier (`ALL`), narrowed operation subset, closed admission subset, `LifecycleDeclaredSetField`, parameterized form descriptor (`LifecycleCommandFormDescriptor`, `LifecycleAuthorizationFormDescriptor`, `LifecycleAuthorizationSlotForm`, `LifecycleInputFormBundle`, `LifecycleOutcomeFormDescriptor`), or `#[cfg(any(test, feature = "test-support"))]` `LifecycleFormConformanceCheck` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending declaration (and `wire_code`, where wire-coded) order matching `ALL`, and orders parameterized descriptors by variant in declared order then by fields in declared order.
//!   Dependency: `Ord::cmp` and each wire-coded identifier's `wire_code`.
//!   Outcome: every `ALL` slice is strictly ascending under `Ord` and `wire_code`, collecting reversed `ALL` into `BTreeSet` reproduces `ALL`, and parameterized descriptors order deterministically by variant then field.
//!
//! Branches (closed-set `name`, `try_from_name`, `wire_code`, and `try_from_wire_code` across all wire-coded identifiers, plus `name` on narrowed subsets, admission enums, and `LifecycleDeclaredSetField`):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of `LifecycleDeclarationDomain`, `LifecycleEncodingVersion`, `LifecycleIdentifier`, `LifecycleHostPlatform`, `LifecyclePrivilegeScope`, `LifecycleLockScope`, `LifecycleTargetKind`, `LifecycleOperationKind`, `LifecycleFinalityMode`, `LifecycleRefusalPosture`, `LifecycleCrashRepetitionBehavior`, `LifecycleRestartPolicy`, `LifecycleAuthorizationKind`, `LifecycleLockStatus`, `LifecycleServiceRegistrationState`, `LifecycleServiceRuntimeState`, `LifecycleInputSlot`, `LifecycleInheritedProperty`, `LifecycleSlotRelation`, `LifecycleDeclaredSetField`, narrowed operation subsets, or non-empty admission subsets is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target wire-coded identifier's `ALL` slice.
//!   Decision: total spelling comparison across `ALL` locates the unique owning variant. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target wire-coded identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed at the text boundary. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(LifecycleDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of a wire-coded lifecycle identifier is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`1_u8..=N_u8`). Dependency: none.
//!   Outcome: returns the variant's nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: total wire-code check across `ALL` selects the owning variant. Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (`0_u8` or out-of-range code).
//!   Decision: wire-code check rejects unrecognized or zero wire code fail-closed. Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(LifecycleDeclarationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`LifecycleFinalityMode::requires_compensation_and_finalizer`):
//! - `BRANCH-FINALITY-MODE-REQUIRES-SAGA-WIRING`: Condition: `self` equals `LifecycleFinalityMode::Compensable`.
//!   Decision: exhaustive `match` identifies provisional stages requiring both an idempotent finalizer and an idempotent compensation wired in the plan. Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-FINALITY-MODE-RESUMABLE-NO-SAGA-WIRING`: Condition: `self` equals `LifecycleFinalityMode::Resumable`.
//!   Decision: exhaustive `match` identifies stages retried to completion under their key with zero compensation or finalizer wiring. Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`LifecycleOperationKind::target_kind`, `is_irreversible_mutation`, `into_narrowing`, and narrowed subset projections and widenings):
//! - `BRANCH-OPERATION-PROJECTIONS`: Condition: any `LifecycleOperationKind` variant (or narrowed `LifecycleInspectionOperation`, `LifecyclePrimaryMutationOperation`, or `LifecycleSagaCompletionOperation`) is queried for `target_kind`, `is_irreversible_mutation`, `required_execution_scope`, or `into_operation_kind`.
//!   Decision: exhaustive `match` classifies `AcquireLock`, `ReleaseLock`, and `InspectLock` as `SingleInstanceLock` and the nine service operations as `DaemonService`; marks `InspectLock` and `InspectService` as `false` on `is_irreversible_mutation` and the remaining ten operations as `true`; maps `FinalizeService` to `ExecutionIdempotencyScopeKind::SagaFinalizer` and `CompensateService` to `ExecutionIdempotencyScopeKind::SagaCompensation` from [`boundary_wrappers::idempotency_primitives`]; and widens narrowed subsets infallibly to `LifecycleOperationKind` preserving spelling identity. Dependency: none.
//!   Outcome: returns the exact `LifecycleTargetKind`, `bool`, `ExecutionIdempotencyScopeKind`, or widened `LifecycleOperationKind`.
//! - `BRANCH-OPERATION-NARROW-INSPECTION`: Condition: `self` is `LifecycleOperationKind::InspectLock` or `LifecycleOperationKind::InspectService`.
//!   Decision: one exhaustive consuming `match` maps `self` onto `LifecycleInspectionOperation` with zero runtime re-checks. Dependency: none.
//!   Outcome: returns `LifecycleOperationNarrowing::Inspection(LifecycleInspectionOperation)`.
//! - `BRANCH-OPERATION-NARROW-PRIMARY-MUTATION`: Condition: `self` is `AcquireLock`, `ReleaseLock`, `InstallService`, `StartService`, `StopService`, `RestartService`, `EnableService`, or `RemoveService`.
//!   Decision: one exhaustive consuming `match` maps `self` onto `LifecyclePrimaryMutationOperation` with zero runtime re-checks. Dependency: none.
//!   Outcome: returns `LifecycleOperationNarrowing::PrimaryMutation(LifecyclePrimaryMutationOperation)`.
//! - `BRANCH-OPERATION-NARROW-SAGA-COMPLETION`: Condition: `self` is `LifecycleOperationKind::FinalizeService` or `LifecycleOperationKind::CompensateService`.
//!   Decision: one exhaustive consuming `match` maps `self` onto `LifecycleSagaCompletionOperation` with zero runtime re-checks. Dependency: none.
//!   Outcome: returns `LifecycleOperationNarrowing::SagaCompletion(LifecycleSagaCompletionOperation)`.
//!
//! Branches (form-descriptor metadata, fixed encoded byte widths, view-to-descriptor projections, and output-field inheritance):
//! - `BRANCH-FORM-DESCRIPTOR-METADATA-AND-LENGTH`:
//!   Condition: `LifecycleCommandFormDescriptor`, `LifecycleAuthorizationFormDescriptor`, or `LifecycleOutcomeFormDescriptor` is queried for `target_kind`, `host_platform`, `privilege_scope`, `lock_scope`, `principal_id_form`, `suite_id_form`, `binary_root_form`, `is_provisional`, `encoded_byte_length`, or `single_use_form_descriptor`, or any `LifecycleCommandView`, `LifecycleAuthorizationView`, or `LifecycleOutcomeView` is queried for `form_descriptor`.
//!   Decision: exhaustive `match` projects each closed descriptor's exact metadata, maps `DaemonService` and `ServiceOutcome` `binary_root_codec` onto `Some(MerkleRootForm::PlaintextPublic { codec_kind })` from [`protocol_products::merkle_commitment`], computes the exact fixed `V1` byte width (`107`/`151`, `239`/`283`, `138`/`182`, `109`/`153`, or `241`/`285`), maps `LifecycleAuthorizationFormDescriptor` onto `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, declared_byte_length }` from [`boundary_wrappers::single_use_wrapper`], and projects each view onto its matching descriptor.
//!   Dependency: `PrincipalId::form_descriptor` and `CompatibilitySuiteId::form_descriptor` from [`protocol_products::deployment_identity`], and `MerkleRootProduct::form` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns the exact typed metadata, `usize` byte width, `SingleUseFormDescriptor`, or closed `*FormDescriptor`.
//! - `BRANCH-OUTCOME-FORM-INHERITED-FIELDS`:
//!   Condition: `LifecycleOutcomeFormDescriptor::inherited_fields(self)` is queried on `LockOutcome` or `ServiceOutcome`.
//!   Decision: exhaustive `match` returns the static 4-binding slice (`HostPlatform`, `PrivilegeScope`, `LockScope`, `PrincipalIdForm`) on `LockOutcome` and the static 6-binding slice (adding `SuiteIdForm` and `BinaryRootCodec`) on `ServiceOutcome`, each bound to `LifecycleInputSlot::Command`.
//!   Dependency: none.
//!   Outcome: returns `&'static [LifecycleInheritedFieldBinding]` declaring exact input-slot provenance.
//!
//! Branches (`LifecycleUnitName::try_new`, `as_str`, `as_bytes`, and `std::fmt::Display`):
//! - `BRANCH-UNIT-NAME-INVALID`: Condition: `params.name` has byte length outside `MIN_LIFECYCLE_UNIT_NAME_BYTES..=MAX_LIFECYCLE_UNIT_NAME_BYTES` (`1..=64`), fails to start with ASCII `[a-z0-9]`, contains any byte outside `[a-z0-9._-]`, or contains `".."`.
//!   Decision: rejects empty, oversized, traversal-capable, or non-canonical OS unit/lock identifier ahead of allocation into `LifecycleUnitName`. Dependency: none.
//!   Outcome: returns `Err(LifecycleDeclarationError::InvalidUnitName { byte_length: params.name.len() })`.
//! - `BRANCH-UNIT-NAME-VALID-AND-PROJECTIONS`: Condition: `params.name` has byte length in `1..=64`, starts with ASCII `[a-z0-9]`, contains only `[a-z0-9._-]`, and contains no `".."`.
//!   Decision: seals `params.name` into `LifecycleUnitName`, borrowing `&str` on `as_str`, `&[u8]` on `as_bytes`, and writing `self.as_str()` in `Display::fmt`. Dependency: `std::fmt::Formatter::write_str` on `Display::fmt`.
//!   Outcome: returns `Ok(LifecycleUnitName)` and canonical borrowed projections.
//!
//! Branches (`LifecycleFinalityDeclaration::new`, `LifecycleFinalityDeclaration::try_new`, and accessors):
//! - `BRANCH-FINALITY-DECLARATION-NEW-VERIFIED`: Condition: `LifecycleFinalityDeclaration::new(params)` is called with `LifecycleFinalityVerifiedParams { spec }` (`Compensable` or `Resumable`), or a validated declaration is queried via `finality_mode`, `refusal_posture`, `default_crash_repetition`, `can_refuse_after_admission`, or `refusal_can_follow_own_effect`.
//!   Decision: exhaustive `match` on `params.spec` maps `LifecycleCompensableRefusalSpec` (`NeverAfterAdmission`, `PreEffectOnlyAfterAdmission`, `MayFollowOwnEffectAfterAdmission`) under `Compensable` and `(PreEffectOnly, admits_pre_effect_refusal_after_admission)` under `Resumable` into private storage with zero runtime checks and zero backfilled defaults. Dependency: none.
//!   Outcome: returns `LifecycleFinalityDeclaration` and exact `const` projections.
//! - `BRANCH-FINALITY-DECLARATION-TRY-NEW-RESUMABLE-POST-EFFECT-REFUSED`: Condition: `params.finality_mode == LifecycleFinalityMode::Resumable` and `params.refusal_posture == LifecycleRefusalPosture::MayFollowOwnEffect`.
//!   Decision: enforces the saga-finality invariant that only `Compensable` stages may raise a refusal following their own irreversible effect. Dependency: none.
//!   Outcome: returns `Err(LifecycleDeclarationError::ResumableFinalityForbidsPostEffectRefusal)`.
//! - `BRANCH-FINALITY-DECLARATION-TRY-NEW-INCONSISTENT-REFUSAL-REFUSED`: Condition: `params.finality_mode == LifecycleFinalityMode::Compensable`, `params.refusal_posture == LifecycleRefusalPosture::MayFollowOwnEffect`, and `!params.can_refuse_after_admission`.
//!   Decision: rejects contradictory declaration claiming zero post-admission refusals while allowing post-effect refusals. Dependency: none.
//!   Outcome: returns `Err(LifecycleDeclarationError::InconsistentPostAdmissionRefusalDeclaration)`.
//! - `BRANCH-FINALITY-DECLARATION-TRY-NEW-VALID`: Condition: `(params.finality_mode, params.refusal_posture, params.can_refuse_after_admission)` satisfies finality and post-admission refusal consistency.
//!   Decision: seals private finality declaration fields. Dependency: none.
//!   Outcome: returns `Ok(LifecycleFinalityDeclaration)`.
//!
//! Branches (`LifecycleStagePlanParams::new`, `LifecycleStagePlanParams::try_new`, and form projections):
//! - `BRANCH-STAGE-PLAN-PARAMS-NEW-AND-PROJECTIONS`:
//!   Condition: `LifecycleStagePlanParams::new(params)` is called over `LifecycleStageEffectSpec` (`Inspection`, `CompensableMutation`, `ResumableMutation`, `SagaCompletion`), or a validated `LifecycleStagePlanParams` is queried for `expected_command_form`, `expected_input_forms`, `computed_outcome_form`, or its field accessors.
//!   Decision: exhaustive `match` on `params.effect_spec` derives `(operation, finality_mode, authorization_slot, slot_relation, crash_repetition_admitted)` infallibly with zero runtime checks, projects `SingleInstanceLock` or `DaemonService` command forms from `operation.target_kind()`, and computes `LockOutcome` or `ServiceOutcome` with `provisional == matches!(self.finality_mode, Some(LifecycleFinalityMode::Compensable))`.
//!   Dependency: `LifecycleOperationKind::target_kind`.
//!   Outcome: returns `LifecycleStagePlanParams` and deterministic input/output form descriptors computable from plan parameters alone.
//! - `BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-INSPECTION-VIOLATION`:
//!   Condition: `params.operation.into_narrowing()` is `Inspection(_)` and either `params.finality_mode.is_some()`, `params.authorization_slot != LifecycleAuthorizationSlotForm::Absent`, or `params.slot_relation.is_some()`.
//!   Decision: rejects read-only inspection stage plans carrying irreversible finality, single-use authorization consumption, or cross-slot relations.
//!   Dependency: `LifecycleOperationKind::into_narrowing`.
//!   Outcome: returns `Err(InspectionOperationForbidsFinalityMode { operation })`, `Err(InspectionOperationForbidsAuthorizationSlot { operation })`, or `Err(SlotRelationWithoutAuthorizationSlot)`.
//! - `BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-MUTATION-FINALITY-VIOLATION`:
//!   Condition: `params.operation.into_narrowing()` is `PrimaryMutation(_)` with `params.finality_mode.is_none()`, or `SagaCompletion(_)` with `params.finality_mode != Some(LifecycleFinalityMode::Resumable)`.
//!   Decision: enforces mandatory `Compensable` or `Resumable` finality on primary mutations and mandatory `Resumable` finality on saga finalizer and compensation operations.
//!   Dependency: `LifecycleOperationKind::into_narrowing`.
//!   Outcome: returns `Err(MutatingOperationRequiresFinalityMode { operation })` or `Err(SagaCompletionRequiresResumableFinality { operation })`.
//! - `BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-FORM-OR-RELATION-VIOLATION`:
//!   Condition: operation and finality match, and `params.binary_root_form` is not `MerkleRootForm::PlaintextPublic { .. }`, `params.slot_relation.is_some()` with `params.authorization_slot == Absent`, or `LifecycleAuthorizationSlotForm::Required(auth_form)` disagrees with `(params.privilege_scope, params.lock_scope, params.principal_id_form)`.
//!   Decision: enforces universal `PlaintextPublic` (`CtMerkle512_4kV1`) daemon binary commitments, requires an active authorization slot for cross-slot relations, and enforces authorization scope alignment.
//!   Dependency: none.
//!   Outcome: returns `Err(UnsupportedBinaryMerkleRootForm { actual_form })`, `Err(SlotRelationWithoutAuthorizationSlot)`, or `Err(AuthorizationScopeDisagreesWithStagePlan)`.
//! - `BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-VALID`:
//!   Condition: operation, finality, `MerkleRootForm::PlaintextPublic { codec_kind }`, authorization-slot alignment, and `slot_relation` invariants all hold.
//!   Decision: seals validated stage plan parameters into private fields.
//!   Dependency: `LifecycleOperationKind::into_narrowing`.
//!   Outcome: returns `Ok(LifecycleStagePlanParams)`.
//!
//! Branches (`LifecycleMemberDeclaration::new`, `LifecycleMemberDeclaration::try_new`, accessors, and `crash_repetition_for_operation`):
//! - `BRANCH-MEMBER-DECLARATION-NEW-AND-ACCESSORS`:
//!   Condition: `LifecycleMemberDeclaration::new(params)` is called over `identifier`, `host_platform`, `privilege_admission`, `lock_admission`, `principal_admission`, `finality_profile`, and `crash_repeating_primary_mutations`, or a validated declaration is queried via its accessors and `has_inner_family_selections`.
//!   Decision: expands closed non-empty admission sums infallibly into ordered `BTreeSet`s of privilege scopes, lock scopes, principal forms, suite forms, binary-root codecs, operations (including `FinalizeService` and `CompensateService` whenever `Compensable` is admitted), command forms, authorization slots, outcome forms, and finality modes with zero runtime checks, reporting `false` on `has_inner_family_selections`.
//!   Dependency: `LifecycleFinalityDeclaration::new` and `LifecyclePrimaryMutationOperation::into_operation_kind`.
//!   Outcome: returns `LifecycleMemberDeclaration` and borrowed ordered `BTreeSet` projections.
//! - `BRANCH-MEMBER-DECLARATION-TRY-NEW-EMPTY-SET-REFUSED`:
//!   Condition: any required boundary `BTreeSet` on `LifecycleMemberDeclarationBoundaryParams` is empty.
//!   Decision: refuses any empty declared set at boundary intake, identifying the offending set by its `LifecycleDeclaredSetField` variant.
//!   Dependency: none.
//!   Outcome: returns `Err(EmptyDeclaredSet { field })`.
//! - `BRANCH-MEMBER-DECLARATION-TRY-NEW-FINALITY-OR-FORM-SET-REFUSED`:
//!   Condition: all required boundary `BTreeSet`s are non-empty, and `params.accepted_finality_modes` admits `Compensable` without `FinalizeService` and `CompensateService` in `params.accepted_operations`, omits `params.finality_declaration.finality_mode()`, `params.crash_repeating_operations` contains a non-mutating or unadmitted operation, or declared command/authorization/outcome form sets disagree with declared scopes and codecs.
//!   Decision: enforces saga-operation completeness, primary finality membership, mutating crash-repetition subset rules, and form-set consistency.
//!   Dependency: `LifecycleOperationKind::is_irreversible_mutation` and `LifecycleFinalityDeclaration::finality_mode`.
//!   Outcome: returns `Err(CompensableMemberMissingSagaOperations)`, `Err(PrimaryFinalityNotAdmitted { finality_mode })`, `Err(NonMutatingCrashRepetitionOperation { operation })`, `Err(UnadmittedCrashRepetitionOperation { operation })`, or `Err(InconsistentDeclaredFormSets)`.
//! - `BRANCH-MEMBER-DECLARATION-TRY-NEW-VALID`:
//!   Condition: all required boundary `BTreeSet`s are non-empty and finality completeness, crash-repetition subset rules, and form-set consistency checks pass.
//!   Decision: seals validated member declaration collections into private storage.
//!   Dependency: `LifecycleOperationKind::is_irreversible_mutation`.
//!   Outcome: returns `Ok(LifecycleMemberDeclaration)`.
//! - `BRANCH-MEMBER-CRASH-REPETITION-LOOKUP`:
//!   Condition: `self.crash_repetition_for_operation(operation)` is queried for any `LifecycleOperationKind`.
//!   Decision: returns `LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState` when `!operation.is_irreversible_mutation()`, `LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash` when `self.crash_repeating_operations.contains(&operation)`, and `self.finality_declaration.default_crash_repetition()` otherwise.
//!   Dependency: `LifecycleOperationKind::is_irreversible_mutation` and `BTreeSet::contains`.
//!   Outcome: returns the operation's `LifecycleCrashRepetitionBehavior`.
//!
//! Branches (`LifecycleCommandProduct::try_new`, `form_descriptor`, and `decode_receipt`):
//! - `BRANCH-COMMAND-PRODUCT-ENCODE-FORM-MISMATCH`:
//!   Condition: `params.form_descriptor != params.view.form_descriptor()`, or on `DaemonService` `binary_commitment.form()` is not `MerkleRootForm::PlaintextPublic { codec_kind }` matching `params.form_descriptor`.
//!   Decision: rejects descriptor/view disagreement or non-`PlaintextPublic` daemon binary commitment ahead of serialization.
//!   Dependency: `LifecycleCommandView::form_descriptor` and `MerkleRootProduct::form` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(CommandFormMismatch { expected_form, actual_form })` or `Err(UnsupportedBinaryMerkleRootForm { actual_form })`.
//! - `BRANCH-COMMAND-PRODUCT-ENCODE-DOMAIN-OR-UPSTREAM-REFUSAL`:
//!   Condition: `params.form_descriptor == params.view.form_descriptor()`, and `lease_ttl_millis` lies outside `MIN_LIFECYCLE_LEASE_TTL_MILLIS..=MAX_LIFECYCLE_LEASE_TTL_MILLIS`, `operation_deadline_millis` lies outside `MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS`, or `PrincipalId::decode_receipt`, `CompatibilitySuiteId::decode_receipt`, or `MerkleRootProduct::decode_receipt` fails.
//!   Decision: enforces bounded lock TTL and OS supervisor deadline ranges and validates upstream boundary products before framing.
//!   Dependency: `PrincipalId::decode_receipt` and `CompatibilitySuiteId::decode_receipt` from [`protocol_products::deployment_identity`], and `MerkleRootProduct::decode_receipt` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(LeaseTtlOutOfBounds { lease_ttl_millis })`, `Err(OperationDeadlineOutOfBounds { operation_deadline_millis })`, `Err(DeploymentIdentity(error))`, or `Err(MerkleCommitment(error))`.
//! - `BRANCH-COMMAND-PRODUCT-ENCODE-VALID`:
//!   Condition: descriptor, duration/deadline bounds, `LifecycleUnitName`, `FencingToken`, and upstream boundary products all validate.
//!   Decision: serializes the exact fixed-width `LifecycleEncodingVersion::V1`-prefixed (`1_u8`) canonical frame (`107`/`151` bytes on `SingleInstanceLock`, `239`/`283` bytes on `DaemonService`) with zero-right-padded `64`-byte unit-name slot and big-endian fixed scalars using checked conversions (`u8::try_from`, `checked_add`), storing private `(form_descriptor, encoding)` (`form_descriptor(&self)` returning `self.form_descriptor`).
//!   Dependency: `LifecycleEncodingVersion::wire_code`, `PrincipalId::decode_receipt`, `CompatibilitySuiteId::decode_receipt`, `MerkleRootProduct::decode_receipt`, and `FencingToken::sequence` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Ok(LifecycleCommandProduct)`.
//! - `BRANCH-COMMAND-PRODUCT-DECODE-FORM-OR-FRAMING-REFUSAL`:
//!   Condition: `self.form_descriptor != params.accepted_form`, `self.encoding.is_empty()`, `self.encoding.len() > MAX_LIFECYCLE_COMMAND_ENCODED_BYTES`, `LifecycleEncodingVersion::try_from_wire_code(self.encoding[0])` fails, or `self.encoding.len() != params.accepted_form.encoded_byte_length()`.
//!   Decision: refuses unaccepted descriptor, empty or over-ceiling buffer, unsupported encoding-version wire code, or wrong frame byte count ahead of field parsing.
//!   Dependency: `LifecycleEncodingVersion::try_from_wire_code` and `LifecycleCommandFormDescriptor::encoded_byte_length`.
//!   Outcome: returns `Err(CommandFormMismatch { expected_form, actual_form })`, `Err(EmptyProductEncoding)`, `Err(EncodedFrameExceedsMaximum { actual_bytes, max_bytes })`, `Err(UnsupportedEncodingVersion { wire_code })`, or `Err(InvalidEncodedFrameLength { expected_bytes, actual_bytes })`.
//! - `BRANCH-COMMAND-PRODUCT-DECODE-DOMAIN-REFUSAL`:
//!   Condition: `self.form_descriptor == params.accepted_form` with valid `V1` tag and exact frame length, and any wire code, header tag agreement, boolean byte (`> 1_u8`), `LifecycleUnitName` zero-padding or syntax, `PrincipalId::try_new`, `CompatibilitySuiteId::try_new`, `MerkleRoot::try_new` / `MerkleRootProduct::try_new`, `FencingToken::try_new`, `lease_ttl_millis`, or `operation_deadline_millis` fails validation.
//!   Decision: validates canonical fixed-width fields, non-zero padding, bounded durations, and upstream product wrappers fail-closed.
//!   Dependency: `LifecycleUnitName::try_new`, `FencingToken::try_new` from [`boundary_wrappers::idempotency_primitives`], `PrincipalId::try_new` and `CompatibilitySuiteId::try_new` from [`protocol_products::deployment_identity`], and `MerkleRoot::try_new` and `MerkleRootProduct::try_new` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(LifecycleDeclarationError)` naming the exact framing, bound, or upstream product violation.
//! - `BRANCH-COMMAND-PRODUCT-DECODE-VALID`:
//!   Condition: `self.form_descriptor == params.accepted_form` and `self.encoding` decodes under `V1` with all canonical framing, bound, and upstream product invariants satisfied.
//!   Decision: projects validated fields into `LifecycleCommandView::SingleInstanceLock` or `LifecycleCommandView::DaemonService` exposing only the properties `params.accepted_form` declares.
//!   Dependency: `LifecycleUnitName::try_new`, `FencingToken::try_new`, `PrincipalId::try_new`, `CompatibilitySuiteId::try_new`, `MerkleRoot::try_new`, and `MerkleRootProduct::try_new`.
//!   Outcome: returns `Ok(LifecycleCommandView)`.
//!
//! Branches (`SingleUseLifecycleAuthorizationProduct::try_new`, `form_descriptor`, `single_use_form_descriptor`, `decode_receipt`, `commit`, `fmt`, `ct_eq`, and `SingleUseLifecycleAuthorizationCommitError`):
//! - `BRANCH-AUTHORIZATION-ENCODE-REFUSAL`:
//!   Condition: `params.form_descriptor != params.view.form_descriptor()`, `params.view.confirmation_nonce == [0_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES]`, `params.view.issued_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`, or `PrincipalId::decode_receipt` fails.
//!   Decision: rejects mismatched descriptor, all-zero `32`-byte confirmation nonce, zero issue timestamp, or invalid `PrincipalId` ahead of `SingleUseWrapper` construction.
//!   Dependency: `LifecycleAuthorizationView::form_descriptor` and `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(AuthorizationFormMismatch { expected_form, actual_form })`, `Err(ZeroConfirmationNonce)`, `Err(ZeroTimestamp)`, or `Err(DeploymentIdentity(error))`.
//! - `BRANCH-AUTHORIZATION-ENCODE-VALID`:
//!   Condition: descriptor matches view, `confirmation_nonce` is non-zero, `issued_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, and `PrincipalId::decode_receipt` succeeds.
//!   Decision: serializes the exact `138`- or `182`-byte `LifecycleEncodingVersion::V1`-prefixed canonical frame and wraps `SingleUseMaterial::Public(encoding)` via `SingleUseWrapper::try_new` under `params.form_descriptor.single_use_form_descriptor()`.
//!   Dependency: `PrincipalId::decode_receipt`, `FencingToken::sequence`, and `SingleUseWrapper::try_new` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(SingleUseLifecycleAuthorizationProduct)` holding private `form_descriptor` and move-only `SingleUseWrapper`.
//! - `BRANCH-AUTHORIZATION-DECODE-WRAPPER-OR-VERSION-REFUSAL`:
//!   Condition: `self.form_descriptor != params.accepted_form`, `self.wrapper.inspect_for_receipt(ReceiptInspectionParams { accepted_form: params.accepted_form.single_use_form_descriptor() })` fails, or leading byte `bytes[0]` fails `LifecycleEncodingVersion::try_from_wire_code`.
//!   Decision: refuses mismatched descriptor, single-use wrapper inspection mismatch, or unsupported encoding version without consuming `self`.
//!   Dependency: `SingleUseWrapper::inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`] and `LifecycleEncodingVersion::try_from_wire_code`.
//!   Outcome: returns `Err(AuthorizationFormMismatch { expected_form, actual_form })`, `Err(SingleUseWrapper(error))`, or `Err(UnsupportedEncodingVersion { wire_code })`.
//! - `BRANCH-AUTHORIZATION-DECODE-DOMAIN-OR-RELATION-REFUSAL`:
//!   Condition: `self.wrapper.inspect_for_receipt(...)` borrows a `V1`-prefixed `138`- or `182`-byte slice and any header wire code, `LifecycleUnitName` padding or syntax, `PrincipalId::try_new`, `FencingToken::try_new`, non-zero `confirmation_nonce`, or nonzero `issued_at_unix_millis` check fails, or `params.expected_command` is `Some(rel)` and either `rel.command.decode_receipt(...)` fails or `(owner_principal, service_unit_id)` differs or `command_view.fencing_token().compare_to_grant(minimum_fencing_token)` equals `FencingTokenComparison::Superseded`.
//!   Decision: validates standalone `V1` receipt conformance first and, when `params.expected_command` is `Some(rel)`, enforces exact principal, unit-name, and non-superseded fencing-floor agreement without consuming `self`.
//!   Dependency: `SingleUseWrapper::inspect_for_receipt`, `LifecycleUnitName::try_new`, `PrincipalId::try_new`, `FencingToken::try_new`, `FencingToken::compare_to_grant`, and `LifecycleCommandProduct::decode_receipt`.
//!   Outcome: returns `Err(LifecycleDeclarationError)` (`AuthorizationCommandRelationMismatch` on cross-slot disagreement) while leaving `self` unconsumed.
//! - `BRANCH-AUTHORIZATION-DECODE-VALID`:
//!   Condition: `self.form_descriptor == params.accepted_form`, `V1` single-use slice decodes canonically, and any supplied `params.expected_command` satisfies `MatchingPrincipalUnitAndFencingFloor`.
//!   Decision: constructs `LifecycleAuthorizationView` from the borrowed bytes without consuming `self` (`form_descriptor` and `single_use_form_descriptor` returning descriptors by value).
//!   Dependency: `SingleUseWrapper::inspect_for_receipt`, `LifecycleUnitName::try_new`, `PrincipalId::try_new`, `FencingToken::try_new`, and `LifecycleCommandProduct::decode_receipt`.
//!   Outcome: returns `Ok(LifecycleAuthorizationView)`.
//! - `BRANCH-AUTHORIZATION-COMMIT-RECEIPT-OR-MODE-REFUSAL`:
//!   Condition: `self.decode_receipt(...)` fails ahead of consumption, or `params.mode == SingleUseCommitMode::HolderAssistedGrantEmission` is refused by `SingleUseWrapper::commit` on `SingleUseScope::Unscoped`.
//!   Decision: aborts before consumption or recovers the unconsumed `SingleUseWrapper` via `SingleUseCommitError::into_unconsumed` to reconstruct `self` intact inside `SingleUseLifecycleAuthorizationCommitError`.
//!   Dependency: `SingleUseLifecycleAuthorizationProduct::decode_receipt`, `SingleUseWrapper::commit`, and `SingleUseCommitError::into_unconsumed` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(SingleUseLifecycleAuthorizationCommitError)` preserving unconsumed `self`.
//! - `BRANCH-AUTHORIZATION-COMMIT-SUCCESS`:
//!   Condition: `self.decode_receipt(...)` yields `authorization_view` and `params.mode` is `SingleUseCommitMode::DurableStoreCustody` or `SingleUseCommitMode::OutputEmission`.
//!   Decision: consumes `self.wrapper` via `SingleUseWrapper::commit(params)` scrubbing wrapped bytes on drop and pairs `commit_receipt` with `authorization_view`.
//!   Dependency: `SingleUseLifecycleAuthorizationProduct::decode_receipt` and `SingleUseWrapper::commit` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(SingleUseLifecycleAuthorizationCommitOutcome { commit_receipt, authorization_view })`.
//! - `BRANCH-AUTHORIZATION-DIAGNOSTIC-CT-EQ-AND-COMMIT-ERROR`:
//!   Condition: `SingleUseLifecycleAuthorizationProduct` or `SingleUseLifecycleAuthorizationCommitError` is formatted via `Debug` or `Display`, `SingleUseLifecycleAuthorizationCommitError` is inspected via `reason`, `Error::source`, or `into_unconsumed`, or two instances are compared under `#[cfg(any(test, feature = "test-support"))]`.
//!   Decision: `Debug` and `Display` format only `form_descriptor`, `wrapper`'s descriptor-only output, and `reason` without reading payload bytes; `reason` borrows `&self.reason`, `Error::source` returns `Some(&self.reason)`, and `into_unconsumed` moves out `self.unconsumed`; under test configuration, `ConstantTimeEq` and `PartialEq`/`Eq` combine constant-time descriptor wire-code checks with `SingleUseWrapper::ct_eq`.
//!   Dependency: `SingleUseWrapper::fmt`, `SingleUseWrapper::ct_eq`, and `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: emits descriptor-only diagnostics, moves out unconsumed single-use authorization intact, or returns constant-time equality results.
//!
//! Branches (`LifecycleOutcomeProduct::try_new`, `form_descriptor`, `decode_receipt`, `to_settled_output_slot`, and `decode_from_outcome_slot`):
//! - `BRANCH-OUTCOME-PRODUCT-ENCODE-REFUSAL`:
//!   Condition: `params.form_descriptor != params.view.form_descriptor()`, `observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`, `ServiceOutcome` has `registration_state == NotInstalled` with `active_binary_commitment.is_some()` or `registration_state != NotInstalled` with `active_binary_commitment.is_none()`, `active_binary_commitment` fails `MerkleRootForm::PlaintextPublic` receipt decoding, or `PrincipalId`/`CompatibilitySuiteId` receipt decoding fails.
//!   Decision: enforces descriptor/view agreement, nonzero observation timestamps, installed-service binary-commitment presence rules, and upstream product conformance ahead of serialization.
//!   Dependency: `LifecycleOutcomeView::form_descriptor`, `PrincipalId::decode_receipt`, `CompatibilitySuiteId::decode_receipt`, and `MerkleRootProduct::decode_receipt`.
//!   Outcome: returns `Err(OutcomeFormMismatch { expected_form, actual_form })`, `Err(ZeroTimestamp)`, `Err(NotInstalledServiceCarriesBinaryCommitment)`, `Err(InstalledServiceMissingBinaryCommitment { registration_state })`, `Err(UnsupportedBinaryMerkleRootForm { actual_form })`, `Err(DeploymentIdentity(error))`, or `Err(MerkleCommitment(error))`.
//! - `BRANCH-OUTCOME-PRODUCT-ENCODE-VALID`:
//!   Condition: descriptor, nonzero `observed_at_unix_millis`, binary-commitment presence rules, and upstream products all validate.
//!   Decision: serializes the exact fixed-width `LifecycleEncodingVersion::V1`-prefixed (`1_u8`) canonical frame (`109`/`153` bytes on `LockOutcome`, `241`/`285` bytes on `ServiceOutcome`) and stores private `(form_descriptor, encoding)` (`form_descriptor(&self)` returning `self.form_descriptor`).
//!   Dependency: `LifecycleEncodingVersion::wire_code`, `PrincipalId::decode_receipt`, `CompatibilitySuiteId::decode_receipt`, `MerkleRootProduct::decode_receipt`, and `FencingToken::sequence`.
//!   Outcome: returns `Ok(LifecycleOutcomeProduct)`.
//! - `BRANCH-OUTCOME-PRODUCT-DECODE-FRAMING-OR-DOMAIN-REFUSAL`:
//!   Condition: `self.form_descriptor != params.accepted_form`, `self.encoding.is_empty()`, `self.encoding.len() > MAX_LIFECYCLE_OUTCOME_ENCODED_BYTES`, `LifecycleEncodingVersion::try_from_wire_code(self.encoding[0])` fails, `self.encoding.len() != params.accepted_form.encoded_byte_length()`, or any wire code, header tag agreement, boolean byte, `LifecycleUnitName` padding or syntax, installed/uninstalled `[0_u8; 64]` vs. non-zero `CtMerkle512Root` sentinel rule, `PrincipalId::try_new`, `CompatibilitySuiteId::try_new`, `FencingToken::try_new`, or `observed_at_unix_millis` check fails.
//!   Decision: refuses mismatched descriptor, malformed version or frame length, non-canonical field bytes, or violated installed-binary invariants fail-closed.
//!   Dependency: `LifecycleEncodingVersion::try_from_wire_code`, `LifecycleUnitName::try_new`, `FencingToken::try_new`, `PrincipalId::try_new`, `CompatibilitySuiteId::try_new`, `MerkleRoot::try_new`, and `MerkleRootProduct::try_new`.
//!   Outcome: returns `Err(LifecycleDeclarationError)`.
//! - `BRANCH-OUTCOME-PRODUCT-DECODE-VALID`:
//!   Condition: `self.form_descriptor == params.accepted_form` and `self.encoding` decodes under `V1` with all canonical framing and domain invariants satisfied.
//!   Decision: constructs `LifecycleOutcomeView::LockOutcome` or `LifecycleOutcomeView::ServiceOutcome` exposing only the properties `params.accepted_form` declares.
//!   Dependency: `LifecycleUnitName::try_new`, `FencingToken::try_new`, `PrincipalId::try_new`, `CompatibilitySuiteId::try_new`, `MerkleRoot::try_new`, and `MerkleRootProduct::try_new`.
//!   Outcome: returns `Ok(LifecycleOutcomeView)`.
//! - `BRANCH-OUTCOME-SETTLED-SLOT-ROUND-TRIP-AND-REFUSAL`:
//!   Condition: `self.to_settled_output_slot(params)` packages a validated `LifecycleOutcomeProduct` into a `SettledOutputSlot`, or `LifecycleOutcomeProduct::decode_from_outcome_slot(params)` restores an outcome from an untrusted or replayed `SettledOutputSlot`.
//!   Decision: `to_settled_output_slot` constructs `SettledOutputSlot` under `OutputSlotCustodyMode::PublicMultiUse` via `SettledOutputSlot::try_new` from [`boundary_wrappers::idempotency_primitives`]; `decode_from_outcome_slot` refuses `slot.custody_mode() != OutputSlotCustodyMode::PublicMultiUse` with `UnexpectedOutcomeSlotCustodyMode` and validates `slot.encoded_bytes()` through `LifecycleOutcomeProduct::decode_receipt` under `params.accepted_form`.
//!   Dependency: `SettledOutputSlot::try_new`, `SettledOutputSlot::custody_mode`, and `SettledOutputSlot::encoded_bytes` from [`boundary_wrappers::idempotency_primitives`], and `LifecycleOutcomeProduct::decode_receipt`.
//!   Outcome: returns `Ok(SettledOutputSlot)` on packaging, and `Ok(LifecycleOutcomeProduct)` or `Err(LifecycleDeclarationError)` on durable outcome-slot restoration.
//!
//! Branches (`LifecycleCommandProduct::keyed_digest`, `LifecycleCommandProduct::input_fingerprint`, `SingleUseLifecycleAuthorizationProduct::keyed_digest`, `SingleUseLifecycleAuthorizationProduct::input_fingerprint`, `LifecycleOutcomeProduct::keyed_digest`, and `LifecycleOutcomeProduct::input_fingerprint`):
//! - `BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAX`: Condition: `params.context.len() > MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES` (`32_768`) on any of the three lifecycle boundary product wrappers.
//!   Decision: rejects oversized caller context ahead of transcript allocation without consuming `self`. Dependency: none.
//!   Outcome: returns `Err(LifecycleDeclarationError::DigestContextExceedsMaximum { actual_bytes: params.context.len(), max_bytes: MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES })`.
//! - `BRANCH-PRODUCT-KEYED-DIGEST-TRANSCRIPT-OVERFLOW`: Condition: checked transcript sizing converts `params.context.len()` or `encoded_bytes.len()` via `u32::try_from` or sums `LIFECYCLE_DIGEST_HEADER_BYTES`, `LIFECYCLE_DIGEST_LENGTH_PREFIX_BYTES`, `context_bytes`, `LIFECYCLE_DIGEST_LENGTH_PREFIX_BYTES`, and `encoding_bytes` via `usize::checked_add`, and any conversion or addition overflows (zero numeric `as`, zero bare `+`).
//!   Decision: checked conversion and addition refuse overflowing transcript dimensions prior to buffer allocation. Dependency: `u32::try_from` and `usize::checked_add`.
//!   Outcome: returns `Err(LifecycleDeclarationError::DigestTranscriptLengthOverflow { context_bytes, encoding_bytes })`.
//! - `BRANCH-PRODUCT-KEYED-DIGEST-SECRET-WRAPPER-REFUSAL`: Condition: `params.context.len() <= MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES`, checked transcript sizing succeeds, and `params.secret.keyed_digest(...)` rejects `params.digest_key` (empty or exceeding `MAX_DIGEST_KEY_BYTE_LENGTH`).
//!   Decision: delegates `KMAC256` key-bound validation to `SecretWrapper::keyed_digest` without reading raw secret bytes or consuming `self`. Dependency: `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(LifecycleDeclarationError::SecretWrapper(error))` carrying `SecretWrapperError` unchanged.
//! - `BRANCH-PRODUCT-KEYED-DIGEST-AND-FINGERPRINT-SUCCESS`: Condition: `params.context.len() <= MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES`, checked transcript sizing succeeds, and `params.digest_key` satisfies `SecretWrapper::keyed_digest` bounds.
//!   Decision: frames injective transcript `[product_kind_tag, discriminant_wire_code] || context_len_u32.to_le_bytes() || params.context || encoding_len_u32.to_le_bytes() || encoded_bytes` (`product_kind_tag` in `1_u8..=3_u8`, borrowing `SingleUseWrapper::expose_secret_bytes` on `SingleUseLifecycleAuthorizationProduct`) under `LIFECYCLE_KEYED_DIGEST_CUSTOMIZATION`, computes a `64`-byte `KeyedDigest` via `SecretWrapper::keyed_digest`, and on `input_fingerprint` wraps `KeyedDigest` via `InputFingerprint::try_new`. Dependency: `SingleUseWrapper::expose_secret_bytes` from [`boundary_wrappers::single_use_wrapper`], `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`], and `InputFingerprint::try_new` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Ok(KeyedDigest)` on `keyed_digest`, and `Ok(InputFingerprint)` (or `Err(IdempotencyPrimitive(error))` if `InputFingerprint::try_new` rejects an all-zero digest) on `input_fingerprint`.
//!
//! Branches (`LifecycleFamilyInput::input_forms`, `LifecycleFamilyInput::fmt` for `std::fmt::Debug`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq`/`Eq`):
//! - `BRANCH-FAMILY-INPUT-FORMS-AND-DIAGNOSTICS`: Condition: `LifecycleFamilyInput` is borrowed for `input_forms(&self)`, formatted via `std::fmt::Debug`, or compared under `#[cfg(any(test, feature = "test-support"))]`.
//!   Decision: `input_forms` projects `LifecycleInputFormBundle { command_form: self.command.form_descriptor(), authorization_slot }` (`Absent` when `self.authorization.is_none()`, `Required(auth.form_descriptor())` when `Some(auth)`) without consuming `self`; `Debug` renders `command` and `authorization`'s descriptor-only representation without reading single-use payload bytes; test equality compares `self.command == other.command` and `self.authorization == other.authorization`. Dependency: `LifecycleCommandProduct::form_descriptor` and `SingleUseLifecycleAuthorizationProduct::form_descriptor`.
//!   Outcome: returns `LifecycleInputFormBundle`, writes secret-free `Debug` output, or returns deterministic test-configuration `bool`.
//!
//! Branches (`LifecycleDeclarationError::fmt` for `std::fmt::Display` and `LifecycleDeclarationError::source` for `std::error::Error`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `LifecycleDeclarationError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical identifier spellings, wire codes, bounded lengths and durations, or inner `SecretWrapperError`, `SingleUseWrapperError`, `IdempotencyPrimitiveError`, `DeploymentIdentityError`, or `MerkleCommitmentError` messages with zero raw secret or payload bytes. Dependency: `<Identifier>::name`, `SecretWrapperError::fmt`, `SingleUseWrapperError::fmt`, `IdempotencyPrimitiveError::fmt`, `DeploymentIdentityError::fmt`, and `MerkleCommitmentError::fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DELEGATE`: Condition: `self` is `SecretWrapper(inner)`, `SingleUseWrapper(inner)`, `IdempotencyPrimitive(inner)`, `DeploymentIdentity(inner)`, or `MerkleCommitment(inner)`.
//!   Decision: exhaustive `match` surfaces the carried upstream error reference as `std::error::Error::source`. Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-ERROR-SOURCE-NONE`: Condition: `self` is any local framing, identifier, bound, declaration, plan-parameter, form, or relation `LifecycleDeclarationError` variant originating in `lifecycle_port::declaration`.
//!   Decision: exhaustive `match` reports zero underlying callee error cause. Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `encoded_bytes`, `try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form`, `build_memory_only_single_use_lifecycle_authorization_product`, `build_out_of_bounds_*`, `arb_*`, `arb_malformed_*`, `wrap_untrusted_*_bytes`, and `run_lifecycle_declaration_form_conformance`):
//! - `BRANCH-TEST-SUPPORT-ENCODED-BYTES-BORROW`: Condition: either `LifecycleCommandProduct` or `SingleUseLifecycleAuthorizationProduct` is borrowed for `encoded_bytes(&self)`.
//!   Decision: `LifecycleCommandProduct::encoded_bytes` borrows `self.encoding.as_slice()` and `SingleUseLifecycleAuthorizationProduct::encoded_bytes` delegates to `self.wrapper.expose_secret_bytes()`, neither copying, decoding, nor consuming `self`. Dependency: `SingleUseWrapper::expose_secret_bytes` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `&[u8]`, yielding the canonical `LifecycleEncodingVersion::V1` frame for products from `try_new`, the wrapped bytes for products from `wrap_untrusted_*` or `try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form`, and `[0_u8]` for an authorization `wrap_untrusted_single_use_lifecycle_authorization_bytes` built from empty bytes or bytes exceeding `MAX_SINGLE_USE_BYTE_LENGTH`.
//! - `BRANCH-TEST-SUPPORT-TRY-WRAP-SINGLE-USE-FORM-REFUSAL`: Condition: `SecretWrapper::try_new(SecretWrapperConstructorParams { form_descriptor: secret_form, secret_bytes: raw_bytes.to_vec() })` refuses on `Unscoped`, `AssetScoped`, or `EntitlementScoped { secret_form }`, or `SingleUseWrapper::try_new` refuses on `PublicUnscoped` with `declared_byte_length` outside `MIN_SINGLE_USE_BYTE_LENGTH..=MAX_SINGLE_USE_BYTE_LENGTH` or `declared_byte_length != raw_bytes.len()`.
//!   Decision: selects `SingleUseMaterial::Secret` for the secret-backed variants and `SingleUseMaterial::Public(raw_bytes.to_vec())` for `PublicUnscoped` so payload kind always agrees with `single_use_form_descriptor`. Dependency: `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`] and `SingleUseWrapper::try_new` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(LifecycleDeclarationError::SecretWrapper(e))` or `Err(LifecycleDeclarationError::SingleUseWrapper(e))`.
//! - `BRANCH-TEST-SUPPORT-TRY-WRAP-SINGLE-USE-FORM-VALID`: Condition: both `SecretWrapper::try_new` (on secret-backed descriptors) and `SingleUseWrapper::try_new` admit `raw_bytes` under `single_use_form_descriptor`.
//!   Decision: pairs `form_descriptor` with the admitted `SingleUseWrapper` without decoding the frame. Dependency: `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`] and `SingleUseWrapper::try_new` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(product)` whose `form_descriptor()` equals `form_descriptor`, `single_use_form_descriptor()` equals `single_use_form_descriptor`, and `encoded_bytes()` equals `raw_bytes`.
//! - `BRANCH-TEST-SUPPORT-MEMORY-ONLY-AUTHORIZATION`: Condition: `SingleUseLifecycleAuthorizationProduct::try_new` accepts `base_view` under `form = base_view.form_descriptor()`.
//!   Decision: encodes `base_view` through `try_new` and re-wraps its canonical `V1` frame under `SingleUseFormDescriptor::Unscoped { secret_form: SecretFormDescriptor::VerificationSecret { declared_byte_length: form.encoded_byte_length() } }` (`SecretCustodyClass::MemoryOnly`, using one fixed secret material kind so saved regression fixtures stay deterministic while differing from a valid authorization only in custody class). Dependency: `SingleUseLifecycleAuthorizationProduct::try_new`, `SingleUseLifecycleAuthorizationProduct::encoded_bytes`, and `try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form`.
//!   Outcome: returns a `SingleUseLifecycleAuthorizationProduct` with a canonical `V1` frame and custody class `Some(SecretCustodyClass::MemoryOnly)`, refused by `accept_lifecycle` with `MemoryOnlySingleUseCustodyRefused` and by standalone `decode_receipt` with `LifecycleDeclarationError::SingleUseWrapper(SingleUseWrapperError::ReceiptFormMismatch { .. })`.
//! - `BRANCH-TEST-SUPPORT-OUT-OF-BOUNDS-WIRE-FIXTURES`: Condition: `LifecycleCommandProduct::try_new` or `SingleUseLifecycleAuthorizationProduct::try_new` accepts `base_view`.
//!   Decision: encodes `base_view` through `try_new` into a canonical `V1` frame of length `L = form.encoded_byte_length()`, then emits one frame per declared bound stepped one unit outside that bound in the fixed emission order below (reusing the field-offset computation of the `corrupt_*_frame` helpers and keeping exact frame length `L` on field cases), wrapping commands with `wrap_untrusted_lifecycle_command_bytes` and authorizations with `wrap_untrusted_single_use_lifecycle_authorization_bytes` (declaring `PublicUnscoped { material_kind: PresenceConfirmationNonce, declared_byte_length: frame.len() }`). Dependency: `LifecycleCommandProduct::try_new`, `LifecycleCommandProduct::encoded_bytes`, `SingleUseLifecycleAuthorizationProduct::try_new`, `SingleUseLifecycleAuthorizationProduct::encoded_bytes`, `wrap_untrusted_lifecycle_command_bytes`, and `wrap_untrusted_single_use_lifecycle_authorization_bytes`.
//!   Outcome: returns the fixed-order vector below, where each element is refused by `decode_receipt` under `base_view.form_descriptor()` with the stated `LifecycleDeclarationError`:
//!   - Command fixtures (`L` encoded bytes), in fixed emission order:
//!     unit-name length `0` with zeroed slot (`InvalidUnitName { byte_length: 0 }`); unit-name length `65` (`InvalidUnitName { byte_length: 65 }`); unit name `"a..b"` (`InvalidUnitName { byte_length: 4 }`); unit-name length `1`, slot `'a'`, then a nonzero padding byte (`NonCanonicalUnitNamePadding`);
//!     fencing token `0` (`IdempotencyPrimitive(ZeroFencingToken)`); lock lease `999` or service deadline `499` (`LeaseTtlOutOfBounds { lease_ttl_millis: 999 }` / `OperationDeadlineOutOfBounds { operation_deadline_millis: 499 }`); lock lease `86_400_001` or service deadline `300_001` (`LeaseTtlOutOfBounds { lease_ttl_millis: 86_400_001 }` / `OperationDeadlineOutOfBounds { operation_deadline_millis: 300_001 }`);
//!     frame truncated to `L - 1` (`InvalidEncodedFrameLength { expected_bytes: L, actual_bytes: L - 1 }`); frame extended to `L + 1` (`InvalidEncodedFrameLength { expected_bytes: L, actual_bytes: L + 1 }`); and frame zero-extended to `513` (`EncodedFrameExceedsMaximum { actual_bytes: 513, max_bytes: 512 }`).
//!   - Authorization fixtures (`L` encoded bytes), in fixed emission order:
//!     the same four unit-name mutations and refusals as commands; all-zero `confirmation_nonce` (`ZeroConfirmationNonce`); `minimum_fencing_token` `0` (`IdempotencyPrimitive(ZeroFencingToken)`); `issued_at_unix_millis` `0` (`ZeroTimestamp`);
//!     frame truncated to `L - 1` (`SingleUseWrapper(ReceiptFormMismatch { expected_form: PublicUnscoped { material_kind: PresenceConfirmationNonce, declared_byte_length: L }, actual_form: PublicUnscoped { material_kind: PresenceConfirmationNonce, declared_byte_length: L - 1 } })`); and frame extended to `L + 1` (`SingleUseWrapper(ReceiptFormMismatch { expected_form: PublicUnscoped { material_kind: PresenceConfirmationNonce, declared_byte_length: L }, actual_form: PublicUnscoped { material_kind: PresenceConfirmationNonce, declared_byte_length: L + 1 } })`).
//!     Truncated and extended authorization frames fail at the wrapper check because `SingleUseFormDescriptor` records frame length; authorizations have no outer size ceiling so there is no `513`-byte case, and commands carry no nonce or timestamp.
//! - `BRANCH-PROPTEST-VALID-FORM-BUILDERS`:
//!   Condition: caller requests a `proptest` strategy for any closed form-descriptor variant (or across all variants) of `LifecycleCommandProduct`, `SingleUseLifecycleAuthorizationProduct`, `RelatedLifecycleInputPair`, or `LifecycleOutcomeProduct`.
//!   Decision: composes deterministic boundary-extreme (`1`- and `64`-byte unit names, `MIN`/`MAX` lease TTL and deadline bounds, `EvmBytes20` and `ProtocolBytes64` principals, installed vs. uninstalled outcomes, provisional vs. committed forms) and seeded interior strategies encoded exclusively through each product's `try_new` form encoder with `LifecycleEncodingVersion::V1` framing.
//!   Dependency: `LifecycleCommandProduct::try_new`, `SingleUseLifecycleAuthorizationProduct::try_new`, and `LifecycleOutcomeProduct::try_new`.
//!   Outcome: returns `BoxedStrategy` whose emitted instances pass `decode_receipt`, `SingleUseLifecycleAuthorizationProduct::commit`, and `SettledOutputSlot` round-trip conformance.
//! - `BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS`:
//!   Condition: caller requests a shrinking malformed-encoding `proptest` strategy under a valid form descriptor for any of the three lifecycle product wrappers or a mismatched `RelatedLifecycleInputPair`.
//!   Decision: composes empty buffers, over-ceiling buffers, unsupported `LifecycleEncodingVersion` wire codes (`0_u8`, `2_u8..=u8::MAX`), wrong frame lengths, `SingleUseFormDescriptor` mismatches, non-canonical boolean and unit-name padding bytes, invalid unit names, all-zero principals/suites/roots/nonces/tokens/timestamps, out-of-range lease TTLs and deadlines, installed/uninstalled binary-commitment contradictions, and cross-slot relational mismatches wrapped via `wrap_untrusted_*_bytes`.
//!   Dependency: `wrap_untrusted_lifecycle_command_bytes`, `wrap_untrusted_single_use_lifecycle_authorization_bytes`, and `wrap_untrusted_lifecycle_outcome_bytes`.
//!   Outcome: returns `BoxedStrategy` emitting shrinking malformed or mismatched instances refused by `decode_receipt`.
//! - `BRANCH-FORM-CONFORMANCE-VIOLATION`:
//!   Condition: persisted regression replay or seeded `proptest` execution in `run_lifecycle_declaration_form_conformance` encounters a valid-form instance rejected by `decode_receipt`, `commit`, or `SettledOutputSlot` round-trip decoding, non-deterministic re-encoding, or a malformed-encoding or mismatched-relation instance accepted by `decode_receipt`.
//!   Decision: shrinks and persists the minimal failing `LifecycleDeclarationRegressionCase` ahead of returning a typed conformance error naming the violated `LifecycleFormConformanceCheck`.
//!   Dependency: `LifecycleCommandProduct::decode_receipt`, `SingleUseLifecycleAuthorizationProduct::decode_receipt`, `SingleUseLifecycleAuthorizationProduct::commit`, `LifecycleOutcomeProduct::decode_receipt`, `LifecycleOutcomeProduct::to_settled_output_slot`, and `LifecycleOutcomeProduct::decode_from_outcome_slot`.
//!   Outcome: returns `Err(LifecycleFormConformanceError)`.
//! - `BRANCH-FORM-CONFORMANCE-SUCCESS`:
//!   Condition: every replayed regression fixture, boundary fixture, and seeded `proptest` sample across all closed form descriptors of all three product wrappers passes receipt, single-use commit, and durable outcome-slot conformance, and every shrinking malformed-encoding and mismatched-relation sample fails `decode_receipt`.
//!   Decision: records total verified conformance cases across all lifecycle product forms.
//!   Dependency: `LifecycleCommandProduct::decode_receipt`, `SingleUseLifecycleAuthorizationProduct::decode_receipt`, `SingleUseLifecycleAuthorizationProduct::commit`, `LifecycleOutcomeProduct::decode_receipt`, `LifecycleOutcomeProduct::to_settled_output_slot`, and `LifecycleOutcomeProduct::decode_from_outcome_slot`.
//!   Outcome: returns `Ok(LifecycleFormConformanceSuccessReturn { cases_verified })`.

mod declarations;
mod declarations_member;
mod declarations_plan;
mod error_fmt;
mod identifiers;
mod identifiers_subsets;
mod interface;
mod interface_error;
mod interface_forms;
mod interface_products;
mod interface_specs;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_replay;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_types;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_outcomes;
#[cfg(any(test, feature = "test-support"))]
mod mock_products;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_outcomes;
#[cfg(any(test, feature = "test-support"))]
mod mock_wire_fixtures;
mod products;
mod products_outcome;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_auth_outcome;
#[cfg(test)]
mod test_declarations;
#[cfg(test)]
mod test_digest_error_conformance;
#[cfg(test)]
mod test_member_declaration;
#[cfg(test)]
mod test_products;
#[cfg(test)]
mod test_stage_plan;
#[cfg(test)]
mod test_test_support;
#[cfg(test)]
mod test_wire_fixtures;
mod wire_codec;
mod wire_codec_auth_outcome;
mod wire_digest;

pub use self::interface::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LIFECYCLE_DIGEST_HEADER_BYTES,
    LIFECYCLE_DIGEST_LENGTH_PREFIX_BYTES, LIFECYCLE_ENCODING_VERSION_TAG_BYTES,
    LIFECYCLE_KEYED_DIGEST_CUSTOMIZATION, LifecycleAuthorizationKind,
    LifecycleAuthorizationKindAdmissionReturn, LifecycleCompensableRefusalSpec,
    LifecycleCrashRepetitionBehavior, LifecycleCrashRepetitionBehaviorAdmissionReturn,
    LifecycleDeclarationDomain, LifecycleDeclarationDomainAdmissionReturn,
    LifecycleDeclaredSetField, LifecycleEncodingVersion, LifecycleEncodingVersionAdmissionReturn,
    LifecycleFinalityMode, LifecycleFinalityModeAdmissionReturn, LifecycleFinalitySpec,
    LifecycleHostPlatform, LifecycleHostPlatformAdmissionReturn, LifecycleIdentifier,
    LifecycleIdentifierAdmissionReturn, LifecycleInheritedFieldBinding, LifecycleInheritedProperty,
    LifecycleInheritedPropertyAdmissionReturn, LifecycleInputSlot,
    LifecycleInputSlotAdmissionReturn, LifecycleInspectionOperation, LifecycleLockScope,
    LifecycleLockScopeAdmission, LifecycleLockScopeAdmissionReturn, LifecycleLockStatus,
    LifecycleLockStatusAdmissionReturn, LifecycleMemberFinalityProfile, LifecycleOperationKind,
    LifecycleOperationKindAdmissionReturn, LifecycleOperationNarrowing,
    LifecyclePrimaryMutationOperation, LifecyclePrincipalWidthAdmission, LifecyclePrivilegeScope,
    LifecyclePrivilegeScopeAdmission, LifecyclePrivilegeScopeAdmissionReturn,
    LifecycleRefusalPosture, LifecycleRefusalPostureAdmissionReturn, LifecycleRestartPolicy,
    LifecycleRestartPolicyAdmissionReturn, LifecycleSagaCompletionOperation,
    LifecycleServiceRegistrationState, LifecycleServiceRegistrationStateAdmissionReturn,
    LifecycleServiceRuntimeState, LifecycleServiceRuntimeStateAdmissionReturn,
    LifecycleSlotRelation, LifecycleSlotRelationAdmissionReturn, LifecycleTargetKind,
    LifecycleTargetKindAdmissionReturn, MAX_LIFECYCLE_COMMAND_ENCODED_BYTES,
    MAX_LIFECYCLE_DEADLINE_MILLIS, MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
    MAX_LIFECYCLE_LEASE_TTL_MILLIS, MAX_LIFECYCLE_OUTCOME_ENCODED_BYTES,
    MAX_LIFECYCLE_UNIT_NAME_BYTES, MIN_LIFECYCLE_DEADLINE_MILLIS, MIN_LIFECYCLE_LEASE_TTL_MILLIS,
    MIN_LIFECYCLE_UNIT_NAME_BYTES, VERSIONED_EVM_AUTHORIZATION_ENCODED_BYTES,
    VERSIONED_EVM_LOCK_COMMAND_ENCODED_BYTES, VERSIONED_EVM_LOCK_OUTCOME_ENCODED_BYTES,
    VERSIONED_EVM_SERVICE_COMMAND_ENCODED_BYTES, VERSIONED_EVM_SERVICE_OUTCOME_ENCODED_BYTES,
    VERSIONED_PROTOCOL_BYTES64_AUTHORIZATION_ENCODED_BYTES,
    VERSIONED_PROTOCOL_BYTES64_LOCK_COMMAND_ENCODED_BYTES,
    VERSIONED_PROTOCOL_BYTES64_LOCK_OUTCOME_ENCODED_BYTES,
    VERSIONED_PROTOCOL_BYTES64_SERVICE_COMMAND_ENCODED_BYTES,
    VERSIONED_PROTOCOL_BYTES64_SERVICE_OUTCOME_ENCODED_BYTES,
};
pub use self::interface_error::LifecycleDeclarationError;
pub use self::interface_forms::{
    LifecycleAuthorizationFormDescriptor, LifecycleAuthorizationSlotForm,
    LifecycleCommandFormDescriptor, LifecycleFinalityBoundaryParams, LifecycleFinalityDeclaration,
    LifecycleFinalityDeclarationTryNewReturn, LifecycleFinalityVerifiedParams,
    LifecycleInputFormBundle, LifecycleMemberDeclaration, LifecycleMemberDeclarationBoundaryParams,
    LifecycleMemberDeclarationParams, LifecycleMemberDeclarationTryNewReturn,
    LifecycleOutcomeFormDescriptor, LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec,
    LifecycleStagePlanBoundaryParams, LifecycleStagePlanParams,
    LifecycleStagePlanParamsTryNewReturn, LifecycleStagePlanVerifiedParams, LifecycleUnitName,
    LifecycleUnitNameConstructorParams, LifecycleUnitNameTryNewReturn,
};
pub use self::interface_products::{
    LifecycleAuthorizationReceiptParams, LifecycleAuthorizationView, LifecycleCommandProduct,
    LifecycleCommandProductConstructorParams, LifecycleCommandProductDecodeReceiptReturn,
    LifecycleCommandProductReceiptParams, LifecycleCommandProductTryNewReturn,
    LifecycleCommandView, LifecycleExpectedCommandRelation, LifecycleFamilyInput,
    LifecycleFamilyOutput, LifecycleInvocationEnvelope, LifecycleLockCommandView,
    LifecycleLockOutcomeView, LifecycleOutcomeDecodeFromSlotParams,
    LifecycleOutcomeDecodeFromSlotReturn, LifecycleOutcomeProduct,
    LifecycleOutcomeProductConstructorParams, LifecycleOutcomeProductDecodeReceiptReturn,
    LifecycleOutcomeProductReceiptParams, LifecycleOutcomeProductTryNewReturn,
    LifecycleOutcomeToSettledSlotParams, LifecycleOutcomeToSettledSlotReturn, LifecycleOutcomeView,
    LifecycleProductInputFingerprintReturn, LifecycleProductKeyedDigestParams,
    LifecycleProductKeyedDigestReturn, LifecycleServiceCommandView, LifecycleServiceOutcomeView,
    SingleUseLifecycleAuthorizationCommitError, SingleUseLifecycleAuthorizationCommitOutcome,
    SingleUseLifecycleAuthorizationCommitReturn, SingleUseLifecycleAuthorizationConstructorParams,
    SingleUseLifecycleAuthorizationDecodeReceiptReturn, SingleUseLifecycleAuthorizationProduct,
    SingleUseLifecycleAuthorizationTryNewReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    LifecycleAuthorizationFormDescriptorOverrides, LifecycleFinalityBoundaryParamsOverrides,
    LifecycleFinalityVerifiedParamsOverrides, LifecycleInheritedFieldBindingOverrides,
    LifecycleInputFormBundleOverrides, LifecycleMemberDeclarationBoundaryParamsOverrides,
    LifecycleMemberDeclarationParamsOverrides, LifecycleStagePlanBoundaryParamsOverrides,
    LifecycleStagePlanVerifiedParamsOverrides, LifecycleUnitNameConstructorParamsOverrides,
    build_lifecycle_authorization_form_descriptor, build_lifecycle_finality_boundary_params,
    build_lifecycle_finality_declaration, build_lifecycle_finality_verified_params,
    build_lifecycle_inherited_field_binding, build_lifecycle_input_form_bundle,
    build_lifecycle_member_declaration, build_lifecycle_member_declaration_boundary_params,
    build_lifecycle_member_declaration_params, build_lifecycle_stage_plan_boundary_params,
    build_lifecycle_stage_plan_params, build_lifecycle_stage_plan_verified_params,
    build_lifecycle_unit_name, build_lifecycle_unit_name_constructor_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::{
    LifecycleDeclarationRegressionCase, LifecycleDeclarationRegressionCaseOverrides,
    LifecycleFormConformanceCheck, LifecycleFormConformanceDeps,
    LifecycleFormConformanceDepsOverrides, LifecycleFormConformanceError,
    LifecycleFormConformanceParams, LifecycleFormConformanceParamsOverrides,
    LifecycleFormConformancePayload, LifecycleFormConformancePayloadOverrides,
    LifecycleFormConformanceReturn, LifecycleFormConformanceSuccessReturn,
    LifecycleFormConformanceSuccessReturnOverrides, LifecycleProductSample,
    build_lifecycle_declaration_regression_case, build_lifecycle_form_conformance_deps,
    build_lifecycle_form_conformance_params, build_lifecycle_form_conformance_payload,
    build_lifecycle_form_conformance_success_return, run_lifecycle_declaration_form_conformance,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_malformed::{
    arb_malformed_lifecycle_command_product, arb_malformed_lifecycle_outcome_product,
    arb_malformed_single_use_lifecycle_authorization, arb_mismatched_lifecycle_input_pair,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_outcomes::{
    LifecycleFamilyInputOverrides, LifecycleFamilyOutputOverrides,
    LifecycleLockOutcomeViewOverrides, LifecycleOutcomeDecodeFromSlotParamsOverrides,
    LifecycleOutcomeProductConstructorParamsOverrides,
    LifecycleOutcomeProductReceiptParamsOverrides, LifecycleOutcomeToSettledSlotParamsOverrides,
    LifecycleServiceOutcomeViewOverrides, RelatedLifecycleInputPair,
    RelatedLifecycleInputPairOverrides, build_lifecycle_family_input,
    build_lifecycle_family_output, build_lifecycle_lock_outcome_view,
    build_lifecycle_outcome_decode_from_slot_params, build_lifecycle_outcome_product,
    build_lifecycle_outcome_product_constructor_params,
    build_lifecycle_outcome_product_receipt_params, build_lifecycle_outcome_to_settled_slot_params,
    build_lifecycle_service_outcome_view, build_related_lifecycle_input_pair,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_products::{
    LifecycleAuthorizationReceiptParamsOverrides, LifecycleAuthorizationViewOverrides,
    LifecycleCommandProductConstructorParamsOverrides,
    LifecycleCommandProductReceiptParamsOverrides, LifecycleExpectedCommandRelationOverrides,
    LifecycleLockCommandViewOverrides, LifecycleProductKeyedDigestParamsOverrides,
    LifecycleServiceCommandViewOverrides, SingleUseLifecycleAuthorizationCommitErrorOverrides,
    SingleUseLifecycleAuthorizationCommitOutcomeOverrides,
    SingleUseLifecycleAuthorizationConstructorParamsOverrides,
    build_lifecycle_authorization_receipt_params, build_lifecycle_authorization_view,
    build_lifecycle_command_product, build_lifecycle_command_product_constructor_params,
    build_lifecycle_command_product_receipt_params, build_lifecycle_expected_command_relation,
    build_lifecycle_lock_command_view, build_lifecycle_product_keyed_digest_params,
    build_lifecycle_service_command_view,
    build_memory_only_single_use_lifecycle_authorization_product,
    build_single_use_lifecycle_authorization_commit_error,
    build_single_use_lifecycle_authorization_commit_outcome,
    build_single_use_lifecycle_authorization_constructor_params,
    build_single_use_lifecycle_authorization_product,
    try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form,
    wrap_untrusted_lifecycle_command_bytes, wrap_untrusted_lifecycle_outcome_bytes,
    wrap_untrusted_single_use_lifecycle_authorization_bytes,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    arb_lifecycle_command_product, arb_lifecycle_command_product_for_form,
    arb_lifecycle_outcome_product, arb_lifecycle_outcome_product_for_form,
    arb_related_lifecycle_input_pair, arb_single_use_lifecycle_authorization,
    arb_single_use_lifecycle_authorization_for_form,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_wire_fixtures::{
    build_out_of_bounds_lifecycle_command_products,
    build_out_of_bounds_single_use_lifecycle_authorizations,
};
