//! Seed-host commitment-scheme, holding-quota, and finality form acceptance function over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`].
//!
//! This family-port folder owns the pure, deterministic pre-run DAG-fold and on-receipt form acceptance function for `seed-host-port`, with zero process-boundary, concrete, or adapter dependencies.
//! Given a member's `SeedHostDeclaration`, the stage's `SeedHostPlanParams`, and the declared or received `SeedHostInputForm` descriptors from [`crate::declaration`], `accept_seed_host` verifies holder-scoped least-authority operations, ciphertext and sidecar object roles, `obligated` versus `voluntary` holding authority, admitted verified-streaming Merkle commitment schemes (`CT-MERKLE-512-4K-V1` and `BLAKE3`/`Bao`), and capacity-quota ceilings.
//! It further verifies Merkle and swarm wire codecs, emitted and received swarm locator kinds, `compensable` versus `resumable` finality and post-effect compensability rules, crash-repetition deduplication requirements over [`boundary_wrappers::idempotency_primitives`], per-operation slot presence and cross-slot descriptor relations, member-accepted piece-geometry forms, and member-admitted secret-free public single-use stage ticket forms, returning `SeedHostOutputForm` or `SeedHostCompositionRefusal` directly with no per-function return wrapper.
//!
//! Requirements:
//! - `IC-05`
//! - `SW-03`
//! - `SW-04`
//! - `SW-05`
//! - `SW-07`
//! - `PR-05`
//!
//! Architectural surface and owned types:
//! - Four-slot acceptance input bundles and direct signature aliases (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, deriving zero `Default` impls):
//!   - `SeedHostAcceptanceDeps` (`Copy`, fieldless dependency bundle holding zero collaborator handles because form acceptance is a pure computation over static declarations, plan parameters, and form descriptors with zero runtime payload inspection or process-boundary calls).
//!   - `SeedHostAcceptanceParams { pub declaration: SeedHostDeclaration, pub plan_params: SeedHostPlanParams }` pairing the selected member's `SeedHostDeclaration` (`owned` or `rqbit`) with the stage's `SeedHostPlanParams` from [`crate::declaration`].
//!   - `SeedHostAcceptancePayload { pub input_form: SeedHostInputForm }` (`Copy`) carrying the declared upstream `SeedHostInputForm` during DAG fold admission or the received `SeedHostInput::input_form` ahead of boundary-product receipt decoding.
//!   - `SeedHostAcceptanceReturn` (`Result<SeedHostOutputForm, SeedHostCompositionRefusal>`) and `AcceptSeedHostFn` (`fn(&SeedHostAcceptanceDeps, SeedHostAcceptanceParams, SeedHostAcceptancePayload) -> SeedHostAcceptanceReturn`), returning `SeedHostOutputForm` from [`crate::declaration`] or `SeedHostCompositionRefusal` directly with no per-function return wrapper, implemented by `accept_seed_host`.
//! - Distinct pre-run and receipt composition-refusal error `SeedHostCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles, zero raw secret bytes, and zero shared variant prefix or suffix, kept separate from runtime `SeedHostError`, settings-admission configuration refusals, and pre-fold service-declaration refusals):
//!   - `Declaration(SeedHostDeclarationError)` carrying slot-presence, cross-slot descriptor alignment, object-role conversion, and output-inheritance refusals from [`crate::declaration`] unchanged and surfacing `Some(inner)` through `std::error::Error::source`.
//!   - Holder-scoped least-authority refusals:
//!     - `OperationNotAdmittedByScope { member_id: SeedHostIdentifier, operation: SeedHostOperationKind }`.
//!     - `ObjectRoleNotAdmittedByScope { member_id: SeedHostIdentifier, object_role: SeedHostObjectRole }`.
//!     - `HoldingKindNotAdmittedByScope { member_id: SeedHostIdentifier, holding_kind: SeedHostHoldingKind }`.
//!     - `CommitmentSchemeNotAdmittedByScope { member_id: SeedHostIdentifier, commitment_scheme_id: CommitmentSchemeId }` over `CommitmentSchemeId` from [`protocol_products::merkle_commitment`].
//!     - `CapacityQuotaExceedsAuthorityCeiling { member_id: SeedHostIdentifier, requested_quota: SeedHostCapacityQuota, max_admitted_quota: SeedHostCapacityQuota }`.
//!   - Member codec, locator, geometry, and single-use ticket refusals:
//!     - `UnsupportedMerkleCodec { member_id: SeedHostIdentifier, merkle_codec_kind: MerkleCodecKind }` over `MerkleCodecKind` from [`protocol_products::merkle_commitment`].
//!     - `UnsupportedSwarmCodec { member_id: SeedHostIdentifier, swarm_codec_kind: SwarmCodecKind }` and `UnsupportedSwarmLocatorKind { member_id: SeedHostIdentifier, locator_kind: SwarmLocatorKind }` over `SwarmCodecKind` and `SwarmLocatorKind` from [`protocol_products::swarm_locators`].
//!     - `UnsupportedPieceGeometryForm { member_id: SeedHostIdentifier, piece_geometry_form: PieceGeometryForm }` over `PieceGeometryForm` from [`protocol_products::piece_geometry`].
//!     - `SingleUseTicketFormNotAdmitted { member_id: SeedHostIdentifier, single_use_ticket_form: SingleUseFormDescriptor }` over public unscoped `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`] (carrying zero secret material from [`boundary_wrappers::secret_wrapper`]).
//!   - Finality, post-effect compensability, and crash-repetition refusals:
//!     - `FinalityModeNotAdmitted { member_id: SeedHostIdentifier, operation: SeedHostOperationKind, requested_finality: SeedHostFinalityMode }`.
//!     - `PostEffectRefusalRequiresCompensableFinality { member_id: SeedHostIdentifier, operation: SeedHostOperationKind, requested_finality: SeedHostFinalityMode }`.
//!     - `SagaSettlementRequiresCompensableMember { member_id: SeedHostIdentifier, operation: SeedHostOperationKind }` (requiring `SeedHostFinalityMode::Compensable` in `admitted_custody_finality_modes` on `FinalizeCustody` and `CompensateCustody` because saga finalization and compensation settle `Provisional` compensable custody even though the settlement stages themselves execute with `Resumable` stage finality).
//!     - `CrashRepetitionNotAdmittedByPlan { member_id: SeedHostIdentifier, operation: SeedHostOperationKind, crash_repetition: SeedHostCrashRepetitionBehavior }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: `SeedHostAcceptanceDepsOverrides`, `build_seed_host_acceptance_deps`, `SeedHostAcceptanceParamsOverrides`, `build_seed_host_acceptance_params`, `SeedHostAcceptancePayloadOverrides`, and `build_seed_host_acceptance_payload` delegating default nested values to `build_seed_host_declaration`, `build_seed_host_plan_params`, and `build_seed_host_input_form` from [`crate::declaration`].
//!
//! Branches (`accept_seed_host`):
//! - `BRANCH-REFUSE-OPERATION-OUTSIDE-SCOPE`: Condition: `!params.declaration.authority_scope().admitted_operations().contains(&params.plan_params.operation())`.
//!   Decision: refuses stage operation outside the holder's `SeedHostAuthorityScope` before evaluating role, holding-kind, commitment-scheme, quota, codec, finality, or input-slot descriptors.
//!   Dependency: `SeedHostDeclaration::authority_scope`, `SeedHostDeclaration::member_id`, `SeedHostAuthorityScope::admitted_operations`, `SeedHostPlanParams::operation` from [`crate::declaration`].
//!   Outcome: returns `Err(SeedHostCompositionRefusal::OperationNotAdmittedByScope { member_id: params.declaration.member_id(), operation: params.plan_params.operation() })`.
//! - `BRANCH-REFUSE-PLAN-OBJECT-ROLE-OUTSIDE-SCOPE`: Condition: `params.plan_params.operation()` is admitted by `authority_scope`, `params.plan_params.object_role()` is `Some(object_role)`, and `!params.declaration.authority_scope().admitted_object_roles().contains(&object_role)`.
//!   Decision: refuses stage object role (`Ciphertext` or `Sidecar`) outside the holder's `SeedHostAuthorityScope`.
//!   Dependency: `SeedHostDeclaration::authority_scope`, `SeedHostDeclaration::member_id`, `SeedHostAuthorityScope::admitted_object_roles`, `SeedHostPlanParams::object_role` from [`crate::declaration`].
//!   Outcome: returns `Err(SeedHostCompositionRefusal::ObjectRoleNotAdmittedByScope { member_id: params.declaration.member_id(), object_role })`.
//! - `BRANCH-REFUSE-HOLDING-KIND-OUTSIDE-SCOPE`: Condition: operation and plan object role are admitted by `authority_scope`, `params.plan_params.holding_kind()` is `Some(holding_kind)`, and `!params.declaration.authority_scope().admitted_holding_kinds().contains(&holding_kind)`.
//!   Decision: refuses stage holding reason (`Obligated` or `Voluntary`) outside the holder's `SeedHostAuthorityScope` so voluntary-only handles never exercise non-evictable obligated holding authority and obligated-only handles never exercise voluntary eviction or cache authority.
//!   Dependency: `SeedHostDeclaration::authority_scope`, `SeedHostDeclaration::member_id`, `SeedHostAuthorityScope::admitted_holding_kinds`, `SeedHostPlanParams::holding_kind` from [`crate::declaration`].
//!   Outcome: returns `Err(SeedHostCompositionRefusal::HoldingKindNotAdmittedByScope { member_id: params.declaration.member_id(), holding_kind })`.
//! - `BRANCH-REFUSE-COMMITMENT-SCHEME-OUTSIDE-SCOPE`: Condition: operation, plan object role, and holding kind are admitted by `authority_scope`, and `!params.declaration.authority_scope().admitted_commitment_schemes().contains(&params.plan_params.commitment_scheme_id())`.
//!   Decision: refuses stage `CommitmentSchemeId` (`CtMerkle512_4kV1` or `Blake3Bao1k` from [`protocol_products::merkle_commitment`]) outside the holder's `SeedHostAuthorityScope`.
//!   Dependency: `SeedHostDeclaration::authority_scope`, `SeedHostDeclaration::member_id`, `SeedHostAuthorityScope::admitted_commitment_schemes`, `SeedHostPlanParams::commitment_scheme_id` from [`crate::declaration`].
//!   Outcome: returns `Err(SeedHostCompositionRefusal::CommitmentSchemeNotAdmittedByScope { member_id: params.declaration.member_id(), commitment_scheme_id: params.plan_params.commitment_scheme_id() })`.
//! - `BRANCH-REFUSE-QUOTA-EXCEEDS-SCOPE-CEILING`: Condition: operation, plan object role, holding kind, and commitment scheme are admitted by `authority_scope`, and `!params.plan_params.capacity_quota().fits_within(params.declaration.authority_scope().max_capacity_quota())`.
//!   Decision: refuses stage `SeedHostCapacityQuota` that escapes a `BoundedBytes` holder ceiling with `Unbounded` or exceeds `max_capacity_quota` in bytes, keeping ciphertext storage budgets within holder authority and isolated from plaintext CAS quotas.
//!   Dependency: `SeedHostDeclaration::authority_scope`, `SeedHostDeclaration::member_id`, `SeedHostAuthorityScope::max_capacity_quota`, `SeedHostPlanParams::capacity_quota`, `SeedHostCapacityQuota::fits_within` from [`crate::declaration`].
//!   Outcome: returns `Err(SeedHostCompositionRefusal::CapacityQuotaExceedsAuthorityCeiling { member_id: params.declaration.member_id(), requested_quota: params.plan_params.capacity_quota(), max_admitted_quota: params.declaration.authority_scope().max_capacity_quota() })`.
//! - `BRANCH-REFUSE-UNSUPPORTED-MERKLE-CODEC`: Condition: `params.declaration.authority_scope()` admits `params.plan_params`, and `!params.declaration.accepted_merkle_codecs().contains(&params.plan_params.merkle_codec_kind())`.
//!   Decision: refuses stage `MerkleCodecKind` (`FieldFrame` or `EvmAbi` from [`protocol_products::merkle_commitment`]) not accepted by the member declaration.
//!   Dependency: `SeedHostDeclaration::accepted_merkle_codecs`, `SeedHostDeclaration::member_id`, `SeedHostPlanParams::merkle_codec_kind` from [`crate::declaration`].
//!   Outcome: returns `Err(SeedHostCompositionRefusal::UnsupportedMerkleCodec { member_id: params.declaration.member_id(), merkle_codec_kind: params.plan_params.merkle_codec_kind() })`.
//! - `BRANCH-REFUSE-UNSUPPORTED-SWARM-CODEC`: Condition: authority-scope and Merkle-codec checks pass, and `!params.declaration.accepted_swarm_codecs().contains(&params.plan_params.swarm_codec_kind())`.
//!   Decision: refuses stage `SwarmCodecKind` (`FieldFrame` or `EvmAbi` from [`protocol_products::swarm_locators`]) not accepted by the member declaration.
//!   Dependency: `SeedHostDeclaration::accepted_swarm_codecs`, `SeedHostDeclaration::member_id`, `SeedHostPlanParams::swarm_codec_kind` from [`crate::declaration`].
//!   Outcome: returns `Err(SeedHostCompositionRefusal::UnsupportedSwarmCodec { member_id: params.declaration.member_id(), swarm_codec_kind: params.plan_params.swarm_codec_kind() })`.
//! - `BRANCH-REFUSE-UNSUPPORTED-EMITTED-LOCATOR-KIND`: Condition: authority-scope, Merkle-codec, and swarm-codec checks pass, and `!params.declaration.accepted_locator_kinds().contains(&params.plan_params.emitted_locator_kind())`.
//!   Decision: refuses stage `emitted_locator_kind` (`BitTorrentV1` or `MerkleStreamNative` from [`protocol_products::swarm_locators`]) not accepted by the member declaration.
//!   Dependency: `SeedHostDeclaration::accepted_locator_kinds`, `SeedHostDeclaration::member_id`, `SeedHostPlanParams::emitted_locator_kind` from [`crate::declaration`].
//!   Outcome: returns `Err(SeedHostCompositionRefusal::UnsupportedSwarmLocatorKind { member_id: params.declaration.member_id(), locator_kind: params.plan_params.emitted_locator_kind() })`.
//! - `BRANCH-REFUSE-SAGA-SETTLEMENT-ON-NON-COMPENSABLE-MEMBER`: Condition: scope, codec, and emitted-locator checks pass, `params.plan_params.operation().is_saga_settlement_step()` is `true` (`FinalizeCustody` or `CompensateCustody`), and `!params.declaration.finality().admitted_custody_finality_modes().contains(&SeedHostFinalityMode::Compensable)`.
//!   Decision: refuses saga finalization or compensation stages targeting a member that does not admit `Compensable` provisional custody, while admitting `FinalizeCustody` and `CompensateCustody` carrying `Resumable` stage finality whenever the member admits `Compensable` custody.
//!   Dependency: `SeedHostDeclaration::finality`, `SeedHostDeclaration::member_id`, `SeedHostFinalityDeclaration::admitted_custody_finality_modes`, `SeedHostPlanParams::operation`, `SeedHostOperationKind::is_saga_settlement_step` from [`crate::declaration`].
//!   Outcome: returns `Err(SeedHostCompositionRefusal::SagaSettlementRequiresCompensableMember { member_id: params.declaration.member_id(), operation: params.plan_params.operation() })`.
//! - `BRANCH-REFUSE-UNADMITTED-CUSTODY-FINALITY-MODE`: Condition: scope, codec, and emitted-locator checks pass, `params.plan_params.operation().is_irreversible()` is `true` and `params.plan_params.operation().is_saga_settlement_step()` is `false` (`PinCustody`, `UpdateHoldingPolicy`, or `EvictVoluntary`), `params.plan_params.requested_finality()` is `Some(requested_finality)`, and `!params.declaration.finality().admitted_custody_finality_modes().contains(&requested_finality)`.
//!   Decision: refuses a primary custody mutation requesting a `SeedHostFinalityMode` (`Compensable` or `Resumable`) absent from the member's `admitted_custody_finality_modes`.
//!   Dependency: `SeedHostDeclaration::finality`, `SeedHostDeclaration::member_id`, `SeedHostFinalityDeclaration::admitted_custody_finality_modes`, `SeedHostPlanParams::operation`, `SeedHostPlanParams::requested_finality`, `SeedHostOperationKind::is_irreversible`, `SeedHostOperationKind::is_saga_settlement_step` from [`crate::declaration`].
//!   Outcome: returns `Err(SeedHostCompositionRefusal::FinalityModeNotAdmitted { member_id: params.declaration.member_id(), operation: params.plan_params.operation(), requested_finality })`.
//! - `BRANCH-REFUSE-POST-EFFECT-REFUSAL-WITHOUT-COMPENSABLE-FINALITY`: Condition: primary custody mutation finality mode is present in `admitted_custody_finality_modes`, `params.declaration.finality().can_refuse_after_own_effect()` is `true`, and `requested_finality != SeedHostFinalityMode::Compensable`.
//!   Decision: refuses non-`Compensable` execution on any primary custody mutation whose member can raise a refusal after performing its own effect, enforcing saga compensability for post-effect refusals.
//!   Dependency: `SeedHostDeclaration::finality`, `SeedHostDeclaration::member_id`, `SeedHostFinalityDeclaration::can_refuse_after_own_effect`, `SeedHostPlanParams::operation` from [`crate::declaration`].
//!   Outcome: returns `Err(SeedHostCompositionRefusal::PostEffectRefusalRequiresCompensableFinality { member_id: params.declaration.member_id(), operation: params.plan_params.operation(), requested_finality })`.
//! - `BRANCH-REFUSE-UNADMITTED-CRASH-REPETITION`: Condition: finality mode checks pass on an irreversible operation (`params.plan_params.operation().is_irreversible()` is `true`), `params.declaration.finality().crash_repetition() == SeedHostCrashRepetitionBehavior::MayRepeatAfterCrash`, and `!params.plan_params.admits_crash_repetition()`.
//!   Decision: refuses composition when the member may repeat an in-flight external custody mutation after a crash rather than deduplicating by `SeedHostDeduplicationIdentity` over [`boundary_wrappers::idempotency_primitives`] and the stage plan does not admit crash repetition.
//!   Dependency: `SeedHostDeclaration::finality`, `SeedHostDeclaration::member_id`, `SeedHostFinalityDeclaration::crash_repetition`, `SeedHostPlanParams::operation`, `SeedHostPlanParams::admits_crash_repetition`, `SeedHostOperationKind::is_irreversible` from [`crate::declaration`].
//!   Outcome: returns `Err(SeedHostCompositionRefusal::CrashRepetitionNotAdmittedByPlan { member_id: params.declaration.member_id(), operation: params.plan_params.operation(), crash_repetition: params.declaration.finality().crash_repetition() })`.
//! - `BRANCH-REFUSE-INCOMPATIBLE-INPUT-SLOTS-OR-CROSS-SLOT-RELATIONS`: Condition: member authority-scope, codec, emitted-locator, finality, and crash-repetition checks pass, and `payload.input_form.compute_output_form(&params.plan_params)` returns `Err(declaration_error)`.
//!   Decision: delegates per-operation slot-presence checks across `TargetRoot`, `DeploymentId`, `ParameterSetDigest` ([`protocol_products::deployment_identity`]), `PieceGeometry` ([`protocol_products::piece_geometry`]), `Outboard`, `VerifiedSlice`, `ChallengeRequest` ([`protocol_products::merkle_commitment`]), `Locator` ([`protocol_products::swarm_locators`]), and `SingleUseTicket` ([`boundary_wrappers::single_use_wrapper`]) together with cross-slot role, commitment-scheme, codec, and locator-scope alignment to `SeedHostInputForm::compute_output_form`, carrying `SeedHostDeclarationError` unchanged.
//!   Dependency: `SeedHostInputForm::compute_output_form` from [`crate::declaration`].
//!   Outcome: returns `Err(SeedHostCompositionRefusal::Declaration(declaration_error))`.
//! - `BRANCH-REFUSE-INPUT-SLOT-OBJECT-ROLE-OUTSIDE-SCOPE`: Condition: `payload.input_form.compute_output_form(&params.plan_params)` returns `Ok(output_form)`, `params.plan_params.object_role()` is `None` (`EvictVoluntary` or `InspectArchive`), `payload.input_form.target_root_form()` is `Some(target_root_form)`, and `SeedHostObjectRole::try_from_merkle_object_role(target_root_form.role())` yields `Ok(object_role)` absent from `params.declaration.authority_scope().admitted_object_roles()`.
//!   Decision: refuses role-unfiltered `EvictVoluntary` or `InspectArchive` stage calls whose populated `target_root_form` targets a `Ciphertext` or `Sidecar` object role outside the holder's `SeedHostAuthorityScope`.
//!   Dependency: `SeedHostInputForm::target_root_form`, `SeedHostObjectRole::try_from_merkle_object_role`, `SeedHostDeclaration::authority_scope`, `SeedHostDeclaration::member_id`, `SeedHostAuthorityScope::admitted_object_roles` from [`crate::declaration`], `MerkleRootForm::role` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(SeedHostCompositionRefusal::ObjectRoleNotAdmittedByScope { member_id: params.declaration.member_id(), object_role })`.
//! - `BRANCH-REFUSE-UNSUPPORTED-INPUT-LOCATOR-KIND`: Condition: output-form computation and input-slot role scope checks pass, `payload.input_form.locator_form()` is `Some(locator_form)`, and `!params.declaration.accepted_locator_kinds().contains(&locator_form.locator_kind())`.
//!   Decision: refuses an input `SwarmLocatorForm` whose `SwarmLocatorKind` is absent from `params.declaration.accepted_locator_kinds()`, even when `params.plan_params.emitted_locator_kind()` is accepted for multi-homed locator translation.
//!   Dependency: `SeedHostInputForm::locator_form`, `SeedHostDeclaration::accepted_locator_kinds`, `SeedHostDeclaration::member_id` from [`crate::declaration`], `SwarmLocatorForm::locator_kind` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Err(SeedHostCompositionRefusal::UnsupportedSwarmLocatorKind { member_id: params.declaration.member_id(), locator_kind: locator_form.locator_kind() })`.
//! - `BRANCH-REFUSE-UNSUPPORTED-PIECE-GEOMETRY-FORM`: Condition: output-form computation, input-slot role scope, and input-locator checks pass, `payload.input_form.piece_geometry_form()` is `Some(piece_geometry_form)`, and `!params.declaration.accepted_piece_geometry_forms().contains(&piece_geometry_form)`.
//!   Decision: refuses an input `PieceGeometryForm` (wire encoding, `CounterLayout`, and `ExtentWireWidth` from [`protocol_products::piece_geometry`]) absent from `params.declaration.accepted_piece_geometry_forms()`.
//!   Dependency: `SeedHostInputForm::piece_geometry_form`, `SeedHostDeclaration::accepted_piece_geometry_forms`, `SeedHostDeclaration::member_id` from [`crate::declaration`].
//!   Outcome: returns `Err(SeedHostCompositionRefusal::UnsupportedPieceGeometryForm { member_id: params.declaration.member_id(), piece_geometry_form })`.
//! - `BRANCH-REFUSE-UNADMITTED-SINGLE-USE-TICKET-FORM`: Condition: output-form computation and role, locator, and piece-geometry checks pass, `payload.input_form.single_use_ticket_form()` is `Some(single_use_ticket_form)`, and `!params.declaration.admitted_single_use_ticket_forms().contains(&single_use_ticket_form)`.
//!   Decision: refuses a public unscoped `SingleUseFormDescriptor` (from [`boundary_wrappers::single_use_wrapper`], carrying zero secret material from [`boundary_wrappers::secret_wrapper`]) absent from `params.declaration.admitted_single_use_ticket_forms()`.
//!   Dependency: `SeedHostInputForm::single_use_ticket_form`, `SeedHostDeclaration::admitted_single_use_ticket_forms`, `SeedHostDeclaration::member_id` from [`crate::declaration`].
//!   Outcome: returns `Err(SeedHostCompositionRefusal::SingleUseTicketFormNotAdmitted { member_id: params.declaration.member_id(), single_use_ticket_form })`.
//! - `BRANCH-ACCEPT-SEED-HOST-FORMS`: Condition: all holder authority-scope, Merkle and swarm codec, emitted and input locator-kind, saga-settlement compensability, custody finality-mode, post-effect compensability, crash-repetition, slot-presence, cross-slot descriptor relation, piece-geometry, and single-use ticket checks succeed across `PinCustody`, `FinalizeCustody`, `CompensateCustody`, `UpdateHoldingPolicy`, `EvictVoluntary`, `ChallengeCustody`, or `InspectArchive`.
//!   Decision: admits the stage or received envelope descriptors without reading runtime payload values and emits the computed `SeedHostOutputForm` carrying `emitted_root_form`, `emitted_deployment_id_form`, `emitted_locator_form`, `emitted_audit_packet_form`, `effective_holding_kind`, `effective_finality`, `provisional_on_return`, and `inherited_slots`.
//!   Dependency: `SeedHostInputForm::compute_output_form` from [`crate::declaration`].
//!   Outcome: returns `Ok(output_form)` (`SeedHostOutputForm`) directly.
//!
//! Branches (`SeedHostCompositionRefusal::fmt` for `std::fmt::Display` and `SeedHostCompositionRefusal::source` for `std::error::Error`):
//! - `BRANCH-REFUSAL-DISPLAY`: Condition: any `SeedHostCompositionRefusal` variant is formatted through `std::fmt::Display`.
//!   Decision: exhaustive `match` formats secret-free diagnostics delegating `Declaration(inner)` to `SeedHostDeclarationError`'s `Display` and rendering member-capability refusals with canonical `name()` spellings (`SeedHostIdentifier::name`, `SeedHostOperationKind::name`, `SeedHostObjectRole::name`, `SeedHostHoldingKind::name`, `SeedHostQuotaMode::name`, `SeedHostFinalityMode::name`, `SeedHostCrashRepetitionBehavior::name`, `CommitmentSchemeId::name`, `MerkleCodecKind::name`, `SwarmCodecKind::name`, `SwarmLocatorKind::name`, `PieceGeometryForm::name`), numeric quota byte limits, and `SingleUseFormDescriptor`'s form-descriptor-only `Display` alone.
//!   Dependency: `SeedHostDeclarationError::fmt`, canonical `name()` accessors across [`crate::declaration`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`], `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-REFUSAL-ERROR-SOURCE-DECLARATION`: Condition: `std::error::Error::source(&self)` inspects `SeedHostCompositionRefusal::Declaration(inner)`.
//!   Decision: exhaustive `match` surfaces the wrapped `SeedHostDeclarationError` unchanged as the causal error source.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)` (`Option<&(dyn std::error::Error + 'static)>`).
//! - `BRANCH-REFUSAL-ERROR-SOURCE-NONE`: Condition: `std::error::Error::source(&self)` inspects any `SeedHostCompositionRefusal` variant originating in `seed-host-port/acceptance` (`OperationNotAdmittedByScope`, `ObjectRoleNotAdmittedByScope`, `HoldingKindNotAdmittedByScope`, `CommitmentSchemeNotAdmittedByScope`, `CapacityQuotaExceedsAuthorityCeiling`, `UnsupportedMerkleCodec`, `UnsupportedSwarmCodec`, `UnsupportedSwarmLocatorKind`, `UnsupportedPieceGeometryForm`, `SingleUseTicketFormNotAdmitted`, `FinalityModeNotAdmitted`, `PostEffectRefusalRequiresCompensableFinality`, `SagaSettlementRequiresCompensableMember`, or `CrashRepetitionNotAdmittedByPlan`).
//!   Decision: exhaustive `match` identifies that member-declaration composition refusals originate in `seed-host-port/acceptance` with no lower error cause.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`SeedHostAcceptanceDeps`, `SeedHostAcceptanceParams`, and `SeedHostAcceptancePayload` canonical `Ord` ordering):
//! - `BRANCH-ACCEPTANCE-BUNDLE-ORDER`: Condition: `SeedHostAcceptanceDeps`, `SeedHostAcceptanceParams`, or `SeedHostAcceptancePayload` instances are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` equates fieldless `SeedHostAcceptanceDeps`, orders `SeedHostAcceptanceParams` deterministically by `declaration` then `plan_params`, and orders `SeedHostAcceptancePayload` by `input_form`.
//!   Dependency: `Ord::cmp` over `SeedHostDeclaration`, `SeedHostPlanParams`, and `SeedHostInputForm` from [`crate::declaration`].
//!   Outcome: returns deterministic `std::cmp::Ordering`.

mod error;
mod interface;

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_acceptance_operations;
#[cfg(test)]
mod test_codecs_and_input_slots;
#[cfg(test)]
mod test_finality_and_diagnostics;

use crate::declaration::{
    SeedHostCrashRepetitionBehavior, SeedHostFinalityMode, SeedHostObjectRole,
};

pub use interface::{
    AcceptSeedHostFn, SeedHostAcceptanceDeps, SeedHostAcceptanceParams, SeedHostAcceptancePayload,
    SeedHostAcceptanceReturn, SeedHostCompositionRefusal,
};

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    SeedHostAcceptanceDepsOverrides, SeedHostAcceptanceParamsOverrides,
    SeedHostAcceptancePayloadOverrides, build_seed_host_acceptance_deps,
    build_seed_host_acceptance_params, build_seed_host_acceptance_payload, mock_accept_seed_host,
};

/// Evaluates deterministic pre-run DAG-fold and on-receipt form acceptance for `seed-host-port` (`IC-05`, `SW-03`, `SW-04`, `SW-05`, `SW-07`, `PR-05`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, SW-03, SW-04, SW-05, SW-07, PR-05, BRANCH-ACCEPT-SEED-HOST-FORMS, BRANCH-REFUSE-OPERATION-OUTSIDE-SCOPE
/// // Contract: accept_seed_host admits stage plan parameters and input forms within the holder's authority scope and refuses operations outside that scope.
/// // Arrange: an Owned declaration scoped solely to InspectArchive, an InspectArchive stage plan, a ChallengeCustody stage plan, and an empty input form.
/// // Act: invoke accept_seed_host for InspectArchive and for ChallengeCustody.
/// // Assert: InspectArchive returns Ok(SeedHostOutputForm) with InspectArchive operation, while ChallengeCustody returns Err(OperationNotAdmittedByScope).
/// use std::collections::BTreeSet;
///
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
/// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};
/// use seed_host_port::acceptance::{
///     SeedHostAcceptanceDeps, SeedHostAcceptanceParams, SeedHostAcceptancePayload,
///     SeedHostCompositionRefusal, accept_seed_host,
/// };
/// use seed_host_port::declaration::{
///     SeedHostAuthorityScope, SeedHostAuthorityScopeConstructorParams, SeedHostCapacityQuota,
///     SeedHostCapacityQuotaConstructorParams, SeedHostCrashRepetitionBehavior,
///     SeedHostDeclaration, SeedHostDeclarationConstructorParams, SeedHostDeclarationError,
///     SeedHostEvictionPolicy, SeedHostFinalityDeclaration,
///     SeedHostFinalityDeclarationConstructorParams, SeedHostFinalityMode, SeedHostIdentifier,
///     SeedHostInputForm, SeedHostInputFormConstructorParams, SeedHostObjectRole,
///     SeedHostOperationKind, SeedHostPlanParams, SeedHostPlanParamsConstructorParams,
///     SeedHostQuotaMode, VoluntaryHoldingPolicy,
/// };
///
/// // Arrange
/// let quota = SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams {
///     mode: SeedHostQuotaMode::BoundedBytes,
///     max_bytes: Some(65_536),
/// })?;
/// let scope = SeedHostAuthorityScope::try_new(SeedHostAuthorityScopeConstructorParams {
///     admitted_operations: BTreeSet::from([SeedHostOperationKind::InspectArchive]),
///     admitted_object_roles: BTreeSet::from([SeedHostObjectRole::Ciphertext]),
///     admitted_holding_kinds: BTreeSet::new(),
///     admitted_commitment_schemes: BTreeSet::from([CommitmentSchemeId::CtMerkle512_4kV1]),
///     max_capacity_quota: quota,
/// })?;
/// let finality = SeedHostFinalityDeclaration::try_new(
///     SeedHostFinalityDeclarationConstructorParams {
///         admitted_custody_finality_modes: BTreeSet::from([SeedHostFinalityMode::Resumable]),
///         crash_repetition: SeedHostCrashRepetitionBehavior::DeduplicatedByIdentity,
///         can_refuse_after_admission: false,
///         can_refuse_after_own_effect: false,
///     },
/// )?;
/// let declaration = SeedHostDeclaration::try_new(SeedHostDeclarationConstructorParams {
///     member_id: SeedHostIdentifier::Owned,
///     authority_scope: scope,
///     accepted_merkle_codecs: BTreeSet::from([MerkleCodecKind::FieldFrame]),
///     accepted_swarm_codecs: BTreeSet::from([SwarmCodecKind::FieldFrame]),
///     accepted_locator_kinds: BTreeSet::from([SwarmLocatorKind::BitTorrentV1]),
///     accepted_piece_geometry_forms: BTreeSet::new(),
///     admitted_single_use_ticket_forms: BTreeSet::new(),
///     requires_delegated_custody_challenge: false,
///     declared_inner_families: BTreeSet::new(),
///     finality,
/// })?;
/// let inspect_plan = SeedHostPlanParams::try_new(SeedHostPlanParamsConstructorParams {
///     operation: SeedHostOperationKind::InspectArchive,
///     object_role: None,
///     commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     merkle_codec_kind: MerkleCodecKind::FieldFrame,
///     swarm_codec_kind: SwarmCodecKind::FieldFrame,
///     emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
///     holding_kind: None,
///     voluntary_policy: VoluntaryHoldingPolicy::OwnClosure,
///     capacity_quota: quota,
///     eviction_policy: SeedHostEvictionPolicy::RefuseOverQuota,
///     requested_finality: None,
///     admits_crash_repetition: false,
/// })?;
/// let challenge_plan = SeedHostPlanParams::try_new(SeedHostPlanParamsConstructorParams {
///     operation: SeedHostOperationKind::ChallengeCustody,
///     object_role: Some(SeedHostObjectRole::Ciphertext),
///     commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     merkle_codec_kind: MerkleCodecKind::FieldFrame,
///     swarm_codec_kind: SwarmCodecKind::FieldFrame,
///     emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
///     holding_kind: None,
///     voluntary_policy: VoluntaryHoldingPolicy::OwnClosure,
///     capacity_quota: quota,
///     eviction_policy: SeedHostEvictionPolicy::RefuseOverQuota,
///     requested_finality: None,
///     admits_crash_repetition: false,
/// })?;
/// let payload = SeedHostAcceptancePayload {
///     input_form: SeedHostInputForm::try_new(SeedHostInputFormConstructorParams {
///         target_root_form: None,
///         deployment_id_form: None,
///         parameter_set_digest_form: None,
///         piece_geometry_form: None,
///         outboard_form: None,
///         verified_slice_form: None,
///         locator_form: None,
///         challenge_request_form: None,
///         single_use_ticket_form: None,
///     })?,
/// };
///
/// // Act
/// let accepted = accept_seed_host(
///     &SeedHostAcceptanceDeps,
///     SeedHostAcceptanceParams {
///         declaration: declaration.clone(),
///         plan_params: inspect_plan,
///     },
///     payload,
/// )?;
/// let refused = accept_seed_host(
///     &SeedHostAcceptanceDeps,
///     SeedHostAcceptanceParams {
///         declaration,
///         plan_params: challenge_plan,
///     },
///     payload,
/// );
///
/// // Assert
/// assert_eq!(accepted.operation(), SeedHostOperationKind::InspectArchive);
/// assert!(!accepted.provisional_on_return());
/// assert_eq!(
///     refused,
///     Err(SeedHostCompositionRefusal::OperationNotAdmittedByScope {
///         member_id: SeedHostIdentifier::Owned,
///         operation: SeedHostOperationKind::ChallengeCustody,
///     }),
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn accept_seed_host(
    _deps: &SeedHostAcceptanceDeps,
    params: SeedHostAcceptanceParams,
    payload: SeedHostAcceptancePayload,
) -> SeedHostAcceptanceReturn {
    let scope = params.declaration.authority_scope();
    let member_id = params.declaration.member_id();
    let operation = params.plan_params.operation();

    if !scope.admitted_operations().contains(&operation) {
        return Err(SeedHostCompositionRefusal::OperationNotAdmittedByScope {
            member_id,
            operation,
        });
    }
    if let Some(object_role) = params.plan_params.object_role()
        && !scope.admitted_object_roles().contains(&object_role)
    {
        return Err(SeedHostCompositionRefusal::ObjectRoleNotAdmittedByScope {
            member_id,
            object_role,
        });
    }
    if let Some(holding_kind) = params.plan_params.holding_kind()
        && !scope.admitted_holding_kinds().contains(&holding_kind)
    {
        return Err(SeedHostCompositionRefusal::HoldingKindNotAdmittedByScope {
            member_id,
            holding_kind,
        });
    }
    let commitment_scheme_id = params.plan_params.commitment_scheme_id();
    if !scope
        .admitted_commitment_schemes()
        .contains(&commitment_scheme_id)
    {
        return Err(
            SeedHostCompositionRefusal::CommitmentSchemeNotAdmittedByScope {
                member_id,
                commitment_scheme_id,
            },
        );
    }
    let requested_quota = params.plan_params.capacity_quota();
    let max_admitted_quota = scope.max_capacity_quota();
    if !requested_quota.fits_within(max_admitted_quota) {
        return Err(
            SeedHostCompositionRefusal::CapacityQuotaExceedsAuthorityCeiling {
                member_id,
                requested_quota,
                max_admitted_quota,
            },
        );
    }

    let merkle_codec_kind = params.plan_params.merkle_codec_kind();
    if !params
        .declaration
        .accepted_merkle_codecs()
        .contains(&merkle_codec_kind)
    {
        return Err(SeedHostCompositionRefusal::UnsupportedMerkleCodec {
            member_id,
            merkle_codec_kind,
        });
    }
    let swarm_codec_kind = params.plan_params.swarm_codec_kind();
    if !params
        .declaration
        .accepted_swarm_codecs()
        .contains(&swarm_codec_kind)
    {
        return Err(SeedHostCompositionRefusal::UnsupportedSwarmCodec {
            member_id,
            swarm_codec_kind,
        });
    }
    let emitted_locator_kind = params.plan_params.emitted_locator_kind();
    if !params
        .declaration
        .accepted_locator_kinds()
        .contains(&emitted_locator_kind)
    {
        return Err(SeedHostCompositionRefusal::UnsupportedSwarmLocatorKind {
            member_id,
            locator_kind: emitted_locator_kind,
        });
    }

    let finality = params.declaration.finality();
    if operation.is_saga_settlement_step() {
        if !finality
            .admitted_custody_finality_modes()
            .contains(&SeedHostFinalityMode::Compensable)
        {
            return Err(
                SeedHostCompositionRefusal::SagaSettlementRequiresCompensableMember {
                    member_id,
                    operation,
                },
            );
        }
    } else if operation.is_irreversible()
        && let Some(requested_finality) = params.plan_params.requested_finality()
    {
        if !finality
            .admitted_custody_finality_modes()
            .contains(&requested_finality)
        {
            return Err(SeedHostCompositionRefusal::FinalityModeNotAdmitted {
                member_id,
                operation,
                requested_finality,
            });
        }
        if finality.can_refuse_after_own_effect()
            && requested_finality != SeedHostFinalityMode::Compensable
        {
            return Err(
                SeedHostCompositionRefusal::PostEffectRefusalRequiresCompensableFinality {
                    member_id,
                    operation,
                    requested_finality,
                },
            );
        }
    }

    if operation.is_irreversible()
        && finality.crash_repetition() == SeedHostCrashRepetitionBehavior::MayRepeatAfterCrash
        && !params.plan_params.admits_crash_repetition()
    {
        return Err(
            SeedHostCompositionRefusal::CrashRepetitionNotAdmittedByPlan {
                member_id,
                operation,
                crash_repetition: finality.crash_repetition(),
            },
        );
    }

    let output_form = payload
        .input_form
        .compute_output_form(&params.plan_params)
        .map_err(SeedHostCompositionRefusal::Declaration)?;

    if params.plan_params.object_role().is_none()
        && let Some(target_root_form) = payload.input_form.target_root_form()
    {
        let object_role = SeedHostObjectRole::try_from_merkle_object_role(target_root_form.role())
            .map_err(SeedHostCompositionRefusal::Declaration)?;
        if !scope.admitted_object_roles().contains(&object_role) {
            return Err(SeedHostCompositionRefusal::ObjectRoleNotAdmittedByScope {
                member_id,
                object_role,
            });
        }
    }

    if let Some(locator_form) = payload.input_form.locator_form() {
        let locator_kind = locator_form.locator_kind();
        if !params
            .declaration
            .accepted_locator_kinds()
            .contains(&locator_kind)
        {
            return Err(SeedHostCompositionRefusal::UnsupportedSwarmLocatorKind {
                member_id,
                locator_kind,
            });
        }
    }

    if let Some(piece_geometry_form) = payload.input_form.piece_geometry_form()
        && !params
            .declaration
            .accepted_piece_geometry_forms()
            .contains(&piece_geometry_form)
    {
        return Err(SeedHostCompositionRefusal::UnsupportedPieceGeometryForm {
            member_id,
            piece_geometry_form,
        });
    }

    if let Some(single_use_ticket_form) = payload.input_form.single_use_ticket_form()
        && !params
            .declaration
            .admitted_single_use_ticket_forms()
            .contains(&single_use_ticket_form)
    {
        return Err(SeedHostCompositionRefusal::SingleUseTicketFormNotAdmitted {
            member_id,
            single_use_ticket_form,
        });
    }

    Ok(output_form)
}
