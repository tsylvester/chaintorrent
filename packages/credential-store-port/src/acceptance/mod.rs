//! Credential-store holder-scope, wrapping-key slot form, and `compensable` and `resumable` finality acceptance function over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], and [`protocol_products::deployment_identity`].
//!
//! This family-acceptance folder owns the single pure, deterministic acceptance entrypoint for `credential-store-port`, invoked ahead of member construction during the pre-run DAG fold (`IC-05`) and on stage receipt ahead of boundary-product receipt decoding (`IW-04`, `CR-07`).
//! Given a member's `CredentialStoreDeclaration`, the stage's `CredentialStoreStagePlanParams`, and the received or upstream `CredentialStoreInputSlotForms`, acceptance verifies operation support, operation-governed cross-slot relations, execution-scope compatibility, `Compensable` saga finalizer and compensation wiring, `MayRepeatAfterCrash` stage admission, least-authority `CredentialStoreHolderScope` principal form and allowlist membership, and `SingleUseWrappingKey` custody-class, material-kind, and key-width constraints, deriving `CredentialStoreOutputSlotForms` purely from declarations, stage plan parameters, and form descriptors without reading runtime payload or secret bytes.
//!
//! Requirements:
//! - `IC-05`
//! - `IW-04`
//! - `CR-07`
//!
//! Architectural surface and owned types:
//! - Standalone four-slot acceptance inputs and direct return aliases (with zero per-function return wrapper around `CredentialStoreOutputSlotForms` or `CredentialStoreCompositionRefusal`):
//!   - `CredentialStoreAcceptanceDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; empty braced struct `CredentialStoreAcceptanceDeps {}` omitting `Default` in production code and carrying zero port handles because acceptance performs pure deterministic form and declaration checks with zero process-boundary calls).
//!   - `CredentialStoreAcceptanceParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub declaration: CredentialStoreDeclaration` and `pub plan_params: CredentialStoreStagePlanParams` from [`crate::declaration`].
//!   - `CredentialStoreAcceptancePayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub input_forms: CredentialStoreInputSlotForms` from [`crate::declaration`].
//!   - `CredentialStoreAcceptanceReturn` (`Result<CredentialStoreOutputSlotForms, CredentialStoreCompositionRefusal>`) and `CredentialStoreAcceptanceFn` (`fn(&CredentialStoreAcceptanceDeps, CredentialStoreAcceptanceParams, CredentialStoreAcceptancePayload) -> CredentialStoreAcceptanceReturn`), implemented by `accept_credential_store(deps: &CredentialStoreAcceptanceDeps, params: CredentialStoreAcceptanceParams, payload: CredentialStoreAcceptancePayload) -> CredentialStoreAcceptanceReturn`.
//! - Secret-free uniquely owned composition refusal `CredentialStoreCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles and zero raw secret bytes, kept distinct from runtime family errors so pre-fold composition rejection never conflates incompatible stage wiring with post-admission operating-system keystore failures), exposing `const fn identifier(&self) -> CredentialStoreIdentifier`:
//!   - Operation, relation, scope, finality, and crash-repetition variants:
//!     - `UnsupportedOperation { identifier: CredentialStoreIdentifier, operation_kind: CredentialStoreOperationKind }`
//!     - `MissingRequiredSlotRelation { identifier: CredentialStoreIdentifier, operation_kind: CredentialStoreOperationKind, missing_relation: CredentialStoreSlotRelation }`
//!     - `IncompatibleExecutionScope { identifier: CredentialStoreIdentifier, operation_kind: CredentialStoreOperationKind, execution_scope: ExecutionIdempotencyScopeKind }` (`ExecutionIdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`])
//!     - `MissingCompensableSagaWiring { identifier: CredentialStoreIdentifier, operation_kind: CredentialStoreOperationKind, finality_mode: CredentialStoreFinalityMode }`
//!     - `UnadmittedCrashRepetition { identifier: CredentialStoreIdentifier, operation_kind: CredentialStoreOperationKind, crash_repetition_policy: CredentialStoreCrashRepetitionPolicy }`
//!   - Holder-scope and principal-form variants (`PrincipalId` and `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`]):
//!     - `UnacceptedHolderPrincipalForm { identifier: CredentialStoreIdentifier, holder_principal_form: PrincipalIdFormDescriptor }`
//!     - `UnauthorizedHolderPrincipal { identifier: CredentialStoreIdentifier, holder_principal: PrincipalId }`
//!     - `HolderPrincipalFormMismatch { identifier: CredentialStoreIdentifier, expected_form: PrincipalIdFormDescriptor, received_form: PrincipalIdFormDescriptor }`
//!   - Wrapping-key width and single-use wrapping-key slot-form variants (`SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`], `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`] projected on admitted `LoadWrappingKey` outputs):
//!     - `UnsupportedWrappingKeyWidth { identifier: CredentialStoreIdentifier, expected_width: WrappingKeyWidthClass }`
//!     - `MissingSingleUseWrappingKeySlot { identifier: CredentialStoreIdentifier, operation_kind: CredentialStoreOperationKind }`
//!     - `UnexpectedSingleUseWrappingKeySlot { identifier: CredentialStoreIdentifier, operation_kind: CredentialStoreOperationKind, unexpected_form: SingleUseFormDescriptor }`
//!     - `Declaration { identifier: CredentialStoreIdentifier, source: CredentialStoreDeclarationError }` (carrying `CredentialStoreDeclarationError` from `WrappingKeyWidthClass::admit_single_use_form` intact)
//!     - `WrappingKeyWidthMismatch { identifier: CredentialStoreIdentifier, expected_width: WrappingKeyWidthClass, received_width: WrappingKeyWidthClass }`
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, `#[derive(Default)]` `*Overrides` structs, valid-object `build_*` builders, and standalone function mock:
//!   - `CredentialStoreAcceptanceDepsOverrides` and `build_credential_store_acceptance_deps`.
//!   - `CredentialStoreAcceptanceParamsOverrides`, `build_credential_store_acceptance_params`, `CredentialStoreAcceptancePayloadOverrides`, and `build_credential_store_acceptance_payload`, whose defaults compose a mutually admitted cohesive `CredentialStoreDeclaration`, `StoreWrappingKey` `CredentialStoreStagePlanParams` with `saga_wiring_present: true` and `admits_crash_repetition: true` for an authorized holder `PrincipalId`, and matching `CredentialStoreInputSlotForms`.
//!   - `mock_accept_credential_store` matching `CredentialStoreAcceptanceFn` with identical signature and zero extra parameters, returning `Ok(build_credential_store_output_slot_forms(Default::default()))` from [`crate::declaration`].
//!
//! Branches (`accept_credential_store`):
//! - `BRANCH-ACCEPT-UNSUPPORTED-OPERATION`: Condition: `!params.declaration.supported_operations().contains(&params.plan_params.operation_kind())`.
//!   Decision: refuses stage plan selecting an operation absent from the member's declared `supported_operations` set ahead of downstream relation, finality, scope, and slot-form checks.
//!   Dependency: `CredentialStoreDeclaration::identifier`, `CredentialStoreDeclaration::supported_operations`, `CredentialStoreStagePlanParams::operation_kind`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(CredentialStoreCompositionRefusal::UnsupportedOperation { identifier, operation_kind })`.
//! - `BRANCH-ACCEPT-MISSING-REQUIRED-SLOT-RELATION`: Condition: `params.declaration.supported_operations()` contains `operation_kind`, and `params.declaration.required_slot_relations()` omits any `CredentialStoreSlotRelation` governing `operation_kind` (evaluated in ascending canonical `CredentialStoreSlotRelation` order: `HolderPrincipalWithinDeclaredScope` for every operation; `SingleUseWrappingKeyMatchesExpectedWidth` whenever `operation_kind.consumes_single_use_wrapping_key()` is `true`; `TransitionTargetSlotDistinctFromPriorOrReplacement` whenever `params.plan_params.operation_plan()` matches `CredentialStoreOperationPlan::SlotTransition(_)`).
//!   Decision: refuses weakened declarations that omit a cross-slot relation governing the stage's operation while permitting narrower declarations (such as read-only `LoadWrappingKey` declarations) to omit relations governing unused operations.
//!   Dependency: `CredentialStoreDeclaration::required_slot_relations`, `CredentialStoreOperationKind::consumes_single_use_wrapping_key`, `CredentialStoreStagePlanParams::operation_plan`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(CredentialStoreCompositionRefusal::MissingRequiredSlotRelation { identifier, operation_kind, missing_relation })`.
//! - `BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE`: Condition: operation support and required slot relations hold, and `!operation_kind.admits_execution_scope(params.plan_params.execution_scope())`.
//!   Decision: refuses stage plans pairing an operation with an incompatible saga execution scope (`StoreWrappingKey`, `LoadWrappingKey`, or `RotateWrappingKey` under `SagaCompensation` or `SagaFinalizer`; `FinalizeWrappingKey` under `StageExecution` or `SagaCompensation`; `CompensateWrappingKey` under `StageExecution` or `SagaFinalizer`; or `RetireWrappingKey` under `SagaCompensation`).
//!   Dependency: `CredentialStoreStagePlanParams::execution_scope` and `CredentialStoreOperationKind::admits_execution_scope` from [`crate::declaration`].
//!   Outcome: returns `Err(CredentialStoreCompositionRefusal::IncompatibleExecutionScope { identifier, operation_kind, execution_scope })`.
//! - `BRANCH-ACCEPT-MISSING-COMPENSABLE-SAGA-WIRING`: Condition: preceding operation, slot-relation, and execution-scope checks hold, `operation_kind.finality_mode()` yields `Some(finality_mode)` where `finality_mode.requires_saga_wiring()` is `true` (`CredentialStoreFinalityMode::Compensable` on `StoreWrappingKey` or `RotateWrappingKey`), and `!params.plan_params.saga_wiring_present()`.
//!   Decision: refuses provisional `Compensable` wrapping-key writes and rotations lacking both idempotent saga finalizer (`FinalizeWrappingKey`) and rollback compensation (`CompensateWrappingKey`) wiring in the plan (`IC-05`, `IW-04`).
//!   Dependency: `CredentialStoreOperationKind::finality_mode`, `CredentialStoreFinalityMode::requires_saga_wiring`, and `CredentialStoreStagePlanParams::saga_wiring_present` from [`crate::declaration`].
//!   Outcome: returns `Err(CredentialStoreCompositionRefusal::MissingCompensableSagaWiring { identifier, operation_kind, finality_mode })`.
//! - `BRANCH-ACCEPT-UNADMITTED-CRASH-REPETITION`: Condition: preceding operation, slot-relation, execution-scope, and saga-wiring checks hold, `operation_kind.performs_irreversible_effect()` is `true`, `params.declaration.crash_repetition_policy().requires_plan_crash_repetition_admission()` is `true` (`CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash`), and `!params.plan_params.admits_crash_repetition()`.
//!   Decision: refuses irreversible keystore mutations on backends whose keystore effect may repeat across crash boundaries when the stage plan has not admitted crash repetition, while exempting non-irreversible read-only `LoadWrappingKey` stages that mutate zero keystore state.
//!   Dependency: `CredentialStoreOperationKind::performs_irreversible_effect`, `CredentialStoreDeclaration::crash_repetition_policy`, `CredentialStoreCrashRepetitionPolicy::requires_plan_crash_repetition_admission`, and `CredentialStoreStagePlanParams::admits_crash_repetition` from [`crate::declaration`].
//!   Outcome: returns `Err(CredentialStoreCompositionRefusal::UnadmittedCrashRepetition { identifier, operation_kind, crash_repetition_policy })`.
//! - `BRANCH-ACCEPT-UNACCEPTED-HOLDER-PRINCIPAL-FORM`: Condition: preceding operation, slot-relation, execution-scope, saga-wiring, and crash-repetition checks hold, and `!params.declaration.holder_scope().admits_principal_form(payload.input_forms.holder_principal_form)`.
//!   Decision: refuses `HolderPrincipal` input slot form descriptors (`EvmBytes20` or `ProtocolBytes64`) absent from every authorized `PrincipalId` in the member's declared `CredentialStoreHolderScope` (`IC-05`, `IW-04`).
//!   Dependency: `CredentialStoreDeclaration::holder_scope` and `CredentialStoreHolderScope::admits_principal_form` from [`crate::declaration`].
//!   Outcome: returns `Err(CredentialStoreCompositionRefusal::UnacceptedHolderPrincipalForm { identifier, holder_principal_form: payload.input_forms.holder_principal_form })`.
//! - `BRANCH-ACCEPT-UNAUTHORIZED-HOLDER-PRINCIPAL`: Condition: preceding checks hold (including `admits_principal_form(payload.input_forms.holder_principal_form)`), and `!params.declaration.holder_scope().contains_principal(params.plan_params.holder_principal())`.
//!   Decision: refuses stage plans targeting a holder `PrincipalId` outside the adapter handle's least-authority `authorized_principals` allowlist (`IW-04`).
//!   Dependency: `CredentialStoreDeclaration::holder_scope`, `CredentialStoreStagePlanParams::holder_principal`, and `CredentialStoreHolderScope::contains_principal` from [`crate::declaration`].
//!   Outcome: returns `Err(CredentialStoreCompositionRefusal::UnauthorizedHolderPrincipal { identifier, holder_principal: params.plan_params.holder_principal().clone() })`.
//! - `BRANCH-ACCEPT-HOLDER-PRINCIPAL-FORM-MISMATCH`: Condition: preceding checks hold (`admits_principal_form` and `contains_principal` both return `true`), and `payload.input_forms.holder_principal_form != params.plan_params.holder_principal().form_descriptor()`.
//!   Decision: refuses disagreement between the `HolderPrincipal` input slot's `PrincipalIdFormDescriptor` and `params.plan_params.holder_principal().form_descriptor()` when `CredentialStoreHolderScope` authorizes principals across both classical `EvmBytes20` and post-quantum `ProtocolBytes64` forms.
//!   Dependency: `CredentialStoreStagePlanParams::holder_principal` from [`crate::declaration`] and `PrincipalId::form_descriptor` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(CredentialStoreCompositionRefusal::HolderPrincipalFormMismatch { identifier, expected_form: params.plan_params.holder_principal().form_descriptor(), received_form: payload.input_forms.holder_principal_form })`.
//! - `BRANCH-ACCEPT-UNSUPPORTED-WRAPPING-KEY-WIDTH`: Condition: preceding checks hold, and `!params.declaration.accepted_wrapping_key_widths().contains(&params.plan_params.expected_width())`.
//!   Decision: refuses stage plans requesting a `WrappingKeyWidthClass` (`Bits256` or `Bits512`) absent from the member's declared `accepted_wrapping_key_widths` set.
//!   Dependency: `CredentialStoreDeclaration::accepted_wrapping_key_widths`, `CredentialStoreStagePlanParams::expected_width`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(CredentialStoreCompositionRefusal::UnsupportedWrappingKeyWidth { identifier, expected_width: params.plan_params.expected_width() })`.
//! - `BRANCH-ACCEPT-MISSING-SINGLE-USE-WRAPPING-KEY-SLOT`: Condition: preceding checks hold, `operation_kind.consumes_single_use_wrapping_key()` is `true` (`StoreWrappingKey` or `RotateWrappingKey`), and `payload.input_forms.single_use_wrapping_key_form` is `None`.
//!   Decision: refuses wrapping-key write or rotation stages omitting the required `CredentialStoreInputSlot::SingleUseWrappingKey` input form descriptor.
//!   Dependency: `CredentialStoreOperationKind::consumes_single_use_wrapping_key` from [`crate::declaration`].
//!   Outcome: returns `Err(CredentialStoreCompositionRefusal::MissingSingleUseWrappingKeySlot { identifier, operation_kind })`.
//! - `BRANCH-ACCEPT-UNEXPECTED-SINGLE-USE-WRAPPING-KEY-SLOT`: Condition: preceding checks hold, `operation_kind.consumes_single_use_wrapping_key()` is `false` (`LoadWrappingKey`, `FinalizeWrappingKey`, `CompensateWrappingKey`, or `RetireWrappingKey`), and `payload.input_forms.single_use_wrapping_key_form` is `Some(unexpected_form)`.
//!   Decision: refuses non-key-consuming read and lifecycle-transition stages carrying an unexpected `SingleUseWrappingKey` input slot so move-only single-use secret material is never silently stranded or dropped (`CR-07`).
//!   Dependency: `CredentialStoreOperationKind::consumes_single_use_wrapping_key` from [`crate::declaration`].
//!   Outcome: returns `Err(CredentialStoreCompositionRefusal::UnexpectedSingleUseWrappingKeySlot { identifier, operation_kind, unexpected_form })`.
//! - `BRANCH-ACCEPT-INVALID-SINGLE-USE-WRAPPING-KEY-FORM`: Condition: preceding checks hold, `operation_kind.consumes_single_use_wrapping_key()` is `true`, `payload.input_forms.single_use_wrapping_key_form` is `Some(single_use_form)`, and `WrappingKeyWidthClass::admit_single_use_form(single_use_form)` returns `Err(source)` (rejecting `PublicUnscoped` single-use artifacts, `AssetScoped` or `EntitlementScoped` credential-KEM secrets, `SecretCustodyClass::MemoryOnly` secrets including `DecryptedCredential` and `PieceGroupKey`, non-`WrappingKey` custody-protected secrets including raw identity or seed material, or wrapping-key byte lengths outside `32` and `64`).
//!   Decision: surfaces the `CredentialStoreDeclarationError` from `WrappingKeyWidthClass::admit_single_use_form` unchanged inside `CredentialStoreCompositionRefusal::Declaration` (`IW-04`, `CR-07`).
//!   Dependency: `WrappingKeyWidthClass::admit_single_use_form` from [`crate::declaration`].
//!   Outcome: returns `Err(CredentialStoreCompositionRefusal::Declaration { identifier, source })`.
//! - `BRANCH-ACCEPT-WRAPPING-KEY-WIDTH-MISMATCH`: Condition: preceding checks hold, `operation_kind.consumes_single_use_wrapping_key()` is `true`, `payload.input_forms.single_use_wrapping_key_form` is `Some(single_use_form)` for which `WrappingKeyWidthClass::admit_single_use_form(single_use_form)` returns `Ok(received_width)`, and `received_width != params.plan_params.expected_width()`.
//!   Decision: enforces `CredentialStoreSlotRelation::SingleUseWrappingKeyMatchesExpectedWidth` by refusing disagreement between the admitted `SingleUseWrappingKey` input slot's `WrappingKeyWidthClass` and `params.plan_params.expected_width()`.
//!   Dependency: `WrappingKeyWidthClass::admit_single_use_form` and `CredentialStoreStagePlanParams::expected_width` from [`crate::declaration`].
//!   Outcome: returns `Err(CredentialStoreCompositionRefusal::WrappingKeyWidthMismatch { identifier, expected_width: params.plan_params.expected_width(), received_width })`.
//! - `BRANCH-ACCEPT-COMPENSABLE-WRITE-ADMITTED`: Condition: all operation, slot-relation, execution-scope, `Compensable` saga-wiring, crash-repetition, holder-scope, principal-form, and `SingleUseWrappingKey` form and width checks hold for `StoreWrappingKey` or `RotateWrappingKey`.
//!   Decision: admits the provisional wrapping-key write or distinct-slot rotation stage and derives output forms via `CredentialStoreOutputSlotForms::from_admitted_stage` inheriting `holder_principal_form` from `CredentialStoreInputSlot::HolderPrincipal` and `wrapping_key_width` from `CredentialStoreInputSlot::SingleUseWrappingKey` (`WrappingKeySlotLifecycleState::Provisional`, `loaded_wrapping_key_secret_form: None`, `OutputSlotCustodyMode::PublicMultiUse`).
//!   Dependency: `WrappingKeyWidthClass::admit_single_use_form` and `CredentialStoreOutputSlotForms::from_admitted_stage` from [`crate::declaration`].
//!   Outcome: returns `Ok(CredentialStoreOutputSlotForms)`.
//! - `BRANCH-ACCEPT-READ-ONLY-LOAD-ADMITTED`: Condition: all operation, slot-relation, execution-scope, holder-scope, principal-form, wrapping-key width, and `single_use_wrapping_key_form.is_none()` checks hold for `LoadWrappingKey`.
//!   Decision: admits the non-irreversible active wrapping-key load stage (requiring neither saga rollback wiring nor crash-repetition admission) and derives output forms via `CredentialStoreOutputSlotForms::from_admitted_stage` inheriting `holder_principal_form` from `CredentialStoreInputSlot::HolderPrincipal` and fixing `wrapping_key_width` from stage plan parameters (`WrappingKeySlotLifecycleState::Active`, `loaded_wrapping_key_secret_form: Some(expected_width.secret_form_descriptor())`, `OutputSlotCustodyMode::EncryptedMultiUse`).
//!   Dependency: `CredentialStoreOutputSlotForms::from_admitted_stage` from [`crate::declaration`].
//!   Outcome: returns `Ok(CredentialStoreOutputSlotForms)`.
//! - `BRANCH-ACCEPT-RESUMABLE-TRANSITION-ADMITTED`: Condition: all operation, slot-relation, execution-scope, crash-repetition, holder-scope, principal-form, wrapping-key width, and `single_use_wrapping_key_form.is_none()` checks hold for `FinalizeWrappingKey`, `CompensateWrappingKey`, or `RetireWrappingKey` (`CredentialStoreFinalityMode::Resumable`).
//!   Decision: admits the resumable provisional-promotion, rollback-compensation, or post-verification distinct-slot retirement stage and derives output forms via `CredentialStoreOutputSlotForms::from_admitted_stage` inheriting `holder_principal_form` from `CredentialStoreInputSlot::HolderPrincipal` and fixing `wrapping_key_width` from stage plan parameters (`Active`, `CompensatedRemoved`, or `Retired` slot state respectively, `loaded_wrapping_key_secret_form: None`, `OutputSlotCustodyMode::PublicMultiUse`).
//!   Dependency: `CredentialStoreOutputSlotForms::from_admitted_stage` from [`crate::declaration`].
//!   Outcome: returns `Ok(CredentialStoreOutputSlotForms)`.
//!
//! Branches (`CredentialStoreCompositionRefusal::identifier`):
//! - `BRANCH-REFUSAL-IDENTIFIER`: Condition: any `CredentialStoreCompositionRefusal` variant queried via `identifier(&self)`.
//!   Decision: exhaustive `match` extracts the refusing member's `CredentialStoreIdentifier` with zero wildcard arm.
//!   Dependency: none.
//!   Outcome: returns `CredentialStoreIdentifier` by value.
//!
//! Branches (`CredentialStoreCompositionRefusal::fmt` for `std::fmt::Display`):
//! - `BRANCH-REFUSAL-DISPLAY-SECRET-FREE`: Condition: any `CredentialStoreCompositionRefusal` variant formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats a secret-free diagnostic message from closed-set `name()` spellings (`CredentialStoreIdentifier::name`, `CredentialStoreOperationKind::name`, `CredentialStoreSlotRelation::name`, `ExecutionIdempotencyScopeKind::name`, `CredentialStoreFinalityMode::name`, `CredentialStoreCrashRepetitionPolicy::name`, `PrincipalIdFormDescriptor::name`, `WrappingKeyWidthClass::name`), `PrincipalId::form_descriptor`, `SingleUseFormDescriptor::fmt`, or `CredentialStoreDeclarationError::fmt`, never reading or emitting raw secret bytes and never formatting identifier values through `Debug`.
//!   Dependency: `CredentialStoreIdentifier::name`, `CredentialStoreOperationKind::name`, `CredentialStoreSlotRelation::name`, `ExecutionIdempotencyScopeKind::name`, `CredentialStoreFinalityMode::name`, `CredentialStoreCrashRepetitionPolicy::name`, `PrincipalIdFormDescriptor::name`, `WrappingKeyWidthClass::name`, `PrincipalId::form_descriptor`, `SingleUseFormDescriptor::fmt`, `CredentialStoreDeclarationError::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//!
//! Branches (`CredentialStoreCompositionRefusal::source` for `std::error::Error`):
//! - `BRANCH-REFUSAL-SOURCE-DECLARATION`: Condition: `self` matches `CredentialStoreCompositionRefusal::Declaration { source, .. }`.
//!   Decision: exhaustive `match` surfaces `source` as the underlying `CredentialStoreDeclarationError` cause.
//!   Dependency: none.
//!   Outcome: returns `Some(source)` as `Option<&(dyn std::error::Error + 'static)>`.
//! - `BRANCH-REFUSAL-SOURCE-NONE`: Condition: `self` matches any local composition-refusal variant originating directly in `acceptance` (`UnsupportedOperation`, `MissingRequiredSlotRelation`, `IncompatibleExecutionScope`, `MissingCompensableSagaWiring`, `UnadmittedCrashRepetition`, `UnacceptedHolderPrincipalForm`, `UnauthorizedHolderPrincipal`, `HolderPrincipalFormMismatch`, `UnsupportedWrappingKeyWidth`, `MissingSingleUseWrappingKeySlot`, `UnexpectedSingleUseWrappingKeySlot`, or `WrappingKeyWidthMismatch`).
//!   Decision: exhaustive `match` naming every local variant explicitly reports zero nested error source.
//!   Dependency: none.
//!   Outcome: returns `None`.

mod accept;
mod interface;
mod refusal;

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admitted;
#[cfg(test)]
mod test_execution_scope;
#[cfg(test)]
mod test_finality_and_crash_repetition;
#[cfg(test)]
mod test_holder_and_slots;
#[cfg(test)]
mod test_mocks;
#[cfg(test)]
mod test_refusal_and_mocks;
#[cfg(test)]
mod test_refusal_identifier;
#[cfg(test)]
mod test_wrapping_key_forms;
#[cfg(test)]
mod test_wrapping_key_slots;

pub use accept::accept_credential_store;
pub use interface::{
    CredentialStoreAcceptanceDeps, CredentialStoreAcceptanceFn, CredentialStoreAcceptanceParams,
    CredentialStoreAcceptancePayload, CredentialStoreAcceptanceReturn,
    CredentialStoreCompositionRefusal,
};

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    CredentialStoreAcceptanceDepsOverrides, CredentialStoreAcceptanceParamsOverrides,
    CredentialStoreAcceptancePayloadOverrides, build_credential_store_acceptance_deps,
    build_credential_store_acceptance_params, build_credential_store_acceptance_payload,
    mock_accept_credential_store,
};
