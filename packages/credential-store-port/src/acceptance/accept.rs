//! Deterministic pre-run DAG-fold and pre-decode receipt acceptance function for [`super`].

use crate::declaration::{
    AdmittedOutputFormsParams, CredentialStoreOperationPlan, CredentialStoreOutputSlotForms,
    CredentialStoreSlotRelation, WrappingKeyWidthClass,
};

use super::interface::{
    CredentialStoreAcceptanceDeps, CredentialStoreAcceptanceParams,
    CredentialStoreAcceptancePayload, CredentialStoreAcceptanceReturn,
    CredentialStoreCompositionRefusal,
};

/// Evaluates deterministic pre-run DAG-fold and pre-decode receipt acceptance for `credential-store-port` (`IC-05`, `IW-04`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, IW-04, CR-07, BRANCH-ACCEPT-COMPENSABLE-WRITE-ADMITTED, BRANCH-ACCEPT-MISSING-COMPENSABLE-SAGA-WIRING
/// // Contract: accept_credential_store admits StoreWrappingKey with saga wiring into Provisional PublicMultiUse output forms and refuses StoreWrappingKey when saga_wiring_present is false.
/// // Arrange: a cohesive MacosKeychain declaration for an authorized EvmBytes20 principal, one wired and one unwired StoreWrappingKey stage plan, and matching Bits256 input slot forms.
/// // Act: invoke accept_credential_store on both stage plans.
/// // Assert: the wired plan returns Ok(CredentialStoreOutputSlotForms) with Provisional state and SingleUseWrappingKey width provenance, while the unwired plan returns Err(MissingCompensableSagaWiring).
/// use std::collections::BTreeSet;
///
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
/// };
/// use credential_store_port::acceptance::{
///     CredentialStoreAcceptanceDeps, CredentialStoreAcceptanceParams,
///     CredentialStoreAcceptancePayload, CredentialStoreCompositionRefusal, accept_credential_store,
/// };
/// use credential_store_port::declaration::{
///     CohesiveCredentialStoreDeclarationParams, CredentialStoreCrashRepetitionPolicy,
///     CredentialStoreDeclaration, CredentialStoreFinalityMode, CredentialStoreHolderScope,
///     CredentialStoreHolderScopeConstructorParams, CredentialStoreIdentifier,
///     CredentialStoreInputSlot, CredentialStoreInputSlotForms, CredentialStoreOperationKind,
///     CredentialStoreOperationPlanInput, CredentialStorePostEffectRefusalCapability,
///     CredentialStoreStagePlanParams, CredentialStoreStagePlanParamsConstructorParams,
///     WRAPPING_KEY_SLOT_ID_BYTE_LENGTH, WrappingKeySlotId, WrappingKeySlotIdConstructorParams,
///     WrappingKeySlotLifecycleState, WrappingKeyWidthClass, WrappingKeyWidthProvenance,
/// };
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let holder_scope = CredentialStoreHolderScope::try_new(
///     CredentialStoreHolderScopeConstructorParams {
///         keystore_namespace: "chaintorrent.holder.primary".to_owned(),
///         authorized_principals: BTreeSet::from([principal.clone()]),
///     },
/// )?;
/// let declaration = CredentialStoreDeclaration::new_cohesive_adapter(
///     CohesiveCredentialStoreDeclarationParams {
///         identifier: CredentialStoreIdentifier::MacosKeychain,
///         holder_scope,
///         primary_wrapping_key_width: WrappingKeyWidthClass::Bits256,
///         additional_wrapping_key_widths: BTreeSet::from([WrappingKeyWidthClass::Bits512]),
///         crash_repetition_policy: CredentialStoreCrashRepetitionPolicy::DeduplicatedBySlotId,
///         post_effect_refusal_capability:
///             CredentialStorePostEffectRefusalCapability::RefusalPrecedesOrAmbiguatesEffectOnly,
///         primary_outcome_record_version: SettlementOutcomeRecordVersion::V1,
///         additional_outcome_record_versions: BTreeSet::new(),
///     },
/// );
/// let slot_id = WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
///     bytes: [0x11_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
/// })?;
/// let wired_plan = CredentialStoreStagePlanParams::try_new(
///     CredentialStoreStagePlanParamsConstructorParams {
///         holder_principal: principal.clone(),
///         execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///         operation_input: CredentialStoreOperationPlanInput::StoreWrappingKey {
///             target_slot_id: slot_id,
///             expected_width: WrappingKeyWidthClass::Bits256,
///             saga_wiring_present: true,
///         },
///         admits_crash_repetition: true,
///     },
/// )?;
/// let unwired_plan = CredentialStoreStagePlanParams::try_new(
///     CredentialStoreStagePlanParamsConstructorParams {
///         holder_principal: principal,
///         execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///         operation_input: CredentialStoreOperationPlanInput::StoreWrappingKey {
///             target_slot_id: slot_id,
///             expected_width: WrappingKeyWidthClass::Bits256,
///             saga_wiring_present: false,
///         },
///         admits_crash_repetition: true,
///     },
/// )?;
/// let payload = CredentialStoreAcceptancePayload {
///     input_forms: CredentialStoreInputSlotForms {
///         holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         single_use_wrapping_key_form: Some(
///             WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
///         ),
///     },
/// };
///
/// // Act
/// let admitted = accept_credential_store(
///     &CredentialStoreAcceptanceDeps {},
///     CredentialStoreAcceptanceParams {
///         declaration: declaration.clone(),
///         plan_params: wired_plan,
///     },
///     payload,
/// )?;
/// let refused = accept_credential_store(
///     &CredentialStoreAcceptanceDeps {},
///     CredentialStoreAcceptanceParams {
///         declaration,
///         plan_params: unwired_plan,
///     },
///     payload,
/// );
///
/// // Assert
/// assert_eq!(admitted.wrapping_key_width, WrappingKeyWidthClass::Bits256);
/// assert_eq!(
///     admitted.wrapping_key_width_provenance,
///     WrappingKeyWidthProvenance::InheritedFromInputSlot(
///         CredentialStoreInputSlot::SingleUseWrappingKey,
///     )
/// );
/// assert_eq!(admitted.resulting_slot_state, WrappingKeySlotLifecycleState::Provisional);
/// assert_eq!(admitted.loaded_wrapping_key_secret_form, None);
/// assert_eq!(admitted.outcome_custody_mode, OutputSlotCustodyMode::PublicMultiUse);
/// assert_eq!(
///     refused,
///     Err(CredentialStoreCompositionRefusal::MissingCompensableSagaWiring {
///         identifier: CredentialStoreIdentifier::MacosKeychain,
///         operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
///         finality_mode: CredentialStoreFinalityMode::Compensable,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// ```
/// // Covers: IC-05, IW-04, CR-07, BRANCH-ACCEPT-READ-ONLY-LOAD-ADMITTED, BRANCH-ACCEPT-UNEXPECTED-SINGLE-USE-WRAPPING-KEY-SLOT
/// // Contract: accept_credential_store admits read-only LoadWrappingKey with EncryptedMultiUse secret output even under MayRepeatAfterCrash and refuses an unexpected SingleUseWrappingKey input slot.
/// // Arrange: a LinuxSecretService declaration with MayRepeatAfterCrash, a LoadWrappingKey stage plan with admits_crash_repetition: false, one None-slot payload, and one payload carrying a Bits256 single-use form.
/// // Act: invoke accept_credential_store on both payloads.
/// // Assert: the None-slot payload returns Ok(CredentialStoreOutputSlotForms) with Active state and Some(Bits512.secret_form_descriptor()), while the extra-slot payload returns Err(UnexpectedSingleUseWrappingKeySlot).
/// use std::collections::BTreeSet;
///
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
/// };
/// use credential_store_port::acceptance::{
///     CredentialStoreAcceptanceDeps, CredentialStoreAcceptanceParams,
///     CredentialStoreAcceptancePayload, CredentialStoreCompositionRefusal, accept_credential_store,
/// };
/// use credential_store_port::declaration::{
///     CohesiveCredentialStoreDeclarationParams, CredentialStoreCrashRepetitionPolicy,
///     CredentialStoreDeclaration, CredentialStoreHolderScope,
///     CredentialStoreHolderScopeConstructorParams, CredentialStoreIdentifier,
///     CredentialStoreInputSlotForms, CredentialStoreOperationKind,
///     CredentialStoreOperationPlanInput, CredentialStorePostEffectRefusalCapability,
///     CredentialStoreStagePlanParams, CredentialStoreStagePlanParamsConstructorParams,
///     WRAPPING_KEY_SLOT_ID_BYTE_LENGTH, WrappingKeySlotId, WrappingKeySlotIdConstructorParams,
///     WrappingKeySlotLifecycleState, WrappingKeyWidthClass, WrappingKeyWidthProvenance,
/// };
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x33_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let holder_scope = CredentialStoreHolderScope::try_new(
///     CredentialStoreHolderScopeConstructorParams {
///         keystore_namespace: "chaintorrent.holder.read".to_owned(),
///         authorized_principals: BTreeSet::from([principal.clone()]),
///     },
/// )?;
/// let declaration = CredentialStoreDeclaration::new_cohesive_adapter(
///     CohesiveCredentialStoreDeclarationParams {
///         identifier: CredentialStoreIdentifier::LinuxSecretService,
///         holder_scope,
///         primary_wrapping_key_width: WrappingKeyWidthClass::Bits256,
///         additional_wrapping_key_widths: BTreeSet::from([WrappingKeyWidthClass::Bits512]),
///         crash_repetition_policy: CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash,
///         post_effect_refusal_capability:
///             CredentialStorePostEffectRefusalCapability::RefusalPrecedesOrAmbiguatesEffectOnly,
///         primary_outcome_record_version: SettlementOutcomeRecordVersion::V1,
///         additional_outcome_record_versions: BTreeSet::new(),
///     },
/// );
/// let slot_id = WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
///     bytes: [0x22_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
/// })?;
/// let plan_params = CredentialStoreStagePlanParams::try_new(
///     CredentialStoreStagePlanParamsConstructorParams {
///         holder_principal: principal,
///         execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///         operation_input: CredentialStoreOperationPlanInput::LoadWrappingKey {
///             target_slot_id: slot_id,
///             expected_width: WrappingKeyWidthClass::Bits512,
///         },
///         admits_crash_repetition: false,
///     },
/// )?;
/// let unexpected_form = WrappingKeyWidthClass::Bits256.single_use_form_descriptor();
///
/// // Act
/// let admitted = accept_credential_store(
///     &CredentialStoreAcceptanceDeps {},
///     CredentialStoreAcceptanceParams {
///         declaration: declaration.clone(),
///         plan_params: plan_params.clone(),
///     },
///     CredentialStoreAcceptancePayload {
///         input_forms: CredentialStoreInputSlotForms {
///             holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///             single_use_wrapping_key_form: None,
///         },
///     },
/// )?;
/// let refused = accept_credential_store(
///     &CredentialStoreAcceptanceDeps {},
///     CredentialStoreAcceptanceParams {
///         declaration,
///         plan_params,
///     },
///     CredentialStoreAcceptancePayload {
///         input_forms: CredentialStoreInputSlotForms {
///             holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///             single_use_wrapping_key_form: Some(unexpected_form),
///         },
///     },
/// );
///
/// // Assert
/// assert_eq!(
///     admitted.wrapping_key_width_provenance,
///     WrappingKeyWidthProvenance::FixedByStagePlanParams
/// );
/// assert_eq!(admitted.resulting_slot_state, WrappingKeySlotLifecycleState::Active);
/// assert_eq!(
///     admitted.loaded_wrapping_key_secret_form,
///     Some(WrappingKeyWidthClass::Bits512.secret_form_descriptor())
/// );
/// assert_eq!(admitted.outcome_custody_mode, OutputSlotCustodyMode::EncryptedMultiUse);
/// assert_eq!(
///     refused,
///     Err(CredentialStoreCompositionRefusal::UnexpectedSingleUseWrappingKeySlot {
///         identifier: CredentialStoreIdentifier::LinuxSecretService,
///         operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
///         unexpected_form,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// ```
/// // Covers: IC-05, IW-04, CR-07, BRANCH-ACCEPT-RESUMABLE-TRANSITION-ADMITTED
/// // Contract: accept_credential_store admits RetireWrappingKey over distinct slot IDs into Retired PublicMultiUse output forms with FixedByStagePlanParams provenance.
/// // Arrange: a cohesive WindowsDpapi declaration, a RetireWrappingKey stage plan over distinct origin and replacement slots, and None single-use input slot form.
/// // Act: invoke accept_credential_store.
/// // Assert: returns Ok(CredentialStoreOutputSlotForms) with Retired slot state, FixedByStagePlanParams provenance, None secret form, and PublicMultiUse custody.
/// use std::collections::BTreeSet;
///
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
/// };
/// use credential_store_port::acceptance::{
///     CredentialStoreAcceptanceDeps, CredentialStoreAcceptanceParams,
///     CredentialStoreAcceptancePayload, accept_credential_store,
/// };
/// use credential_store_port::declaration::{
///     CohesiveCredentialStoreDeclarationParams, CredentialStoreCrashRepetitionPolicy,
///     CredentialStoreDeclaration, CredentialStoreHolderScope,
///     CredentialStoreHolderScopeConstructorParams, CredentialStoreIdentifier,
///     CredentialStoreInputSlotForms, CredentialStoreOperationPlanInput,
///     CredentialStorePostEffectRefusalCapability, CredentialStoreStagePlanParams,
///     CredentialStoreStagePlanParamsConstructorParams, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
///     WrappingKeySlotId, WrappingKeySlotIdConstructorParams, WrappingKeySlotLifecycleState,
///     WrappingKeyWidthClass, WrappingKeyWidthProvenance,
/// };
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x55_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let holder_scope = CredentialStoreHolderScope::try_new(
///     CredentialStoreHolderScopeConstructorParams {
///         keystore_namespace: "chaintorrent.holder.retire".to_owned(),
///         authorized_principals: BTreeSet::from([principal.clone()]),
///     },
/// )?;
/// let declaration = CredentialStoreDeclaration::new_cohesive_adapter(
///     CohesiveCredentialStoreDeclarationParams {
///         identifier: CredentialStoreIdentifier::WindowsDpapi,
///         holder_scope,
///         primary_wrapping_key_width: WrappingKeyWidthClass::Bits256,
///         additional_wrapping_key_widths: BTreeSet::new(),
///         crash_repetition_policy: CredentialStoreCrashRepetitionPolicy::DeduplicatedBySlotId,
///         post_effect_refusal_capability:
///             CredentialStorePostEffectRefusalCapability::RefusalPrecedesOrAmbiguatesEffectOnly,
///         primary_outcome_record_version: SettlementOutcomeRecordVersion::V1,
///         additional_outcome_record_versions: BTreeSet::new(),
///     },
/// );
/// let retired_slot = WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
///     bytes: [0x11_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
/// })?;
/// let replacement_slot = WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
///     bytes: [0x22_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
/// })?;
/// let plan_params = CredentialStoreStagePlanParams::try_new(
///     CredentialStoreStagePlanParamsConstructorParams {
///         holder_principal: principal,
///         execution_scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
///         operation_input: CredentialStoreOperationPlanInput::RetireWrappingKey {
///             retired_slot_id: retired_slot,
///             active_replacement_slot_id: replacement_slot,
///             expected_width: WrappingKeyWidthClass::Bits256,
///         },
///         admits_crash_repetition: false,
///     },
/// )?;
///
/// // Act
/// let admitted = accept_credential_store(
///     &CredentialStoreAcceptanceDeps {},
///     CredentialStoreAcceptanceParams {
///         declaration,
///         plan_params,
///     },
///     CredentialStoreAcceptancePayload {
///         input_forms: CredentialStoreInputSlotForms {
///             holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///             single_use_wrapping_key_form: None,
///         },
///     },
/// )?;
///
/// // Assert
/// assert_eq!(
///     admitted.wrapping_key_width_provenance,
///     WrappingKeyWidthProvenance::FixedByStagePlanParams
/// );
/// assert_eq!(admitted.resulting_slot_state, WrappingKeySlotLifecycleState::Retired);
/// assert_eq!(admitted.loaded_wrapping_key_secret_form, None);
/// assert_eq!(admitted.outcome_custody_mode, OutputSlotCustodyMode::PublicMultiUse);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn accept_credential_store(
    _deps: &CredentialStoreAcceptanceDeps,
    params: CredentialStoreAcceptanceParams,
    payload: CredentialStoreAcceptancePayload,
) -> CredentialStoreAcceptanceReturn {
    let identifier = params.declaration.identifier();
    let operation_kind = params.plan_params.operation_kind();

    if !params
        .declaration
        .supported_operations()
        .contains(&operation_kind)
    {
        return Err(CredentialStoreCompositionRefusal::UnsupportedOperation {
            identifier,
            operation_kind,
        });
    }

    for relation in CredentialStoreSlotRelation::ALL {
        let required_for_operation = match relation {
            CredentialStoreSlotRelation::HolderPrincipalWithinDeclaredScope => true,
            CredentialStoreSlotRelation::SingleUseWrappingKeyMatchesExpectedWidth => {
                operation_kind.consumes_single_use_wrapping_key()
            }
            CredentialStoreSlotRelation::TransitionTargetSlotDistinctFromPriorOrReplacement => {
                match params.plan_params.operation_plan() {
                    CredentialStoreOperationPlan::SingleSlot(_) => false,
                    CredentialStoreOperationPlan::SlotTransition(_) => true,
                }
            }
        };
        if required_for_operation
            && !params
                .declaration
                .required_slot_relations()
                .contains(&relation)
        {
            return Err(
                CredentialStoreCompositionRefusal::MissingRequiredSlotRelation {
                    identifier,
                    operation_kind,
                    missing_relation: relation,
                },
            );
        }
    }

    let execution_scope = params.plan_params.execution_scope();
    if !operation_kind.admits_execution_scope(execution_scope) {
        return Err(
            CredentialStoreCompositionRefusal::IncompatibleExecutionScope {
                identifier,
                operation_kind,
                execution_scope,
            },
        );
    }

    if let Some(finality_mode) = operation_kind.finality_mode()
        && finality_mode.requires_saga_wiring()
        && !params.plan_params.saga_wiring_present()
    {
        return Err(
            CredentialStoreCompositionRefusal::MissingCompensableSagaWiring {
                identifier,
                operation_kind,
                finality_mode,
            },
        );
    }

    let crash_repetition_policy = params.declaration.crash_repetition_policy();
    if operation_kind.performs_irreversible_effect()
        && crash_repetition_policy.requires_plan_crash_repetition_admission()
        && !params.plan_params.admits_crash_repetition()
    {
        return Err(
            CredentialStoreCompositionRefusal::UnadmittedCrashRepetition {
                identifier,
                operation_kind,
                crash_repetition_policy,
            },
        );
    }

    let holder_principal_form = payload.input_forms.holder_principal_form;
    if !params
        .declaration
        .holder_scope()
        .admits_principal_form(holder_principal_form)
    {
        return Err(
            CredentialStoreCompositionRefusal::UnacceptedHolderPrincipalForm {
                identifier,
                holder_principal_form,
            },
        );
    }

    let holder_principal = params.plan_params.holder_principal();
    if !params
        .declaration
        .holder_scope()
        .contains_principal(holder_principal)
    {
        return Err(
            CredentialStoreCompositionRefusal::UnauthorizedHolderPrincipal {
                identifier,
                holder_principal: holder_principal.clone(),
            },
        );
    }

    let expected_form = holder_principal.form_descriptor();
    if holder_principal_form != expected_form {
        return Err(
            CredentialStoreCompositionRefusal::HolderPrincipalFormMismatch {
                identifier,
                expected_form,
                received_form: holder_principal_form,
            },
        );
    }

    let expected_width = params.plan_params.expected_width();
    if !params
        .declaration
        .accepted_wrapping_key_widths()
        .contains(&expected_width)
    {
        return Err(
            CredentialStoreCompositionRefusal::UnsupportedWrappingKeyWidth {
                identifier,
                expected_width,
            },
        );
    }

    let admitted_width = match (
        operation_kind.consumes_single_use_wrapping_key(),
        payload.input_forms.single_use_wrapping_key_form,
    ) {
        (true, None) => {
            return Err(
                CredentialStoreCompositionRefusal::MissingSingleUseWrappingKeySlot {
                    identifier,
                    operation_kind,
                },
            );
        }
        (true, Some(single_use_form)) => {
            let received_width =
                WrappingKeyWidthClass::admit_single_use_form(single_use_form).map_err(
                    |source| CredentialStoreCompositionRefusal::Declaration { identifier, source },
                )?;
            if received_width != expected_width {
                return Err(
                    CredentialStoreCompositionRefusal::WrappingKeyWidthMismatch {
                        identifier,
                        expected_width,
                        received_width,
                    },
                );
            }
            received_width
        }
        (false, Some(unexpected_form)) => {
            return Err(
                CredentialStoreCompositionRefusal::UnexpectedSingleUseWrappingKeySlot {
                    identifier,
                    operation_kind,
                    unexpected_form,
                },
            );
        }
        (false, None) => expected_width,
    };

    Ok(CredentialStoreOutputSlotForms::from_admitted_stage(
        AdmittedOutputFormsParams {
            holder_principal_form,
            operation_kind,
            wrapping_key_width: admitted_width,
        },
    ))
}
